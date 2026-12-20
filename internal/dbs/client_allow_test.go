package dbs

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

func alwaysHits() scanner.SignatureEngine {
	return stubEngine{scan: func() ([]*scanner.ScanResult, error) {
		return []*scanner.ScanResult{{SignatureName: "Test.Sig", SignatureType: "MD5", FilePath: "/x"}}, nil
	}}
}

// clientWithoutDigest sends a whole list at once, as a client does that learned
// its server does not know the digest message.
func clientWithoutDigest() *Client {
	c := &Client{}
	c.noDigest.Store(true)

	return c
}

// countingConn counts the bytes written to it.
type countingConn struct {
	net.Conn
	n atomic.Int64
}

func (c *countingConn) Write(b []byte) (int, error) {
	c.n.Add(int64(len(b)))

	return c.Conn.Write(b)
}

func sendAllowlist(t *testing.T, cli net.Conn, w allowlist.Wire) byte {
	t.Helper()

	raw, err := allowlist.EncodeWire(w)
	if err != nil {
		t.Fatal(err)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlist, raw); err != nil {
		t.Fatal(err)
	}

	msgType, _, err := protocol.ReadFrame(cli)
	if err != nil {
		t.Fatal(err)
	}

	return msgType
}

func didMatch(t *testing.T, msgType byte, payload []byte) bool {
	t.Helper()

	if msgType != protocol.MsgScanResult {
		t.Fatalf("type = %#x, want MsgScanResult (%s)", msgType, payload)
	}

	res, err := protocol.DecodeScanResult(payload)
	if err != nil {
		t.Fatal(err)
	}

	return res.Matched
}

func TestClientAllowlistAppliesToThatConnectionOnly(t *testing.T) {
	s := newTestServer(alwaysHits())
	s.pipeline = scanner.NewPipeline(s.cfg)

	sum := sha256.Sum256([]byte("hello"))
	allowed := allowlist.Wire{Files: []allowlist.WireFile{{SHA256: hex.EncodeToString(sum[:]), Size: 5}}}

	cli, _ := serve(t, s)

	if got := sendAllowlist(t, cli, allowed); got != protocol.MsgReloadAck {
		t.Fatalf("allowlist answer = %#x, want MsgReloadAck", got)
	}

	if msgType, payload := scanRequest(t, cli, 5, []byte("hello")); didMatch(t, msgType, payload) {
		t.Error("a file the client allowed was reported")
	}

	if msgType, payload := scanRequest(t, cli, 5, []byte("world")); !didMatch(t, msgType, payload) {
		t.Error("a file nobody allowed was not reported")
	}

	other, _ := serve(t, s)

	if msgType, payload := scanRequest(t, other, 5, []byte("hello")); !didMatch(t, msgType, payload) {
		t.Error("another client's connection used an allowlist it never sent")
	}
}

func TestClientAllowlistIgnoresAMatchingSignatureName(t *testing.T) {
	s := newTestServer(alwaysHits())
	s.pipeline = scanner.NewPipeline(s.cfg)

	cli, _ := serve(t, s)

	if got := sendAllowlist(t, cli, allowlist.Wire{Signatures: []string{"Test.*"}}); got != protocol.MsgReloadAck {
		t.Fatalf("allowlist answer = %#x", got)
	}

	if msgType, payload := scanRequest(t, cli, 5, []byte("hello")); didMatch(t, msgType, payload) {
		t.Error("a signature the client allowed was reported")
	}
}

func TestInvalidClientAllowlistIsRefusedAndTheConnectionStaysUsable(t *testing.T) {
	cli, _ := serve(t, newTestServer())

	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlist, []byte(`{"files":[{"sha256":"zz","size":1}]}`)); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgError {
		t.Fatalf("type %#x err %v, want MsgError", msgType, err)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("the connection did not survive: type %#x err %v", msgType, err)
	}
}

func TestReloadIsRefusedFromAnotherMachine(t *testing.T) {
	s := newTestServer()

	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	remote := addrConn{Conn: srv, addr: &net.TCPAddr{IP: net.ParseIP("10.0.0.9"), Port: 5}}

	go s.dispatch(context.Background(), remote, protocol.MsgReloadSignatures, nil, s.trusted(remote, nil))

	msgType, payload, err := protocol.ReadFrame(cli)
	if err != nil || msgType != protocol.MsgError {
		t.Fatalf("type %#x err %v payload %q, want MsgError", msgType, err, payload)
	}
}

func TestPooledConnectionGoesStaleWhenTheAllowlistChanges(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	c := &Client{allow: allowlist.NewWatcher(file)}

	if c.allowlistStale(0) {
		t.Error("no allowlist file yet: a fresh connection holds everything there is")
	}

	data := &allowlist.Data{Files: []allowlist.FileEntry{{SHA256: strings.Repeat("a", 64), Size: 1}}}
	if err := data.Save(file); err != nil {
		t.Fatal(err)
	}

	if !c.allowlistStale(0) {
		t.Fatal("a connection opened before the file changed must be replaced")
	}

	_, current := c.allow.Current()
	if c.allowlistStale(current) {
		t.Error("a connection that already holds the current list was replaced")
	}

	if (&Client{}).allowlistStale(7) {
		t.Error("a client of a local server sends no allowlist, so nothing goes stale")
	}
}

func TestSendAllowlistTellsRefusalFromAnOlderServer(t *testing.T) {
	cases := []struct {
		name  string
		reply byte
		text  string
		want  error
	}{
		{"accepted", protocol.MsgReloadAck, "", nil},
		{"invalid list", protocol.MsgError, "client allowlist rejected: bad glob", errAllowlistRejected},
		{"older server", protocol.MsgError, protocol.UnknownMessage + ": 14", errAllowlistUnsupported},
		{"no room", protocol.MsgError, protocol.AllowlistBusy, errAllowlistBusy},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cli, srv := net.Pipe()
			defer cli.Close()
			defer srv.Close()

			go func() {
				if _, _, err := protocol.ReadFrame(srv); err == nil {
					protocol.WriteFrame(srv, tc.reply, []byte(tc.text))
				}
			}()

			body := []byte(`{}`)

			err := clientWithoutDigest().sendAllowlist(context.Background(), cli, body, sha256.Sum256(body))
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAllowlistIsEncodedOncePerVersion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	c := &Client{allow: allowlist.NewWatcher(file)}

	if body, _, _ := c.allowPayload(); body != nil {
		t.Fatalf("no allowlist file, but a payload of %d bytes", len(body))
	}

	data := &allowlist.Data{Files: []allowlist.FileEntry{{SHA256: strings.Repeat("a", 64), Size: 1}}}
	if err := data.Save(file); err != nil {
		t.Fatal(err)
	}

	first, _, v1 := c.allowPayload()
	second, _, v2 := c.allowPayload()

	if first == nil || v1 != v2 || &first[0] != &second[0] {
		t.Errorf("the same version was encoded twice (versions %d, %d)", v1, v2)
	}
}

// bigAllowlist is a list of many files, with one that matters among them.
func bigAllowlist(t *testing.T, filler int) ([]byte, allowlist.Wire) {
	t.Helper()

	sum := sha256.Sum256([]byte("hello"))
	w := allowlist.Wire{Files: []allowlist.WireFile{{SHA256: hex.EncodeToString(sum[:]), Size: 5}}}

	for i := 0; i < filler; i++ {
		w.Files = append(w.Files, allowlist.WireFile{SHA256: fmt.Sprintf("%064x", i), Size: 1})
	}

	body, err := allowlist.EncodeWire(w)
	if err != nil {
		t.Fatal(err)
	}

	return body, w
}

func TestAllowlistOverOneFrameArrivesInPieces(t *testing.T) {
	body, _ := bigAllowlist(t, 30000)
	if len(body) <= protocol.MaxPayloadSize {
		t.Fatalf("the list is %d bytes: it must not fit one frame", len(body))
	}

	s := newTestServer(alwaysHits())
	s.pipeline = scanner.NewPipeline(s.cfg)

	cli, _ := serve(t, s)

	if err := (&Client{}).sendAllowlist(context.Background(), cli, body, sha256.Sum256(body)); err != nil {
		t.Fatalf("sendAllowlist: %v", err)
	}

	if msgType, payload := scanRequest(t, cli, 5, []byte("hello")); didMatch(t, msgType, payload) {
		t.Error("a file on the long list was reported")
	}

	if got := s.pendingBytes.Load(); got != 0 {
		t.Errorf("the server still counts %d bytes as pending", got)
	}
}

func TestOlderServerRefusesTheFirstPiece(t *testing.T) {
	body, _ := bigAllowlist(t, 30000)

	cli, srv := net.Pipe()
	defer cli.Close()
	defer srv.Close()

	go func() {
		if msgType, _, err := protocol.ReadFrame(srv); err == nil && msgType == protocol.MsgClientAllowlistPart {
			protocol.WriteFrame(srv, protocol.MsgError, []byte(protocol.UnknownMessage+": 15"))
		}
	}()

	if err := clientWithoutDigest().sendAllowlist(context.Background(), cli, body, sha256.Sum256(body)); !errors.Is(err, errAllowlistUnsupported) {
		t.Errorf("err = %v, want errAllowlistUnsupported", err)
	}
}

func TestServerHoldsOnlyABoundedAmountOfUnfinishedAllowlists(t *testing.T) {
	s := newTestServer()
	s.pendingBytes.Store(maxPendingAllowlist - 10)

	p := &pendingAllowlist{srv: s}
	if err := p.add(make([]byte, 100)); !errors.Is(err, errPendingBudget) {
		t.Errorf("over the budget: err = %v, want errPendingBudget", err)
	}

	if got := s.pendingBytes.Load(); got != maxPendingAllowlist-10 {
		t.Errorf("a refused piece changed the budget to %d", got)
	}

	s.pendingBytes.Store(0)

	if err := p.add(make([]byte, allowlist.WireMax)); err != nil {
		t.Fatal(err)
	}

	if err := p.add([]byte{0}); !errors.Is(err, allowlist.ErrTooLarge) {
		t.Errorf("past the limit: err = %v, want ErrTooLarge", err)
	}

	if got := s.pendingBytes.Load(); got != 0 {
		t.Errorf("a dropped list still holds %d bytes", got)
	}
}

func TestRefusedPieceKeepsTheConnectionUsable(t *testing.T) {
	s := newTestServer()
	s.pendingBytes.Store(maxPendingAllowlist)

	cli, _ := serve(t, s)

	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlistPart, []byte("{")); err != nil {
		t.Fatal(err)
	}

	if msgType, text, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgError || !strings.HasPrefix(string(text), protocol.AllowlistBusy) {
		t.Fatalf("type %#x, %q, err %v, want a refusal", msgType, text, err)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("the connection did not survive: type %#x err %v", msgType, err)
	}
}

func TestEqualClientAllowlistsShareOneDecodedCopy(t *testing.T) {
	var c matcherCache

	body, _ := bigAllowlist(t, 10)

	first, err := c.decode(body)
	if err != nil {
		t.Fatal(err)
	}

	if second, _ := c.decode(append([]byte(nil), body...)); second != first {
		t.Error("the same list was decoded twice")
	}

	for i := 0; i < matcherCacheSize+2; i++ {
		other, _ := bigAllowlist(t, 11+i)
		if _, err := c.decode(other); err != nil {
			t.Fatal(err)
		}
	}

	if len(c.byKey) > matcherCacheSize {
		t.Errorf("cache holds %d lists, limit %d", len(c.byKey), matcherCacheSize)
	}

	if _, err := c.decode([]byte("{ nope")); err == nil {
		t.Error("an invalid list was accepted")
	}
}

func TestSingleFrameListIsAcceptedWhileTheBudgetIsFull(t *testing.T) {
	s := newTestServer()
	s.pendingBytes.Store(maxPendingAllowlist)

	cli, _ := serve(t, s)

	if got := sendAllowlist(t, cli, allowlist.Wire{Signatures: []string{"Test.*"}}); got != protocol.MsgReloadAck {
		t.Fatalf("reply %#x, want MsgReloadAck: a list that fits one frame needs no room", got)
	}

	if got := s.pendingBytes.Load(); got != maxPendingAllowlist {
		t.Errorf("the budget changed to %d", got)
	}
}

func TestAnyOtherMessageDropsUnfinishedPieces(t *testing.T) {
	s := newTestServer()

	cli, _ := serve(t, s)

	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlistPart, []byte("{")); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgReloadAck {
		t.Fatalf("type %#x err %v, want MsgReloadAck", msgType, err)
	}

	if got := s.pendingBytes.Load(); got != 1 {
		t.Fatalf("pending = %d, want the one byte sent", got)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("type %#x err %v, want MsgPong", msgType, err)
	}

	if got := s.pendingBytes.Load(); got != 0 {
		t.Errorf("a ping left %d bytes of an unfinished list held", got)
	}
}

func TestSecondConnectionSendsOnlyTheDigest(t *testing.T) {
	body, _ := bigAllowlist(t, 30000)
	digest := sha256.Sum256(body)

	s := newTestServer(alwaysHits())
	s.pipeline = scanner.NewPipeline(s.cfg)

	first, _ := serve(t, s)
	if err := (&Client{}).sendAllowlist(context.Background(), first, body, digest); err != nil {
		t.Fatalf("first connection: %v", err)
	}

	second, _ := serve(t, s)
	counted := &countingConn{Conn: second}

	if err := (&Client{}).sendAllowlist(context.Background(), counted, body, digest); err != nil {
		t.Fatalf("second connection: %v", err)
	}

	if got := counted.n.Load(); got > 100 {
		t.Errorf("the second connection wrote %d bytes, want just the digest", got)
	}

	if msgType, payload := scanRequest(t, second, 5, []byte("hello")); didMatch(t, msgType, payload) {
		t.Error("a file on the list was reported on the connection that used the digest")
	}
}

func TestDigestOfAnUnknownListIsAnswered(t *testing.T) {
	cli, _ := serve(t, newTestServer())

	digest := sha256.Sum256([]byte("never sent"))
	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlistDigest, digest[:]); err != nil {
		t.Fatal(err)
	}

	if msgType, text, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgError || !strings.HasPrefix(string(text), protocol.AllowlistUnknown) {
		t.Fatalf("type %#x, %q, err %v, want %q", msgType, text, err, protocol.AllowlistUnknown)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgClientAllowlistDigest, []byte("short")); err != nil {
		t.Fatal(err)
	}

	if msgType, text, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgError || strings.HasPrefix(string(text), protocol.AllowlistUnknown) {
		t.Fatalf("type %#x, %q, err %v, want a plain refusal of the bad digest", msgType, text, err)
	}

	if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
		t.Fatal(err)
	}

	if msgType, _, err := protocol.ReadFrame(cli); err != nil || msgType != protocol.MsgPong {
		t.Fatalf("the connection did not survive: type %#x err %v", msgType, err)
	}
}

func TestServerWithoutTheDigestMessageIsRecognised(t *testing.T) {
	cli, srv := net.Pipe()
	defer cli.Close()

	go func() {
		defer srv.Close()

		if msgType, _, err := protocol.ReadFrame(srv); err == nil && msgType == protocol.MsgClientAllowlistDigest {
			protocol.WriteFrame(srv, protocol.MsgError, []byte(protocol.UnknownMessage+": 16"))
		}
	}()

	body := []byte(`{}`)

	if err := (&Client{}).sendAllowlist(context.Background(), cli, body, sha256.Sum256(body)); !errors.Is(err, errDigestUnsupported) {
		t.Errorf("err = %v, want errDigestUnsupported", err)
	}
}
