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

	go s.dispatch(context.Background(), remote, protocol.MsgReloadSignatures, nil)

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

			err := (&Client{}).sendAllowlist(context.Background(), cli, []byte(`{}`))
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestAllowlistIsEncodedOncePerVersion(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	c := &Client{allow: allowlist.NewWatcher(file)}

	if body, _ := c.allowPayload(); body != nil {
		t.Fatalf("no allowlist file, but a payload of %d bytes", len(body))
	}

	data := &allowlist.Data{Files: []allowlist.FileEntry{{SHA256: strings.Repeat("a", 64), Size: 1}}}
	if err := data.Save(file); err != nil {
		t.Fatal(err)
	}

	first, v1 := c.allowPayload()
	second, v2 := c.allowPayload()

	if first == nil || v1 != v2 || &first[0] != &second[0] {
		t.Errorf("the same version was encoded twice (versions %d, %d)", v1, v2)
	}
}

func TestAllowlistTooBigForOneFrameSendsNothing(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allowlist.json")
	c := &Client{allow: allowlist.NewWatcher(file)}

	data := &allowlist.Data{}
	for i := 0; i < 13000; i++ {
		data.Files = append(data.Files, allowlist.FileEntry{SHA256: fmt.Sprintf("%064x", i), Size: 1})
	}

	if err := data.Save(file); err != nil {
		t.Fatal(err)
	}

	if body, v := c.allowPayload(); body != nil || v == 0 {
		t.Errorf("an oversized list must give no payload but a version: %d bytes, version %d", len(body), v)
	}
}
