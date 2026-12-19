package dbs

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
)

type stubEngine struct {
	scan func() ([]*scanner.ScanResult, error)
}

func (e stubEngine) Name() string { return "stub" }
func (e stubEngine) Scan(context.Context, io.ReadSeeker, string) ([]*scanner.ScanResult, error) {
	return e.scan()
}

func newTestServer(engines ...scanner.SignatureEngine) *Server {
	cfg := &config.Config{}
	cfg.App.BasePath = "."
	return &Server{cfg: cfg, engines: engines, bufferLimit: 1 << 20}
}

// serve runs handleConnection on the accepted end of a loopback socket (real
// buffering, unlike net.Pipe) and returns the client end plus a channel closed
// when the handler returns.
func serve(t *testing.T, s *Server) (net.Conn, <-chan struct{}) {
	t.Helper()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	done := make(chan struct{})
	go func() {
		defer close(done)
		srv, err := ln.Accept()
		if err != nil {
			return
		}
		s.handleConnection(context.Background(), srv)
	}()

	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cli.Close() })

	cli.SetDeadline(time.Now().Add(5 * time.Second))
	return cli, done
}

func TestConnectionServesMultipleRequests(t *testing.T) {
	cli, _ := serve(t, newTestServer())

	for i := 0; i < 3; i++ {
		if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
			t.Fatalf("ping %d write: %v", i, err)
		}
		msgType, _, err := protocol.ReadFrame(cli)
		if err != nil || msgType != protocol.MsgPong {
			t.Fatalf("ping %d: type %#x err %v", i, msgType, err)
		}
	}
}

func scanRequest(t *testing.T, cli net.Conn, size int64, chunks ...[]byte) (byte, []byte) {
	t.Helper()

	req := protocol.EncodeScanRequest(&protocol.ScanRequestHeader{FilePath: "/x", FileSize: size})
	if err := protocol.WriteFrame(cli, protocol.MsgScanRequest, req); err != nil {
		t.Fatal(err)
	}
	for _, c := range chunks {
		if err := protocol.WriteFrame(cli, protocol.MsgScanChunk, c); err != nil {
			break
		}
	}
	protocol.WriteFrame(cli, protocol.MsgScanEnd, nil)

	msgType, payload, err := protocol.ReadFrame(cli)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	return msgType, payload
}

func TestScanRejectsStreamLargerThanDeclared(t *testing.T) {
	cli, done := serve(t, newTestServer())

	msgType, _ := scanRequest(t, cli, 3, make([]byte, 10))
	if msgType != protocol.MsgError {
		t.Fatalf("type = %#x, want MsgError", msgType)
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("connection left open after protocol violation")
	}
}

func TestScanRejectsNegativeSize(t *testing.T) {
	cli, _ := serve(t, newTestServer())

	msgType, _ := scanRequest(t, cli, -1)
	if msgType != protocol.MsgError {
		t.Fatalf("type = %#x, want MsgError", msgType)
	}
}

func TestScanRejectsOverMaxFilesize(t *testing.T) {
	s := newTestServer()
	s.gate = scanner.SizeGate{Max: 5}

	cli, _ := serve(t, s)
	msgType, _ := scanRequest(t, cli, 10)
	if msgType != protocol.MsgError {
		t.Fatalf("type = %#x, want MsgError", msgType)
	}
}

func TestScanThenPingOnSameConnection(t *testing.T) {
	cli, _ := serve(t, newTestServer(stubEngine{scan: func() ([]*scanner.ScanResult, error) { return nil, nil }}))

	msgType, _ := scanRequest(t, cli, 3, []byte("abc"))
	if msgType != protocol.MsgScanResult {
		t.Fatalf("scan type = %#x, want MsgScanResult", msgType)
	}

	protocol.WriteFrame(cli, protocol.MsgPing, nil)
	msgType, _, err := protocol.ReadFrame(cli)
	if err != nil || msgType != protocol.MsgPong {
		t.Fatalf("ping after scan: type %#x err %v", msgType, err)
	}
}

func TestPanicInEngineDoesNotCrashHandler(t *testing.T) {
	cli, done := serve(t, newTestServer(stubEngine{scan: func() ([]*scanner.ScanResult, error) { panic("boom") }}))

	req := protocol.EncodeScanRequest(&protocol.ScanRequestHeader{FilePath: "/x", FileSize: 1})
	protocol.WriteFrame(cli, protocol.MsgScanRequest, req)
	protocol.WriteFrame(cli, protocol.MsgScanChunk, []byte("a"))
	protocol.WriteFrame(cli, protocol.MsgScanEnd, nil)

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("handler did not return after panic")
	}
}

func TestHandshakeSlotsAreBounded(t *testing.T) {
	s := &Server{handshakes: make(chan struct{}, 2)}

	r1, ok1 := s.admit()
	_, ok2 := s.admit()
	_, ok3 := s.admit()

	if !ok1 || !ok2 || ok3 {
		t.Fatalf("admit gave %v %v %v, want true true false", ok1, ok2, ok3)
	}

	r1()

	if _, ok := s.admit(); !ok {
		t.Fatal("a released slot was not reusable")
	}
}

func TestShutdownDoesNotWaitForAPeerThatNeverReads(t *testing.T) {
	cli, srv := net.Pipe() // writes block until the other end reads
	defer cli.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)
		newTestServer().handleConnection(ctx, srv)
	}()

	// The server's pong has nowhere to go, so its write is stuck.
	if err := protocol.WriteFrame(cli, protocol.MsgPing, nil); err != nil {
		t.Fatal(err)
	}

	time.Sleep(50 * time.Millisecond)
	cancel()

	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the handler stayed stuck writing to a peer that never reads")
	}
}
