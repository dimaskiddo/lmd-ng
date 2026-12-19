package desktop

import (
	"context"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

type shown struct {
	mu   sync.Mutex
	list []Alert
}

func (s *shown) add(a Alert) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.list = append(s.list, a)
}

func (s *shown) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.list)
}

func TestAgentShowsAlertsAndSkipsOversizedOnes(t *testing.T) {
	client, server := net.Pipe()

	var got shown

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		readAlerts(ctx, client, got.add)
		close(done)
	}()

	go func() {
		server.Write([]byte(`{"title":"` + strings.Repeat("x", maxLine+10) + `","body":"b"}` + "\n"))
		server.Write([]byte("not json\n"))
		server.Write([]byte(`{"title":"T\u0007","body":"line one\nline two","urgent":true}` + "\n"))
		server.Close()
	}()

	<-done
	cancel()

	if got.count() != 1 {
		t.Fatalf("shown %d alerts, want 1 (oversized and malformed lines are dropped)", got.count())
	}

	a := got.list[0]
	if a.Title != "T?" || !a.Urgent {
		t.Fatalf("alert = %+v: control characters must be cleaned", a)
	}

	if a.Body != "line one\nline two" {
		t.Fatalf("body = %q: line breaks must survive", a.Body)
	}
}

func TestAgentReconnectsAfterTheDaemonRestarts(t *testing.T) {
	minBackoff, maxBackoff = 10*time.Millisecond, 20*time.Millisecond

	t.Cleanup(func() { minBackoff, maxBackoff = 2*time.Second, time.Minute })

	dir := t.TempDir()
	sock := filepath.Join(dir, "r.sock")

	var got shown

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		Run(ctx, func(ctx context.Context) (net.Conn, error) { return Dial(ctx, sock) }, got.add)
		close(done)
	}()

	defer func() {
		cancel()
		<-done
	}()

	for round := range 2 {
		ln, err := net.Listen("unix", sock)
		if err != nil {
			t.Fatal(err)
		}

		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}

		conn.Write([]byte(`{"title":"round","body":"b"}` + "\n"))

		waitFor(t, "the alert to show", func() bool { return got.count() == round+1 })

		conn.Close()
		ln.Close()
	}
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()

	for deadline := time.Now().Add(3 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if cond() {
			return
		}
	}

	t.Fatalf("timed out waiting for %s", what)
}
