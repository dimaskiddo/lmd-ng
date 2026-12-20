package dbs

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestNewTCPListener(t *testing.T) {
	ln, err := newTCPListener("127.0.0.1:0", 128, &tls.Config{})
	if err != nil {
		t.Fatalf("newTCPListener: %v", err)
	}
	ln.Close()
}

func TestNewUnixListenerKeepsRegularFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "not-a-socket")
	if err := os.WriteFile(path, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	if ln, err := newUnixListener(path, "", 128, &tls.Config{}); err == nil {
		ln.Close()
		t.Fatal("expected error when socket_path is a regular file")
	}

	if data, err := os.ReadFile(path); err != nil || string(data) != "precious" {
		t.Fatalf("regular file was modified or removed: %q, %v", data, err)
	}
}

func TestNewUnixListenerReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "s.sock")

	first, err := newUnixListener(path, "", 128, &tls.Config{})
	if err != nil {
		t.Fatal(err)
	}
	// Closing a Go unix listener unlinks the socket; recreate a stale one.
	first.Close()
	stale, err := newUnixListener(path, "", 128, &tls.Config{})
	if err != nil {
		t.Fatalf("listen after close: %v", err)
	}
	stale.Close()
}
