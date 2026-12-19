package util

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLockExcludesAnotherHolderUntilReleased(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.lock")

	unlock, err := Lock(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}

	if _, err := Lock(path, 150*time.Millisecond); err == nil {
		t.Fatal("a second holder got the lock")
	}

	unlock()

	again, err := Lock(path, time.Second)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}

	again()
}
