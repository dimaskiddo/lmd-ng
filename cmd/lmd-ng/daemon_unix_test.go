//go:build !windows

package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
)

func writeCfg(t *testing.T, path string, limit int) {
	t.Helper()

	body := []byte(fmt.Sprintf("scanner:\n  concurrency_limit: %d\n", limit))
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestRunWithReloadRestartsOnValidConfigOnly(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	writeCfg(t, cfgPath, 8)

	var err error
	cfgMgr, err = config.NewConfigManager(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	starts := make(chan int, 8)
	component := func(ctx context.Context, cfg *config.Config) error {
		starts <- cfg.Scanner.ConcurrencyLimit
		<-ctx.Done()
		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runWithReload(ctx, "test", func(*config.Config) string { return filepath.Join(dir, "x.log") }, component)
	}()

	expect := func(want int) {
		t.Helper()
		select {
		case got := <-starts:
			if got != want {
				t.Fatalf("component started with concurrency_limit %d, want %d", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("component did not (re)start with limit %d", want)
		}
	}

	expect(8)

	hup := func() { syscall.Kill(os.Getpid(), syscall.SIGHUP) }

	writeCfg(t, cfgPath, 16)
	hup()
	expect(16)

	writeCfg(t, cfgPath, -1) // invalid: negative concurrency_limit
	hup()
	select {
	case got := <-starts:
		t.Fatalf("invalid config restarted the component (limit %d)", got)
	case <-time.After(300 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runWithReload returned %v on shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runWithReload did not stop on context cancel")
	}
}

func TestRunWithReloadReturnsComponentFailure(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	writeCfg(t, cfgPath, 8)

	var err error
	cfgMgr, err = config.NewConfigManager(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	want := context.DeadlineExceeded
	got := runWithReload(context.Background(), "test", func(*config.Config) string { return filepath.Join(dir, "x.log") },
		func(context.Context, *config.Config) error { return want })

	if got != want {
		t.Fatalf("err = %v, want the component failure %v", got, want)
	}
}

func expectStart(t *testing.T, starts <-chan int, want int) {
	t.Helper()

	select {
	case got := <-starts:
		if got != want {
			t.Fatalf("component started with concurrency_limit %d, want %d", got, want)
		}
	case <-time.After(5 * time.Second):
		t.Fatalf("component did not (re)start with limit %d", want)
	}
}

func TestRunWithReloadFollowsConfigFileChanges(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	writeCfg(t, cfgPath, 8)

	saved := cfgMgr

	t.Cleanup(func() { cfgMgr = saved })

	var err error

	cfgMgr, err = config.NewConfigManager(cfgPath)
	if err != nil {
		t.Fatal(err)
	}

	starts := make(chan int, 8)
	component := func(ctx context.Context, cfg *config.Config) error {
		starts <- cfg.Scanner.ConcurrencyLimit
		<-ctx.Done()

		return nil
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)

	go func() {
		done <- runWithReload(ctx, "test", func(*config.Config) string { return filepath.Join(dir, "x.log") }, component)
	}()

	expectStart(t, starts, 8)

	writeCfg(t, cfgPath, 16)
	expectStart(t, starts, 16)

	writeCfg(t, cfgPath, 16)

	select {
	case got := <-starts:
		t.Fatalf("a save with no change in settings restarted the component (limit %d)", got)
	case <-time.After(2500 * time.Millisecond):
	}

	cancel()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("runWithReload returned %v on shutdown", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("runWithReload did not stop on context cancel")
	}
}
