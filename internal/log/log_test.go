package log

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func logged(t *testing.T, level string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), "x.log")
	InitLoggerWithPath(path, &Config{Level: level, Output: "file", MaxSize: 1, MaxBackups: 1})

	Debug("debug-line")
	Info("info-line")
	Warn("warn-line")

	data, _ := os.ReadFile(path)
	return string(data)
}

func TestLevels(t *testing.T) {
	if got := logged(t, "debug"); !strings.Contains(got, "debug-line") {
		t.Errorf("debug level dropped debug lines: %q", got)
	}

	if got := logged(t, "WARN"); strings.Contains(got, "info-line") || !strings.Contains(got, "warn-line") {
		t.Errorf("WARN (any case) level wrong: %q", got)
	}

	if got := logged(t, "bogus"); strings.Contains(got, "debug-line") || !strings.Contains(got, "info-line") {
		t.Errorf("unknown level must fall back to info: %q", got)
	}
}

func TestReinitWhileLoggingIsRaceFree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	cfg := &Config{Level: "info", Output: "file", MaxSize: 1, MaxBackups: 1}
	InitLoggerWithPath(path, cfg)

	var wg sync.WaitGroup
	wg.Add(2)

	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			Info("tick")
		}
	}()

	go func() {
		defer wg.Done()
		for i := 0; i < 20; i++ {
			InitLoggerWithPath(path, cfg)
		}
	}()

	wg.Wait()
}

func TestConsoleCopyGoesWhereTheCommandSays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")

	var console strings.Builder

	InitLoggerWithPath(path, &Config{Level: "info", Output: "file", MaxSize: 1, MaxBackups: 1, Console: &console})
	Info("shown-line")

	if !strings.Contains(console.String(), "shown-line") {
		t.Errorf("the on-screen copy went elsewhere: %q", console.String())
	}

	if data, _ := os.ReadFile(path); !strings.Contains(string(data), "shown-line") {
		t.Errorf("the file lost the line: %q", data)
	}

	var only strings.Builder

	InitLoggerWithPath("", &Config{Level: "info", Output: "stdout", Console: &only})
	Info("console-only")

	if !strings.Contains(only.String(), "console-only") {
		t.Errorf("console-only logging ignored Console: %q", only.String())
	}
}

type brokenConsole struct{}

func (brokenConsole) Write([]byte) (int, error) { return 0, errors.New("invalid handle") }

func TestLogFileIsWrittenEvenWhenTheConsoleFails(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")

	InitLoggerWithPath(path, &Config{Level: "info", Output: "file", FilePath: path, MaxSize: 1, Console: brokenConsole{}})
	Info("service started")

	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), "service started") {
		t.Fatalf("log file = %q, %v: a missing console must not stop file logging", data, err)
	}
}

func TestOldLoggerStillWritesAfterAReload(t *testing.T) {
	dir := t.TempDir()
	first, second := filepath.Join(dir, "a.log"), filepath.Join(dir, "b.log")
	cfg := &Config{Level: "info", Output: "file", MaxSize: 1, Console: brokenConsole{}}

	InitLoggerWithPath(first, cfg)
	held := logger.Load()

	InitLoggerWithPath(second, cfg)
	held.Info("late line")

	data, err := os.ReadFile(second)
	if err != nil || !strings.Contains(string(data), "late line") {
		t.Fatalf("a logger from before the reload wrote %q, %v; want it in the new file", data, err)
	}

	if data, _ := os.ReadFile(first); strings.Contains(string(data), "late line") {
		t.Fatal("a logger from before the reload reopened the closed file")
	}
}
