package config

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestPasswordRoundTrip(t *testing.T) {
	file := PasswordFile(filepath.Join(t.TempDir(), "config.yaml"))

	if PasswordSet(file) {
		t.Fatal("password reported before one was set")
	}

	if _, err := LoadPassword(file); !errors.Is(err, ErrNoPassword) {
		t.Fatalf("err = %v, want ErrNoPassword", err)
	}

	if err := SetPassword(file, "correct horse"); err != nil {
		t.Fatal(err)
	}

	rec, err := LoadPassword(file)
	if err != nil {
		t.Fatal(err)
	}

	if err := rec.Check("correct horse"); err != nil {
		t.Errorf("right password: %v", err)
	}

	if err := rec.Check("wrong horse!"); !errors.Is(err, ErrWrongPassword) {
		t.Errorf("wrong password: err = %v", err)
	}

	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(file); info.Mode().Perm() != 0o600 {
			t.Errorf("mode = %v, want 0600", info.Mode().Perm())
		}
	}

	raw, _ := os.ReadFile(file)
	if len(raw) == 0 || strings.Contains(string(raw), "correct horse") {
		t.Errorf("the record must hold a hash, not the password: %q", raw)
	}
}

func TestPasswordSaltDiffers(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a"), filepath.Join(dir, "b")

	for _, f := range []string{a, b} {
		if err := SetPassword(f, "same password"); err != nil {
			t.Fatal(err)
		}
	}

	ra, _ := os.ReadFile(a)
	rb, _ := os.ReadFile(b)

	if string(ra) == string(rb) {
		t.Error("two records of the same password are identical: the salt is not random")
	}
}

func TestPasswordTooShort(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".lmd-ng-config")

	if err := SetPassword(file, "short"); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("err = %v, want ErrWeakPassword", err)
	}

	if PasswordSet(file) {
		t.Error("a refused password left a record behind")
	}
}

func TestDamagedPasswordFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), ".lmd-ng-config")

	for _, body := range []string{"garbage\n", "pbkdf2-sha256$99999999999$AA$AA\n", "pbkdf2-sha256$1$!!$!!\n"} {
		if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}

		if _, err := LoadPassword(file); !errors.Is(err, ErrBadPasswordFile) {
			t.Errorf("%q: err = %v, want ErrBadPasswordFile", body, err)
		}
	}
}
