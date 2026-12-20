package config

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	passwordFileName = ".lmd-ng-config"
	passwordScheme   = "pbkdf2-sha256"
	passwordRounds   = 600000

	// maxPasswordRounds stops a tampered file from making a check run for hours.
	maxPasswordRounds = 10_000_000

	// minPasswordLength is the shortest password `lmd-ng config` accepts.
	minPasswordLength = 8
)

var (
	// ErrNoPassword means no password has been set yet.
	ErrNoPassword = errors.New("no configuration password is set")

	// ErrWrongPassword means the password did not match.
	ErrWrongPassword = errors.New("wrong password")

	// ErrWeakPassword means the new password is too short.
	ErrWeakPassword = fmt.Errorf("the password must be at least %d characters", minPasswordLength)

	// ErrBadPasswordFile means the password file cannot be read as a password record.
	ErrBadPasswordFile = errors.New("the password file is damaged")
)

// PasswordFile is where the password record of configFile is kept: beside it,
// so a copied config.yaml never brings a password along.
func PasswordFile(configFile string) string {
	return filepath.Join(filepath.Dir(configFile), passwordFileName)
}

// PasswordSet reports whether a password record exists. A record that cannot be
// looked at counts as set, so a gate asks for it and shows the real error
// instead of letting the command through.
func PasswordSet(file string) bool {
	_, err := os.Stat(file)
	return !errors.Is(err, fs.ErrNotExist)
}

// CheckStrength refuses a password that is too short.
func CheckStrength(password string) error {
	if utf8.RuneCountInString(password) < minPasswordLength {
		return ErrWeakPassword
	}

	return nil
}

func derive(password string, salt []byte, rounds int) ([]byte, error) {
	return pbkdf2.Key(sha256.New, password, salt, rounds, sha256.Size)
}

// SetPassword stores a salted PBKDF2 hash of password, never the password.
//
// the record only guards the command line. Whoever can write the
// config folder can edit config.yaml directly or delete this file; the
// terminal-only prompt in the command stops scripts, not an administrator.
func SetPassword(file, password string) error {
	if err := CheckStrength(password); err != nil {
		return err
	}

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("create salt: %w", err)
	}

	sum, err := derive(password, salt, passwordRounds)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	b64 := base64.RawStdEncoding
	record := strings.Join([]string{passwordScheme, strconv.Itoa(passwordRounds), b64.EncodeToString(salt), b64.EncodeToString(sum)}, "$") + "\n"

	if err := util.WriteFileAtomic(file, []byte(record), 0o600); err != nil {
		return fmt.Errorf("write %s: %w", file, err)
	}

	return nil
}

// Password is a stored password record, ready to compare against.
type Password struct {
	rounds     int
	salt, hash []byte
}

// LoadPassword reads the record in file, so a missing, unreadable or damaged
// record is known before anyone is asked to type a password.
func LoadPassword(file string) (Password, error) {
	raw, err := os.ReadFile(file)
	if errors.Is(err, os.ErrNotExist) {
		return Password{}, ErrNoPassword
	}

	if err != nil {
		return Password{}, fmt.Errorf("read %s: %w", file, err)
	}

	parts := strings.Split(strings.TrimSpace(string(raw)), "$")
	if len(parts) != 4 || parts[0] != passwordScheme {
		return Password{}, fmt.Errorf("%w: %s", ErrBadPasswordFile, file)
	}

	rounds, err := strconv.Atoi(parts[1])
	b64 := base64.RawStdEncoding

	salt, saltErr := b64.DecodeString(parts[2])
	want, wantErr := b64.DecodeString(parts[3])

	if err != nil || rounds < 1 || rounds > maxPasswordRounds || saltErr != nil || wantErr != nil || len(salt) == 0 || len(want) == 0 {
		return Password{}, fmt.Errorf("%w: %s", ErrBadPasswordFile, file)
	}

	return Password{rounds, salt, want}, nil
}

// Check compares password with the record.
func (p Password) Check(password string) error {
	got, err := derive(password, p.salt, p.rounds)
	if err != nil {
		return fmt.Errorf("hash password: %w", err)
	}

	if subtle.ConstantTimeCompare(got, p.hash) != 1 {
		return ErrWrongPassword
	}

	return nil
}
