package util

import (
	"bufio"
	"crypto/md5"
	"crypto/sha256"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"
)

// ChecksumFor returns the lowercase hex digest listed for filename in GNU
// checksum output ("<hex>  <filename>" per line).
func ChecksumFor(data, filename string) (string, bool) {
	scanner := bufio.NewScanner(strings.NewReader(data))
	for scanner.Scan() {
		parts := strings.Fields(scanner.Text())
		if len(parts) >= 2 && parts[1] == filename {
			return strings.ToLower(parts[0]), true
		}
	}

	return "", false
}

// FileDigest hashes the file with the algorithm implied by hexLen (64 is
// SHA-256, 32 is MD5) and returns the lowercase hex digest.
func FileDigest(path string, hexLen int) (string, error) {
	var h hash.Hash

	switch hexLen {
	case 64:
		h = sha256.New()
	case 32:
		h = md5.New()
	default:
		return "", fmt.Errorf("unsupported digest length %d", hexLen)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
