package util

import (
	"context"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

func ParseSizeString(sizeStr string) (int64, error) {
	sizeStr = strings.TrimSpace(sizeStr)
	if len(sizeStr) == 0 {
		return 0, fmt.Errorf("empty size string")
	}

	lastChar := sizeStr[len(sizeStr)-1]
	suffix := strings.ToLower(string(lastChar))

	valueStr := sizeStr
	var multiplier int64 = 1

	switch suffix {
	case "k":
		multiplier = 1024
		valueStr = sizeStr[:len(sizeStr)-1]
	case "m":
		multiplier = 1024 * 1024
		valueStr = sizeStr[:len(sizeStr)-1]
	case "g":
		multiplier = 1024 * 1024 * 1024
		valueStr = sizeStr[:len(sizeStr)-1]
	default:
		// No suffix, or Unknown suffix
		// Assume Bytes
		if !('0' <= lastChar && lastChar <= '9') {
			return 0, fmt.Errorf("invalid size suffix: %s", sizeStr)
		}
	}

	value, err := strconv.ParseInt(valueStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("invalid numeric value in size string %s: %w", sizeStr, err)
	}

	if value < 0 || value > math.MaxInt64/multiplier {
		return 0, fmt.Errorf("size out of range: %s", sizeStr)
	}

	return value * multiplier, nil
}

// IsPathExcluded checks if a path falls under any of the given exclude directories.
func IsPathExcluded(path string, excludeDirs []string) bool {
	cleanPath := filepath.Clean(path)
	for _, excluded := range excludeDirs {
		cleanExcluded := filepath.Clean(excluded)
		if cleanPath == cleanExcluded || strings.HasPrefix(cleanPath, cleanExcluded+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

// CheckContext returns ctx.Err() if the context is done, nil otherwise.
func CheckContext(ctx context.Context) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
		return nil
	}
}

// HasPathPrefix reports whether path equals prefix or lies below it. Unlike
// strings.HasPrefix it respects directory boundaries: /usr/binx is not under
// /usr/bin.
func HasPathPrefix(path, prefix string) bool {
	if prefix == "" {
		return false
	}

	sep := string(filepath.Separator)
	dir := strings.TrimRight(prefix, sep) + sep

	return path == strings.TrimRight(prefix, sep) || strings.HasPrefix(path, dir)
}

// IsGroupOrWorldAccessible reports whether the file mode gives anyone besides
// the owner access. Windows has no such mode bits, so it is always false there.
func IsGroupOrWorldAccessible(info os.FileInfo) bool {
	return runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0
}
