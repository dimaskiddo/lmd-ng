package clamav

import (
	"bufio"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

// parseHashLines reads "hash:size:name" lines, or "size:hash:name" when sizeFirst
// is set, and hands each valid one to add. add reports whether it kept the hash.
func parseHashLines(r io.Reader, kind, source string, sizeFirst bool, add func(hash string, size int64, name string) bool) (loaded, skipped int, err error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for lineNum := 1; scanner.Scan(); lineNum++ {
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		parts := strings.SplitN(line, ":", 3)
		if len(parts) < 3 {
			slog.Debug("Invalid "+kind+" signature format, skipping", "source", source, "line", lineNum)
			skipped++
			continue
		}

		hashStr, sizeStr := parts[0], parts[1]
		if sizeFirst {
			hashStr, sizeStr = sizeStr, hashStr
		}

		hashStr = strings.ToLower(strings.TrimSpace(hashStr))
		sizeStr = strings.TrimSpace(sizeStr)
		name := strings.TrimSpace(parts[2])

		if len(name) == 0 {
			slog.Debug("Empty malware name in "+kind+" signature, skipping", "source", source, "line", lineNum)
			skipped++
			continue
		}

		// "*" or empty means any size
		var size int64 = -1
		if sizeStr != "*" && sizeStr != "" {
			size, err = strconv.ParseInt(sizeStr, 10, 64)
			if err != nil {
				slog.Debug("Invalid size in "+kind+" signature, skipping", "source", source, "line", lineNum, "size", sizeStr)
				skipped++
				continue
			}
		}

		if !add(hashStr, size, name) {
			slog.Debug("Unknown hash length in "+kind+" signature, skipping", "source", source, "line", lineNum, "hash_len", len(hashStr))
			skipped++
			continue
		}

		loaded++
	}

	return loaded, skipped, scanner.Err()
}
