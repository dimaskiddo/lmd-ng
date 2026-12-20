package clamav

import (
	"bufio"
	"io"
	"log/slog"
	"strconv"
	"strings"
)

// flevelOK reports whether this engine's functionality level lies inside a
// signature's MinFL..MaxFL range; -1 means no bound.
func flevelOK(minFL, maxFL int) bool {
	return (minFL < 0 || ClamAVFLevel >= minFL) && (maxFL < 0 || ClamAVFLevel <= maxFL)
}

// deleteByName removes every entry whose name is in names and returns how many.
func deleteByName[E any](maps []map[string]E, name func(E) string, names map[string]struct{}) int {
	removed := 0

	for _, m := range maps {
		for hash, e := range m {
			if _, ok := names[name(e)]; ok {
				delete(m, hash)
				removed++
			}
		}
	}

	return removed
}

// atoiOr parses a number, or returns def when s is not one.
func atoiOr(s string, def int) int {
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return v
	}

	return def
}

// parseHashLines reads "hash:size:name[:MinFL[:MaxFL]]" lines, or
// "size:hash:name..." when sizeFirst is set, and hands each valid one to add.
// add reports whether it kept the hash. A wildcard size always comes with a
// functionality level ("hash:*:name:73"), which is not part of the name.
func parseHashLines(r io.Reader, kind, source string, sizeFirst bool, add func(hash string, size int64, name string) bool) (loaded, skipped int, err error) {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)

	for lineNum := 1; scanner.Scan(); lineNum++ {
		line := strings.TrimSpace(scanner.Text())
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		parts := strings.SplitN(line, ":", 4)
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

		if len(parts) == 4 {
			levels := strings.SplitN(parts[3], ":", 2)
			minFL, maxFL := atoiOr(levels[0], -1), -1

			if len(levels) == 2 {
				maxFL = atoiOr(levels[1], -1)
			}

			if !flevelOK(minFL, maxFL) {
				skipped++
				continue
			}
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
