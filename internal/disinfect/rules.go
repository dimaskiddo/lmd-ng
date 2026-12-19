package disinfect

import (
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/dimaskiddo/lmd-ng/internal/log"
)

// maxRuleSize bounds one rule file; real ones are a few hundred bytes.
const maxRuleSize = 64 << 10

// CustomPrefix marks operator rules, which updates never overwrite.
const CustomPrefix = "custom."

// Rules maps a signature name to its cleaner script.
type Rules struct {
	scripts map[string]*Script
	skipped map[string]error
}

// Load reads every rule file in dir. A file that holds no sed expression, or
// one this package cannot apply exactly, is left out and listed by Skipped. A
// missing folder is not an error: it means no rules.
func Load(dir string) (*Rules, error) {
	r := &Rules{scripts: map[string]*Script{}, skipped: map[string]error{}}

	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return r, nil
	}

	if err != nil {
		return nil, fmt.Errorf("failed to read cleaner rules in %s: %w", dir, err)
	}

	for _, e := range entries {
		if !e.Type().IsRegular() {
			continue
		}

		s, err := loadRule(filepath.Join(dir, e.Name()))
		if err != nil {
			r.skipped[e.Name()] = err
			continue
		}

		r.scripts[e.Name()] = s
	}

	return r, nil
}

// Len is the number of usable rules.
func (r *Rules) Len() int { return len(r.scripts) }

// Skipped lists the rule files that cannot be applied, sorted.
func (r *Rules) Skipped() []string { return slices.Sorted(maps.Keys(r.skipped)) }

// For returns the script that applies every rule matching the signature names,
// the stock rule before the custom one, or nil when none matches.
func (r *Rules) For(sigNames []string) *Script {
	var merged *Script

	seen := map[string]bool{}

	for _, sig := range sigNames {
		name := RuleName(sig)
		if seen[name] {
			continue
		}

		seen[name] = true

		for _, file := range []string{name, CustomPrefix + name} {
			if err, bad := r.skipped[file]; bad {
				log.Warn("Cleaner rule cannot be applied", "rule", file, "error", err)
			}

			if s, ok := r.scripts[file]; ok {
				if merged == nil {
					merged = &Script{}
				}

				// Running the rules one after another over each line is the
				// same as running them one after another over the file.
				merged.cmds = append(merged.cmds, s.cmds...)
			}
		}
	}

	return merged
}

var (
	sigPrefix = regexp.MustCompile(`^\{[A-Za-z0-9]+\}`)
	sigSuffix = regexp.MustCompile(`\.[0-9]+$`)
)

// RuleName maps a signature name such as "{HEX}php.inject.n1zb.577" to the
// rule file that handles it, "php.inject.n1zb".
func RuleName(sig string) string {
	return sigSuffix.ReplaceAllString(sigPrefix.ReplaceAllString(sig, ""), "")
}

func loadRule(path string) (*Script, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	data, err := io.ReadAll(io.LimitReader(f, maxRuleSize+1))
	if err != nil {
		return nil, err
	}

	if len(data) > maxRuleSize {
		return nil, errors.New("rule file is too large")
	}

	var exprs []string

	for line := range strings.SplitSeq(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line != "sed" && !strings.HasPrefix(line, "sed ") && !strings.HasPrefix(line, "sed\t") {
			continue
		}

		got, err := shellSedExprs(line[3:])
		if err != nil {
			return nil, err
		}

		exprs = append(exprs, got...)
	}

	if len(exprs) == 0 {
		return nil, errors.New("no sed command found")
	}

	return ParseScript(exprs)
}

// cutQuoted splits a single-quoted word at the start of s. The shell joins text
// that follows the closing quote to the word, so that is refused.
func cutQuoted(s string) (script, after string, err error) {
	script, after, ok := strings.Cut(s[1:], "'")
	if !ok {
		return "", "", errors.New("unterminated quote")
	}

	if after != "" && after[0] != ' ' && after[0] != '\t' {
		return "", "", errors.New("text glued to a quoted sed script")
	}

	return script, after, nil
}

// shellSedExprs returns the single-quoted scripts on a "sed -i -e '…' file"
// line. Any option other than -i and -e, or a double-quoted script, makes the
// line unusable: the shell would have read it differently from this package.
func shellSedExprs(args string) ([]string, error) {
	var out []string

	for args = strings.TrimSpace(args); args != ""; args = strings.TrimSpace(args) {
		switch args[0] {
		case '-':
			word, rest, _ := strings.Cut(args, " ")

			switch {
			case word == "-e":
				rest = strings.TrimSpace(rest)
				if !strings.HasPrefix(rest, "'") {
					return nil, errors.New("-e needs a single-quoted script")
				}

				script, after, err := cutQuoted(rest)
				if err != nil {
					return nil, err
				}

				out = append(out, script)
				args = after

			case word == "-i" || strings.HasPrefix(word, "-i."):
				args = rest

			default:
				return nil, fmt.Errorf("unsupported sed option %s", word)
			}

		case '\'':
			script, after, err := cutQuoted(args)
			if err != nil {
				return nil, err
			}

			out = append(out, script)
			args = after

		case '"', '$':
			// The file argument. A double-quoted word before it is a script.
			if len(out) == 0 && args[0] == '"' && !strings.HasPrefix(args, `"$`) {
				return nil, errors.New("double-quoted sed scripts are not supported")
			}

			return out, nil

		default:
			return out, nil
		}
	}

	return out, nil
}
