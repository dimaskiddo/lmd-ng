package yara

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
)

const (
	// maxIncludeDepth is libyara's limit on nested includes.
	maxIncludeDepth = 16

	// maxIncludeBytes bounds everything one LoadFile reads through includes.
	// An include costs at least minIncludeCost, so a tree of empty files that
	// names itself over and over runs out of budget too.
	maxIncludeBytes = 128 << 20
	minIncludeCost  = 4096
)

// LoadFile parses the rules in path. An include in it is followed when the
// file it names lies inside root; any other include is skipped and counted.
func (s *Store) LoadFile(path, root string) error {
	abs, err := filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("failed to make the YARA rules path %s absolute: %w", path, err)
	}

	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return fmt.Errorf("failed to resolve the YARA rules %s: %w", abs, err)
	}

	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return fmt.Errorf("failed to make the signatures folder %s absolute: %w", root, err)
	}

	if r, err := filepath.EvalSymlinks(rootAbs); err == nil {
		rootAbs = r
	}

	src, err := readYARAFile(resolved)
	if err != nil {
		return err
	}

	budget := maxIncludeBytes - len(src)

	s.parseSource(src, resolved, func(f *yfile) {
		f.dir, f.root, f.stack, f.budget = filepath.Dir(resolved), rootAbs, []string{resolved}, &budget
	})

	return nil
}

func readYARAFile(path string) (string, error) {
	fh, err := os.Open(path)
	if err != nil {
		return "", fmt.Errorf("failed to open the YARA rules: %w", err)
	}
	defer fh.Close()

	return readRules(fh, path)
}

// readRules reads one rules file, refusing one larger than maxYARASource.
func readRules(r io.Reader, name string) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxYARASource+1))
	if err != nil {
		return "", fmt.Errorf("failed to read YARA rules %s: %w", name, err)
	}

	if len(b) > maxYARASource {
		return "", fmt.Errorf("%s: YARA rules are larger than %d MiB", name, maxYARASource>>20)
	}

	return string(b), nil
}

// include reads the rules of an included file into the file that names it.
func (s *Store) include(t ytok, f *yfile, source string) {
	skip := func(why string, args ...any) {
		s.skip("include")
		slog.Warn("YARA include skipped", append([]any{"source", source, "reason", why}, args...)...)
	}

	if f.root == "" {
		s.skip("include")
		slog.Debug("YARA include skipped: the rules were not loaded from a file", "source", source)

		return
	}

	if t.kind != ytStr {
		skip("not a path")
		return
	}

	name, err := unescapeText(t.text)
	if err != nil {
		skip("bad path")
		return
	}

	target := string(name)
	if !filepath.IsAbs(target) {
		target = filepath.Join(f.dir, target)
	}

	resolved, err := filepath.EvalSymlinks(target)
	if err != nil {
		skip("cannot be read", "error", err)
		return
	}

	if rel, err := filepath.Rel(f.root, resolved); err != nil || !filepath.IsLocal(rel) {
		skip("outside the signatures folder", "path", resolved)
		return
	}

	switch {
	case f.depth >= maxIncludeDepth:
		skip("nested too deeply", "path", resolved)
		return

	case slices.Contains(f.stack, resolved):
		skip("includes itself", "path", resolved)
		return
	}

	src, err := readYARAFile(resolved)
	if err != nil {
		skip("cannot be read", "error", err)
		return
	}

	if *f.budget -= max(len(src), minIncludeCost); *f.budget < 0 {
		skip("too much included", "path", resolved)
		return
	}

	child := &yfile{
		ns: f.ns, imports: f.imports, bad: f.bad,
		dir: filepath.Dir(resolved), root: f.root, depth: f.depth + 1,
		stack: append(slices.Clone(f.stack), resolved), budget: f.budget,
	}

	s.parse(src, resolved, child)
}
