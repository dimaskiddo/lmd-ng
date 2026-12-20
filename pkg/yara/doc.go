// Package yara runs YARA rules in pure Go, without libyara or cgo.
//
// It reads the rule language (strings with ascii, wide, nocase, fullword,
// xor and base64 modifiers; hex strings with wildcards, jumps and
// alternatives; regular expressions; the full condition language including
// for-loops, sets, string operators and include) and the math, hash, string,
// time, console, pe and elf modules.
//
// A rule that needs something the engine does not have, such as the dotnet
// or magic modules, is skipped and counted by reason in Store.Skipped; it is
// never run in an approximate form. A condition that depends on data that was
// cut off, or on a value the file does not have, never makes a rule match.
// Rule files and scanned files are treated as hostile: sizes, nesting and
// work are bounded.
//
//	store := yara.New()
//	err := store.LoadFile("rules.yar", "/etc/rules") // includes stay inside the root
//	names := store.Match(ctx, content, int64(len(content)))
package yara
