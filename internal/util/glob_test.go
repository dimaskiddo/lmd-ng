package util

import "testing"

func TestPathMatcher(t *testing.T) {
	m, err := NewPathMatcher([]string{
		"**/.wine/**",
		"**/steamapps/common/**",
		"/usr/lib/*/wine/**",
		"/opt/wine*/**",
		"**/Games/**",
		"/srv/exact.txt",
	})
	if err != nil {
		t.Fatal(err)
	}

	for path, want := range map[string]bool{
		"/home/u/.wine/drive_c/windows/system32/kernel32.dll": true,
		"/home/u/.wine": true,
		"/home/u/.local/share/Steam/steamapps/common/Game/game.exe": true,
		"/usr/lib/x86_64-linux-gnu/wine/x86_64-windows/ntdll.dll":   true,
		"/usr/lib/wine/x.dll":          false, // "*" is exactly one element
		"/opt/wine-staging/bin/wine":   true,
		"/home/u/Games/x/y.exe":        true,
		"/home/u/Documents/Games.txt":  false,
		"/home/u/winery/file":          false,
		"/home/u/not.wine/x":           false,
		"/srv/exact.txt":               true,
		"/srv/exact.txt.bak":           false,
		"/home/u/.wine/../.ssh/id_rsa": false, // cleaned to /home/u/.ssh/id_rsa
		"/var/www/uploads/steamapps/common/../../../../../../etc/passwd.php": false,
	} {
		if got := m.Match(path); got != want {
			t.Errorf("Match(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestPathMatcherEdgeCases(t *testing.T) {
	var nilMatcher *PathMatcher
	if nilMatcher.Match("/x") {
		t.Error("nil matcher must match nothing")
	}

	empty, _ := NewPathMatcher(nil)
	if empty.Match("/x") {
		t.Error("matcher without patterns must match nothing")
	}

	m, _ := NewPathMatcher([]string{"/a/**/b", "/x.(y)+[z]"})
	if !m.Match("/a/b") || !m.Match("/a/q/r/b") || m.Match("/a/qb") {
		t.Error("middle ** must span zero or more elements")
	}
	if !m.Match("/x.(y)+[z]") || m.Match("/xa(y)+[z]") {
		t.Error("regexp metacharacters in a pattern must be literal")
	}
}

func TestPathMatcherTrimsTrailingSlashAndRejectsRelativePatterns(t *testing.T) {
	m, err := NewPathMatcher([]string{"/srv/backups/", "C:/Games/**"})
	if err != nil {
		t.Fatal(err)
	}

	if !m.Match("/srv/backups") || !m.Match("/srv/backups/") {
		t.Error("a pattern with a trailing slash must match the directory")
	}

	for _, bad := range []string{"*.php", ".wine/**", "relative/dir", ""} {
		if _, err := NewPathMatcher([]string{bad}); err == nil {
			t.Errorf("pattern %q was accepted", bad)
		}
	}
}
