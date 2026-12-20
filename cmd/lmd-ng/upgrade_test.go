package main

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/dimaskiddo/lmd-ng/internal/status"
)

// asBuild makes the commands see this version and commit for the test.
func asBuild(t *testing.T, ver, sha string) {
	t.Helper()

	savedVersion, savedCommit := version, commit
	version, commit = ver, sha

	t.Cleanup(func() { version, commit = savedVersion, savedCommit })
}

// releaseAPI serves body with status code as the latest-release answer, and
// returns the config lines that point the upgrade at it. Nothing else is
// reachable: the commit lookup and the download go to hosts the test refuses.
func releaseAPI(t *testing.T, code int, body string) string {
	t.Helper()

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(code)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	onlyLocalTLS(t, srv)

	return "updater:\n  release_api_url: " + srv.URL + "/repos/dimaskiddo/lmd-ng/releases/latest\n"
}

func TestUpgradeCheckFailureLeavesTheBuildAlone(t *testing.T) {
	asBuild(t, "1.2.3", "abcdef1234567")

	for name, tc := range map[string]struct {
		code int
		body string
		want string
	}{
		"server error": {http.StatusInternalServerError, "boom", "release API returned status 500"},
		"bad JSON":     {http.StatusOK, "{not json", "failed to decode release API response"},
		"no tag":       {http.StatusOK, `{"tag_name":""}`, "empty tag_name"},
	} {
		t.Run(name, func(t *testing.T) {
			env := newCLIEnv(t, releaseAPI(t, tc.code, tc.body))

			r, err := env.reportOf(t, "upgrade")
			if !errors.Is(err, errReported) {
				t.Fatalf("err = %v, want errReported", err)
			}

			it := find(t, r, "Latest release")
			if it.Severity != status.Fail || it.Value != "could not be checked" || !strings.Contains(it.Detail, tc.want) {
				t.Errorf("Latest release = %+v, want detail %q", it, tc.want)
			}

			if r.Headline != "Upgrade failed, still on 1.2.3" {
				t.Errorf("headline = %q", r.Headline)
			}

			if got := find(t, r, "This build").Value; got != "1.2.3 (abcdef1234567)" {
				t.Errorf("This build = %q", got)
			}
		})
	}
}

func TestUpgradeWhenAlreadyOnTheLatestRelease(t *testing.T) {
	asBuild(t, "1.2.3", "abcdef1")

	env := newCLIEnv(t, releaseAPI(t, http.StatusOK, `{"tag_name":"v1.2.3","target_commitish":"abcdef1234567890"}`))

	r, err := env.reportOf(t, "upgrade")
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	if r.Headline != "Already up to date" {
		t.Errorf("headline = %q", r.Headline)
	}

	if got := find(t, r, "Latest release").Value; got != "1.2.3 (abcdef1)" {
		t.Errorf("Latest release = %q", got)
	}

	if got := find(t, r, "Result"); got.Severity != status.Good || !strings.Contains(got.Value, "nothing to do") {
		t.Errorf("Result = %+v", got)
	}
}

func TestUpgradeWhenTheLatestReleaseIsOlder(t *testing.T) {
	asBuild(t, "1.2.3", "abcdef1")

	env := newCLIEnv(t, releaseAPI(t, http.StatusOK, `{"tag_name":"v1.0.0","target_commitish":"1111111"}`))

	r, err := env.reportOf(t, "upgrade")
	if err != nil {
		t.Fatalf("upgrade: %v", err)
	}

	if r.Headline != "This build is newer than the latest release" {
		t.Errorf("headline = %q", r.Headline)
	}

	if got := find(t, r, "Result").Value; !strings.Contains(got, "--force") {
		t.Errorf("Result = %q, want the --force hint", got)
	}
}

func TestUpgradeThatCannotDownloadChangesNothing(t *testing.T) {
	asBuild(t, "1.2.3", "abcdef1")

	// A newer release and a same-version rebuild both go on to the download,
	// which the test refuses to reach.
	for name, body := range map[string]string{
		"newer release":        `{"tag_name":"v1.3.0","target_commitish":"2222222"}`,
		"same version rebuild": `{"tag_name":"v1.2.3","target_commitish":"9999999999"}`,
	} {
		t.Run(name, func(t *testing.T) {
			env := newCLIEnv(t, releaseAPI(t, http.StatusOK, body))

			r, err := env.reportOf(t, "upgrade")
			if !errors.Is(err, errReported) {
				t.Fatalf("err = %v, want errReported", err)
			}

			it := find(t, r, "Release")
			if it.Severity != status.Fail || it.Value != "could not be downloaded" {
				t.Errorf("Release = %+v", it)
			}

			if r.Headline != "Upgrade failed, still on 1.2.3" {
				t.Errorf("headline = %q", r.Headline)
			}

			for _, it := range r.Items {
				if it.Section == "Binary" || it.Section == "Services" {
					t.Errorf("a failed download went on to %s: %+v", it.Section, it)
				}
			}
		})
	}
}

func TestUpgradeSameVersionRebuildIsNamed(t *testing.T) {
	asBuild(t, "1.2.3", "abcdef1")

	env := newCLIEnv(t, releaseAPI(t, http.StatusOK, `{"tag_name":"v1.2.3","target_commitish":"9999999999"}`))

	r, _ := env.reportOf(t, "upgrade")

	if got := find(t, r, "Result").Value; got != "same version, newer build (abcdef1 to 9999999)" {
		t.Errorf("Result = %q", got)
	}
}

func TestBuildLabel(t *testing.T) {
	for _, tc := range []struct{ ver, sha, want string }{
		{"1.2.3", "abcdef1", "1.2.3 (abcdef1)"},
		{"1.2.3", "ABCDEF1234", "1.2.3 (ABCDEF1234)"},
		{"1.2.3", "none", "1.2.3"},
		{"1.2.3", "", "1.2.3"},
		{"1.2.3", "master", "1.2.3"},
		{"1.2.3", "abc12", "1.2.3"},
	} {
		if got := buildLabel(tc.ver, tc.sha); got != tc.want {
			t.Errorf("buildLabel(%q, %q) = %q, want %q", tc.ver, tc.sha, got, tc.want)
		}
	}
}

func TestSameCommit(t *testing.T) {
	for _, tc := range []struct {
		embedded, target string
		want             bool
	}{
		{"abcdef1", "abcdef1234567890", true},
		{"ABCDEF1", "abcdef1234567890", true},
		{"abcdef1", "1234567890abcdef", false},
		{"none", "abcdef1234567890", false},
		{"", "abcdef1234567890", false},
		{"abcdef1", "", false},
		{"abcdef1", "master", false},
	} {
		if got := sameCommit(tc.embedded, tc.target); got != tc.want {
			t.Errorf("sameCommit(%q, %q) = %v, want %v", tc.embedded, tc.target, got, tc.want)
		}
	}
}

func TestIsHexSHA(t *testing.T) {
	for in, want := range map[string]bool{
		"abcdef1":     true,
		"ABCDEF1":     true,
		"0123456789a": true,
		"abcdef":      false,
		"abcdefg":     false,
		"master":      false,
		"":            false,
		"abc def1":    false,
	} {
		if got := isHexSHA(in); got != want {
			t.Errorf("isHexSHA(%q) = %v, want %v", in, got, want)
		}
	}
}
