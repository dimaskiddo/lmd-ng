package upgrade

import "testing"

func TestRepoFromAPIURL(t *testing.T) {
	cases := []struct {
		url, owner, repo string
	}{
		{"https://api.github.com/repos/dimaskiddo/lmd-ng/releases/latest", "dimaskiddo", "lmd-ng"},
		{"https://api.github.com/repos/acme/fork/releases/latest", "acme", "fork"},
		{"https://ghe.example.com/api/v3/repos/acme/fork/releases/latest", "acme", "fork"},
		{"https://mirror.example.com/whatever", githubRepoOwner, githubRepoName},
		{"", githubRepoOwner, githubRepoName},
	}

	for _, c := range cases {
		owner, repo := repoFromAPIURL(c.url)
		if owner != c.owner || repo != c.repo {
			t.Errorf("repoFromAPIURL(%q) = %s/%s, want %s/%s", c.url, owner, repo, c.owner, c.repo)
		}
	}
}

func TestBuildDownloadURLUsesConfiguredRepo(t *testing.T) {
	got := buildDownloadURL("acme", "fork", "v1.2.3", "checksums.txt")
	want := "https://github.com/acme/fork/releases/download/v1.2.3/checksums.txt"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
