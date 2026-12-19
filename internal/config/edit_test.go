package config

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const editSample = `# LMD-NG test config
app:
  base_path: "."   # keep this note
logging:
  level: "info"
  max_size: 10
monitor:
  paths:
    - /home
    - /var/www
`

func editFile(t *testing.T) string {
	t.Helper()

	return writeConfig(t, t.TempDir(), editSample)
}

func settingValue(t *testing.T, file, key string) string {
	t.Helper()

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := loadYAML(data)
	if err != nil {
		t.Fatal(err)
	}

	got, err := Lookup(cfg, key)
	if err != nil || len(got) != 1 {
		t.Fatalf("Lookup(%q) = %v, %v", key, got, err)
	}

	return got[0].Value
}

func TestSetValueKeepsCommentsAndOtherKeys(t *testing.T) {
	file := editFile(t)

	ch, err := SetValue(file, "logging.level", []string{"debug"})
	if err != nil {
		t.Fatal(err)
	}

	if !ch.Changed || ch.Old != "info" || ch.New != "debug" {
		t.Fatalf("change = %+v", ch)
	}

	data, _ := os.ReadFile(file)
	for _, want := range []string{"# LMD-NG test config", "# keep this note", `level: "debug"`, "max_size: 10", "/var/www"} {
		if !strings.Contains(string(data), want) {
			t.Errorf("file lost %q:\n%s", want, data)
		}
	}
}

func TestSetValueKinds(t *testing.T) {
	file := editFile(t)

	for _, tc := range []struct {
		key  string
		args []string
		want string
	}{
		{"quarantine.clean", []string{"true"}, "true"},
		{"scanner.max_depth", []string{"3"}, "3"},
		{"scanner.max_load", []string{"2.5"}, "2.5"},
		{"monitor.paths", []string{"/a", "/b c"}, "/a, /b c"},
		{"notification.slack.enabled", []string{"true"}, "true"},
		{"monitor.paths", nil, ""},
	} {
		if _, err := SetValue(file, tc.key, tc.args); err != nil {
			t.Fatalf("%s: %v", tc.key, err)
		}

		if got := settingValue(t, file, tc.key); got != tc.want {
			t.Errorf("%s = %q, want %q", tc.key, got, tc.want)
		}
	}
}

func TestSetValueRefusesWhatWouldNotLoad(t *testing.T) {
	for _, tc := range []struct {
		key  string
		args []string
	}{
		{"scanner.heuristic_action", []string{"nope"}},
		{"scanner.max_depth", []string{"many"}},
		{"quarantine.clean", []string{"maybe"}},
		{"logging.level", []string{"a", "b"}},
	} {
		file := editFile(t)
		before, _ := os.ReadFile(file)

		if _, err := SetValue(file, tc.key, tc.args); !errors.Is(err, ErrInvalidValue) {
			t.Errorf("%s %v: err = %v, want ErrInvalidValue", tc.key, tc.args, err)
		}

		if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
			t.Errorf("%s %v: the file changed:\n%s", tc.key, tc.args, after)
		}
	}
}

func TestSetValueNamesThatAreNotSettings(t *testing.T) {
	file := editFile(t)

	if _, err := SetValue(file, "logging.nope", []string{"x"}); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("unknown key: err = %v", err)
	}

	if _, err := SetValue(file, "logging", []string{"x"}); !errors.Is(err, ErrSection) {
		t.Errorf("group: err = %v", err)
	}
}

func TestSetValueSameValueWritesNothing(t *testing.T) {
	file := editFile(t)
	before, _ := os.ReadFile(file)

	ch, err := SetValue(file, "logging.max_size", []string{"10"})
	if err != nil {
		t.Fatal(err)
	}

	if ch.Changed {
		t.Errorf("change = %+v, want unchanged", ch)
	}

	if after, _ := os.ReadFile(file); !bytes.Equal(before, after) {
		t.Errorf("the file changed:\n%s", after)
	}
}

func TestLookupGroupFlagsSecrets(t *testing.T) {
	cfg := &Config{}
	setDefaultConfig(cfg)

	got, err := Lookup(cfg, "notification.email")
	if err != nil || len(got) < 5 {
		t.Fatalf("Lookup = %v, %v", got, err)
	}

	secrets := 0

	for _, s := range got {
		if s.Secret {
			secrets++

			if s.Key != "notification.email.smtp_password" {
				t.Errorf("unexpected secret %q", s.Key)
			}
		}
	}

	if secrets != 1 {
		t.Errorf("secrets = %d, want 1", secrets)
	}

	if _, err := Lookup(cfg, "nope"); !errors.Is(err, ErrUnknownKey) {
		t.Errorf("err = %v, want ErrUnknownKey", err)
	}
}

func TestEverySettingHasAKnownType(t *testing.T) {
	if n := len(leaves()); n < 50 {
		t.Fatalf("only %d settings found", n)
	}

	got := strings.Join(Sections(), " ")
	for _, want := range []string{"app", "logging", "server", "scanner", "notification"} {
		if !strings.Contains(got, want) {
			t.Errorf("sections %q lack %q", got, want)
		}
	}
}

func TestSetValueWritesThroughASymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating a symlink needs extra rights on Windows")
	}

	target := writeConfig(t, t.TempDir(), editSample)
	link := filepath.Join(t.TempDir(), "config.yaml")

	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	if _, err := SetValue(link, "logging.level", []string{"debug"}); err != nil {
		t.Fatal(err)
	}

	if info, err := os.Lstat(link); err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link was replaced by a file: %v, %v", info, err)
	}

	if got := settingValue(t, target, "logging.level"); got != "debug" {
		t.Errorf("target logging.level = %q, want debug", got)
	}
}

func TestSetValueMatchesKeysInAnyCase(t *testing.T) {
	file := writeConfig(t, t.TempDir(), "Logging:\n  Level: info\n")

	if _, err := SetValue(file, "logging.level", []string{"debug"}); err != nil {
		t.Fatal(err)
	}

	data, _ := os.ReadFile(file)
	if n := strings.Count(strings.ToLower(string(data)), "logging:"); n != 1 {
		t.Errorf("the group appears %d times:\n%s", n, data)
	}

	if got := settingValue(t, file, "logging.level"); got != "debug" {
		t.Errorf("logging.level = %q, want debug", got)
	}
}
