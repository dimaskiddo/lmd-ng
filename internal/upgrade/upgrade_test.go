package upgrade

import "testing"

func TestOlderComparesReleaseNumbersNotText(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"v0.9.0", "0.10.0", true},
		{"v0.10.0", "0.9.0", false},
		{"1.2.3", "1.2.3", false},
		{"v1.2.2", "1.2.3-5-gabcdef", true},
		{"v1.2.3", "dev", false},
		{"dev", "1.2.3", false},
	} {
		if got := Older(c.a, c.b); got != c.want {
			t.Errorf("Older(%q, %q) = %v, want %v", c.a, c.b, got, c.want)
		}
	}
}

func TestBuildAssetNameFollowsReleaseNaming(t *testing.T) {
	for _, c := range []struct{ version, goos, goarch, want string }{
		{"v1.2.3", "linux", "amd64", "lmd-ng_1.2.3_linux_64-bit"},
		{"v1.2.3", "darwin", "arm64", "lmd-ng_1.2.3_macos_arm-64-bit"},
		{"1.2.3", "windows", "386", "lmd-ng_1.2.3_windows_32-bit"},
		{"v1.2.3", "linux", "riscv64", "lmd-ng_1.2.3_linux_riscv64"},
	} {
		if got := buildAssetName(c.version, c.goos, c.goarch); got != c.want {
			t.Errorf("buildAssetName(%q,%q,%q) = %q, want %q", c.version, c.goos, c.goarch, got, c.want)
		}
	}
}
