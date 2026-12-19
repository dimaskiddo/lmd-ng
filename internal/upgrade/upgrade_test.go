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
