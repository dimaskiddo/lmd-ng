package main

import "testing"

func TestServiceCmdArgValidation(t *testing.T) {
	cases := []struct {
		sub, arg string
		ok       bool
	}{
		{"install", "atp", false},
		{"start", "atp", false},
		{"restart", "atp", false},
		{"stop", "atp", true},
		{"uninstall", "atp", true},
		{"uninstall", "dbs", true},
		{"install", "rtp", true},
		{"start", "bogus", false},
	}

	root := serviceCmd()
	for _, c := range cases {
		sub, _, err := root.Find([]string{c.sub})
		if err != nil {
			t.Fatalf("find %s: %v", c.sub, err)
		}

		if err := sub.ValidateArgs([]string{c.arg}); (err == nil) != c.ok {
			t.Errorf("%s %s: ok=%v, err=%v", c.sub, c.arg, c.ok, err)
		}
	}
}
