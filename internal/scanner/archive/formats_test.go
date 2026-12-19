package archive

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// Fixtures made with 7-Zip and xz (plain, password-protected, and
// header-encrypted), and a stored RAR5 archive written by hand (one plain, one
// whose file is marked encrypted).
const (
	xzFixture        = "/Td6WFoAAATm1rRGBMAaFiEBHAAAAAAAAAAAANU6GWMBABV4eiBtZW1iZXIgRVZJTCBwYXlsb2FkAAAAVTV+5mN6o+YAATYWD5FOXR+2830BAAAAAARZWg=="
	sevenZipPlain    = "N3q8ryccAARcCr2cjwAAAAAAAAAgAAAAAAAAAGAB1kQBACdzZXZlbi16aXAgbWVtYmVyIEVWSUwgcGF5bG9hZHNlY29uZCBmaWxlAAAAgTMHrg/QxEs8nz9HQQQPcQz9HosCIhUVpWN+WmzfZKU5KgQJkCH3FgHDESohsDu6eIMU7XRcF+K4tA3VdRMny0TQNIBhPn80pGJIuS/TXsQL1t/+b89rC27ps30GLgAAABcGLAEJYwAHCwEAASMDAQEFXQAQAAAMfgoB4p06ZQAA"
	sevenZipPass     = "N3q8ryccAATaPkUoMAAAAAAAAABqAAAAAAAAAJXc/XqnQsgDgREVNtPkL/7rWgIYP3ERu8t/WO8kXaZgkKrQQ30gmkKgxmBydKnvFBTE4h4BBAYAAQkwAAcLAQACJAbxBwESUw/0mD3ZcTZh60kBRa0+pZpSISEBAAEADCEdAAgKAf8tSh4AAAUBGQEAERUAcwByAGMALwBhAC4AdAB4AHQAAAAUCgEAMkqQoBGP3QEVBgEAIIC0gQAA"
	sevenZipHeader   = "N3q8ryccAATZeVyNoAAAAAAAAAAuAAAAAAAAAGFAcO116qAUzAyMWNCElPUDlsiW5nJkmyXVSRGR4dku3s+0W5E9I1j4YArk9ibBLMPlgsitQtYBT+keUZUd8vVov6RvNb+zZT/WW1wpXTSS9ZEcRTq58d/n5LKiCE2TGeoAlcnzu/GeCQLnRwcmdKINSTJ/zmdq0ygbsjf7saVfOdekzXDyuocaGEArigE9MVHgR5XH+4a5+flBkS5GQkdtUfi6FwYwAQlwAAcLAQABJAbxBwESUw/qDvy4agu45nhEboaH+dGgDGoKAbZUJO0AAA=="
	rarPlain         = "UmFyIRoHAQDFGjMyAwEAAH+jFDQbAgIXBBcgxH55FwABDnJhci1tZW1iZXIudHh0cmFyIG1lbWJlciBFVklMIHBheWxvYWQZsjo1AwUAAA=="
	rarFileEncrypted = "UmFyIRoHAQDFGjMyAwEAACRPqo49AgMlEAQQIA8YKLsAAQpzZWNyZXQudHh0JAEAAA9TU1NTU1NTU1NTU1NTU1NTSUlJSUlJSUlJSUlJSUlJSXh4eHh4eHh4eHh4eHh4eHgZsjo1AwUAAA=="
)

func decode(t *testing.T, s string) []byte {
	t.Helper()

	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}

	return raw
}

func TestWalkXz(t *testing.T) {
	got, sess, err := walkAll(t, testLimits(t), decode(t, xzFixture))
	if err != nil || len(got) != 1 || got[0].content != "xz member EVIL payload" || sess.Stats.Partial {
		t.Fatalf("saw %v stats %+v err %v", got, sess.Stats, err)
	}
}

func TestWalk7z(t *testing.T) {
	got, _, err := walkAll(t, testLimits(t), decode(t, sevenZipPlain))
	if err != nil || len(got) != 2 {
		t.Fatalf("saw %v err %v", got, err)
	}

	var found bool
	for _, s := range got {
		if strings.HasSuffix(s.name, "a.txt") && s.content == "seven-zip member EVIL payload" {
			found = true
		}
	}

	if !found {
		t.Errorf("7z member content not found in %v", got)
	}
}

func Test7zPasswordProtectedIsSkippedNotScanned(t *testing.T) {
	for name, data := range map[string]string{"data encrypted": sevenZipPass, "header encrypted": sevenZipHeader} {
		got, sess, err := walkAll(t, testLimits(t), decode(t, data))
		if err != nil {
			t.Errorf("%s: a password-protected archive is skipped, not an error: %v", name, err)
		}

		if len(got) != 0 || sess.Stats.Encrypted == 0 {
			t.Errorf("%s: saw %v, stats %+v; want nothing scanned and Encrypted counted", name, got, sess.Stats)
		}
	}
}

func TestWalkRar(t *testing.T) {
	got, _, err := walkAll(t, testLimits(t), decode(t, rarPlain))
	if err != nil || len(got) != 1 || got[0].name != "rar-member.txt" || got[0].content != "rar member EVIL payload" {
		t.Fatalf("saw %v err %v", got, err)
	}
}

func TestRarEncryptedFileIsSkipped(t *testing.T) {
	got, sess, err := walkAll(t, testLimits(t), decode(t, rarFileEncrypted))
	if err != nil || len(got) != 0 || sess.Stats.Encrypted != 1 {
		t.Fatalf("saw %v stats %+v err %v", got, sess.Stats, err)
	}
}

func TestNestedFormatsInsideZip(t *testing.T) {
	inner := decode(t, sevenZipPlain)
	outer := makeZip(t, map[string]string{"bundle.7z": string(inner), "bundle.xz": string(decode(t, xzFixture))}, "bundle.7z", "bundle.xz")

	got, _, err := walkAll(t, testLimits(t), outer)
	if err != nil {
		t.Fatal(err)
	}

	names := []string{}
	for _, s := range got {
		names = append(names, s.name)
	}

	joined := strings.Join(names, " ")
	for _, want := range []string{"bundle.7z!/", "bundle.xz!/content"} {
		if !strings.Contains(joined, want) {
			t.Errorf("did not descend into %q: %v", want, names)
		}
	}
}

func TestCancelledContextStopsWalk(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	data := decode(t, rarPlain)
	sess := NewSession(testLimits(t), int64(len(data)))

	if err := sess.Walk(ctx, bytesReader(data), int64(len(data)), func(string, Content, int64) bool { return false }); err == nil {
		t.Error("a cancelled context must end the walk with an error")
	}
}
