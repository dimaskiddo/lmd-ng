package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func fakeScan(verdicts map[string]string, failing map[string]error) hookScanFunc {
	return func(_ context.Context, path string) (string, error) {
		if err := failing[path]; err != nil {
			return "", err
		}

		return verdicts[path], nil
	}
}

func runHookFor(t *testing.T, opt hookOptions, files []string, scan hookScanFunc) (string, int) {
	t.Helper()

	if opt.timeout == 0 {
		opt.timeout = time.Second
	}

	var out bytes.Buffer

	code := runHook(context.Background(), &out, opt, files, scan)

	return out.String(), code
}

func TestModSecLineIsReadByModSecurity(t *testing.T) {
	boom := errors.New("the database server is not reachable")

	for name, tc := range map[string]struct {
		opt   hookOptions
		scan  hookScanFunc
		first byte
		text  string
	}{
		"clean":                 {hookOptions{mode: hookModSec}, fakeScan(nil, nil), '1', "1 OK\n"},
		"infected":              {hookOptions{mode: hookModSec}, fakeScan(map[string]string{"/u": "php.cmdshell.1"}, nil), '0', "0 php.cmdshell.1\n"},
		"error lets it through": {hookOptions{mode: hookModSec}, fakeScan(nil, map[string]error{"/u": boom}), '1', "1 error: " + boom.Error() + "\n"},
		"error rejects":         {hookOptions{mode: hookModSec, failClosed: true}, fakeScan(nil, map[string]error{"/u": boom}), '0', "0 error: " + boom.Error() + "\n"},
	} {
		out, code := runHookFor(t, tc.opt, []string{"/u"}, tc.scan)

		if out != tc.text || code != 0 {
			t.Errorf("%s: output %q exit %d, want %q and 0", name, out, code, tc.text)
		}

		if len(out) < 3 || out[0] != tc.first {
			t.Errorf("%s: %q must be two or more characters and start with %c", name, out, tc.first)
		}
	}
}

func TestModSecLineHasNoControlCharacters(t *testing.T) {
	out, _ := runHookFor(t, hookOptions{mode: hookModSec}, []string{"/u"}, fakeScan(map[string]string{"/u": "a\nb\x1b[31m"}, nil))

	if strings.Count(out, "\n") != 1 || strings.Contains(out, "\x1b") {
		t.Errorf("a signature name made more than one clean line: %q", out)
	}
}

func TestGenericModeAnswersPerFileAndExitsWithTheWorst(t *testing.T) {
	scan := fakeScan(map[string]string{"/bad": "evil"}, map[string]error{"/err": errors.New("timed out")})

	out, code := runHookFor(t, hookOptions{mode: hookGeneric}, []string{"/ok", "/err", "/bad"}, scan)

	want := "CLEAN: /ok\nERROR: timed out\nINFECTED: evil /bad\n"
	if out != want || code != hookInfected {
		t.Errorf("output %q exit %d, want %q and %d", out, code, want, hookInfected)
	}

	if _, code := runHookFor(t, hookOptions{mode: hookGeneric}, []string{"/ok", "/err"}, scan); code != hookError {
		t.Errorf("an error with no infection exits %d, want %d", code, hookError)
	}

	if _, code := runHookFor(t, hookOptions{mode: hookGeneric}, []string{"/ok"}, scan); code != hookClean {
		t.Errorf("a clean file exits %d, want %d", code, hookClean)
	}
}

func TestAPanicInTheScanIsAnError(t *testing.T) {
	scan := func(context.Context, string) (string, error) { panic("boom") }

	out, code := runHookFor(t, hookOptions{mode: hookGeneric}, []string{"/u"}, scan)
	if !strings.HasPrefix(out, "ERROR:") || code != hookError {
		t.Errorf("output %q exit %d, want an error", out, code)
	}
}

func TestATimeoutEndsTheScan(t *testing.T) {
	scan := func(ctx context.Context, _ string) (string, error) {
		<-ctx.Done()

		return "", ctx.Err()
	}

	out, _ := runHookFor(t, hookOptions{mode: hookModSec, timeout: 20 * time.Millisecond}, []string{"/u"}, scan)
	if !strings.HasPrefix(out, "1 error:") {
		t.Errorf("a scan that never ends must give up: %q", out)
	}
}

func TestHookFilesRefusesWhatCannotBeAnswered(t *testing.T) {
	in := strings.NewReader("")

	for name, tc := range map[string]struct {
		mode  string
		args  []string
		list  string
		stdin bool
	}{
		"modsec with no file":  {hookModSec, nil, "", false},
		"modsec with two":      {hookModSec, []string{"a", "b"}, "", false},
		"modsec with a list":   {hookModSec, []string{"a"}, "x", false},
		"modsec with stdin":    {hookModSec, []string{"a"}, "", true},
		"generic with nothing": {hookGeneric, nil, "", false},
		"generic with both":    {hookGeneric, nil, "x", true},
		"another mode":         {"xml", []string{"a"}, "", false},
	} {
		if _, err := hookFiles(tc.mode, tc.args, tc.list, tc.stdin, in); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	if files, err := hookFiles(hookGeneric, nil, "", true, strings.NewReader("/a\n\n  /b  \n")); err != nil || len(files) != 2 || files[1] != "/b" {
		t.Errorf("files = %v, err = %v; want /a and /b", files, err)
	}
}

func TestHookListLimits(t *testing.T) {
	if _, err := readHookNames(strings.NewReader(strings.Repeat("/f\n", hookMaxEntries+1))); err == nil {
		t.Error("a list with too many entries was read")
	}

	if _, err := readHookNames(strings.NewReader(strings.Repeat("a", hookMaxList+10))); err == nil {
		t.Error("a list that is too long was read")
	}

	if names, err := readHookNames(strings.NewReader(strings.Repeat("/f\n", hookMaxEntries))); err != nil || len(names) != hookMaxEntries {
		t.Errorf("a list at the limit: %d names, err %v", len(names), err)
	}
}

func TestHookListAtTheByteLimitNeedsNoTrailingNewline(t *testing.T) {
	const lines, width = 18, 60000

	last := hookMaxList - (lines-1)*(width+1)
	list := strings.Repeat(strings.Repeat("a", width)+"\n", lines-1) + strings.Repeat("a", last)

	if len(list) != hookMaxList {
		t.Fatalf("test list is %d bytes, want %d", len(list), hookMaxList)
	}

	if names, err := readHookNames(strings.NewReader(list)); err != nil || len(names) != lines {
		t.Errorf("a list of exactly %d bytes: %d names, err %v", hookMaxList, len(names), err)
	}

	if _, err := readHookNames(strings.NewReader(list + "a")); err == nil {
		t.Error("a list one byte over the limit was read")
	}
}

func TestAFileTheHookCannotReadIsAnError(t *testing.T) {
	scan := clientHookScan(nil)

	for name, path := range map[string]string{
		"missing":   t.TempDir() + "/absent",
		"directory": t.TempDir(),
	} {
		if sig, err := scan(context.Background(), path); err == nil || sig != "" {
			t.Errorf("%s: signature %q, err %v; want an error", name, sig, err)
		}
	}
}
