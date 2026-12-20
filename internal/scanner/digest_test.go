package scanner

import (
	"bytes"
	"context"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"
)

func hexSum(sum []byte) string { return hex.EncodeToString(sum) }

func TestLookupHDBMatchesEachDigestKindAndRespectsSize(t *testing.T) {
	body := []byte("a body hashed three ways")
	m, s1, s256 := md5.Sum(body), sha1.Sum(body), sha256.Sum256(body)
	size := len(body)

	cases := []struct {
		name, line, kind string
	}{
		{"md5", fmt.Sprintf("%s:%d:Sig.MD5", hexSum(m[:]), size), "md5"},
		{"sha1", fmt.Sprintf("%s:%d:Sig.SHA1", hexSum(s1[:]), size), "sha1"},
		{"sha256", fmt.Sprintf("%s:%d:Sig.SHA256", hexSum(s256[:]), size), "sha256"},
		{"wildcard size", fmt.Sprintf("%s:*:Sig.Any", hexSum(s256[:])), "sha256"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := clamavEngine(t, map[string]string{"t.hdb": c.line + "\n"})

			res, err := e.Scan(context.Background(), bytes.NewReader(body), "/f")
			if err != nil || len(res) != 1 {
				t.Fatalf("results %+v err %v", res, err)
			}

			if want := "ClamAV-" + strings.ToUpper(c.kind); res[0].SignatureType != want {
				t.Errorf("type = %s, want %s", res[0].SignatureType, want)
			}
		})
	}

	t.Run("a different size is no hit", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.hdb": fmt.Sprintf("%s:%d:Sig.Size\n", hexSum(s256[:]), size+1)})

		if res, err := e.Scan(context.Background(), bytes.NewReader(body), "/f"); err != nil || len(res) != 0 {
			t.Fatalf("size mismatch reported: %+v %v", res, err)
		}
	})
}

func TestRFXNEngineReportsSHA1AndSHA256Hits(t *testing.T) {
	f := newEngineFixture(t, nil)
	s1, s256 := sha1.Sum(f.content), sha256.Sum256(f.content)

	for kind, line := range map[string]string{
		"RFXN-SHA1":   fmt.Sprintf("%s:*:Rfxn.Sha1\n", hexSum(s1[:])),
		"RFXN-SHA256": fmt.Sprintf("%s:*:Rfxn.Sha256\n", hexSum(s256[:])),
	} {
		g := newEngineFixture(t, map[string]string{"rfxn/rfxn.hdb": line})

		res := g.scan(t, "/var/www/a.php")
		if len(res) != 1 || res[0].SignatureType != kind {
			t.Errorf("%s: got %+v", kind, res)
		}
	}
}

func peWithSection(payload []byte) []byte {
	headerLen := 64 + 4 + 20 + 40

	return buildPE(64, []testSection{{name: ".text", rawSize: uint32(len(payload)), rawOffset: uint32(headerLen)}}, payload)
}

func TestMDBHitsOnPESectionHash(t *testing.T) {
	payload := bytes.Repeat([]byte("packed-section"), 20)
	image := peWithSection(payload)
	sum := md5.Sum(payload)

	line := fmt.Sprintf("%d:%s:Win.Section.Bad\n", len(payload), hexSum(sum[:]))

	t.Run("clamav engine", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.mdb": line})

		res, err := e.Scan(context.Background(), bytes.NewReader(image), "/f.exe")
		if err != nil || len(res) != 1 || res[0].SignatureType != "ClamAV-MDB" || !strings.Contains(res[0].DetectionID, ".text") {
			t.Fatalf("results %+v err %v", res, err)
		}

		other := peWithSection(bytes.Repeat([]byte("clean-section!"), 20))
		if res, err := e.Scan(context.Background(), bytes.NewReader(other), "/g.exe"); err != nil || len(res) != 0 {
			t.Fatalf("another section reported: %+v %v", res, err)
		}
	})

	t.Run("rfxn engine", func(t *testing.T) {
		f := newEngineFixture(t, map[string]string{"rfxn/rfxn.mdb": line})
		e, err := NewLMDSignatureScanner(f.cfg)
		if err != nil {
			t.Fatal(err)
		}

		res, err := e.Scan(context.Background(), bytes.NewReader(image), "/f.exe")
		if err != nil || len(res) != 1 || res[0].SignatureType != "RFXN-MDB" {
			t.Fatalf("results %+v err %v", res, err)
		}
	})

	t.Run("a wrong section size is no hit", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.mdb": fmt.Sprintf("%d:%s:Win.Section.Bad\n", len(payload)+1, hexSum(sum[:]))})

		if res, err := e.Scan(context.Background(), bytes.NewReader(image), "/f.exe"); err != nil || len(res) != 0 {
			t.Fatalf("size mismatch reported: %+v %v", res, err)
		}
	})

	t.Run("a file that is not a PE is skipped", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.mdb": line})

		if res, err := e.Scan(context.Background(), bytes.NewReader(payload), "/f.txt"); err != nil || len(res) != 0 {
			t.Fatalf("plain file reported: %+v %v", res, err)
		}
	})

	t.Run("a broken PE is skipped, not an error", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.mdb": line})

		broken := image[:70]
		if res, err := e.Scan(context.Background(), bytes.NewReader(broken), "/f.exe"); err != nil || len(res) != 0 {
			t.Fatalf("truncated PE: %+v %v", res, err)
		}
	})

	t.Run("a cancelled scan returns the error", func(t *testing.T) {
		e := clamavEngine(t, map[string]string{"t.mdb": line})
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		if _, err := e.Scan(ctx, bytes.NewReader(image), "/f.exe"); err == nil {
			t.Fatal("a cancelled context must stop the scan")
		}
	})
}

func TestLookupMDBWithoutSignaturesReadsNothing(t *testing.T) {
	r := &countingReader{Reader: bytes.NewReader(peWithSection([]byte("x")))}

	if hit, err := lookupMDB(context.Background(), r, nil); hit != nil || err != nil || r.read != 0 {
		t.Fatalf("hit %v err %v read %d", hit, err, r.read)
	}
}

func TestFileDigestsOfPicksTheRequestedHash(t *testing.T) {
	d := fileDigests{md5: "m", sha1: "s1", sha256: "s2"}

	if d.of(hashMD5) != "m" || d.of(hashSHA1) != "s1" || d.of(hashSHA256) != "s2" {
		t.Fatalf("of() picked the wrong digest: %+v", d)
	}
}
