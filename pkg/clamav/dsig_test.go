package clamav

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

// testKey signs the containers the tests write; cvdKey is swapped for it so
// no test depends on ClamAV's private key.
var testKey *rsa.PrivateKey

func TestMain(m *testing.M) {
	var err error

	testKey, err = rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		panic(err)
	}

	cvdKey = rsaKey{n: testKey.N, e: big.NewInt(int64(testKey.E))}

	os.Exit(m.Run())
}

// signMD5 produces the dsig field for an MD5 the way ClamAV's signing tool
// does: raw RSA over the 16 digest bytes, written little-endian in 6-bit digits.
func signMD5(t testing.TB, md5Hex string) string {
	t.Helper()

	raw, err := hex.DecodeString(md5Hex)
	if err != nil {
		t.Fatal(err)
	}

	c := new(big.Int).Exp(new(big.Int).SetBytes(raw), testKey.D, testKey.N)

	var out []byte

	mask := big.NewInt(63)

	for ; c.Sign() > 0; c.Rsh(c, 6) {
		out = append(out, dsigAlphabet[new(big.Int).And(c, mask).Int64()])
	}

	return string(out)
}

// useOfficialKey makes the test see ClamAV's real key, which no test file is
// signed with.
func useOfficialKey(t *testing.T) {
	t.Helper()

	saved := cvdKey
	cvdKey = officialKey

	t.Cleanup(func() { cvdKey = saved })
}

// The header of ClamAV's published bytecode.cvd, version 339.
const (
	realMD5  = "8bdb03f60b90cfc4c8d500543233de96"
	realDSig = "ow+EI2l1J6dXNMseMugc4ZK0cdbnUyDZY7x/Or+pIuzjIaYmWBt6MflLRusmT+y2dQamP0RjLrSAHjeU8DwyuWmTIkoTo1wrY1B3ZEUDC/Ta5vpv0cxYy4MPgMkeNovlXmEKCWX4m3orZS+3VJ/9J9grZ2rxcJubE9RAU5CXmEg"
)

func TestOfficialSignatureVerifiesAndAnyChangeBreaksIt(t *testing.T) {
	if err := verifyDSig(officialKey, realMD5, realDSig); err != nil {
		t.Fatalf("the published bytecode.cvd signature does not verify: %v", err)
	}

	for name, tc := range map[string]struct{ md5, dsig string }{
		"another digest":   {"8bdb03f60b90cfc4c8d500543233de97", realDSig},
		"one dsig digit":   {realMD5, "p" + realDSig[1:]},
		"truncated dsig":   {realMD5, realDSig[:len(realDSig)-1]},
		"empty dsig":       {realMD5, ""},
		"foreign symbol":   {realMD5, "!" + realDSig[1:]},
		"digest not hex":   {"zzzz03f60b90cfc4c8d500543233de96", realDSig},
		"digest too short": {"8bdb03f6", realDSig},
	} {
		if err := verifyDSig(officialKey, tc.md5, tc.dsig); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}

	if err := verifyDSig(officialKey, realMD5, "p"+realDSig[1:]); !errors.Is(err, ErrBadSignature) {
		t.Errorf("a wrong signature must wrap ErrBadSignature, got %v", err)
	}
}

func TestSignatureLargerThanTheModulusIsRefused(t *testing.T) {
	big64 := make([]byte, 400)
	for i := range big64 {
		big64[i] = 'A' + byte(i%26)
	}

	if err := verifyDSig(officialKey, realMD5, string(big64)); err == nil {
		t.Error("an oversized signature was accepted")
	}
}

func TestCVDNotSignedByClamAVIsRefusedAndTheOlderContainerUsed(t *testing.T) {
	dir := t.TempDir()
	writeCVD(t, dir, "daily.cld", 5, md5Old+":10:Old.Sig\n")
	writeCVD(t, dir, "daily.cvd", 9, md5New+":10:New.Sig\n")

	useOfficialKey(t)

	db, err := LoadFromDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := db.HDB.LookupMD5(md5New, 10); ok {
		t.Error("a .cvd with a forged signature was loaded")
	}

	if _, ok := db.HDB.LookupMD5(md5Old, 10); !ok {
		t.Error("the .cld must be used instead")
	}

	err = VerifyCVD(filepath.Join(dir, "daily.cvd"), true)
	if !errors.Is(err, ErrBadSignature) {
		t.Errorf("VerifyCVD = %v, want ErrBadSignature", err)
	}

	if err := VerifyCVD(filepath.Join(dir, "daily.cvd"), false); err != nil {
		t.Errorf("a header-only check must not need the key: %v", err)
	}
}

func TestCVDWithAnUnreadableHeaderIsRefused(t *testing.T) {
	dir := t.TempDir()
	writeCVD(t, dir, "daily.cvd", 9, md5New+":10:New.Sig\n")

	path := filepath.Join(dir, "daily.cvd")

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	clear(data[:cvdHeaderSize])
	copy(data, "ClamAV-VDB:broken")

	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}

	db, err := LoadFromDirectory(dir)
	if err != nil {
		t.Fatal(err)
	}

	if _, ok := db.HDB.LookupMD5(md5New, 10); ok {
		t.Error("a .cvd whose header cannot be checked was loaded")
	}
}
