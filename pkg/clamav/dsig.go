package clamav

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"strings"
)

// ErrBadSignature means a .cvd was not signed by ClamAV.
var ErrBadSignature = errors.New("digital signature is not ClamAV's")

// rsaKey is a public RSA key.
type rsaKey struct{ n, e *big.Int }

// officialKey is the key ClamAV signs its databases with, as published in
// libclamav/dsig.c.
var officialKey = rsaKey{
	n: mustDecimal("118640995551645342603070001658453189751527774412027743746599405743243142607464144767361060640655844749760788890022283424922762488917565551002467771109669598189410434699034532232228621591089508178591428456220796841621637175567590476666928698770143328137383952820383197532047771780196576957695822641224262693037"),
	e: big.NewInt(100001027),
}

// cvdKey is the key a .cvd is checked against. Tests replace it.
var cvdKey = officialKey

// dsigAlphabet is ClamAV's base64 alphabet. Unlike the standard one it is
// little-endian: digit i weighs 64^i.
const dsigAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/"

func mustDecimal(s string) *big.Int {
	n, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("clamav: bad key constant")
	}

	return n
}

// verifyDSig checks that dsig is the key owner's RSA signature of md5Hex, the
// payload digest from the header.
// ponytail: this is ClamAV's legacy raw-RSA-over-MD5 scheme, which is all the
// published .cvd files carry. ClamAV 1.5's separate .cvd.sign files are the upgrade path.
func verifyDSig(key rsaKey, md5Hex, dsig string) error {
	want, err := hex.DecodeString(md5Hex)
	if err != nil || len(want) != 16 {
		return fmt.Errorf("%w: the header's checksum %q is not an MD5", ErrBadSignature, md5Hex)
	}

	if dsig == "" || len(dsig) > cvdHeaderSize {
		return fmt.Errorf("%w: the header has no usable signature", ErrBadSignature)
	}

	c := new(big.Int)

	for i := len(dsig) - 1; i >= 0; i-- {
		digit := strings.IndexByte(dsigAlphabet, dsig[i])
		if digit < 0 {
			return fmt.Errorf("%w: the signature has a character outside its alphabet", ErrBadSignature)
		}

		c.Lsh(c, 6)
		c.Or(c, big.NewInt(int64(digit)))
	}

	if c.Cmp(key.n) >= 0 {
		return fmt.Errorf("%w: the signature is out of range", ErrBadSignature)
	}

	m := new(big.Int).Exp(c, key.e, key.n)
	if m.BitLen() > 128 || new(big.Int).SetBytes(want).Cmp(m) != 0 {
		return fmt.Errorf("%w: it does not match the database checksum", ErrBadSignature)
	}

	return nil
}
