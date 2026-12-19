package quarantine

import (
	"bytes"
	"crypto/cipher"
	"io"
	"math/rand/v2"
	"testing"
	"testing/iotest"
)

func testAEAD(t *testing.T) cipher.AEAD {
	t.Helper()

	aead, _, err := newFileKey(deriveMasterKey("stream-test"))
	if err != nil {
		t.Fatal(err)
	}

	return aead
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(rand.IntN(256))
	}

	return b
}

func seal(t *testing.T, aead cipher.AEAD, plain []byte) []byte {
	t.Helper()

	var out bytes.Buffer

	n, err := sealStream(&out, bytes.NewReader(plain), aead)
	if err != nil || n != int64(len(plain)) {
		t.Fatalf("sealStream = %d, %v", n, err)
	}

	return out.Bytes()
}

func TestStreamRoundTripAtChunkBoundaries(t *testing.T) {
	aead := testAEAD(t)

	for _, size := range []int{0, 1, chunkSize - 1, chunkSize, chunkSize + 1, 3*chunkSize + 5} {
		plain := randomBytes(size)
		sealed := seal(t, aead, plain)

		// OneByteReader proves the reader copes with short reads from both sides.
		got, err := io.ReadAll(iotest.OneByteReader(openStream(bytes.NewReader(sealed), aead)))
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("size %d: round trip failed: %v", size, err)
		}
	}
}

func TestStreamRefusesAnyChangeToTheCiphertext(t *testing.T) {
	aead := testAEAD(t)
	full := chunkSize + aead.Overhead()
	sealed := seal(t, aead, randomBytes(3*chunkSize+5))

	mutate := map[string]func([]byte) []byte{
		"flipped byte":        func(b []byte) []byte { b[full+7] ^= 1; return b },
		"flipped tag":         func(b []byte) []byte { b[len(b)-1] ^= 1; return b },
		"dropped last chunk":  func(b []byte) []byte { return b[:3*full] },
		"truncated mid chunk": func(b []byte) []byte { return b[:full+100] },
		"cut to a boundary":   func(b []byte) []byte { return b[:2*full] },
		"nothing left":        func(b []byte) []byte { return b[:0] },
		"trailing byte":       func(b []byte) []byte { return append(b, 0) },
		"appended chunk":      func(b []byte) []byte { return append(b, b[:full]...) },
		"swapped chunks": func(b []byte) []byte {
			a, c := bytes.Clone(b[:full]), bytes.Clone(b[full:2*full])
			copy(b[:full], c)
			copy(b[full:2*full], a)

			return b
		},
	}

	for name, f := range mutate {
		bad := f(bytes.Clone(sealed))
		if _, err := io.ReadAll(openStream(bytes.NewReader(bad), aead)); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestStreamRefusesAnotherKey(t *testing.T) {
	sealed := seal(t, testAEAD(t), []byte("secret"))

	if _, err := io.ReadAll(openStream(bytes.NewReader(sealed), testAEAD(t))); err == nil {
		t.Fatal("a different key was accepted")
	}
}

func TestStreamErrorsStick(t *testing.T) {
	aead := testAEAD(t)
	sealed := seal(t, aead, randomBytes(2*chunkSize))
	sealed[0] ^= 1

	r := openStream(bytes.NewReader(sealed), aead)

	buf := make([]byte, 10)
	if _, err := r.Read(buf); err == nil {
		t.Fatal("damaged first chunk not reported")
	}

	if n, err := r.Read(buf); n != 0 || err == nil || err == io.EOF {
		t.Fatalf("after an error Read = %d, %v; must keep failing, not report a clean end", n, err)
	}
}
