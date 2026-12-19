package quarantine

import (
	"bufio"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// chunkSize is the plaintext size of one sealed chunk. Memory use while
// encrypting or decrypting does not depend on the file size.
const chunkSize = 64 << 10

// errDamaged means the ciphertext was changed, cut short or sealed under another key.
var errDamaged = errors.New("quarantined data is damaged, or the encryption key is wrong")

// chunkNonce gives every chunk its own nonce and marks the final one, so a
// stream cut short, extended or reordered fails authentication. The file key
// is random per file, so the counter never repeats under one key.
func chunkNonce(aead cipher.AEAD, index uint64, last bool) []byte {
	nonce := make([]byte, aead.NonceSize())
	binary.BigEndian.PutUint64(nonce[len(nonce)-9:], index)

	if last {
		nonce[len(nonce)-1] = 1
	}

	return nonce
}

// sealStream encrypts src to dst in chunks and returns the plaintext length.
func sealStream(dst io.Writer, src io.Reader, aead cipher.AEAD) (int64, error) {
	in := bufio.NewReaderSize(src, chunkSize)
	plain := make([]byte, chunkSize)
	sealed := make([]byte, 0, chunkSize+aead.Overhead())

	var total int64

	for index := uint64(0); ; index++ {
		n, err := io.ReadFull(in, plain)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return total, err
		}

		last := err != nil
		if !last {
			if _, err := in.Peek(1); errors.Is(err, io.EOF) {
				last = true
			} else if err != nil {
				return total, err
			}
		}

		sealed = aead.Seal(sealed[:0], chunkNonce(aead, index, last), plain[:n], nil)
		if _, err := dst.Write(sealed); err != nil {
			return total, err
		}

		total += int64(n)

		if last {
			return total, nil
		}
	}
}

// streamReader returns the plaintext of a sealStream output.
type streamReader struct {
	aead  cipher.AEAD
	in    *bufio.Reader
	ct    []byte
	plain []byte
	index uint64
	done  bool
	err   error
}

func openStream(src io.Reader, aead cipher.AEAD) io.Reader {
	return &streamReader{
		aead: aead,
		in:   bufio.NewReaderSize(src, chunkSize+aead.Overhead()),
		ct:   make([]byte, chunkSize+aead.Overhead()),
	}
}

func (s *streamReader) Read(p []byte) (int, error) {
	for len(s.plain) == 0 {
		if s.err != nil {
			return 0, s.err
		}

		if s.done {
			return 0, io.EOF
		}

		s.err = s.next()
	}

	n := copy(p, s.plain)
	s.plain = s.plain[n:]

	return n, nil
}

// next decrypts one chunk. A chunk is the last one when the input ends with
// it, which the nonce must agree with.
func (s *streamReader) next() error {
	n, err := io.ReadFull(s.in, s.ct)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("failed to read quarantined data: %w", err)
	}

	last := err != nil
	if !last {
		if _, err := s.in.Peek(1); errors.Is(err, io.EOF) {
			last = true
		} else if err != nil {
			return fmt.Errorf("failed to read quarantined data: %w", err)
		}
	}

	plain, err := s.aead.Open(s.ct[:0], chunkNonce(s.aead, s.index, last), s.ct[:n], nil)
	if err != nil {
		return errDamaged
	}

	s.plain, s.done = plain, last
	s.index++

	return nil
}
