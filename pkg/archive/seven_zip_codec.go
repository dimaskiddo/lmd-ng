package archive

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"

	"github.com/bodgit/sevenzip"
	"github.com/ulikunitz/xz/lzma"
)

// sevenzipDictionaryLimit caps the dictionary one 7z coder may ask for. The
// library trusts a single header byte, which can mean several gigabytes.
// 64 MiB covers 7-Zip's strongest preset; raise it if real archives need more.
const sevenzipDictionaryLimit = 64 << 20

var errDictionaryTooLarge = errors.New("7z dictionary too large")

//nolint:gochecknoinits
func init() {
	sevenzip.RegisterDecompressor([]byte{0x03, 0x01, 0x01}, newLZMAReader)
	sevenzip.RegisterDecompressor([]byte{0x21}, newLZMA2Reader)
}

// coder closes the compressed stream the decoder reads from.
type coder struct {
	io.Reader
	closer io.Closer
}

func (c coder) Close() error { return c.closer.Close() }

// newLZMAReader decodes a raw LZMA stream. props is the lc/lp/pb byte followed
// by the dictionary size.
func newLZMAReader(props []byte, size uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
	if len(readers) != 1 || len(props) != 5 {
		return nil, errors.New("lzma: bad coder properties")
	}

	if binary.LittleEndian.Uint32(props[1:]) > sevenzipDictionaryLimit {
		return nil, errDictionaryTooLarge
	}

	header := bytes.NewBuffer(bytes.Clone(props))
	_ = binary.Write(header, binary.LittleEndian, size)

	lr, err := lzma.NewReader(io.MultiReader(header, readers[0]))
	if err != nil {
		return nil, fmt.Errorf("lzma: error creating reader: %w", err)
	}

	return coder{lr, readers[0]}, nil
}

// newLZMA2Reader decodes an LZMA2 stream; props is one dictionary-size byte.
func newLZMA2Reader(props []byte, _ uint64, readers []io.ReadCloser) (io.ReadCloser, error) {
	if len(readers) != 1 || len(props) != 1 || props[0] > 40 {
		return nil, errors.New("lzma2: bad coder properties")
	}

	// uint64 keeps the largest property from wrapping around on 32-bit builds.
	dict := uint64(2|props[0]&1) << (props[0]/2 + 11)
	if dict > sevenzipDictionaryLimit {
		return nil, errDictionaryTooLarge
	}

	lr, err := (&lzma.Reader2Config{DictCap: int(dict)}).NewReader2(readers[0])
	if err != nil {
		return nil, fmt.Errorf("lzma2: error creating reader: %w", err)
	}

	return coder{lr, readers[0]}, nil
}
