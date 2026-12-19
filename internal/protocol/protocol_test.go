package protocol

import (
	"bytes"
	"encoding/binary"
	"reflect"
	"testing"
)

func TestFrameRoundTrip(t *testing.T) {
	var buf bytes.Buffer
	payload := []byte("hello")

	if err := WriteFrame(&buf, MsgScanChunk, payload); err != nil {
		t.Fatal(err)
	}

	msgType, got, err := ReadFrame(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if msgType != MsgScanChunk || !bytes.Equal(got, payload) {
		t.Fatalf("got type %#x payload %q", msgType, got)
	}
}

func TestWriteFrameSingleWrite(t *testing.T) {
	w := &countingWriter{}
	if err := WriteFrame(w, MsgScanChunk, make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	if w.writes != 1 {
		t.Fatalf("writes = %d, want 1 (one TLS record per frame)", w.writes)
	}
}

type countingWriter struct{ writes int }

func (c *countingWriter) Write(p []byte) (int, error) {
	c.writes++
	return len(p), nil
}

func TestReadFrameRejectsOversize(t *testing.T) {
	hdr := []byte{MsgScanChunk, 0, 0, 0, 0}
	binary.BigEndian.PutUint32(hdr[1:], MaxPayloadSize+1)
	if _, _, err := ReadFrame(bytes.NewReader(hdr)); err == nil {
		t.Fatal("expected error for oversize payload")
	}
}

func TestScanRequestRoundTrip(t *testing.T) {
	in := &ScanRequestHeader{FilePath: "/a/b", FileSize: 42}
	out, err := DecodeScanRequest(EncodeScanRequest(in))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestDecodeScanRequestLengthWrap(t *testing.T) {
	// 4+pathLen+8 wraps to 0 in uint32 arithmetic.
	data := make([]byte, 16)
	binary.BigEndian.PutUint32(data[0:4], 0xFFFFFFF4)

	if _, err := DecodeScanRequest(data); err == nil {
		t.Fatal("expected error for wrapped path length")
	}
}

func TestScanResultRoundTrip(t *testing.T) {
	in := &ScanResultMessage{Matched: true, Results: []ScanResultEntry{{"n", "t", "id"}}}
	out, err := DecodeScanResult(EncodeScanResult(in))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("got %+v, want %+v", out, in)
	}
}

func TestDecodeScanResultHostileCounts(t *testing.T) {
	// Result count far beyond what the payload can hold must not allocate or panic.
	data := make([]byte, 5)
	data[0] = 1
	binary.BigEndian.PutUint32(data[1:5], 0xFFFFFFFF)
	if _, err := DecodeScanResult(data); err == nil {
		t.Fatal("expected error for hostile result count")
	}

	// String length near MaxUint32 must not overflow int arithmetic.
	str := make([]byte, 9)
	str[0] = 1
	binary.BigEndian.PutUint32(str[1:5], 1)
	binary.BigEndian.PutUint32(str[5:9], 0xFFFFFFFF)
	if _, err := DecodeScanResult(str); err == nil {
		t.Fatal("expected error for hostile string length")
	}
}

func TestReadFrameIntoReusesItsBuffer(t *testing.T) {
	var wire bytes.Buffer

	for _, payload := range []string{"first chunk", "second", "the third and longest chunk"} {
		if err := WriteFrame(&wire, MsgScanChunk, []byte(payload)); err != nil {
			t.Fatal(err)
		}
	}

	var buf []byte

	for _, want := range []string{"first chunk", "second", "the third and longest chunk"} {
		typ, got, err := ReadFrameInto(&wire, &buf)
		if err != nil || typ != MsgScanChunk || string(got) != want {
			t.Fatalf("got %q type %#x err %v, want %q", got, typ, err, want)
		}
	}
}
