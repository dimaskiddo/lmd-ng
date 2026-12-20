package protocol

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"sync"
)

var frameBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, 0, frameHeaderSize+MaxChunkSize)
		return &buf
	},
}

// Message type constants for the DBS wire protocol.
// The protocol uses a simple framing format:
//
//	[1-byte msg type][4-byte payload length (big-endian)][payload]
//
// All communication is always encrypted via TLS regardless of transport.
const (
	// MsgScanRequest initiates a file scan session.
	// Payload: EncodeScanRequest(filePath, fileSize)
	MsgScanRequest byte = 0x01

	// MsgScanChunk carries a chunk of file data (max 32KB).
	// Payload: raw file bytes
	MsgScanChunk byte = 0x02

	// MsgScanEnd signals the end of the file data stream.
	// Payload: empty
	MsgScanEnd byte = 0x03

	// MsgScanResult carries the scan result from server to client.
	// Payload: EncodeScanResult(matched, results)
	MsgScanResult byte = 0x04

	// MsgError carries an error message from server to client.
	// Payload: UTF-8 error string
	MsgError byte = 0x05

	// MsgPing is a health-check request from client to server.
	// Payload: empty
	MsgPing byte = 0x06

	// MsgPong is the health-check response from server to client.
	// Payload: empty
	MsgPong byte = 0x07

	// MsgReloadSignatures instructs the server to reload its engines.
	// Payload: empty
	MsgReloadSignatures byte = 0x08

	// MsgReloadAck is the server's acknowledgment of a successful reload.
	// Payload: empty
	MsgReloadAck byte = 0x09

	// MsgStatusRequest is a status query from client to server.
	// Payload: empty
	MsgStatusRequest byte = 0x0A

	// MsgStatusResponse carries the server's status data.
	// Payload: JSON-encoded StatusData
	MsgStatusResponse byte = 0x0B

	// MsgScanPathRequest asks the server to open and scan a file by path
	// instead of receiving its content. Only served over a local unix socket.
	// Payload: absolute, clean UTF-8 path
	// Reply: MsgScanResult, or MsgError with PathScanUnsupported or PathUnavailable text
	MsgScanPathRequest byte = 0x0C

	// MsgReloadAllowlist makes the server re-read the allowlist file, which is
	// much cheaper than reloading every signature database.
	// Payload: empty
	// Reply: MsgReloadAck
	MsgReloadAllowlist byte = 0x0D

	// MsgClientAllowlist hands the server the client's own allowlist, which it
	// applies to every scan on this connection, on top of its own.
	// Payload: JSON allowlist.Wire, or its last piece after MsgClientAllowlistPart frames
	// Reply: MsgReloadAck, or MsgError when the list is invalid (the connection stays open)
	MsgClientAllowlist byte = 0x0E

	// MsgClientAllowlistPart carries a leading piece of a client allowlist that
	// is bigger than one frame. The last piece is sent as MsgClientAllowlist.
	// Payload: raw bytes of the JSON allowlist.Wire
	// Reply: MsgReloadAck, or MsgError (AllowlistBusy) when the server will not hold more
	MsgClientAllowlistPart byte = 0x0F

	// MsgClientAllowlistDigest asks the server to apply a client allowlist it
	// already holds from another connection, so the list is not sent again.
	// Payload: the 32-byte SHA-256 of the JSON allowlist.Wire
	// Reply: MsgReloadAck, or MsgError (AllowlistUnknown) when the server holds no such list
	MsgClientAllowlistDigest byte = 0x10
)

// Error texts of the client allowlist exchange. A client tells them apart by
// their start.
const (
	// AllowlistBusy means the server holds too many unfinished allowlists to take
	// another now; the client may try again shortly.
	AllowlistBusy = "allowlist busy"
	// AllowlistUnknown answers a digest of a list the server does not hold.
	AllowlistUnknown = "allowlist not held"
)

// Error texts a server sends when it cannot scan by path. A client falls back
// to streaming the file for either.
const (
	// PathScanUnsupported means the server will never scan by path on this connection.
	PathScanUnsupported = "path scan unsupported"
	// PathUnavailable means this one path cannot be opened by the server.
	PathUnavailable = "path unavailable"
)

// UnknownMessage starts the error a server sends for a message type it does not
// know, which is how a client recognises an older server.
const UnknownMessage = "unknown message type"

const (
	// MaxChunkSize is the maximum size of a single file data chunk.
	MaxChunkSize = 32 * 1024 // 32KB

	// MaxPayloadSize is the absolute maximum payload size for any frame.
	// This protects against malformed frames consuming unbounded memory.
	MaxPayloadSize = 1 * 1024 * 1024 // 1MB

	// frameHeaderSize is the total size of the frame header (type + length).
	frameHeaderSize = 5 // 1 byte type + 4 bytes length
)

// ScanRequestHeader contains metadata about the file being scanned.
type ScanRequestHeader struct {
	FilePath string
	FileSize int64
}

// ScanResultEntry represents a single malware detection.
type ScanResultEntry struct {
	SignatureName string
	SignatureType string
	DetectionID   string
}

// ScanResultMessage is the server's response after scanning a file.
type ScanResultMessage struct {
	Matched bool
	Results []ScanResultEntry
}

// WriteFrame writes a single protocol frame to the writer in one Write call,
// so TLS emits one record per frame.
// Frame format: [1-byte msg type][4-byte payload length (big-endian)][payload]
func WriteFrame(w io.Writer, msgType byte, payload []byte) error {
	if len(payload) > MaxPayloadSize {
		return fmt.Errorf("payload size %d exceeds maximum %d", len(payload), MaxPayloadSize)
	}

	bufPtr := frameBufPool.Get().(*[]byte)
	defer frameBufPool.Put(bufPtr)

	buf := (*bufPtr)[:0]
	buf = append(buf, msgType, 0, 0, 0, 0)
	binary.BigEndian.PutUint32(buf[1:frameHeaderSize], uint32(len(payload)))
	buf = append(buf, payload...)
	*bufPtr = buf

	if _, err := w.Write(buf); err != nil {
		return fmt.Errorf("failed to write frame: %w", err)
	}

	return nil
}

// ReadFrame reads a single protocol frame from the reader.
// Returns the message type, payload bytes, and any error.
func ReadFrame(r io.Reader) (byte, []byte, error) {
	var buf []byte

	return ReadFrameInto(r, &buf)
}

// ReadFrameInto is ReadFrame reading the payload into *buf, which grows as
// needed. The payload is only valid until the next call with the same buffer,
// so a stream of chunks costs one allocation instead of one per chunk.
func ReadFrameInto(r io.Reader, buf *[]byte) (byte, []byte, error) {
	header := [frameHeaderSize]byte{}
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, nil, fmt.Errorf("failed to read frame header: %w", err)
	}

	msgType := header[0]
	payloadLen := binary.BigEndian.Uint32(header[1:5])

	if payloadLen > MaxPayloadSize {
		return 0, nil, fmt.Errorf("payload size %d exceeds maximum %d", payloadLen, MaxPayloadSize)
	}

	if payloadLen == 0 {
		return msgType, nil, nil
	}

	if uint32(cap(*buf)) < payloadLen {
		*buf = make([]byte, payloadLen)
	}

	payload := (*buf)[:payloadLen]
	if _, err := io.ReadFull(r, payload); err != nil {
		return 0, nil, fmt.Errorf("failed to read frame payload (%d bytes): %w", payloadLen, err)
	}

	return msgType, payload, nil
}

// EncodeScanRequest serializes a ScanRequestHeader into a wire-format payload.
// Format: [4-byte path length][path bytes][8-byte file size]
func EncodeScanRequest(req *ScanRequestHeader) []byte {
	pathBytes := []byte(req.FilePath)
	buf := make([]byte, 4+len(pathBytes)+8)

	binary.BigEndian.PutUint32(buf[0:4], uint32(len(pathBytes)))
	copy(buf[4:4+len(pathBytes)], pathBytes)
	binary.BigEndian.PutUint64(buf[4+len(pathBytes):], uint64(req.FileSize))

	return buf
}

// DecodeScanRequest deserializes a wire-format payload into a ScanRequestHeader.
func DecodeScanRequest(data []byte) (*ScanRequestHeader, error) {
	if len(data) < 12 { // minimum: 4 (path len) + 0 (empty path) + 8 (file size)
		return nil, fmt.Errorf("scan request payload too short: %d bytes", len(data))
	}

	pathLen := uint64(binary.BigEndian.Uint32(data[0:4]))
	if uint64(len(data)) < 4+pathLen+8 {
		return nil, fmt.Errorf("scan request payload truncated: need %d, got %d", 4+pathLen+8, len(data))
	}

	filePath := string(data[4 : 4+pathLen])
	fileSize := int64(binary.BigEndian.Uint64(data[4+pathLen : 4+pathLen+8]))

	return &ScanRequestHeader{
		FilePath: filePath,
		FileSize: fileSize,
	}, nil
}

// EncodeScanResult serializes a ScanResultMessage into a wire-format payload.
// Format: [1-byte matched flag][4-byte result count][...entries]
// Each entry: [4-byte name len][name][4-byte type len][type][4-byte id len][id]
func EncodeScanResult(msg *ScanResultMessage) []byte {
	size := 1 + 4 // matched flag + result count
	for _, entry := range msg.Results {
		size += 4 + len(entry.SignatureName) +
			4 + len(entry.SignatureType) +
			4 + len(entry.DetectionID)
	}

	buf := make([]byte, size)
	offset := 0

	// Matched flag
	if msg.Matched {
		buf[offset] = 1
	}
	offset++

	// Result count
	binary.BigEndian.PutUint32(buf[offset:offset+4], uint32(len(msg.Results)))
	offset += 4

	// Entries
	for _, entry := range msg.Results {
		offset = writeString(buf, offset, entry.SignatureName)
		offset = writeString(buf, offset, entry.SignatureType)
		offset = writeString(buf, offset, entry.DetectionID)
	}

	return buf
}

// DecodeScanResult deserializes a wire-format payload into a ScanResultMessage.
func DecodeScanResult(data []byte) (*ScanResultMessage, error) {
	if len(data) < 5 { // minimum: 1 (matched) + 4 (count)
		return nil, fmt.Errorf("scan result payload too short: %d bytes", len(data))
	}

	msg := &ScanResultMessage{}
	offset := 0

	msg.Matched = data[offset] == 1
	offset++

	resultCount := binary.BigEndian.Uint32(data[offset : offset+4])
	offset += 4

	// Each entry needs at least three 4-byte string lengths.
	if uint64(resultCount)*12 > uint64(len(data)-offset) {
		return nil, fmt.Errorf("scan result count %d exceeds payload size %d", resultCount, len(data))
	}

	msg.Results = make([]ScanResultEntry, 0, resultCount)
	for i := uint32(0); i < resultCount; i++ {
		var entry ScanResultEntry
		var err error

		entry.SignatureName, offset, err = readString(data, offset)
		if err != nil {
			return nil, fmt.Errorf("failed to read signature name for entry %d: %w", i, err)
		}

		entry.SignatureType, offset, err = readString(data, offset)
		if err != nil {
			return nil, fmt.Errorf("failed to read signature type for entry %d: %w", i, err)
		}

		entry.DetectionID, offset, err = readString(data, offset)
		if err != nil {
			return nil, fmt.Errorf("failed to read detection ID for entry %d: %w", i, err)
		}

		msg.Results = append(msg.Results, entry)
	}

	return msg, nil
}

// writeString writes a length-prefixed string into buf at offset, returning the new offset.
func writeString(buf []byte, offset int, s string) int {
	b := []byte(s)
	binary.BigEndian.PutUint32(buf[offset:offset+4], uint32(len(b)))
	offset += 4
	copy(buf[offset:offset+len(b)], b)
	return offset + len(b)
}

// readString reads a length-prefixed string from data at offset, returning the string and new offset.
func readString(data []byte, offset int) (string, int, error) {
	if offset+4 > len(data) {
		return "", 0, fmt.Errorf("data truncated at offset %d: need 4 bytes for string length", offset)
	}

	strLen := uint64(binary.BigEndian.Uint32(data[offset : offset+4]))
	offset += 4

	if uint64(offset)+strLen > uint64(len(data)) {
		return "", 0, fmt.Errorf("data truncated at offset %d: need %d bytes for string", offset, strLen)
	}

	end := offset + int(strLen)
	return string(data[offset:end]), end, nil
}

// StatusData carries engine and signature statistics from the DBS server.
type StatusData struct {
	EngineNames         []string       `json:"engine_names"`
	SignatureCounts     map[string]int `json:"signature_counts"`
	CVDDatabaseVersions map[string]int `json:"cvd_database_versions,omitempty"`

	// The fields below were added later; an older server leaves them zero.
	UptimeSeconds       int64 `json:"uptime_seconds,omitempty"`
	ArchivesScanned     int64 `json:"archives_scanned,omitempty"`
	ArchivesPassworded  int64 `json:"archives_password_protected,omitempty"`
	ArchivesPartial     int64 `json:"archives_partly_scanned,omitempty"`
	CacheHits           int64 `json:"cache_hits,omitempty"`
	CacheMisses         int64 `json:"cache_misses,omitempty"`
	AllowedFiles        int   `json:"allowed_files,omitempty"`
	AllowedSignatures   int   `json:"allowed_signatures,omitempty"`
	WeakSignaturesSkips int   `json:"weak_signatures_skipped,omitempty"`
	LastUpdateUnix      int64 `json:"last_update_unix,omitempty"`
}

// EncodeStatusData serializes StatusData into a JSON payload.
func EncodeStatusData(data *StatusData) ([]byte, error) {
	return json.Marshal(data)
}

// DecodeStatusData deserializes a JSON payload into StatusData.
func DecodeStatusData(data []byte) (*StatusData, error) {
	var result StatusData
	if err := json.Unmarshal(data, &result); err != nil {
		return nil, fmt.Errorf("failed to decode status data: %w", err)
	}
	return &result, nil
}
