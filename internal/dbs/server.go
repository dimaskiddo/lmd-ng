package dbs

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strings"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	// idleTimeout must exceed the client's connectionIdleTimeout so the server
	// never drops a connection the client still considers reusable.
	idleTimeout = 5 * time.Minute

	// chunkTimeout bounds a stalled client mid-stream.
	chunkTimeout = 30 * time.Second

	defaultStreamBufferLimit = 10 * 1024 * 1024
)

// Server is the centralized Database Signature Service. It loads signature
// engines into memory once and handles scan requests from clients (RTP, scan CLI)
// by receiving streamed file data and performing pattern matching.
type Server struct {
	cfg      *config.Config
	listener net.Listener
	engines  []scanner.SignatureEngine
	mu       sync.RWMutex
	reloadMu sync.Mutex
	wg       sync.WaitGroup

	bufferLimit int64
	maxFilesize int64

	// EngineFactory rebuilds engines from signature databases on disk.
	// Set by the caller (daemon command) at wiring time.
	EngineFactory func(cfg *config.Config) ([]scanner.SignatureEngine, error)
}

// NewServer creates a new DBS server. It builds signature engines from the
// current configuration and prepares the network listener.
func NewServer(cfg *config.Config, engines []scanner.SignatureEngine) (*Server, error) {
	bufferLimit := int64(defaultStreamBufferLimit)
	if cfg.Server.StreamBufferLimit != "" {
		v, err := util.ParseSizeString(cfg.Server.StreamBufferLimit)
		if err != nil || v <= 0 {
			return nil, fmt.Errorf("invalid server.stream_buffer_limit %q", cfg.Server.StreamBufferLimit)
		}
		bufferLimit = v
	}

	var maxFilesize int64
	if cfg.Scanner.MaxFilesize != "" {
		v, err := util.ParseSizeString(cfg.Scanner.MaxFilesize)
		if err != nil {
			return nil, fmt.Errorf("invalid scanner.max_filesize %q: %w", cfg.Scanner.MaxFilesize, err)
		}
		maxFilesize = v
	}

	ln, err := newListener(cfg)
	if err != nil {
		return nil, fmt.Errorf("failed to create listener: %w", err)
	}

	s := &Server{
		cfg:         cfg,
		listener:    ln,
		engines:     engines,
		bufferLimit: bufferLimit,
		maxFilesize: maxFilesize,
	}

	// Clean up temp files from prior unclean shutdowns
	s.cleanOrphanTempFiles()

	return s, nil
}

// Serve starts accepting client connections. It blocks until the context is
// cancelled or the listener is closed. Active connections are allowed to drain.
func (s *Server) Serve(ctx context.Context) error {
	log.Info("DBS server started, waiting for connections")

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		s.listener.Close()
	}()

	var backoff time.Duration

	for {
		conn, err := s.listener.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				s.wg.Wait()
				return nil
			}

			// Transient failures such as EMFILE would otherwise spin and flood the log.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}

			log.Error("Failed to accept connection", "error", err, "retry_in", backoff)

			select {
			case <-time.After(backoff):
			case <-ctx.Done():
			}
			continue
		}

		backoff = 0

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handleConnection(ctx, conn)
		}()
	}
}

// Shutdown closes the listener and waits for all active connections to finish.
func (s *Server) Shutdown() {
	log.Info("DBS server shutting down")

	// Closing a Unix listener also unlinks its socket file.
	s.listener.Close()
	s.wg.Wait()

	log.Info("DBS server shut down successfully")
}

// ReloadEngines rebuilds all signature engines from their database files.
// Active scans continue using the old engines; new scans pick up fresh ones.
func (s *Server) ReloadEngines() error {
	if s.EngineFactory == nil {
		return fmt.Errorf("engine factory not set, cannot reload engines")
	}

	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	log.Info("Reloading signature engines")

	newEngines, err := s.EngineFactory(s.cfg)
	if err != nil {
		return fmt.Errorf("failed to create new engines during reload: %w", err)
	}

	s.mu.Lock()
	s.engines = newEngines
	s.mu.Unlock()

	// Hint Go GC to collect old engine data promptly
	runtime.GC()

	engineNames := make([]string, len(newEngines))
	for i, e := range newEngines {
		engineNames[i] = e.Name()
	}

	log.Info("Signature engines reloaded successfully", "engines", engineNames)
	return nil
}

// getEngines returns a snapshot of the current engine list.
func (s *Server) getEngines() []scanner.SignatureEngine {
	s.mu.RLock()
	defer s.mu.RUnlock()

	engines := make([]scanner.SignatureEngine, len(s.engines))
	copy(engines, s.engines)

	return engines
}

// cleanOrphanTempFiles removes leftover lmd-scan-* temp files at startup.
func (s *Server) cleanOrphanTempFiles() {
	tmpDir := filepath.Join(s.cfg.App.BasePath, "tmp")
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Warn("Failed to read temp directory for cleanup", "path", tmpDir, "error", err)
		}
		return
	}

	var cleaned int
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(entry.Name(), "lmd-scan-") {
			path := filepath.Join(tmpDir, entry.Name())
			if removeErr := os.Remove(path); removeErr != nil {
				log.Debug("Failed to remove orphaned temp file", "path", path, "error", removeErr)
			} else {
				cleaned++
			}
		}
	}

	if cleaned > 0 {
		log.Info("Cleaned up orphaned temp files", "count", cleaned, "directory", tmpDir)
	}
}

// handleConnection serves requests on one connection until the client closes
// it, goes idle, or a request fails in a way that leaves the stream unusable.
func (s *Server) handleConnection(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	defer func() {
		if r := recover(); r != nil {
			log.Error("Recovered from panic in connection handler", "panic", r, "stack", string(debug.Stack()))
		}
	}()

	// Unblocks the idle read on shutdown so draining never waits out idleTimeout.
	stop := context.AfterFunc(ctx, func() { conn.SetReadDeadline(time.Unix(1, 0)) })
	defer stop()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}

		msgType, payload, err := protocol.ReadFrame(conn)
		if err != nil {
			if ctx.Err() != nil || isDisconnect(err) || isTimeout(err) {
				log.Debug("Client connection closed", "error", err)
				return
			}

			log.Error("Failed to read frame from client", "error", err)
			s.sendError(conn, fmt.Sprintf("failed to read frame: %v", err))
			return
		}

		if !s.dispatch(ctx, conn, msgType, payload) {
			return
		}
	}
}

// dispatch handles one request and reports whether the connection can serve another.
func (s *Server) dispatch(ctx context.Context, conn net.Conn, msgType byte, payload []byte) bool {
	switch msgType {
	case protocol.MsgScanRequest:
		return s.handleScanRequest(ctx, conn, payload)

	case protocol.MsgPing:
		return s.reply(conn, protocol.MsgPong, nil)

	case protocol.MsgReloadSignatures:
		return s.handleReloadRequest(conn)

	case protocol.MsgStatusRequest:
		return s.handleStatusRequest(conn)

	default:
		log.Warn("Unknown message type received", "type", msgType)
		s.sendError(conn, fmt.Sprintf("unknown message type: %d", msgType))
		return false
	}
}

// handleScanRequest receives the streamed file data, runs the signature
// engines on it and sends the results back. It returns true only when the
// stream was consumed cleanly and the result frame was written.
func (s *Server) handleScanRequest(ctx context.Context, conn net.Conn, requestPayload []byte) bool {
	req, err := protocol.DecodeScanRequest(requestPayload)
	if err != nil {
		log.Error("Failed to decode scan request", "error", err)
		s.sendError(conn, fmt.Sprintf("invalid scan request: %v", err))
		return false
	}

	log.Debug("Scan request received", "file", req.FilePath, "size", req.FileSize)

	if req.FileSize < 0 {
		s.sendError(conn, "invalid scan request: negative file size")
		return false
	}

	if s.maxFilesize > 0 && req.FileSize > s.maxFilesize {
		s.sendError(conn, fmt.Sprintf("file size %d exceeds max_filesize %d", req.FileSize, s.maxFilesize))
		return false
	}

	var memoryBuffer bytes.Buffer
	var tempFile *os.File

	if req.FileSize > s.bufferLimit {
		tmpDir := filepath.Join(s.cfg.App.BasePath, "tmp")
		if mkdirErr := os.MkdirAll(tmpDir, 0o700); mkdirErr != nil {
			log.Error("Failed to create temp directory", "path", tmpDir, "error", mkdirErr)
			s.sendError(conn, "internal server error: temp directory creation failed")
			return false
		}

		tempFile, err = os.CreateTemp(tmpDir, "lmd-scan-*")
		if err != nil {
			log.Error("Failed to create temp file for scan", "error", err)
			s.sendError(conn, "internal server error: temp file creation failed")
			return false
		}
		defer func() {
			if closeErr := tempFile.Close(); closeErr != nil {
				log.Debug("Failed to close temp scan file", "path", tempFile.Name(), "error", closeErr)
			}
			if removeErr := os.Remove(tempFile.Name()); removeErr != nil {
				log.Debug("Failed to remove temp scan file", "path", tempFile.Name(), "error", removeErr)
			}
		}()
	} else {
		memoryBuffer.Grow(int(req.FileSize))
	}

	var received int64

stream:
	for {
		if ctx.Err() != nil {
			log.Debug("Scan interrupted by shutdown", "file", req.FilePath)
			s.sendError(conn, "server shutting down")
			return false
		}

		conn.SetReadDeadline(time.Now().Add(chunkTimeout))

		msgType, chunk, readErr := protocol.ReadFrame(conn)
		if readErr != nil {
			log.Error("Failed to read chunk", "error", readErr)
			s.sendError(conn, "failed to read stream")
			return false
		}

		switch msgType {
		case protocol.MsgScanChunk:
			received += int64(len(chunk))
			if received > req.FileSize {
				log.Error("Client streamed more data than declared", "file", req.FilePath, "declared", req.FileSize)
				s.sendError(conn, "stream exceeds declared file size")
				return false
			}

			if tempFile != nil {
				if _, writeErr := tempFile.Write(chunk); writeErr != nil {
					log.Error("Failed to write to temp file", "error", writeErr)
					s.sendError(conn, "internal server error: write failed")
					return false
				}
			} else {
				memoryBuffer.Write(chunk)
			}

		case protocol.MsgScanEnd:
			break stream

		default:
			log.Error("Unexpected message type during scan", "type", msgType)
			s.sendError(conn, "unexpected message type")
			return false
		}
	}

	var data io.ReadSeeker
	if tempFile != nil {
		if _, err := tempFile.Seek(0, io.SeekStart); err != nil {
			log.Error("Failed to seek temp file", "error", err)
			s.sendError(conn, "internal server error: seek failed")
			return false
		}
		data = tempFile
	} else {
		data = bytes.NewReader(memoryBuffer.Bytes())
	}

	// Scanning can outlast the idle timeout; the next frame read resets it.
	conn.SetReadDeadline(time.Time{})

	allResults, scanErr := scanner.ScanDataWithEngines(ctx, s.getEngines(), data, req.FilePath)
	if scanErr != nil {
		log.Error("Scan failed", "file", req.FilePath, "error", scanErr)
		s.sendError(conn, fmt.Sprintf("scan failed: %v", scanErr))
		return false
	}

	resultMsg := &protocol.ScanResultMessage{
		Matched: len(allResults) > 0,
		Results: make([]protocol.ScanResultEntry, len(allResults)),
	}

	for i, r := range allResults {
		resultMsg.Results[i] = protocol.ScanResultEntry{
			SignatureName: r.SignatureName,
			SignatureType: r.SignatureType,
			DetectionID:   r.DetectionID,
		}

		log.Info("MALWARE DETECTED (DBS)",
			"file", r.FilePath,
			"signature", r.SignatureName,
			"type", r.SignatureType,
			"detection_id", r.DetectionID)
	}

	return s.reply(conn, protocol.MsgScanResult, protocol.EncodeScanResult(resultMsg))
}

// handleReloadRequest processes a signature reload request from a client
// (typically sent by `lmd-ng update` after writing new signatures to disk).
func (s *Server) handleReloadRequest(conn net.Conn) bool {
	log.Info("Signature reload request received from client")

	if err := s.ReloadEngines(); err != nil {
		log.Error("Failed to reload engines", "error", err)
		s.sendError(conn, fmt.Sprintf("reload failed: %v", err))
		return false
	}

	return s.reply(conn, protocol.MsgReloadAck, nil)
}

// handleStatusRequest aggregates engine statistics and returns them to the client.
func (s *Server) handleStatusRequest(conn net.Conn) bool {
	engines := s.getEngines()

	data := &protocol.StatusData{
		SignatureCounts: make(map[string]int),
	}

	var totalSigs int
	for _, engine := range engines {
		data.EngineNames = append(data.EngineNames, engine.Name())

		switch e := engine.(type) {
		case *scanner.LMDSignatureScanner:
			data.SignatureCounts["MD5 Hashes"] += e.MD5Count()
			data.SignatureCounts["SHA256 Hashes"] += e.SHA256Count()
			data.SignatureCounts["HEX Patterns"] += e.HEXCount()
			data.SignatureCounts["RFXN Signatures"] += e.RFXNCount()
			totalSigs += e.MD5Count() + e.SHA256Count() + e.HEXCount() + e.RFXNCount()

		case *scanner.ClamAVSignatureEngine:
			data.SignatureCounts["HDB Signatures"] += e.HDBCount()
			data.SignatureCounts["NDB Signatures"] += e.NDBCount()
			data.SignatureCounts["MDB Signatures"] += e.MDBCount()
			totalSigs += e.TotalSignatures()

			if cvdVersions := e.CVDVersions(); len(cvdVersions) > 0 {
				data.CVDDatabaseVersions = cvdVersions
			}
		}
	}
	data.SignatureCounts["Total"] = totalSigs

	payload, err := protocol.EncodeStatusData(data)
	if err != nil {
		log.Error("Failed to encode status data", "error", err)
		s.sendError(conn, "internal server error: failed to encode status")
		return false
	}

	return s.reply(conn, protocol.MsgStatusResponse, payload)
}

// reply writes one frame and reports whether it was delivered.
func (s *Server) reply(conn net.Conn, msgType byte, payload []byte) bool {
	if err := protocol.WriteFrame(conn, msgType, payload); err != nil {
		if isDisconnect(err) {
			log.Debug("Client disconnected before reply", "type", msgType, "error", err)
		} else {
			log.Error("Failed to send reply", "type", msgType, "error", err)
		}
		return false
	}

	return true
}

// sendError sends an error message back to the client.
func (s *Server) sendError(conn net.Conn, errMsg string) {
	s.reply(conn, protocol.MsgError, []byte(errMsg))
}
