package dbs

import (
	"bytes"
	"context"
	"crypto/tls"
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
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/updater"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	// idleTimeout must exceed the client's connectionIdleTimeout so the server
	// never drops a connection the client still considers reusable.
	idleTimeout = 5 * time.Minute

	// chunkTimeout bounds a stalled client mid-stream.
	chunkTimeout = 30 * time.Second

	// handshakeTimeout bounds the TLS handshake of a new connection.
	handshakeTimeout = 10 * time.Second

	// maxHandshakes bounds the connections that have not finished their TLS
	// handshake. Anyone who can reach the port can open one and say nothing;
	// without a bound that holds a goroutine and a descriptor per attempt for
	// handshakeTimeout.
	maxHandshakes = 128
)

// Server is the centralized Database Signature Service. It loads signature
// engines into memory once and handles scan requests from clients (RTP, scan CLI)
// by receiving streamed file data and performing pattern matching.
type Server struct {
	cfg       *config.Config
	listeners []net.Listener
	engines   []scanner.SignatureEngine
	mu        sync.RWMutex
	reloadMu  sync.Mutex
	allowMu   sync.Mutex // serialises allowlist reloads so an older read cannot win
	wg        sync.WaitGroup

	bufferLimit int64
	gate        scanner.SizeGate

	// cache holds clean verdicts for path scans. generation changes with every
	// engine reload, which retires them.
	cache      *scanner.ResultCache
	generation atomic.Uint64
	pipeline   *scanner.Pipeline
	started    time.Time

	allowedFiles, allowedSigs atomic.Int32

	handshakes chan struct{} // nil means unbounded (tests)

	// ownCert is this host's own client certificate: the one that tells its
	// administrative commands from the other clients that reach the TCP port.
	ownCert []byte

	// pendingBytes is what connections hold of client allowlists still arriving.
	pendingBytes atomic.Int64
	matchers     matcherCache

	// revoked is nil in tests, which revokes nothing.
	revoked *protocol.Revocations

	// EngineFactory rebuilds engines from signature databases on disk.
	// Set by the caller (daemon command) at wiring time.
	EngineFactory func(cfg *config.Config) ([]scanner.SignatureEngine, error)
}

// NewServer creates a new DBS server. It builds signature engines from the
// current configuration and prepares the network listener.
func NewServer(cfg *config.Config, engines []scanner.SignatureEngine) (*Server, error) {
	bufferLimit, err := cfg.Server.StreamBufferBytes()
	if err != nil {
		return nil, err
	}

	revoked := protocol.NewRevocations(cfg)

	lns, err := newListeners(cfg, revoked)
	if err != nil {
		return nil, fmt.Errorf("failed to create listener: %w", err)
	}

	s := &Server{
		cfg:         cfg,
		listeners:   lns,
		revoked:     revoked,
		engines:     engines,
		bufferLimit: bufferLimit,
		gate:        scanner.NewSizeGate(cfg),
		cache:       scanner.NewResultCache(cfg.Scanner.CacheSize),
		pipeline:    scanner.NewPipeline(cfg),
		started:     time.Now(),
		handshakes:  make(chan struct{}, maxHandshakes),
	}

	if s.ownCert, err = protocol.ClientCertDER(cfg); err != nil {
		log.Warn("Could not read this host's own client certificate; reloads over TCP will be refused", "error", err)
	}

	if err := s.ReloadAllowlist(); err != nil {
		log.Error("Could not load the allowlist, continuing without it", "error", err)
	}

	s.cleanOrphanTempFiles()

	return s, nil
}

// Serve starts accepting client connections on every listener. It blocks until
// the context is cancelled or the listeners are closed. Active connections are
// allowed to drain.
func (s *Server) Serve(ctx context.Context) error {
	log.Info("DBS server started, waiting for connections")

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		<-ctx.Done()
		s.closeListeners()
	}()

	var loops sync.WaitGroup

	for _, ln := range s.listeners {
		loops.Add(1)

		go func() {
			defer loops.Done()
			s.acceptLoop(ctx, ln)
		}()
	}

	loops.Wait()
	s.wg.Wait()

	return nil
}

// acceptLoop serves one listener until it is closed.
func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) {
	var backoff time.Duration

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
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

		release, ok := s.admit()
		if !ok {
			log.Debug("Too many connections are still handshaking, closing one")
			conn.Close()

			continue
		}

		s.wg.Add(1)
		go func() {
			defer s.wg.Done()

			err := handshake(ctx, conn)
			release()

			if err != nil {
				log.Debug("TLS handshake with client failed", "error", err)
				conn.Close()

				return
			}

			s.handleConnection(ctx, conn)
		}()
	}
}

// closeListeners closes every listener; a Unix one also unlinks its socket file.
func (s *Server) closeListeners() {
	for _, ln := range s.listeners {
		ln.Close()
	}
}

// admit takes a handshake slot; release gives it back.
func (s *Server) admit() (release func(), ok bool) {
	if s.handshakes == nil {
		return func() {}, true
	}

	select {
	case s.handshakes <- struct{}{}:
		return func() { <-s.handshakes }, true
	default:
		return nil, false
	}
}

// handshake completes the TLS handshake within handshakeTimeout. A peer that
// opens a connection and says nothing must not hold it for the idle timeout.
func handshake(ctx context.Context, conn net.Conn) error {
	tc, ok := conn.(*tls.Conn)
	if !ok {
		return nil
	}

	hctx, cancel := context.WithTimeout(ctx, handshakeTimeout)
	defer cancel()

	return tc.HandshakeContext(hctx)
}

// Shutdown closes the listener and waits for all active connections to finish.
func (s *Server) Shutdown() {
	log.Info("DBS server shutting down")

	s.closeListeners()
	s.wg.Wait()

	log.Info("DBS server shut down successfully")
}

// ReloadAllowlist re-reads the allowlist file. A bad file leaves the previous
// list in force. Cached clean verdicts are retired, because removing an entry
// can make a cached file reportable again.
func (s *Server) ReloadAllowlist() error {
	s.allowMu.Lock()
	defer s.allowMu.Unlock()

	data, err := allowlist.Load(allowlist.Path(s.cfg))
	if err != nil {
		return err
	}

	s.pipeline.SetAllowlist(data.Matcher())
	s.generation.Add(1)
	s.allowedFiles.Store(int32(len(data.Files)))
	s.allowedSigs.Store(int32(len(data.Signatures)))

	log.Info("Allowlist loaded", "files", len(data.Files), "signatures", len(data.Signatures))

	return nil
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
	s.generation.Add(1)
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
	tmpDir := s.cfg.ScanTempDir()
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
		if strings.HasPrefix(entry.Name(), config.ScanTempPrefix) {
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

	// Unblocks a read or write stuck on a peer on shutdown, so draining never
	// waits out idleTimeout. reply sets its own write deadline, so the last
	// message still goes out.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	// Done already when Serve accepted the connection; direct callers get it here.
	if err := handshake(ctx, conn); err != nil {
		log.Debug("TLS handshake with client failed", "error", err)
		return
	}

	// What this client allowed for itself; it lasts as long as the connection.
	var clientAllow *allowlist.Matcher

	peer := peerCertificate(conn)
	trusted := s.trusted(conn, peer)

	pending := &pendingAllowlist{srv: s}
	defer pending.release()

	for {
		if err := conn.SetReadDeadline(time.Now().Add(idleTimeout)); err != nil {
			return
		}

		// The shutdown wake-up above set a past deadline that the line before
		// just replaced.
		if ctx.Err() != nil {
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

		// A pooled connection outlives the handshake that admitted it.
		if s.revoked.Revoked(peer) {
			log.Warn("Closing a connection whose client certificate was revoked", "peer", conn.RemoteAddr())
			s.sendError(conn, revokedMessage)

			return
		}

		switch msgType {
		case protocol.MsgClientAllowlistPart, protocol.MsgClientAllowlist, protocol.MsgClientAllowlistDigest:
			m, ok := s.allowlistFrame(conn, pending, msgType, payload)
			if !ok {
				return
			}

			if m != nil {
				clientAllow = m
			}

			continue
		}

		// Pieces of a list must follow one another; anything else drops them.
		pending.release()

		if !s.dispatch(scanner.WithClientAllowlist(ctx, clientAllow), conn, msgType, payload, trusted) {
			return
		}
	}
}

// dispatch handles one request and reports whether the connection can serve another.
func (s *Server) dispatch(ctx context.Context, conn net.Conn, msgType byte, payload []byte, trusted bool) bool {
	// Reloads belong to whoever maintains the server, not to a scanning client.
	if (msgType == protocol.MsgReloadSignatures || msgType == protocol.MsgReloadAllowlist) && !trusted {
		log.Warn("Refusing a reload request from a scanning client", "peer", conn.RemoteAddr())
		s.sendError(conn, "reload is only accepted from the server's own commands")

		return true
	}

	switch msgType {
	case protocol.MsgScanRequest:
		return s.handleScanRequest(ctx, conn, payload)

	case protocol.MsgScanPathRequest:
		return s.handleScanPath(ctx, conn, payload, trusted)

	case protocol.MsgPing:
		return s.reply(conn, protocol.MsgPong, nil)

	case protocol.MsgReloadSignatures:
		return s.handleReloadRequest(conn)

	case protocol.MsgReloadAllowlist:
		if err := s.ReloadAllowlist(); err != nil {
			s.sendError(conn, fmt.Sprintf("allowlist reload failed: %v", err))
			return true
		}

		return s.reply(conn, protocol.MsgReloadAck, nil)

	case protocol.MsgStatusRequest:
		return s.handleStatusRequest(conn)

	default:
		log.Warn("Unknown message type received", "type", msgType)
		s.sendError(conn, fmt.Sprintf("%s: %d", protocol.UnknownMessage, msgType))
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

	// The content has not arrived yet, so only the largest size any file may
	// have can be enforced here; the client already checked the format.
	if ceiling := s.gate.Ceiling(); ceiling > 0 && req.FileSize > ceiling {
		s.sendError(conn, fmt.Sprintf("file size %d exceeds max_filesize %d", req.FileSize, ceiling))
		return false
	}

	var memoryBuffer bytes.Buffer
	var tempFile *os.File

	if req.FileSize > s.bufferLimit {
		tmpDir := s.cfg.ScanTempDir()
		if mkdirErr := os.MkdirAll(tmpDir, 0o700); mkdirErr != nil {
			log.Error("Failed to create temp directory", "path", tmpDir, "error", mkdirErr)
			s.sendError(conn, "internal server error: temp directory creation failed")
			return false
		}

		tempFile, err = os.CreateTemp(tmpDir, config.ScanTempPrefix+"*")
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

	var (
		received int64
		chunkBuf []byte
	)

stream:
	for {
		// Before the context check: the shutdown wake-up sets a past deadline
		// that this line would otherwise replace.
		if err := conn.SetReadDeadline(time.Now().Add(chunkTimeout)); err != nil {
			return false
		}

		if ctx.Err() != nil {
			log.Debug("Scan interrupted by shutdown", "file", req.FilePath)
			s.sendError(conn, "server shutting down")
			return false
		}

		msgType, chunk, readErr := protocol.ReadFrameInto(conn, &chunkBuf)
		if readErr != nil {
			if ctx.Err() != nil || isDisconnect(readErr) {
				log.Debug("Stream ended before the file was complete", "file", req.FilePath, "error", readErr)
			} else {
				log.Error("Failed to read chunk", "error", readErr)
			}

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

	_, ok := s.scanAndReply(ctx, conn, data, req.FilePath)

	return ok
}

// handleScanPath scans a file the server opens itself. That saves reading the
// file twice and pushing it through TLS, which dominates the cost of a clean
// scan of a large file. It is only offered to trusted peers on the unix socket:
// the server opens the file with its own rights.
func (s *Server) handleScanPath(ctx context.Context, conn net.Conn, payload []byte, trusted bool) bool {
	if !s.cfg.Server.AllowPathScan || conn.LocalAddr().Network() != "unix" || !trusted {
		s.sendError(conn, protocol.PathScanUnsupported)
		return true
	}

	path := string(payload)
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		s.sendError(conn, "invalid scan request: path must be absolute and clean")
		return false
	}

	file, info, err := util.OpenRegular(path)
	if err != nil {
		if errors.Is(err, util.ErrNotRegular) {
			log.Debug("Skipping non-regular file", "file", path, "error", err)
			return s.reply(conn, protocol.MsgScanResult, protocol.EncodeScanResult(&protocol.ScanResultMessage{}))
		}

		// A file the client can see but this process cannot open (another mount
		// namespace, missing permission) must not pass as clean: the client
		// streams it instead.
		s.sendError(conn, fmt.Sprintf("%s: %v", protocol.PathUnavailable, err))
		return true
	}
	defer file.Close()

	if !s.gate.Allow(info.Size(), func() []byte { return scanner.HeadAt(file) }) {
		log.Debug("Skipping file due to max_filesize", "file", path, "size", info.Size())
		return s.reply(conn, protocol.MsgScanResult, protocol.EncodeScanResult(&protocol.ScanResultMessage{}))
	}

	gen := s.generation.Load()
	started := time.Now()
	key, cacheable := scanner.KeyOf(info)

	if cacheable && s.cache.Clean(key, gen) {
		log.Debug("Unchanged since last clean scan", "file", path)
		return s.reply(conn, protocol.MsgScanResult, protocol.EncodeScanResult(&protocol.ScanResultMessage{}))
	}

	results, ok := s.scanAndReply(ctx, conn, file, path)
	// A verdict reached with one client's own allowlist is not everyone's.
	if ok && cacheable && len(results) == 0 && key.Settled(started) && s.pipeline.PathNeutral(path) && scanner.ClientAllowlistFrom(ctx) == nil {
		s.cache.MarkClean(key, gen)
	}

	return ok
}

// scanAndReply runs the engines on data and writes the result frame. It
// returns the detections and whether the reply was written.
func (s *Server) scanAndReply(ctx context.Context, conn net.Conn, data io.ReadSeeker, filePath string) ([]*scanner.ScanResult, bool) {
	allResults, scanErr := s.pipeline.Scan(ctx, s.getEngines(), data, filePath)
	if scanErr != nil {
		log.Error("Scan failed", "file", filePath, "error", scanErr)
		s.sendError(conn, fmt.Sprintf("scan failed: %v", scanErr))
		return nil, false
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

	return allResults, s.reply(conn, protocol.MsgScanResult, protocol.EncodeScanResult(resultMsg))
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
			data.SignatureCounts["YARA Rules"] += e.YARACount()
			totalSigs += e.MD5Count() + e.SHA256Count() + e.HEXCount() + e.RFXNCount() + e.YARACount()
			data.WeakSignaturesSkips += e.WeakSkipped()

		case *scanner.ClamAVSignatureEngine:
			data.SignatureCounts["HDB Signatures"] += e.HDBCount()
			data.SignatureCounts["NDB Signatures"] += e.NDBCount()
			data.SignatureCounts["MDB Signatures"] += e.MDBCount()
			totalSigs += e.TotalSignatures()
			data.WeakSignaturesSkips += e.WeakSkipped()

			if cvdVersions := e.CVDVersions(); len(cvdVersions) > 0 {
				data.CVDDatabaseVersions = cvdVersions
			}
		}
	}
	data.SignatureCounts["Total"] = totalSigs

	archives := s.pipeline.ArchiveCounters()
	data.ArchivesScanned, data.ArchivesPassworded, data.ArchivesPartial = archives.Scanned, archives.PasswordProtected, archives.Partial
	data.CacheHits, data.CacheMisses = s.cache.Stats()
	data.AllowedFiles, data.AllowedSignatures = int(s.allowedFiles.Load()), int(s.allowedSigs.Load())
	data.UptimeSeconds = int64(time.Since(s.started).Seconds())

	if last := updater.NewUpdater(s.cfg).LastUpdateTime(); !last.IsZero() {
		data.LastUpdateUnix = last.Unix()
	}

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
	// A peer that sends requests and never reads would block this write, and
	// with it shutdown, forever.
	conn.SetWriteDeadline(time.Now().Add(chunkTimeout))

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

// sendError sends an error message back to the client and reports whether it went out.
func (s *Server) sendError(conn net.Conn, errMsg string) bool {
	return s.reply(conn, protocol.MsgError, []byte(errMsg))
}
