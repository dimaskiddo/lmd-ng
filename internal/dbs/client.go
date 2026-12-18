package dbs

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

const (
	// dialTimeout is the maximum time to wait for a connection to DBS.
	dialTimeout = 10 * time.Second

	// pingRetryInterval is the delay between Ping retries when waiting for DBS.
	pingRetryInterval = 2 * time.Second

	// maxPingRetries is the maximum number of Ping retries before giving up.
	maxPingRetries = 30

	// connectionIdleTimeout is the maximum time a pooled connection can sit
	// idle before being discarded on retrieval. Must be shorter than any
	// server-side or OS-level idle connection timeout.
	connectionIdleTimeout = 4 * time.Minute

	// writeTimeout bounds each outgoing chunk to a stalled server.
	writeTimeout = 30 * time.Second

	// resultTimeout bounds the wait for scan or reload results; the server
	// may spend a while on large files and engine rebuilds.
	resultTimeout = 5 * time.Minute

	// quickTimeout bounds ping and status exchanges.
	quickTimeout = 30 * time.Second
)

// pooledConn wraps a net.Conn with idle-time tracking for health-checked
// connection pool reuse.
type pooledConn struct {
	conn     net.Conn
	idleTime time.Time
}

// scanBufPool reuses byte buffers for streaming file chunks to DBS,
// reducing GC pressure during concurrent scans.
var scanBufPool = sync.Pool{
	New: func() any {
		buf := make([]byte, protocol.MaxChunkSize)
		return &buf
	},
}

// Client connects to the DBS server to stream files for signature matching.
type Client struct {
	tlsConfig       *tls.Config
	network         string
	address         string
	pool            chan *pooledConn
	sem             chan struct{}
	maxSymlinkDepth int
	maxFilesize     int64
}

// NewClient creates a new DBS client from the application configuration.
func NewClient(cfg *config.Config) (*Client, error) {
	certFile, keyFile, caFile := protocol.ClientCertPaths(cfg)

	tlsConfig, err := protocol.NewClientTLSConfig(certFile, keyFile, caFile, cfg.Server.TLS.ServerName)
	if err != nil {
		return nil, fmt.Errorf("failed to create client TLS config: %w", err)
	}

	network, address := cfg.Server.Endpoint()

	var maxFilesize int64
	if cfg.Scanner.MaxFilesize != "" {
		maxFilesize, err = util.ParseSizeString(cfg.Scanner.MaxFilesize)
		if err != nil {
			return nil, fmt.Errorf("invalid scanner.max_filesize %q: %w", cfg.Scanner.MaxFilesize, err)
		}
	}

	return &Client{
		tlsConfig:       tlsConfig,
		network:         network,
		address:         address,
		pool:            make(chan *pooledConn, cfg.Server.ConnectionPoolLimit),
		sem:             make(chan struct{}, cfg.Scanner.ConcurrencyLimit),
		maxSymlinkDepth: cfg.Scanner.MaxSymlinkDepth,
		maxFilesize:     maxFilesize,
	}, nil
}

// getConn retrieves a healthy connection from the pool or dials a new one.
func (c *Client) getConn(ctx context.Context) (net.Conn, error) {
	for {
		select {
		case pconn := <-c.pool:
			if time.Since(pconn.idleTime) > connectionIdleTimeout {
				pconn.conn.Close()
				continue
			}
			if err := c.connHealthCheck(pconn.conn); err != nil {
				log.Debug("Pooled connection is dead, discarding", "error", err)
				pconn.conn.Close()
				continue
			}
			return pconn.conn, nil
		default:
			return c.dial(ctx)
		}
	}
}

// releaseConn returns connection to the pool, or closes it if the pool is full.
func (c *Client) releaseConn(conn net.Conn) {
	conn.SetDeadline(time.Time{})

	pconn := &pooledConn{
		conn:     conn,
		idleTime: time.Now(),
	}
	select {
	case c.pool <- pconn:
	default:
		conn.Close()
	}
}

// connHealthCheck verifies a connection is still alive using an expired read deadline.
func (c *Client) connHealthCheck(conn net.Conn) error {
	conn.SetReadDeadline(time.Now().Add(-time.Second))
	var buf [1]byte
	_, err := conn.Read(buf[:])
	conn.SetReadDeadline(time.Time{})

	if err == nil {
		return fmt.Errorf("unexpected data on idle pooled connection")
	}

	// Timeout means connection is alive, just no data buffered
	if isTimeout(err) {
		return nil
	}

	// Any other error: EOF, broken pipe, reset — connection is dead
	return err
}

// drainPool closes and discards all idle connections in the pool.
// Called when a connection error suggests pooled connections may be stale.
func (c *Client) drainPool() {
	for {
		select {
		case pconn := <-c.pool:
			pconn.conn.Close()
		default:
			return
		}
	}
}

// dial establishes a TLS connection to the DBS server.
func (c *Client) dial(ctx context.Context) (net.Conn, error) {
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: dialTimeout},
		Config:    c.tlsConfig,
	}

	conn, err := dialer.DialContext(ctx, c.network, c.address)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to DBS at %s://%s: %w", c.network, c.address, err)
	}

	return conn, nil
}

// bindContext applies an operation deadline to conn and aborts blocked I/O
// when ctx is cancelled. The returned func must be called when done.
func bindContext(ctx context.Context, conn net.Conn, timeout time.Duration) func() {
	conn.SetDeadline(time.Now().Add(timeout))
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })

	return func() { stop() }
}

// roundTrip sends an empty request on a fresh connection and returns the payload of the
// expected reply type. A MsgError reply becomes an error.
func (c *Client) roundTrip(ctx context.Context, req, want byte, timeout time.Duration) ([]byte, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	defer bindContext(ctx, conn, timeout)()

	if err := protocol.WriteFrame(conn, req, nil); err != nil {
		return nil, fmt.Errorf("failed to send request 0x%02x: %w", req, err)
	}

	msgType, payload, err := protocol.ReadFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read response to 0x%02x: %w", req, err)
	}

	if msgType == protocol.MsgError {
		return nil, fmt.Errorf("DBS error: %s", string(payload))
	}

	if msgType != want {
		return nil, fmt.Errorf("expected response 0x%02x, got 0x%02x", want, msgType)
	}

	return payload, nil
}

// Ping sends a health-check request to the DBS server.
func (c *Client) Ping(ctx context.Context) error {
	if _, err := c.roundTrip(ctx, protocol.MsgPing, protocol.MsgPong, quickTimeout); err != nil {
		return fmt.Errorf("ping failed: %w", err)
	}

	return nil
}

// WaitForServer blocks until the DBS server is reachable or the context is
// cancelled. It retries Ping with exponential backoff.
func (c *Client) WaitForServer(ctx context.Context) error {
	log.Info("Waiting for DBS server to become available", "address", c.address)

	for i := 0; i < maxPingRetries; i++ {
		select {
		case <-ctx.Done():
			return ctx.Err()

		default:
		}

		if err := c.Ping(ctx); err == nil {
			log.Info("DBS server is available")
			return nil
		}

		log.Debug("Retrying to connect DBS server", "attempt", i+1, "max", maxPingRetries)

		select {
		case <-ctx.Done():
			return ctx.Err()

		case <-time.After(pingRetryInterval):
		}
	}

	return fmt.Errorf("DBS server not available after %d retries at %s://%s", maxPingRetries, c.network, c.address)
}

// ScanFile streams a file to the DBS server for signature matching and returns
// the scan results. Connection errors are retried once; file errors are not.
func (c *Client) ScanFile(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
	resolved, err := util.ResolveSymlink(filePath, c.maxSymlinkDepth)
	if err != nil {
		if util.IsSkippable(err) {
			log.Debug("Skipping file", "filepath", filePath, "error", err)
			return nil, nil
		}

		return nil, fmt.Errorf("failed to resolve %s: %w", filePath, err)
	}
	filePath = resolved

	const maxRetries = 2
	var lastErr error

	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := util.CheckContext(ctx); err != nil {
			return nil, err
		}

		results, scanErr := c.attemptScanFile(ctx, filePath)
		if scanErr == nil {
			return results, nil
		}

		lastErr = scanErr

		if ctx.Err() != nil {
			return nil, ctx.Err()
		}

		if !isConnFatal(scanErr) {
			return nil, fmt.Errorf("failed to scan file %s: %w", filePath, scanErr)
		}

		log.Debug("Connection error during scan, draining pool and retrying",
			"file", filePath, "attempt", attempt, "max", maxRetries, "error", scanErr)

		c.drainPool()
	}

	return nil, fmt.Errorf("failed to scan file %s after %d attempts: %w", filePath, maxRetries, lastErr)
}

// attemptScanFile performs a single attempt to scan a file.
func (c *Client) attemptScanFile(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
	file, info, err := util.OpenRegular(filePath)
	if err != nil {
		if os.IsPermission(err) {
			log.Warn("Permission denied to open file", "filepath", filePath, "error", err)
			return nil, nil
		}

		if util.IsSkippable(err) {
			log.Debug("Skipping file", "filepath", filePath, "error", err)
			return nil, nil
		}

		return nil, fmt.Errorf("failed to open file %s: %w", filePath, err)
	}
	defer file.Close()

	fileSize := info.Size()

	if c.maxFilesize > 0 && fileSize > c.maxFilesize {
		log.Debug("Skipping file due to max_filesize", "filepath", filePath, "size", fileSize, "max_filesize", c.maxFilesize)
		return nil, nil
	}

	select {
	case c.sem <- struct{}{}:
		defer func() { <-c.sem }()
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	conn, err := c.getConn(ctx)
	if err != nil {
		return nil, err
	}

	defer bindContext(ctx, conn, writeTimeout)()

	connHealthy := false
	defer func() {
		if connHealthy {
			c.releaseConn(conn)
		} else {
			if closeErr := conn.Close(); closeErr != nil {
				log.Debug("Failed to close unhealthy connection", "error", closeErr)
			}
		}
	}()

	reqPayload := protocol.EncodeScanRequest(&protocol.ScanRequestHeader{
		FilePath: filePath,
		FileSize: fileSize,
	})

	if err := protocol.WriteFrame(conn, protocol.MsgScanRequest, reqPayload); err != nil {
		return nil, fmt.Errorf("failed to send scan request for %s: %w", filePath, err)
	}

	// Stream file data in chunks using pooled buffer
	bufPtr := scanBufPool.Get().(*[]byte)
	defer scanBufPool.Put(bufPtr)
	buf := *bufPtr
	src := io.LimitReader(file, fileSize)

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		default:
		}

		n, readErr := src.Read(buf)
		if n > 0 {
			conn.SetWriteDeadline(time.Now().Add(writeTimeout))
			if writeErr := protocol.WriteFrame(conn, protocol.MsgScanChunk, buf[:n]); writeErr != nil {
				return nil, fmt.Errorf("failed to send chunk for %s: %w", filePath, writeErr)
			}
		}

		if readErr == io.EOF {
			break
		}

		if readErr != nil {
			return nil, fmt.Errorf("failed to read file %s: %w", filePath, readErr)
		}
	}

	// Signal end of file data
	if err := protocol.WriteFrame(conn, protocol.MsgScanEnd, nil); err != nil {
		return nil, fmt.Errorf("failed to send scan end for %s: %w", filePath, err)
	}

	conn.SetReadDeadline(time.Now().Add(resultTimeout))

	msgType, resultPayload, err := protocol.ReadFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read scan result for %s: %w", filePath, err)
	}

	if msgType == protocol.MsgError {
		return nil, fmt.Errorf("DBS server error scanning %s: %s", filePath, string(resultPayload))
	}

	if msgType != protocol.MsgScanResult {
		return nil, fmt.Errorf("unexpected message type 0x%02x from DBS for %s", msgType, filePath)
	}

	resultMsg, err := protocol.DecodeScanResult(resultPayload)
	if err != nil {
		return nil, fmt.Errorf("failed to decode scan result for %s: %w", filePath, err)
	}

	// Scan completed successfully — connection is healthy and can be reused
	connHealthy = true

	if !resultMsg.Matched {
		return nil, nil
	}

	results := make([]*scanner.ScanResult, len(resultMsg.Results))
	for i, entry := range resultMsg.Results {
		results[i] = &scanner.ScanResult{
			SignatureName: entry.SignatureName,
			SignatureType: entry.SignatureType,
			FilePath:      filePath,
			DetectionID:   entry.DetectionID,
		}
	}

	return results, nil
}

// SendReload sends a MsgReloadSignatures command to the DBS server and waits
// for acknowledgment. Used by `lmd-ng update` after writing new signatures.
func (c *Client) SendReload(ctx context.Context) error {
	if _, err := c.roundTrip(ctx, protocol.MsgReloadSignatures, protocol.MsgReloadAck, resultTimeout); err != nil {
		return fmt.Errorf("DBS reload failed: %w", err)
	}

	log.Info("DBS signature reload completed successfully")
	return nil
}

// Status requests engine statistics from the DBS server and returns them.
func (c *Client) Status(ctx context.Context) (*protocol.StatusData, error) {
	payload, err := c.roundTrip(ctx, protocol.MsgStatusRequest, protocol.MsgStatusResponse, quickTimeout)
	if err != nil {
		return nil, fmt.Errorf("DBS status request failed: %w", err)
	}

	return protocol.DecodeStatusData(payload)
}
