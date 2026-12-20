package dbs

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/config"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
	"github.com/dimaskiddo/lmd-ng/internal/scanner"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// outageWait is how long a scan waits for a restarting server before the file
// is given up on.
var outageWait = 30 * time.Second

// outageBackoff is how long scans fail at once after one waited out the
// outage, instead of every worker waiting outageWait for the same server.
var outageBackoff = 10 * time.Second

// ErrServerUnavailable means DBS could not be reached; the file was not scanned.
var ErrServerUnavailable = errors.New("DBS is not reachable")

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

	// allowlistTries is how often a client asks a server that is busy taking
	// allowlists, waiting allowlistBackoff, then twice as long, in between.
	allowlistTries   = 3
	allowlistBackoff = 100 * time.Millisecond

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
	version  uint64 // allowlist version the server holds for this connection
}

// allowConn is a connection the client's allowlist was sent on. One that ended
// up without it is closed after use instead of pooled, so the next scan tries again.
type allowConn struct {
	net.Conn
	version  uint64
	unpooled bool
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
	gate            scanner.SizeGate

	// pathScan is set while the server may be asked to open files itself. It
	// is cleared for good when the server turns out not to support it.
	pathScan atomic.Bool

	// allow is the client's own allowlist, sent to a remote server on every new
	// connection; nil when the server reads the allowlist file itself.
	allow *allowlist.Watcher

	// noAllowlist is set for good when the server turns out not to accept it.
	noAllowlist atomic.Bool

	// noDigest is set for good when the server does not know the digest message.
	noDigest atomic.Bool

	allowSt allowState

	// downUntil (unix nanoseconds) is set when the server stayed away for a
	// whole outageWait.
	downUntil atomic.Int64
}

// NewClient creates a new DBS client from the application configuration.
func NewClient(cfg *config.Config) (*Client, error) {
	certFile, keyFile, caFile := protocol.ClientCertPaths(cfg)

	tlsConfig, err := protocol.NewClientTLSConfig(certFile, keyFile, caFile, cfg.Server.TLS.ServerName)
	if err != nil {
		return nil, fmt.Errorf("failed to create client TLS config: %w", err)
	}

	network, address := cfg.Server.DialEndpoint()

	c := &Client{
		tlsConfig:       tlsConfig,
		network:         network,
		address:         address,
		pool:            make(chan *pooledConn, cfg.Server.ConnectionPoolLimit),
		sem:             make(chan struct{}, cfg.Scanner.ConcurrencyLimit),
		maxSymlinkDepth: cfg.Scanner.MaxSymlinkDepth,
		gate:            scanner.NewSizeGate(cfg),
	}
	// A remote server, on another machine or in a group socket, never opens files for this client.
	c.pathScan.Store(network == "unix" && cfg.Server.AllowPathScan && !cfg.Server.Remote())

	if cfg.Server.Remote() {
		c.allow = allowlist.NewWatcher(allowlist.Path(cfg))
	}

	return c, nil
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
			if c.allowlistStale(pconn.version) {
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
			return c.dialForScan(ctx)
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
	if ac, ok := conn.(*allowConn); ok {
		if ac.unpooled {
			conn.Close()
			return
		}

		pconn.version = ac.version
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

	if isTimeout(err) {
		return nil
	}

	return err
}

// Close drops the pooled connections. The client stays usable: it dials again.
func (c *Client) Close() { c.drainPool() }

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

// allowlistStale reports whether a pooled connection holds an allowlist that is
// no longer the client's. The file is checked on every use, so an entry added
// by 'allow file' or 'quarantine restore --allow' counts before the next scan.
func (c *Client) allowlistStale(version uint64) bool {
	if c.allow == nil || c.noAllowlist.Load() {
		return false
	}

	_, current := c.allow.Current()

	return version != current
}

// allowState caches the allowlist as encoded for the wire, per version of the
// file, so a burst of new connections encodes it, and complains about it, once.
type allowState struct {
	mu     sync.Mutex
	seen   bool
	ver    uint64
	body   []byte // nil when the list is empty or cannot be sent
	digest [sha256.Size]byte
	warned bool
}

// allowPayload returns what to send a server for the current allowlist, its
// digest, and the version it stands for.
func (c *Client) allowPayload() ([]byte, [sha256.Size]byte, uint64) {
	data, version := c.allow.Current()

	st := &c.allowSt
	st.mu.Lock()
	defer st.mu.Unlock()

	if !st.seen || version > st.ver {
		st.seen, st.ver, st.body, st.warned = true, version, nil, false

		if w := data.Wire(); !w.Empty() {
			body, err := allowlist.EncodeWire(w)
			if err != nil {
				log.Error("The allowlist could not be sent to the database server; allowed files may be reported again", "error", err)
			} else {
				st.body, st.digest = body, sha256.Sum256(body)
			}
		}
	}

	return st.body, st.digest, st.ver
}

// warnRejected says once for each version of the list that the server refused it.
func (c *Client) warnRejected(version uint64, err error) {
	st := &c.allowSt

	st.mu.Lock()
	first := st.ver == version && !st.warned
	if first {
		st.warned = true
	}
	st.mu.Unlock()

	if first {
		log.Warn("The database server refused this host's allowlist; allowed files may be reported until it is fixed", "error", err)
	}
}

// dialForScan dials and, for a client of a remote server, hands the server the
// client's allowlist before the first scan.
func (c *Client) dialForScan(ctx context.Context) (net.Conn, error) {
	for busy := 0; ; {
		conn, err := c.dial(ctx)
		if err != nil || c.allow == nil || c.noAllowlist.Load() {
			return conn, err
		}

		body, digest, version := c.allowPayload()

		if body != nil {
			err = c.sendAllowlist(ctx, conn, body, digest)
		}

		switch {
		case err == nil:
			return &allowConn{Conn: conn, version: version}, nil

		case errors.Is(err, errAllowlistBusy):
			if busy == allowlistTries-1 {
				// The connection scans without the list, and is not kept.
				c.warnRejected(version, err)

				return &allowConn{Conn: conn, version: version, unpooled: true}, nil
			}

			conn.Close()

			select {
			case <-time.After(allowlistBackoff << busy):
			case <-ctx.Done():
				return nil, ctx.Err()
			}

			busy++

		case errors.Is(err, errAllowlistRejected):
			// A bad list must not switch protection off: the server keeps the
			// connection, and scans go on without the list.
			c.warnRejected(version, err)

			return &allowConn{Conn: conn, version: version}, nil

		case errors.Is(err, errDigestUnsupported):
			// That server closes the connection on a message it does not know.
			conn.Close()
			c.noDigest.Store(true)

		case errors.Is(err, errAllowlistUnsupported):
			conn.Close()
			c.noAllowlist.Store(true)
			log.Warn("The database server does not accept a client allowlist (older version); files you allowed here may be reported")

			return c.dial(ctx)

		default:
			conn.Close()

			return nil, err
		}
	}
}

var (
	// errAllowlistUnsupported means the server is too old to know MsgClientAllowlist.
	errAllowlistUnsupported = errors.New("server does not accept a client allowlist")

	// errDigestUnsupported means the server knows allowlists but not MsgClientAllowlistDigest.
	errDigestUnsupported = errors.New("server does not accept an allowlist digest")

	// errAllowlistRejected means the server read the list and found it invalid.
	errAllowlistRejected = errors.New("server rejected the client allowlist")

	// errAllowlistBusy means the server had no room for the list at that moment.
	errAllowlistBusy = errors.New("server is busy taking allowlists")

	// errAllowlistNotHeld means the server holds no list with that digest.
	errAllowlistNotHeld = errors.New("server does not hold that allowlist")
)

// sendAllowlist puts the encoded allowlist on conn's server side. It offers the
// digest first, which is enough when another connection already delivered the
// list. Otherwise a list over one frame goes in pieces, each acknowledged, the
// last as the usual message.
func (c *Client) sendAllowlist(ctx context.Context, conn net.Conn, payload []byte, digest [sha256.Size]byte) error {
	timeout := quickTimeout
	if len(payload) > protocol.MaxPayloadSize {
		timeout = resultTimeout
	}

	stop := bindContext(ctx, conn, timeout)
	defer func() {
		stop()
		conn.SetDeadline(time.Time{})
	}()

	if !c.noDigest.Load() {
		err := exchangeAllowlist(conn, protocol.MsgClientAllowlistDigest, digest[:])

		switch {
		case err == nil:
			return nil

		case errors.Is(err, errAllowlistUnsupported):
			return errDigestUnsupported

		case !errors.Is(err, errAllowlistNotHeld):
			return err
		}
	}

	for len(payload) > protocol.MaxPayloadSize {
		if err := exchangeAllowlist(conn, protocol.MsgClientAllowlistPart, payload[:protocol.MaxPayloadSize]); err != nil {
			return err
		}

		payload = payload[protocol.MaxPayloadSize:]
	}

	return exchangeAllowlist(conn, protocol.MsgClientAllowlist, payload)
}

// exchangeAllowlist sends one message and reads the server's answer to it.
func exchangeAllowlist(conn net.Conn, msgType byte, piece []byte) error {
	if err := protocol.WriteFrame(conn, msgType, piece); err != nil {
		return fmt.Errorf("failed to send the allowlist: %w", err)
	}

	got, reply, err := protocol.ReadFrame(conn)
	if err != nil {
		return fmt.Errorf("failed to read the answer to the allowlist: %w", err)
	}

	text := string(reply)

	switch {
	case got == protocol.MsgReloadAck:
		return nil

	case got != protocol.MsgError:
		return fmt.Errorf("expected acknowledgement 0x%02x, got 0x%02x", protocol.MsgReloadAck, got)

	case strings.HasPrefix(text, protocol.UnknownMessage):
		return errAllowlistUnsupported

	case strings.HasPrefix(text, protocol.AllowlistUnknown):
		return errAllowlistNotHeld

	case strings.HasPrefix(text, protocol.AllowlistBusy):
		return errAllowlistBusy

	default:
		return fmt.Errorf("%w: %s", errAllowlistRejected, text)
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

// acquire waits for a scan slot and takes a connection with ctx and timeout
// applied to it. done gives both back, and says whether the connection is still
// fit to be pooled.
func (c *Client) acquire(ctx context.Context, timeout time.Duration) (conn net.Conn, done func(healthy bool), err error) {
	select {
	case c.sem <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, ctx.Err()
	}

	conn, err = c.getConn(ctx)
	if err != nil {
		<-c.sem
		return nil, nil, err
	}

	stop := bindContext(ctx, conn, timeout)

	return conn, func(healthy bool) {
		c.release(conn, stop, healthy)
		<-c.sem
	}, nil
}

// release ends the context watcher before the connection leaves this scan, so
// a late cancellation cannot put a deadline on a pooled connection that another
// scan has already picked up. An unhealthy connection is closed instead.
func (c *Client) release(conn net.Conn, stop func() bool, healthy bool) {
	// False means the cancellation already fired and put a past deadline on conn.
	if !stop() {
		healthy = false
	}

	if healthy {
		c.releaseConn(conn)
		return
	}

	if err := conn.Close(); err != nil {
		log.Debug("Failed to close unhealthy connection", "error", err)
	}
}

// bindContext applies an operation deadline to conn and aborts blocked I/O
// when ctx is cancelled. The returned func must be called when done.
func bindContext(ctx context.Context, conn net.Conn, timeout time.Duration) func() bool {
	conn.SetDeadline(time.Now().Add(timeout))

	return context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
}

// roundTrip sends an empty request on a fresh connection and returns the payload of the
// expected reply type. A MsgError reply becomes an error.
func (c *Client) roundTrip(ctx context.Context, req, want byte, timeout time.Duration) ([]byte, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	defer conn.Close()

	stop := bindContext(ctx, conn, timeout)
	defer stop()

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
// cancelled. It retries Ping at a fixed interval.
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
// the scan results. Connection errors are retried, and a restarting server is
// waited for; file errors are not.
func (c *Client) ScanFile(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
	if until := c.downUntil.Load(); until != 0 && time.Now().UnixNano() < until {
		return nil, fmt.Errorf("failed to scan file %s: %w", filePath, ErrServerUnavailable)
	}

	resolved, err := util.ResolveSymlink(filePath, c.maxSymlinkDepth)
	if err != nil {
		if util.IsSkippable(err) {
			log.Debug("Skipping file", "filepath", filePath, "error", err)
			return nil, nil
		}

		return nil, fmt.Errorf("failed to resolve %s: %w", filePath, err)
	}
	// The server only accepts absolute, clean paths for path scans.
	if filePath, err = filepath.Abs(resolved); err != nil {
		return nil, fmt.Errorf("failed to make %s absolute: %w", resolved, err)
	}

	const maxRetries = 2
	var lastErr error

	for attempt := 1; attempt <= maxRetries; attempt++ {
		if err := util.CheckContext(ctx); err != nil {
			return nil, err
		}

		results, scanErr := c.attemptScanFile(ctx, filePath)
		if scanErr == nil {
			c.downUntil.Store(0)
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

	// The server may be restarting: wait for it briefly instead of losing the file.
	if isConnFatal(lastErr) {
		if c.awaitServer(ctx, outageWait) {
			results, err := c.attemptScanFile(ctx, filePath)
			if err == nil {
				c.downUntil.Store(0)
				return results, nil
			}

			lastErr = err
		}

		if isConnFatal(lastErr) {
			c.downUntil.Store(time.Now().Add(outageBackoff).UnixNano())

			return nil, fmt.Errorf("failed to scan file %s after retrying: %w: %w", filePath, ErrServerUnavailable, lastErr)
		}
	}

	return nil, fmt.Errorf("failed to scan file %s after retrying: %w", filePath, lastErr)
}

// awaitServer pings until the server answers or max has passed.
func (c *Client) awaitServer(ctx context.Context, max time.Duration) bool {
	deadline := time.Now().Add(max)

	for time.Now().Before(deadline) {
		if c.Ping(ctx) == nil {
			return true
		}

		select {
		case <-ctx.Done():
			return false

		case <-time.After(pingRetryInterval):
		}
	}

	return false
}

// errPathUnavailable tells attemptScanFile to stream the file instead.
var errPathUnavailable = errors.New("path scan unavailable")

// serverError is an error the DBS server reported for a request. payload is the
// server's own text, free of anything the client added.
type serverError struct{ msg, payload string }

func (e *serverError) Error() string { return e.msg }

// attemptScanFile performs a single attempt to scan a file. On the local unix
// socket the server is asked to open the file itself; anything else, or a
// server that cannot, gets the file streamed.
func (c *Client) attemptScanFile(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
	if c.pathScan.Load() {
		results, err := c.attemptPathScan(ctx, filePath)
		if !errors.Is(err, errPathUnavailable) {
			return results, err
		}
	}

	return c.attemptStreamScan(ctx, filePath)
}

// attemptPathScan asks the server to scan filePath. It returns
// errPathUnavailable when the file must be streamed instead.
func (c *Client) attemptPathScan(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		if os.IsPermission(err) {
			log.Warn("Permission denied to open file", "filepath", filePath, "error", err)
			return nil, nil
		}

		if errors.Is(err, fs.ErrNotExist) {
			log.Debug("Skipping file", "filepath", filePath, "error", err)
			return nil, nil
		}

		return nil, fmt.Errorf("failed to stat file %s: %w", filePath, err)
	}

	if !info.Mode().IsRegular() {
		log.Debug("Skipping non-regular file", "filepath", filePath, "mode", info.Mode())
		return nil, nil
	}

	if !c.gate.Allow(info.Size(), func() []byte { return scanner.HeadOfFile(filePath) }) {
		log.Debug("Skipping file due to max_filesize", "filepath", filePath, "size", info.Size(), "max_filesize", c.gate.Max)
		return nil, nil
	}

	conn, done, err := c.acquire(ctx, resultTimeout)
	if err != nil {
		return nil, err
	}

	healthy := false

	defer func() { done(healthy) }()

	if err := protocol.WriteFrame(conn, protocol.MsgScanPathRequest, []byte(filePath)); err != nil {
		return nil, fmt.Errorf("failed to send scan request for %s: %w", filePath, err)
	}

	results, err := readScanResult(conn, filePath)
	if err != nil {
		var se *serverError
		if errors.As(err, &se) {
			switch {
			case strings.HasPrefix(se.payload, protocol.PathScanUnsupported):
				log.Debug("DBS does not scan by path, streaming files instead")
				c.pathScan.Store(false)

				healthy = true // the server keeps the connection after refusing

				return nil, errPathUnavailable

			case strings.HasPrefix(se.payload, protocol.UnknownMessage):
				log.Debug("DBS does not scan by path, streaming files instead")
				c.pathScan.Store(false)

				return nil, errPathUnavailable

			case strings.HasPrefix(se.payload, protocol.PathUnavailable):
				log.Debug("DBS cannot open the file itself, streaming it", "filepath", filePath)

				healthy = true

				return nil, errPathUnavailable
			}
		}

		return nil, err
	}

	healthy = true

	return results, nil
}

// readScanResult reads the reply to a scan request.
func readScanResult(conn net.Conn, filePath string) ([]*scanner.ScanResult, error) {
	conn.SetReadDeadline(time.Now().Add(resultTimeout))

	msgType, payload, err := protocol.ReadFrame(conn)
	if err != nil {
		return nil, fmt.Errorf("failed to read scan result for %s: %w", filePath, err)
	}

	if msgType == protocol.MsgError {
		return nil, &serverError{msg: fmt.Sprintf("DBS server error scanning %s: %s", filePath, payload), payload: string(payload)}
	}

	if msgType != protocol.MsgScanResult {
		return nil, fmt.Errorf("unexpected message type 0x%02x from DBS for %s", msgType, filePath)
	}

	resultMsg, err := protocol.DecodeScanResult(payload)
	if err != nil {
		return nil, fmt.Errorf("failed to decode scan result for %s: %w", filePath, err)
	}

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

// attemptStreamScan sends the file's content to the server.
func (c *Client) attemptStreamScan(ctx context.Context, filePath string) ([]*scanner.ScanResult, error) {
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

	if !c.gate.Allow(fileSize, func() []byte { return scanner.HeadAt(file) }) {
		log.Debug("Skipping file due to max_filesize", "filepath", filePath, "size", fileSize, "max_filesize", c.gate.Max)
		return nil, nil
	}

	conn, done, err := c.acquire(ctx, writeTimeout)
	if err != nil {
		return nil, err
	}

	connHealthy := false

	defer func() { done(connHealthy) }()

	reqPayload := protocol.EncodeScanRequest(&protocol.ScanRequestHeader{
		FilePath: filePath,
		FileSize: fileSize,
	})

	if err := protocol.WriteFrame(conn, protocol.MsgScanRequest, reqPayload); err != nil {
		return nil, fmt.Errorf("failed to send scan request for %s: %w", filePath, err)
	}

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

	if err := protocol.WriteFrame(conn, protocol.MsgScanEnd, nil); err != nil {
		return nil, fmt.Errorf("failed to send scan end for %s: %w", filePath, err)
	}

	results, err := readScanResult(conn, filePath)
	if err != nil {
		return nil, err
	}

	connHealthy = true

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

// SendReloadAllowlist tells the DBS server to re-read the allowlist file.
func (c *Client) SendReloadAllowlist(ctx context.Context) error {
	if _, err := c.roundTrip(ctx, protocol.MsgReloadAllowlist, protocol.MsgReloadAck, quickTimeout); err != nil {
		return fmt.Errorf("DBS allowlist reload failed: %w", err)
	}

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
