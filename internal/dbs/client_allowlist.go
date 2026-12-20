package dbs

import (
	"crypto/sha256"
	"errors"
	"net"
	"sync"

	"github.com/dimaskiddo/lmd-ng/internal/allowlist"
	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/protocol"
)

const (
	// maxPendingAllowlist bounds what all connections together may hold of
	// allowlists that have not arrived completely. Every client with a
	// certificate can open many connections and stop in the middle.
	maxPendingAllowlist = 64 << 20

	// matcherCacheSize is how many different decoded client allowlists are kept.
	matcherCacheSize = 8
)

var errPendingBudget = errors.New("the server is holding too many client allowlists right now")

// pendingAllowlist collects the pieces of one client allowlist, and counts what
// it holds against the server's budget.
type pendingAllowlist struct {
	srv *Server
	buf []byte
}

// add appends a piece. A list that grows past the limit, or past the server's
// budget, is dropped whole so the client can send it again later.
func (p *pendingAllowlist) add(piece []byte) error {
	if len(p.buf)+len(piece) > allowlist.WireMax {
		p.release()
		return allowlist.ErrTooLarge
	}

	if p.srv.pendingBytes.Add(int64(len(piece))) > maxPendingAllowlist {
		p.srv.pendingBytes.Add(-int64(len(piece)))
		p.release()

		return errPendingBudget
	}

	p.buf = append(p.buf, piece...)

	return nil
}

// release forgets what was collected and gives its share of the budget back.
func (p *pendingAllowlist) release() {
	if len(p.buf) == 0 {
		return
	}

	p.srv.pendingBytes.Add(-int64(len(p.buf)))
	p.buf = nil
}

// allowlistFrame handles one client allowlist message. It returns the list to
// apply from now on (nil leaves the current one) and false when the connection
// can no longer be written to.
func (s *Server) allowlistFrame(conn net.Conn, pending *pendingAllowlist, msgType byte, payload []byte) (*allowlist.Matcher, bool) {
	var (
		m   *allowlist.Matcher
		err error
	)

	switch msgType {
	case protocol.MsgClientAllowlistPart:
		if err = pending.add(payload); err != nil {
			return nil, s.rejectAllowlist(conn, err)
		}

	case protocol.MsgClientAllowlistDigest:
		pending.release()

		key, ok := digestKey(payload)
		if !ok {
			return nil, s.rejectAllowlist(conn, errors.New("a digest is 32 bytes"))
		}

		if m = s.matchers.lookup(key); m == nil {
			return nil, s.sendError(conn, protocol.AllowlistUnknown)
		}

	default:
		body := payload

		// A list that fits one frame is already in memory: it is not copied,
		// and it does not count against what unfinished lists may hold.
		if len(pending.buf) > 0 {
			if err = pending.add(payload); err == nil {
				body = pending.buf
			}
		}

		if err == nil {
			m, err = s.matchers.decode(body)
		}

		pending.release()

		if err != nil {
			return nil, s.rejectAllowlist(conn, err)
		}
	}

	return m, s.reply(conn, protocol.MsgReloadAck, nil)
}

func digestKey(payload []byte) (key [sha256.Size]byte, ok bool) {
	if len(payload) != sha256.Size {
		return key, false
	}

	return [sha256.Size]byte(payload), true
}

// rejectAllowlist tells a client its allowlist was refused. The connection stays
// usable and scans go on without the list. A refusal for lack of room is marked,
// since asking again later may succeed.
func (s *Server) rejectAllowlist(conn net.Conn, err error) bool {
	log.Warn("Rejected the allowlist sent by a client", "peer", conn.RemoteAddr(), "error", err)

	if errors.Is(err, errPendingBudget) {
		return s.sendError(conn, protocol.AllowlistBusy)
	}

	return s.sendError(conn, "client allowlist rejected: "+err.Error())
}

// matcherCache shares decoded client allowlists. Pooled connections of one
// client all send the same list, and decoding it for each would hold a copy per
// connection.
type matcherCache struct {
	mu    sync.Mutex
	order [][sha256.Size]byte
	byKey map[[sha256.Size]byte]*allowlist.Matcher
}

// lookup returns the list with this digest, or nil.
func (c *matcherCache) lookup(key [sha256.Size]byte) *allowlist.Matcher {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.byKey[key]
}

func (c *matcherCache) decode(body []byte) (*allowlist.Matcher, error) {
	key := sha256.Sum256(body)

	if m := c.lookup(key); m != nil {
		return m, nil
	}

	m, err := allowlist.DecodeWire(body)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.byKey == nil {
		c.byKey = map[[sha256.Size]byte]*allowlist.Matcher{}
	}

	if existing, ok := c.byKey[key]; ok {
		return existing, nil
	}

	if len(c.order) >= matcherCacheSize {
		delete(c.byKey, c.order[0])
		c.order = c.order[1:]
	}

	c.byKey[key] = m
	c.order = append(c.order, key)

	return m, nil
}
