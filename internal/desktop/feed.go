package desktop

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/notifier"
)

const (
	// maxSubscribers bounds the agents served at once.
	maxSubscribers = 32
	// queueLen is how many alerts one slow agent may fall behind by; beyond
	// that its alerts are dropped, never the daemon's progress.
	queueLen     = 16
	writeTimeout = 5 * time.Second
)

// Feed offers alerts to the desktop agents that connect to it. It is a
// notifier.Notifier, so the usual repeat and burst limits apply before an
// alert reaches it.
type Feed struct {
	ln        net.Listener
	authorize func(net.Conn) bool

	mu     sync.Mutex
	subs   map[*subscriber]struct{}
	closed bool
	wg     sync.WaitGroup

	warned atomic.Bool
}

type subscriber struct {
	conn net.Conn
	out  chan []byte
}

var _ notifier.Notifier = (*Feed)(nil)

// NewFeed listens at path. Only root and the listed users may connect.
func NewFeed(path string, users []string) (*Feed, error) {
	ln, authorize, err := listen(path, users)
	if err != nil {
		return nil, err
	}

	return newFeed(ln, authorize), nil
}

func newFeed(ln net.Listener, authorize func(net.Conn) bool) *Feed {
	return &Feed{ln: ln, authorize: authorize, subs: map[*subscriber]struct{}{}}
}

// Serve accepts agents until ctx ends or the feed is closed. Ending ctx closes
// the feed; a caller that wants to send a last alert first passes a context
// that outlives its own and closes the feed itself.
func (f *Feed) Serve(ctx context.Context) {
	defer context.AfterFunc(ctx, f.Close)()

	for {
		conn, err := f.ln.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				log.Warn("Desktop alert socket stopped accepting", "error", err)
			}

			return
		}

		if !f.authorize(conn) {
			// Anyone on the machine can connect, so only the first refusal is
			// loud; a loop of connects must not flood the log.
			if f.warned.CompareAndSwap(false, true) {
				log.Warn("Desktop alert connection refused: the user is not allowed (later refusals are logged at debug level)")
			} else {
				log.Debug("Desktop alert connection refused: the user is not allowed")
			}

			conn.Close()

			continue
		}

		f.add(conn)
	}
}

func (f *Feed) add(conn net.Conn) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.closed || len(f.subs) >= maxSubscribers {
		conn.Close()
		return
	}

	s := &subscriber{conn: conn, out: make(chan []byte, queueLen)}
	f.subs[s] = struct{}{}

	f.wg.Add(2)

	go func() {
		defer f.wg.Done()

		for line := range s.out {
			conn.SetWriteDeadline(time.Now().Add(writeTimeout))

			if _, err := conn.Write(line); err != nil {
				break
			}
		}

		f.drop(s)
	}()

	// The agent never writes; a read that ends means it went away.
	go func() {
		defer f.wg.Done()

		io.Copy(io.Discard, conn)
		f.drop(s)
	}()
}

func (f *Feed) drop(s *subscriber) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if _, ok := f.subs[s]; ok {
		delete(f.subs, s)
		close(s.out)
	}

	s.conn.Close()
}

// SendDetection hands the alert to every connected agent without waiting for any.
func (f *Feed) SendDetection(_ context.Context, d notifier.Detection) error {
	line, err := json.Marshal(FromDetection(d))
	if err != nil {
		return err
	}

	line = append(line, '\n')

	f.mu.Lock()
	defer f.mu.Unlock()

	for s := range f.subs {
		select {
		case s.out <- line:
		default:
			log.Debug("Desktop agent is behind, alert dropped for it")
		}
	}

	return nil
}

// Agents returns how many agents are connected.
func (f *Feed) Agents() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.subs)
}

// Close stops accepting and disconnects every agent.
func (f *Feed) Close() {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return
	}

	f.closed = true
	f.mu.Unlock()

	f.ln.Close()

	f.mu.Lock()
	for s := range f.subs {
		s.conn.Close()
	}
	f.mu.Unlock()

	f.wg.Wait()
}
