package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"strings"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/log"
	"github.com/dimaskiddo/lmd-ng/internal/util"
)

// The pause between connection attempts grows from min to max. Variables so
// tests do not wait seconds.
var (
	minBackoff = 2 * time.Second
	maxBackoff = time.Minute
)

// Run connects to the daemon and shows every alert it sends, reconnecting with
// a growing pause when the daemon is not there. It returns when ctx ends.
func Run(ctx context.Context, dial func(context.Context) (net.Conn, error), show func(Alert)) {
	wait := minBackoff

	for ctx.Err() == nil {
		conn, err := dial(ctx)
		if err != nil {
			log.Debug("Cannot reach the alert socket yet", "error", err, "retry_in", wait)

			if !sleep(ctx, wait) {
				return
			}

			wait = min(wait*2, maxBackoff)

			continue
		}

		wait = minBackoff

		log.Info("Connected to the LMD-NG daemon, waiting for alerts")
		readAlerts(ctx, conn, show)
		log.Info("Lost the connection to the LMD-NG daemon")

		if !sleep(ctx, minBackoff) {
			return
		}
	}
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()

	select {
	case <-t.C:
		return true
	case <-ctx.Done():
		return false
	}
}

// readAlerts shows alerts line by line. A line longer than maxLine is skipped.
func readAlerts(ctx context.Context, conn net.Conn, show func(Alert)) {
	defer conn.Close()

	// Not a goroutine: one per reconnect would outlive its connection.
	defer context.AfterFunc(ctx, func() { conn.Close() })()

	r := bufio.NewReaderSize(conn, maxLine)

	for {
		line, err := r.ReadSlice('\n')

		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}

			log.Warn("Dropped an alert that was too long")

			if err != nil {
				return
			}

			continue

		case err != nil:
			return
		}

		var a Alert
		if err := json.Unmarshal(line, &a); err != nil {
			log.Warn("Dropped an alert that could not be read", "error", err)
			continue
		}

		a.Title = util.CleanLabel(a.Title, maxTitle)
		a.Body = cleanLines(a.Body)

		show(a)
	}
}

// cleanLines cleans each line of a body and keeps the line breaks, which
// CleanLabel would turn into '?'.
func cleanLines(body string) string {
	lines := strings.Split(util.CutRunes(body, maxBody), "\n")
	for i, l := range lines {
		lines[i] = util.CleanLabel(l, maxBody)
	}

	return strings.Join(lines, "\n")
}
