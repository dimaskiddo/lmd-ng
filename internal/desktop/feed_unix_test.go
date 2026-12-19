//go:build unix

package desktop

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/dimaskiddo/lmd-ng/internal/notifier"
)

func startFeed(t *testing.T, authorize func(net.Conn) bool) (*Feed, string) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "a.sock")

	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}

	f := newFeed(ln, authorize)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		f.Serve(ctx)
		close(done)
	}()

	t.Cleanup(func() {
		cancel()
		<-done
	})

	return f, path
}

func allowAll(net.Conn) bool { return true }

func TestFeedDeliversAlertsToAnAllowedAgent(t *testing.T) {
	f, path := startFeed(t, allowAll)

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	waitFor(t, "the agent to register", func() bool { return f.Agents() == 1 })

	if err := f.SendDetection(context.Background(), notifier.Detection{FilePath: "/srv/a.php", Signature: "Score.PHP.WebShell", Heuristic: true}); err != nil {
		t.Fatal(err)
	}

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		t.Fatal(err)
	}

	var a Alert
	if err := json.Unmarshal(line, &a); err != nil {
		t.Fatal(err)
	}

	if a.Title != "LMD-NG: review suggested" || a.Urgent {
		t.Fatalf("alert = %+v", a)
	}

	if !strings.Contains(a.Body, "/srv/a.php") || !strings.Contains(a.Body, "Score.PHP.WebShell") {
		t.Fatalf("body lacks the details: %q", a.Body)
	}
}

func TestFeedMarksAThreatLeftInPlaceUrgent(t *testing.T) {
	if !FromDetection(notifier.Detection{FilePath: "/x", Signature: "Bad"}).Urgent {
		t.Fatal("a known threat left in place must be urgent")
	}

	for name, d := range map[string]notifier.Detection{
		"quarantined": {FilePath: "/x", Signature: "Bad", Quarantined: true},
		"heuristic":   {FilePath: "/x", Signature: "Bad", Heuristic: true},
		"test":        {Test: true},
		"burst":       {Burst: "rename", Count: 60},
		"summary":     {Count: 9},
	} {
		if FromDetection(d).Urgent {
			t.Errorf("%s must not be urgent", name)
		}
	}
}

func TestFeedClosesAnAgentThatIsNotAllowed(t *testing.T) {
	f, path := startFeed(t, func(net.Conn) bool { return false })

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("a refused agent got data instead of a closed connection")
	}

	if f.Agents() != 0 {
		t.Fatalf("Agents = %d, want 0", f.Agents())
	}
}

func TestFeedNeverWaitsForASlowAgent(t *testing.T) {
	f, path := startFeed(t, allowAll)

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close() // never read from

	waitFor(t, "the agent to register", func() bool { return f.Agents() == 1 })

	start := time.Now()

	big := notifier.Detection{FilePath: "/x", Signature: string(make([]byte, 900))}
	for range 5000 {
		f.SendDetection(context.Background(), big)
	}

	if took := time.Since(start); took > 2*time.Second {
		t.Fatalf("sending to a stalled agent took %v", took)
	}
}

func TestFeedLimitsHowManyAgentsConnect(t *testing.T) {
	f, path := startFeed(t, allowAll)

	var conns []net.Conn

	for range maxSubscribers + 3 {
		c, err := net.Dial("unix", path)
		if err != nil {
			t.Fatal(err)
		}

		conns = append(conns, c)
	}

	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	waitFor(t, "the cap", func() bool { return f.Agents() == maxSubscribers })
	time.Sleep(50 * time.Millisecond)

	if f.Agents() != maxSubscribers {
		t.Fatalf("Agents = %d, want %d", f.Agents(), maxSubscribers)
	}
}

func TestFeedCloseDisconnectsAgents(t *testing.T) {
	f, path := startFeed(t, allowAll)

	conn, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	waitFor(t, "the agent to register", func() bool { return f.Agents() == 1 })

	f.Close()

	conn.SetReadDeadline(time.Now().Add(3 * time.Second))

	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("agent still connected after Close")
	}
}

func TestUIDAuthorizerAdmitsRootAndListedAccountsOnly(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}

	self, _ := strconv.ParseUint(cur.Uid, 10, 32)
	peer := func(uid uint32) func(net.Conn) (uint32, error) {
		return func(net.Conn) (uint32, error) { return uid, nil }
	}

	cases := []struct {
		name  string
		users []string
		uid   uint32
		want  bool
	}{
		{"root", nil, 0, true},
		{"listed", []string{cur.Username}, uint32(self), true},
		{"not listed", nil, uint32(self), self == 0},
		{"another account", []string{cur.Username}, uint32(self) + 1, false},
		{"unknown name in the list", []string{"no-such-account-xyz"}, uint32(self), self == 0},
	}

	for _, c := range cases {
		if got := uidAuthorizer(c.users, peer(c.uid))(nil); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}

	failing := func(net.Conn) (uint32, error) { return 0, os.ErrInvalid }
	if uidAuthorizer([]string{cur.Username}, failing)(nil) {
		t.Error("an unreadable peer must be refused")
	}
}

func TestFeedUsesTheRealPeerUIDOnASocket(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skip(err)
	}

	path := filepath.Join(t.TempDir(), "peer.sock")

	f, err := NewFeed(path, []string{cur.Username})
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		f.Serve(ctx)
		close(done)
	}()

	defer func() {
		cancel()
		<-done
	}()

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o666 {
		t.Fatalf("socket mode = %v err=%v, want 0666 so any user's agent can connect", info.Mode(), err)
	}

	conn, err := Dial(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	waitFor(t, "the listed account to be admitted", func() bool { return f.Agents() == 1 })

	// A second feed that lists nobody admits only root.
	path2 := filepath.Join(t.TempDir(), "peer2.sock")

	f2, err := NewFeed(path2, nil)
	if err != nil {
		t.Fatal(err)
	}

	ctx2, cancel2 := context.WithCancel(context.Background())
	done2 := make(chan struct{})

	go func() {
		f2.Serve(ctx2)
		close(done2)
	}()

	defer func() {
		cancel2()
		<-done2
	}()

	conn2, err := Dial(context.Background(), path2)
	if err != nil {
		t.Fatal(err)
	}
	defer conn2.Close()

	time.Sleep(100 * time.Millisecond)

	if want := 0; os.Getuid() != 0 && f2.Agents() != want {
		t.Fatalf("a user who is not listed was admitted: Agents = %d", f2.Agents())
	}
}

func TestFeedRefusesToReplaceAFileThatIsNotASocket(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keep.txt")
	if err := os.WriteFile(path, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := NewFeed(path, nil); err == nil {
		t.Fatal("NewFeed replaced a regular file")
	}

	if b, _ := os.ReadFile(path); string(b) != "precious" {
		t.Fatal("the file was changed")
	}
}
