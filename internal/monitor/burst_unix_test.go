//go:build unix

package monitor

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"

	"golang.org/x/sys/unix"
)

// TestHelperHoldFcntlLock runs in a child process and holds an fcntl lock the
// way dpkg and apt do, until its stdin closes.
func TestHelperHoldFcntlLock(t *testing.T) {
	path := os.Getenv("LMD_TEST_FCNTL_LOCK")
	if path == "" {
		return
	}

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}

	lk := unix.Flock_t{Type: unix.F_WRLCK}
	if err := unix.FcntlFlock(f.Fd(), unix.F_SETLK, &lk); err != nil {
		t.Fatal(err)
	}

	os.Stdout.WriteString("locked\n")
	io.Copy(io.Discard, os.Stdin)
}

func TestLockHeldSeesFcntlLocksOfOtherProcesses(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	os.WriteFile(path, nil, 0o644)

	cmd := exec.Command(os.Args[0], "-test.run=^TestHelperHoldFcntlLock$")
	cmd.Env = append(os.Environ(), "LMD_TEST_FCNTL_LOCK="+path)

	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()

	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}

	if line, _ := bufio.NewReader(stdout).ReadString('\n'); line != "locked\n" {
		t.Fatalf("helper did not lock: %q", line)
	}

	if !lockHeld(path) {
		t.Error("an fcntl lock held by another process (dpkg, apt) was not seen")
	}

	stdin.Close()
	cmd.Wait()

	if lockHeld(path) {
		t.Error("lock reported after its holder exited")
	}
}

func TestLockHeldSeesFlockAndLeavesNothingLocked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock")
	os.WriteFile(path, nil, 0o644)

	holder, _ := os.Open(path)
	defer holder.Close()

	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX); err != nil {
		t.Fatal(err)
	}

	if !lockHeld(path) {
		t.Error("flock held elsewhere was not seen")
	}

	unix.Flock(int(holder.Fd()), unix.LOCK_UN)

	if lockHeld(path) {
		t.Error("free lock reported as held")
	}

	if err := unix.Flock(int(holder.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Errorf("the probe left the file locked: %v", err)
	}
}

func TestPidFilesCountOnlyWhileTheProcessLives(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live.pid")
	dead := filepath.Join(dir, "dead.pid")

	os.WriteFile(live, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644)

	child := exec.Command(os.Args[0], "-test.run=^$")
	if err := child.Run(); err != nil {
		t.Fatal(err)
	}

	os.WriteFile(dead, []byte(strconv.Itoa(child.Process.Pid)), 0o644)

	if !lockHeld(live) {
		t.Error("pid file of a running process ignored")
	}

	if lockHeld(dead) || lockHeld(filepath.Join(dir, "none.pid")) {
		t.Error("stale or missing pid file reported as busy")
	}
}
