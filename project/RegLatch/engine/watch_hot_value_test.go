//go:build linux && amd64

package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A value the game writes in tight bursts keeps re-triggering the watch while the first-hit trace is being
// released. Those queued hardware SIGTRAPs used to reach the game on detach and kill it (exit status 133; 10 of
// 20 runs against 0.1.2-alpha.1). 0.1.2-alpha.2 drops them first. The target is not RegLatch's child, like a game.
const hotValueTargetC = `
#include <stdio.h>
#include <unistd.h>
volatile int hp = 100;
int main(void) {
  setbuf(stdout, NULL);
  printf("%p\n", (void*)&hp);
  for (;;) { for (int i = 0; i < 1000; i++) hp = hp + 1; usleep(1000); }
}
`

func startDetached(t *testing.T, dir, bin string) (int, uint64) {
	t.Helper()
	out := filepath.Join(dir, "out")
	_ = os.Remove(out)
	pidText, err := exec.Command("sh", "-c", `"$0" > "$1" 2>/dev/null < /dev/null & echo $!`, bin, out).Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if err != nil {
		t.Fatal(err)
	}
	for wait := time.Now().Add(3 * time.Second); time.Now().Before(wait); time.Sleep(10 * time.Millisecond) {
		data, _ := os.ReadFile(out)
		if line, _, ok := strings.Cut(string(data), "\n"); ok {
			addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
			if err != nil {
				t.Fatal(err)
			}
			return pid, addr
		}
	}
	t.Fatal("fixture did not start")
	return 0, 0
}

func TestFirstHitTraceOnHotValueDoesNotKillGame(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc unavailable")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "hot.c"), filepath.Join(dir, "hot")
	if err := os.WriteFile(src, []byte(hotValueTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	const runs = 12
	for run := 0; run < runs; run++ {
		pid, addr := startDetached(t, dir, bin)
		d := NewDebugger()
		if err := d.Attach(pid); err != nil {
			_ = syscall.Kill(pid, syscall.SIGKILL)
			t.Fatal(err)
		}
		if err := d.Continue(); err != nil {
			t.Fatal(err)
		}
		if err := d.WatchSet(0, addr, 4, "write"); err != nil {
			t.Fatal(err)
		}
		hit := false
		// the server's 10 ms heartbeat: poll, expire, auto-detach after the first hit
		for end := time.Now().Add(2 * time.Second); time.Now().Before(end) && d.PID != 0; time.Sleep(10 * time.Millisecond) {
			for _, evt := range d.PollWatchEvents() {
				hit = hit || evt.Kind == "watchpoint"
			}
			d.CheckTraceExpiry()
			if err := d.AutoDetachTrace(); err != nil {
				t.Logf("run %d auto detach: %v", run, err)
			}
		}
		if d.PID != 0 {
			_ = d.Detach()
		}
		time.Sleep(150 * time.Millisecond)
		alive := syscall.Kill(pid, 0) == nil
		if state, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat"); err == nil && strings.Contains(string(state), ") Z") {
			alive = false
		}
		_ = syscall.Kill(pid, syscall.SIGKILL)
		if !hit {
			t.Fatalf("run %d: no watchpoint hit recorded", run)
		}
		if !alive {
			t.Fatalf("run %d: the game died after the first-hit trace was released", run)
		}
	}
}
