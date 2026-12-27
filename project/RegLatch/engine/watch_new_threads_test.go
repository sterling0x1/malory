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

// Every write to the watched value comes from a thread created AFTER the watch was set (0.1.2-alpha.2). Linux does not
// copy debug registers to a new thread, and its first stop can arrive before the parent's clone event; such threads
// used to run unwatched, so these writes were missed.
const newThreadTargetC = `
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
volatile int watched = 0, other = 0;
void* worker(void* arg) { for (;;) { __sync_fetch_and_add(&watched, 1); usleep(100000); } }
int main(void) {
  setbuf(stdout, NULL);
  printf("%p\n", (void*)&watched);
  for (int i = 0;; i++) {
    other++;
    if (i == 10) { pthread_t t; pthread_create(&t, 0, worker, 0); }  /* the program's first thread, ~1 s in */
    usleep(100000);
  }
}
`

func TestWatchpointCatchesWritesFromNewThreads(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc unavailable")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "spawn.c"), filepath.Join(dir, "spawn")
	if err := os.WriteFile(src, []byte(newThreadTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	// Like a real game, the target is NOT a child of the debugger (Steam / the shell started it): the shell exits
	// and the fixture is re-parented. A tracer that is also the parent sees the stops in another order.
	out := filepath.Join(dir, "out")
	shell := exec.Command("sh", "-c", `"$0" > "$1" 2>/dev/null & echo $!`, bin, out)
	pidText, err := shell.Output()
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(pidText)))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = syscall.Kill(pid, syscall.SIGKILL) }()
	var line string
	for wait := time.Now().Add(3 * time.Second); time.Now().Before(wait); time.Sleep(10 * time.Millisecond) {
		data, _ := os.ReadFile(out)
		if strings.Contains(string(data), "\n") {
			line = strings.SplitN(string(data), "\n", 2)[0]
			break
		}
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatalf("fixture address %q: %v", line, err)
	}
	d := NewDebugger()
	if err := d.Attach(pid); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if d.PID != 0 {
			_ = d.Detach()
		}
	}()
	// Same order as the server: debug_attach resumes the game, then watch_set arms it while it runs.
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	if err := d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatal(err)
	}
	hits, fresh := 0, 0
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		for _, evt := range d.PollWatchEvents() {
			switch evt.Kind {
			case "watchpoint", "trace_stopping":
				hits++
			case "clone": // one per created thread, whichever order its first stop arrived in
				fresh++
			}
		}
		time.Sleep(10 * time.Millisecond) // the server heartbeat
	}
	if fresh != 1 {
		t.Fatalf("expected the fixture to start one thread, saw %d", fresh)
	}
	if hits == 0 {
		t.Fatal("no write caught from the thread started after the watch was armed")
	}
	t.Logf("caught %d writes from the new thread", hits)
}
