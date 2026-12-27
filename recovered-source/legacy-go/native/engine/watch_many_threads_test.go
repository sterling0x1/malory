//go:build linux && amd64

package engine

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// This is a real >64-thread ptrace target, not a mocked thread-count check.
// A volatile watched value is modified by one worker; the remaining workers
// mimic Proton's many continuously running game/helper threads.
const manyThreadTargetC = `
#include <pthread.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
volatile int watched = 1;
void* worker(void* arg) {
  intptr_t index = (intptr_t)arg;
  for (;;) { if (index == 1) __sync_fetch_and_add(&watched, 1); usleep(25000); }
}
int main(void) {
  setbuf(stdout, NULL);
  pthread_t threads[72];
  for(int i=0; i<72; ++i) {
    if(pthread_create(&threads[i], NULL, worker, (void*)(intptr_t)(i+1))) return 3;
  }
  printf("%p\n", (void*)&watched);
  for(;;) usleep(100000);
}
`

func TestWatchpointSeventyPlusThreadsDoesNotHang(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc unavailable")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "many.c")
	bin := filepath.Join(dir, "many")
	if err := os.WriteFile(src, []byte(manyThreadTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command(cc, "-O0", "-g", "-fno-pie", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, output)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	proc := exec.Command(bin)
	pipe, err := proc.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := proc.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = proc.Process.Kill(); _ = proc.Wait() }()
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err := d.Attach(proc.Process.Pid); err != nil {
		t.Fatalf("attach >69 threads: %v", err)
	}
	defer func() {
		if d.PID != 0 {
			if err := d.Detach(); err != nil {
				t.Logf("detach: %v", err)
			}
		}
	}()
	if got := len(d.Threads); got < 70 {
		t.Fatalf("expected >=70 threads, got %d", got)
	}
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatalf("watchpoint on %d threads: %v", len(d.Threads), err)
	}
	t.Logf("armed on %d threads in %s", len(d.Threads), time.Since(start))
	if d.PID == 0 {
		t.Fatal("debugger unexpectedly released")
	}
	for tid, stopped := range d.Threads {
		if stopped {
			t.Fatalf("thread %d left stopped after watch set", tid)
		}
	}
	hits := 0
	end := time.Now().Add(3 * time.Second)
	for time.Now().Before(end) {
		for _, evt := range d.PollWatchEvents() {
			if evt.Kind == "watchpoint" {
				hits++
			}
		}
		if hits >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if hits < 2 {
		t.Fatalf("only %d hits after arming on %d threads", hits, len(d.Threads))
	}
	if err := d.WatchRemove(0); err != nil {
		t.Fatalf("watch remove on %d threads: %v", len(d.Threads), err)
	}
	for tid, stopped := range d.Threads {
		if stopped {
			t.Fatalf("thread %d left stopped after watch remove", tid)
		}
	}
	fmt.Fprintf(os.Stderr, "multi-thread watchpoint verified: %d threads, %d hits\n", len(d.Threads), hits)
}
