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
	"syscall"
	"testing"
	"time"
)

const boundedWatchTargetC = `
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
volatile int watched = 12;
volatile int signals_seen = 0;
void on_signal(int signum) { ++signals_seen; }
void *worker(void* arg) {
  intptr_t n = (intptr_t)arg;
  for (;;) { if (n == 1) __sync_fetch_and_add(&watched, 1); usleep(100); }
}
int main(void) {
  setbuf(stdout, NULL);
  signal(SIGUSR1, on_signal);
  pthread_t threads[72];
  for (int i=0; i<72; ++i)
    if (pthread_create(&threads[i],NULL,worker,(void*)(intptr_t)(i+1))) return 3;
  printf("%p %p\n",(void*)&watched,(void*)&signals_seen);
  for (;;) usleep(20000);
}`

func TestBoundedTraceAutoDetachesBusySeventyThreeThreadGame(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("missing cc")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "hot.c")
	bin := filepath.Join(dir, "hot")
	if err := os.WriteFile(src, []byte(boundedWatchTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if b, err := exec.Command(cc, "-O0", "-g", "-fno-pie", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("compile: %s: %s", err, b)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command(bin)
	pipe, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	line, err := bufio.NewReader(pipe).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Fields(line)
	if len(parts) != 2 {
		t.Fatalf("addresses: %s", line)
	}
	addr, err := strconv.ParseUint(parts[0], 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	sigAddr, err := strconv.ParseUint(parts[1], 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err := d.Attach(child.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if d.PID != 0 {
			_ = d.Detach()
		}
	}()
	if len(d.Threads) < 70 {
		t.Fatalf("threads %d", len(d.Threads))
	}
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	if err := d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatal(err)
	}
	_ = syscall.Kill(child.Process.Pid, syscall.SIGUSR1)
	deadline := time.Now().Add(6 * time.Second)
	for time.Now().Before(deadline) && d.PID != 0 {
		d.PollWatchEvents()
		if err := d.AutoDetachTrace(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d.PID != 0 {
		t.Fatalf("bounded trace still attached: hits=%d", d.WatchHits)
	}
	hits := 0
	done := false
	for _, e := range d.Events {
		if e.Kind == "watchpoint" {
			hits++
			if e.Registers == nil || e.Registers["rip"] != e.RIP || e.Registers["rax"] == "" || e.Registers["r15"] == "" {
				t.Fatalf("watchpoint must retain registers captured at the stop: %+v", e)
			}
		}
		if e.Kind == "trace_auto_stop" {
			done = true
		}
	}
	if hits < 1 || hits > MaxWatchHitsPerArm || !done {
		t.Fatalf("unexpected hits=%d done=%v events=%+v", hits, done, d.Events)
	}
	first, err := Read(child.Process.Pid, addr, 4)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	second, err := Read(child.Process.Pid, addr, 4)
	if err != nil {
		t.Fatal(err)
	}
	if string(first) == string(second) {
		t.Fatalf("target stopped after trace: %x %x", first, second)
	}
	sigBytes, err := Read(child.Process.Pid, sigAddr, 4)
	if err != nil {
		t.Fatal(err)
	}
	if len(sigBytes) != 4 || sigBytes[0] == 0 {
		t.Fatalf("SIGUSR1 was swallowed during ptrace tracing: %x", sigBytes)
	}
	t.Logf("detached after %d hits; target running; delivered signal counter=%x", hits, sigBytes)
	if err := child.Process.Signal(syscall.Signal(0)); err != nil {
		t.Fatalf("target dead after trace: %s", err)
	}
	fmt.Fprintf(os.Stderr, "bounded trace verified (%d threads, %d hits)\n", 73, hits)
}

func TestBoundedTraceExpiryWithoutGame(t *testing.T) {
	d := NewDebugger()
	d.PID = os.Getpid()
	d.Watchpoints[0] = &Watchpoint{Slot: 0, Address: 0x1000, Length: 4, Mode: "write"}
	d.WatchArmedAt = time.Now().Add(-MaxWatchArmedTime - time.Second)
	d.CheckTraceExpiry()
	if !d.AutoRelease {
		t.Fatal("expired trace was not scheduled for detach")
	}
}

func TestEventRingRetainsBoundedTraceHitsThroughManyThreadStops(t *testing.T) {
	d := NewDebugger()
	for i := 0; i < 128; i++ {
		d.log(DebugEvent{Kind: "stopped", TID: i})
	}
	for i := 0; i < MaxWatchHitsPerArm; i++ {
		d.log(DebugEvent{Kind: "watchpoint", TID: 1})
	}
	for i := 0; i < 128; i++ {
		d.log(DebugEvent{Kind: "stopped", TID: i})
	}
	hits := 0
	for _, e := range d.Events {
		if e.Kind == "watchpoint" {
			hits++
		}
	}
	if hits != MaxWatchHitsPerArm {
		t.Fatalf("lost captured write hits after debugger detaches: %d", hits)
	}
}
