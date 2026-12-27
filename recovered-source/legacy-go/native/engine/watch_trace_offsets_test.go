//go:build linux && amd64

package engine

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Regression: the old manual-only event poll left watchpoint-hit game threads
// stopped with no results until the user opened Quick Access and pressed Poll.
func TestWatchpointCollectsOffsetsAndResumesAutomatically(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc missing")
	}
	root := t.TempDir()
	src := filepath.Join(root, "target.c")
	bin := filepath.Join(root, "watch_target")
	if err = os.WriteFile(src, []byte(testTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if b, e := exec.Command(cc, "-g", "-O0", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); e != nil {
		t.Fatalf("compile: %v %s", e, b)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target := exec.Command(bin)
	out, e := target.StdoutPipe()
	if e != nil {
		t.Fatal(e)
	}
	if e = target.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = target.Process.Kill(); _ = target.Wait() }()
	line, e := bufio.NewReader(out).ReadString('\n')
	if e != nil {
		t.Fatal(e)
	}
	fields := strings.Fields(line)
	if len(fields) < 1 {
		t.Fatal("no target address")
	}
	addr, e := strconv.ParseUint(fields[0], 0, 64)
	if e != nil {
		t.Fatal(e)
	}
	d := NewDebugger()
	if e = d.Attach(target.Process.Pid); e != nil {
		t.Fatal(e)
	}
	defer d.Detach()
	if e = d.Continue(); e != nil {
		t.Fatal(e)
	}
	if e = d.WatchSet(0, addr, 4, "write"); e != nil {
		t.Fatal(e)
	}
	var hit DebugEvent
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range d.PollWatchEvents() {
			if ev.Kind == "watchpoint" {
				hit = ev
				break
			}
		}
		if hit.Kind != "" {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if hit.Kind == "" {
		t.Fatalf("no write hits; events: %+v", d.Events)
	}
	if hit.RIP == "" || hit.Address == "" || hit.Module != "watch_target" || hit.ModuleOffset == "" {
		t.Fatalf("event missing useful code RIP/module offset: %+v", hit)
	}
	if hit.Sequence == 0 || hit.UnixMillis == 0 {
		t.Fatalf("event metadata missing: %+v", hit)
	}
	if d.Threads[hit.TID] {
		t.Fatalf("hit thread %d still paused", hit.TID)
	}
	// Without user interaction, a second hit should also be observed.
	hits := 0
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range d.PollWatchEvents() {
			if ev.Kind == "watchpoint" {
				hits++
			}
		}
		if hits > 0 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if hits == 0 {
		t.Fatal("watchpoint did not continue after first hit")
	}
}

const lateThreadC = `
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
volatile int watch_me = 100;
void *new_worker(void *unused) { for (;;) { __sync_fetch_and_add(&watch_me, 1); usleep(25000); } }
int main(void) { setbuf(stdout,NULL); printf("%p\n", (void *)&watch_me);
 usleep(220000); pthread_t t; pthread_create(&t, NULL, new_worker, NULL);
 for (;;) { usleep(250000); } }
`

func TestWatchpointSurvivesNewThread(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc missing")
	}
	root := t.TempDir()
	src := filepath.Join(root, "late.c")
	bin := filepath.Join(root, "late_thread")
	if err = os.WriteFile(src, []byte(lateThreadC), 0600); err != nil {
		t.Fatal(err)
	}
	if b, e := exec.Command(cc, "-g", "-O0", "-fno-pie", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); e != nil {
		t.Fatalf("compile: %v %s", e, b)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	p := exec.Command(bin)
	out, err := p.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Kill(); _ = p.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err = d.Attach(p.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer d.Detach()
	if err = d.Continue(); err != nil {
		t.Fatal(err)
	}
	if err = d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatal(err)
	}
	var seenClone, seenChild, seenWrite bool
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		for _, ev := range d.PollWatchEvents() {
			if ev.Kind == "clone" {
				seenClone = true
			}
			if ev.Kind == "new_thread" {
				seenChild = true
			}
			if ev.Kind == "watchpoint" && ev.TID != p.Process.Pid {
				seenWrite = true
			}
		}
		if seenClone && seenChild && seenWrite {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !seenClone || !seenChild || !seenWrite {
		t.Fatalf("new thread did not continue with watchpoints: clone=%v child=%v write=%v last events=%+v", seenClone, seenChild, seenWrite, d.Events)
	}
}
