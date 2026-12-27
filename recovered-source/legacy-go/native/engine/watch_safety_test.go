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

const multiThreadTargetC = `
#include <pthread.h>
#include <stdio.h>
#include <unistd.h>
#include <stdint.h>
volatile int watch_me = 100;
volatile int untouched = 0;
void* worker(void* arg){for(;;){__sync_fetch_and_add(&watch_me,1); usleep(1500);} return NULL;}
int main(void){setbuf(stdout,NULL);pthread_t t[5];for(int i=0;i<5;i++)pthread_create(&t[i],NULL,worker,NULL);
printf("%p\n",(void*)&untouched);for(;;)usleep(100000);}
`

func TestWatchSetResumesLiveMultithreadTarget(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("opt-in integration")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc missing")
	}
	root := t.TempDir()
	src := filepath.Join(root, "target.c")
	bin := filepath.Join(root, "target")
	if err := os.WriteFile(src, []byte(multiThreadTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O0", "-g", "-fno-pie", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	p := exec.Command(bin)
	stdout, err := p.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = p.Process.Kill(); _ = p.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err := d.Attach(p.Process.Pid); err != nil {
		t.Fatalf("attach: %v", err)
	}
	defer d.Detach()
	if len(d.Threads) < 2 {
		t.Fatalf("expected threads, got %d", len(d.Threads))
	}
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(35 * time.Millisecond)
	if err := d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatalf("watch during running: %v", err)
	}
	if d.PID == 0 {
		t.Fatal("debugger detached unexpectedly")
	}
	for tid, st := range d.Threads {
		if st {
			t.Fatalf("thread %d left stopped after setting watchpoint", tid)
		}
	}
	if err := d.WatchRemove(0); err != nil {
		t.Fatalf("remove watchpoint from running target: %v", err)
	}
	for tid, st := range d.Threads {
		if st {
			t.Fatalf("thread %d left stopped after removing watchpoint", tid)
		}
	}
	if err := d.Pause(); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if err := d.Detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
}
func TestWatchSetTooManyThreadsRefusesBeforeStopping(t *testing.T) {
	d := NewDebugger()
	d.PID = os.Getpid()
	d.Start, _ = ProcStart(d.PID)
	for i := 1; i <= MaxHardwareWatchThreads+1; i++ {
		d.Threads[i] = false
	}
	err := d.WatchSet(0, 0x1000, 4, "write")
	if err == nil || !strings.Contains(err.Error(), "128 traced threads") {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(d.Threads) != MaxHardwareWatchThreads+1 {
		t.Fatal("watchpoint refused but modified threads")
	}
}
