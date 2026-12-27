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

// Fixture only READS the watched int; writes update a different variable.
// If access mode captures this, it demonstrates read-triggering capability.
const accessFixtureC = `
#include <stdio.h>
#include <unistd.h>
volatile int watched = 123;
volatile int sink = 0;
int main(void) {
 setbuf(stdout, NULL);
 printf("%p\n", (void*)&watched);
 for (;;) { sink += watched; usleep(1000); }
}`

func TestReadAccessWatchCapturesReadsAndAutoDetaches(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no cc")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "access.c")
	bin := filepath.Join(dir, "access")
	if err := os.WriteFile(src, []byte(accessFixtureC), 0600); err != nil {
		t.Fatal(err)
	}
	if output, err := exec.Command("cc", "-O0", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("compile: %v: %s", err, output)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	cmd := exec.Command(bin)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err = d.Attach(cmd.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if d.PID != 0 {
			_ = d.Detach()
		}
	}()
	if err = d.Continue(); err != nil {
		t.Fatal(err)
	}
	if err = d.WatchSet(0, addr, 4, "access"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) && d.PID != 0 {
		d.PollWatchEvents()
		if err = d.AutoDetachTrace(); err != nil {
			t.Fatal(err)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if d.PID != 0 {
		t.Fatalf("access trace failed to detach after hits=%d", d.WatchHits)
	}
	hits := 0
	for _, e := range d.Events {
		if e.Kind == "watchpoint" {
			hits++
			if !strings.Contains(e.Details, "access") {
				t.Fatalf("wrong mode: %+v", e)
			}
		}
	}
	if hits != MaxWatchHitsPerArm {
		t.Fatalf("expected %d access hits on read-only target, got %d", MaxWatchHitsPerArm, hits)
	}

}
