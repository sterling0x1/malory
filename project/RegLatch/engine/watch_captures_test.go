//go:build linux && amd64

package engine

import (
	"encoding/binary"
	"encoding/hex"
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

// 0.1.3 (Malory N64 watch): a watch may keep many hits (max_hits) and read memory at each hit while the writing
// thread is still stopped (captures). Here the game writes a counter and, just before each write, a "saved PC"
// next to it; the capture of that PC at each hit must match the value written in the same step.
const capturesTargetC = `
#include <stdio.h>
#include <unistd.h>
volatile unsigned int value = 0, pc = 0;
int main(void) {
  setbuf(stdout, NULL);
  printf("%p\n", (void*)&value);
  fprintf(stderr, "%p\n", (void*)&pc);
  for (unsigned int i = 1;; i++) { pc = 0x80100000u + 4 * i; value = i; usleep(2000); }
}
`

func TestWatchKeepsManyHitsWithCaptures(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc unavailable")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "cap.c"), filepath.Join(dir, "cap")
	if err := os.WriteFile(src, []byte(capturesTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, addr := startDetached(t, dir, bin)
	defer syscall.Kill(pid, syscall.SIGKILL)
	d := NewDebugger()
	if err := d.Attach(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	pcAt := pcAddress(t, bin, addr)
	if err := d.WatchConfigure(5, 10, []WatchCapture{{Address: addr, Length: 4}, {Address: pcAt, Length: 4}}); err != nil {
		t.Fatal(err)
	}
	if err := d.WatchSet(0, addr, 4, "write"); err != nil {
		t.Fatal(err)
	}
	for wait := time.Now().Add(5 * time.Second); time.Now().Before(wait) && d.PID != 0; time.Sleep(10 * time.Millisecond) {
		d.PollWatchEvents()
		d.CheckTraceExpiry()
		_ = d.AutoDetachTrace()
	}
	var hits []DebugEvent
	for _, e := range d.Events {
		if e.Kind == "watchpoint" {
			hits = append(hits, e)
		}
	}
	if len(hits) != 5 {
		t.Fatalf("want 5 hits before the trace released itself, got %d", len(hits))
	}
	if d.PID != 0 {
		t.Fatal("trace did not release itself after max_hits")
	}
	var last uint32
	for _, e := range hits {
		if len(e.Captures) != 2 {
			t.Fatalf("captures %v", e.Captures)
		}
		v, _ := hex.DecodeString(e.Captures[0])
		p, _ := hex.DecodeString(e.Captures[1])
		value, saved := binary.LittleEndian.Uint32(v), binary.LittleEndian.Uint32(p)
		if value <= last {
			t.Fatalf("captured values must rise hit after hit: %d then %d", last, value)
		}
		last = value
		if saved != 0x80100000+4*value {
			t.Fatalf("capture at the hit: pc %08X does not belong to value %d (read after the thread moved on?)", saved, value)
		}
	}
	if d.WatchConfigure(0, 0, nil) != nil || d.maxHits() != MaxWatchHitsPerArm || d.armedFor() != MaxWatchArmedTime {
		t.Fatal("defaults (PC first-write trace) must come back")
	}
	if d.WatchConfigure(MaxWatchHitsLimit+1, 0, nil) == nil || d.WatchConfigure(1, 0, []WatchCapture{{Length: MaxWatchCaptureBytes + 1}}) == nil {
		t.Fatal("limits not enforced")
	}
}

// pcAddress: where the fixture's pc global is, from nm (-no-pie, so symbol addresses are absolute).
func pcAddress(t *testing.T, bin string, value uint64) uint64 {
	t.Helper()
	out, err := exec.Command("nm", bin).Output()
	if err != nil {
		t.Skip("nm unavailable")
	}
	syms := map[string]uint64{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			if v, err := strconv.ParseUint(f[0], 16, 64); err == nil {
				syms[f[2]] = v
			}
		}
	}
	if syms["value"] != value || syms["pc"] == 0 {
		t.Fatalf("symbols %v vs printed %X", syms, value)
	}
	return syms["pc"]
}
