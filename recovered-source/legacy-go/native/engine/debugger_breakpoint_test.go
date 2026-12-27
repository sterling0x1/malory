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

const testTargetC = `
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
volatile int hp = 100;
__attribute__((noinline)) void tick(void) { hp--; }
int main(void) { setbuf(stdout,NULL); printf("%p %p\n",(void*)&hp,(void*)&tick);for(;;){tick();usleep(20000);}return 0;}
`

func TestDebuggerBreakAndTrace(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("C compiler unavailable")
	}
	root := t.TempDir()
	src := filepath.Join(root, "target.c")
	bin := filepath.Join(root, "target")
	if err := os.WriteFile(src, []byte(testTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(cc, "-g", "-O0", "-fno-pie", "-no-pie", src, "-o", bin)
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("cc failed: %v %s", err, b)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target := exec.Command(bin)
	out, err := target.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := target.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Process.Kill(); _ = target.Wait() }()
	reader := bufio.NewReader(out)
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Fields(line)
	if len(parts) != 2 {
		t.Fatal("bad target address output: ", line)
	}
	hp, err := strconv.ParseUint(parts[0], 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	code, err := strconv.ParseUint(parts[1], 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err := d.Attach(target.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer d.Detach()
	if err := d.BreakpointSet(code); err != nil {
		t.Fatal("breakpoint set: ", err)
	}
	if err := d.Continue(); err != nil {
		t.Fatal("continue: ", err)
	}
	hit := false
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range d.Poll() {
			if e.Kind == "breakpoint" && e.Address == fmt.Sprintf("0x%X", code) {
				hit = true
			}
		}
		if hit {
			break
		}
		time.Sleep(time.Millisecond * 10)
	}
	if !hit {
		t.Fatal("breakpoint not hit")
	}
	if err := d.Step(target.Process.Pid); err != nil {
		t.Fatal("step: ", err)
	}
	if err := d.BreakpointRemove(code); err != nil {
		t.Fatal("remove: ", err)
	}
	if err := d.WatchSet(0, hp, 4, "write"); err != nil {
		t.Fatal("hardware watchpoint: ", err)
	}
	if err := d.Continue(); err != nil {
		t.Fatal("continue watch: ", err)
	}
	watchHit := false
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		for _, e := range d.Poll() {
			if e.Kind == "watchpoint" {
				watchHit = true
			}
		}
		if watchHit {
			break
		}
		time.Sleep(time.Millisecond * 10)
	}
	if !watchHit {
		t.Fatal("hardware watchpoint not hit")
	}
	if err := d.WatchRemove(0); err != nil {
		t.Fatal("remove watch: ", err)
	}
	codeBytes, err := Read(target.Process.Pid, code, 15)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Disassemble(codeBytes, code, 64, 1)
	if err != nil || len(decoded) == 0 {
		t.Fatal("cannot decode test code: ", err)
	}
	replacement, err := PrepareInstructionPatch(decoded[0].Bytes, "asm", "ret", code)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := d.CodePatchApplyChecked("nop_test", code, replacement, decoded[0].Bytes)
	if err != nil {
		t.Fatalf("patch executable: %v", err)
	}
	if !patch.Enabled {
		t.Fatal("code patch not enabled")
	}
	if _, err = d.CodePatchRestore("nop_test"); err != nil {
		t.Fatalf("restore executable: %v", err)
	}
}
