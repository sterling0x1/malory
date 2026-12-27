//go:build linux && amd64

package engine

import (
	"bufio"
	"bytes"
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

const patchFixtureC = `
#include <stdio.h>
#include <unistd.h>
__attribute__((noinline,used)) int dormant_code(int x) { return x + 8; }
int main(void) { setbuf(stdout,NULL); printf("%p\n", (void *)&dormant_code); for(;;) usleep(10000); }
`

func TestInstructionPatchPreviewApplyRestoreOnRunningChild(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("ptrace opt-in")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no compiler")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "fixture.c")
	bin := filepath.Join(dir, "fixture")
	if err := os.WriteFile(src, []byte(patchFixtureC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-O0", "-g", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("compile: %s %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command(bin)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	addr, err := strconv.ParseUint(strings.TrimSpace(line), 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err = d.Attach(child.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer d.Detach()
	if err = d.Continue(); err != nil {
		t.Fatal(err)
	}
	raw, err := Read(child.Process.Pid, addr, 15)
	if err != nil {
		t.Fatal(err)
	}
	instructions, err := Disassemble(raw, addr, 64, 1)
	if err != nil || len(instructions) == 0 {
		t.Fatalf("decode: %v", err)
	}
	ins := instructions[0]
	expected, err := PrepareInstructionPatch(ins.Bytes, "asm", "nop", addr)
	if err != nil {
		t.Fatal(err)
	}
	edit, err := d.CodePatchApplyChecked("instruction_1", addr, expected, ins.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	patched, err := Read(child.Process.Pid, addr, ins.Size)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.EqualFold(fmt.Sprintf("%X", patched), expected) {
		t.Fatalf("wrong applied code: %x", patched)
	}
	if _, err := d.CodePatchApplyChecked("same_id", addr, expected, ins.Bytes); err == nil {
		t.Fatal("stale original bytes accepted")
	}
	// A second ID must not stack a new patch on the same executable bytes.
	if _, err := d.CodePatchApplyChecked("overlapping_id", addr, ins.Bytes, expected); err == nil || !strings.Contains(err.Error(), "overlaps") {
		t.Fatalf("active overlap should be rejected, got %v", err)
	}
	if _, err := d.CodePatchRestore("instruction_1"); err != nil {
		t.Fatal(err)
	}
	restored, err := Read(child.Process.Pid, addr, ins.Size)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restored, raw[:ins.Size]) {
		t.Fatalf("wrong restored code: %x want %x", restored, raw[:ins.Size])
	}
	if edit.ID != "instruction_1" {
		t.Fatalf("wrong patch ID %s", edit.ID)
	}
	// Editing the same instruction after a successful restore must work.
	if _, err := d.CodePatchApplyChecked("instruction_1", addr, expected, ins.Bytes); err != nil {
		t.Fatalf("reapply after restore: %v", err)
	}
	if _, err := d.CodePatchRestore("instruction_1"); err != nil {
		t.Fatalf("restore re-applied patch: %v", err)
	}
	time.Sleep(30 * time.Millisecond)
	if d.PID != child.Process.Pid {
		t.Fatal("debugger unexpectedly detached")
	}
}
