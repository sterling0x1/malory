package engine

import (
	"os"
	"os/exec"
	"runtime"
	"testing"
)

func TestDebuggerAttachDetach(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("requires opt-in: REROLLPLUS_PTRACE_TEST=1")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target := exec.Command("/usr/bin/sleep", "4")
	if err := target.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Process.Kill(); _ = target.Wait() }()
	d := NewDebugger()
	if err := d.Attach(target.Process.Pid); err != nil {
		t.Fatalf("attach: %v", err)
	}
	defer d.Detach()
	if d.PID != target.Process.Pid {
		t.Errorf("wrong PID: %d", d.PID)
	}
	regs, err := d.Registers(target.Process.Pid)
	if err != nil {
		t.Fatalf("registers: %v", err)
	}
	if regs["rip"] == "" {
		t.Fatal("RIP not read")
	}
	if err := d.Step(target.Process.Pid); err != nil {
		t.Fatalf("step: %v", err)
	}
	if err := d.Continue(); err != nil {
		t.Fatalf("continue: %v", err)
	}
	if err := d.Pause(); err != nil {
		t.Fatalf("pause: %v", err)
	}
	if err := d.Detach(); err != nil {
		t.Fatalf("detach: %v", err)
	}
}
