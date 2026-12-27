//go:build linux && amd64

package main

import (
	"os"
	"os/exec"
	"github.com/sterling0x1/reglatch/engine"
	"runtime"
	"testing"
)

func TestRPCDebugAttachDoesNotLeaveGamePaused(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command("/usr/bin/sleep", "6")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	s := NewServer()
	defer s.Shutdown()
	s.Pid = child.Process.Pid
	start, err := engine.ProcStart(s.Pid)
	if err != nil {
		t.Fatal(err)
	}
	s.SelectedStart = start
	if _, err := s.Handle(Request{Action: "debug_attach"}); err != nil {
		t.Fatal(err)
	}
	if s.Debug.PID != s.Pid {
		t.Fatalf("debugger not attached: %d", s.Debug.PID)
	}
	for tid, st := range s.Debug.Threads {
		if st {
			t.Fatalf("attach left thread %d ptrace-stopped", tid)
		}
	}
	if _, err := s.Handle(Request{Action: "debug_pause"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Handle(Request{Action: "debug_continue"}); err != nil {
		t.Fatal(err)
	}
	for tid, st := range s.Debug.Threads {
		if st {
			t.Fatalf("continue left thread %d ptrace-stopped", tid)
		}
	}
}
