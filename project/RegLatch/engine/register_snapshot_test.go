//go:build linux && amd64

package engine

import (
	"encoding/json"
	"syscall"
	"testing"
)

func TestRegisterSnapshotIsIndependentOfLivePtraceBuffer(t *testing.T) {
	r := &syscall.PtraceRegs{Rax: 875, R8: 42, Rip: 0x123456789, Eflags: 0x202}
	snapshot := snapshotRegisters(77, r)
	r.Rax = 99
	r.Rip = 0
	if snapshot["rax"] != "0x36B" || snapshot["rip"] != "0x123456789" || snapshot["r8"] != "0x2A" || snapshot["tid"] != "77" {
		t.Fatalf("captured values changed with live registers: %#v", snapshot)
	}
	event := DebugEvent{Kind: "watchpoint", TID: 77, RIP: snapshot["rip"], Registers: snapshot}
	raw, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	var decoded DebugEvent
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Registers["rax"] != "0x36B" || decoded.Registers["eflags"] != "0x202" {
		t.Fatalf("JSON event loses the captured register snapshot: %s", raw)
	}
}

func TestCaptureRegisterNames(t *testing.T) {
	r := &syscall.PtraceRegs{Rsp: 0x1000, Fs_base: 0x2000}
	if v, ok := captureRegister(r, "rsp"); !ok || v != 0x1000 {
		t.Fatal("rsp")
	}
	if v, ok := captureRegister(r, "fs_base"); !ok || v != 0x2000 {
		t.Fatal("fs_base")
	}
	if _, ok := captureRegister(r, "xmm0"); ok {
		t.Fatal("xmm0 is not a capture register")
	}
}
