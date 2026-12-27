//go:build linux && amd64

package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sterling0x1/reglatch/engine"
)

const codeRevisionFixture = `
#include <stdio.h>
#include <unistd.h>
__attribute__((naked,noinline,used)) void patchable(void) {
  __asm__ volatile(".byte 0xB8,0xFF,0xE0,0xF5,0x05; ret");
}
int main(void) {
  setbuf(stdout,NULL); printf("%p\n",(void*)&patchable);
  for(;;) usleep(10000);
}
`

func revisionRequest(action string, args map[string]any) Request {
	raw := make(map[string]json.RawMessage, len(args))
	for key, value := range args {
		encoded, _ := json.Marshal(value)
		raw[key] = encoded
	}
	return Request{Action: action, Args: raw}
}

func TestLiveInstructionRevisionRetainsFiveByteSlot(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace opt-in")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "fixture.c")
	bin := filepath.Join(dir, "fixture")
	if err := os.WriteFile(src, []byte(codeRevisionFixture), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-fcf-protection=none", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("compile fixture: %v %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command(bin)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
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
	s := NewServer()
	defer s.Shutdown()
	s.Pid = child.Process.Pid
	s.SelectedStart, err = engine.ProcStart(s.Pid)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.Debug.Attach(s.Pid); err != nil {
		t.Fatal(err)
	}
	if err = s.Debug.Continue(); err != nil {
		t.Fatal(err)
	}
	address := fmt.Sprintf("0x%X", addr)
	id := "asm_" + address
	original := []byte{0xB8, 0xFF, 0xE0, 0xF5, 0x05}
	preview := func(asm string) map[string]any {
		t.Helper()
		value, err := s.Handle(revisionRequest("code_instruction_preview", map[string]any{
			"id": id, "address": address, "mode": "asm", "text": asm,
		}))
		if err != nil {
			t.Fatalf("preview %q: %v", asm, err)
		}
		return value.(map[string]any)
	}
	apply := func(proposal map[string]any) {
		t.Helper()
		_, err := s.Handle(revisionRequest("code_instruction_patch", map[string]any{
			"id": id, "address": address, "before": proposal["before"], "after": proposal["after"],
		}))
		if err != nil {
			t.Fatalf("patch %s: %v", proposal["after"], err)
		}
	}
	assertBytes := func(expected []byte) {
		t.Helper()
		actual, err := engine.Read(s.Pid, addr, len(expected))
		if err != nil || !bytes.Equal(actual, expected) {
			t.Fatalf("unexpected patched bytes %x, want %x: %v", actual, expected, err)
		}
	}
	assertBytes(original)
	apply(preview("nop"))
	assertBytes([]byte{0x90, 0x90, 0x90, 0x90, 0x90})
	second := preview("mov eax, 0xffffff")
	if second["tracked"] != true || second["size"] != 5 {
		t.Fatalf("NOP revision must keep original five-byte span: %#v", second)
	}
	apply(second)
	assertBytes([]byte{0xB8, 0xFF, 0xFF, 0xFF, 0x00})
	if s.Debug.CodePatches[id].Original != "b8ffe0f505" {
		t.Fatal("revision overwrote original bytes")
	}
	if _, err := s.Handle(revisionRequest("code_instruction_patch", map[string]any{
		"id": id, "address": address, "before": "b8ffe0f505", "after": "9090909090",
	})); err == nil {
		t.Fatal("stale preview unexpectedly applied")
	}
	assertBytes([]byte{0xB8, 0xFF, 0xFF, 0xFF, 0x00})
	if _, err := s.Handle(revisionRequest("code_patch_restore", map[string]any{"id": id})); err != nil {
		t.Fatalf("restore: %v", err)
	}
	assertBytes(original)
	if s.Debug.CodePatches[id] != nil {
		t.Fatal("restore left stale patch ID")
	}
	apply(preview("mov eax, 0xffff"))
	assertBytes([]byte{0xB8, 0xFF, 0xFF, 0x00, 0x00})
	if _, err := s.Handle(revisionRequest("code_patch_restore", map[string]any{"id": id})); err != nil {
		t.Fatal(err)
	}
	assertBytes(original)
	time.Sleep(15 * time.Millisecond)
}
