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
)

func TestNativeScanRoundTrip(t *testing.T) {
	if os.Getenv("REROLLPLUS_PTRACE_TEST") != "1" {
		t.Skip("integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no cc")
	}
	root := t.TempDir()
	src := filepath.Join(root, "target.c")
	bin := filepath.Join(root, "target")
	if err := os.WriteFile(src, []byte(testTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := exec.Command(cc, "-g", "-O0", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("build: %v: %s", err, data)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	target := exec.Command(bin)
	out, err := target.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = target.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = target.Process.Kill(); _ = target.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatal(line)
	}
	addr, err := strconv.ParseUint(fields[0], 0, 64)
	if err != nil {
		t.Fatal(err)
	}
	d := NewDebugger()
	if err = d.Attach(target.Process.Pid); err != nil {
		t.Fatal(err)
	}
	defer d.Detach()
	b, _ := Encode("i32", "123456789")
	if err = Write(target.Process.Pid, addr, b); err != nil {
		t.Fatal(err)
	}
	var scanner Scanner
	result, err := scanner.First(target.Process.Pid, "i32", "equal", "123456789", "")
	if err != nil {
		t.Fatal(err)
	}
	if result.Count == 0 {
		t.Fatal("target value not found")
	}
	newValue, _ := Encode("i32", "987654321")
	if err = Write(target.Process.Pid, addr, newValue); err != nil {
		t.Fatal(err)
	}
	result, err = scanner.Next("equal", "987654321", "")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, candidate := range scanner.Found {
		if candidate.Addr == addr {
			found = true
		}
	}
	if !found {
		t.Fatalf("target address 0x%X missing from next scan (count=%d)", addr, result.Count)
	}
	patches := NewPatchBook()
	p, err := patches.Apply(target.Process.Pid, "test", addr, "01000000")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled {
		t.Fatal("patch not enabled")
	}
	if _, err = patches.Restore(target.Process.Pid, "test"); err != nil {
		t.Fatal(err)
	}
}
