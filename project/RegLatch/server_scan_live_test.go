//go:build linux && amd64

package main

import (
	"bufio"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"github.com/sterling0x1/reglatch/engine"
	"strings"
	"testing"
)

func TestServerPausesScansAndResumesRealProcess(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("no C compiler")
	}
	tmp := t.TempDir()
	src := filepath.Join(tmp, "scan.c")
	bin := filepath.Join(tmp, "scan-child")
	program := `#include <stdio.h>
#include <unistd.h>
volatile int money = 987654321;
int main(){printf("ready\\n");fflush(stdout);while(1){usleep(50000);}}`
	// Raw source contains a literal newline escape for printf.
	program = strings.ReplaceAll(program, `\\n`, `\n`)
	if err := os.WriteFile(src, []byte(program), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O0", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc %v %s", err, out)
	}
	child := exec.Command(bin)
	out, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(line) != "ready" {
		t.Fatalf("unexpected child output: %q", line)
	}
	session := NewServer()
	defer session.Shutdown()
	start, err := engine.ProcStart(child.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	session.Pid = child.Process.Pid
	session.SelectedStart = start
	value, err := session.Handle(req("scan_first", map[string]any{"type": "i32", "mode": "equal", "value": "987654321", "budget_mb": 256, "max_matches": 10000, "regions": "all"}))
	if err != nil {
		t.Fatal(err)
	}
	result, ok := value.(engine.ScanResult)
	if !ok {
		t.Fatalf("bad response type %T", value)
	}
	if !result.Paused || result.Count < 1 || result.ReadBytes == 0 {
		t.Fatalf("scan response %+v", result)
	}
	state, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", child.Process.Pid))
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(state), "\n") {
		if strings.HasPrefix(line, "State:") && strings.Contains(line, "stopped") {
			t.Fatalf("game remained stopped after scan: %s", line)
		}
	}
}
