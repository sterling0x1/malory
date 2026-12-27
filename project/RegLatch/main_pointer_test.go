//go:build linux && amd64

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/sterling0x1/reglatch/engine"
)

// Exercises the real JSON action dispatch and background job lifecycle.
// The fixture is an ordinary child process and the test is opt-in because
// many CI/container runners restrict cross-process reads.
func TestPointerJSONActionsFinishAndVerify(t *testing.T) {
	if os.Getenv("MALORY_POINTER_V2_TEST") != "1" {
		t.Skip("opt-in process-memory integration")
	}
	bin := filepath.Join(t.TempDir(), "pointer-fixture")
	source := "engine/testdata/pointer_chain_target.c"
	if output, err := exec.Command("cc", "-O0", "-no-pie", "-o", bin, source).CombinedOutput(); err != nil {
		t.Fatalf("compile fixture: %s: %v", output, err)
	}
	child := exec.Command(bin)
	stdout, err := child.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var target uint64
	if _, err := fmt.Sscanf(strings.Fields(line)[0], "0x%X", &target); err != nil {
		t.Fatal(err)
	}
	s := NewServer()
	defer s.Shutdown()
	request := func(action string, args map[string]any) (any, error) {
		raw := make(map[string]json.RawMessage, len(args))
		for key, value := range args {
			data, _ := json.Marshal(value)
			raw[key] = data
		}
		return s.Handle(Request{Action: action, Args: raw})
	}
	_, err = request("select", map[string]any{"pid": child.Process.Pid})
	if err != nil {
		t.Fatal(err)
	}
	started := time.Now()
	value, err := request("pointer_chain_start", map[string]any{
		"address": fmt.Sprintf("0x%X", target), "pointer_size": 8, "max_depth": 3, "budget_mb": 64,
	})
	if err != nil {
		t.Fatal(err)
	}
	if time.Since(started) > 250*time.Millisecond {
		t.Fatal("background start blocked caller")
	}
	if value.(engine.PointerJobStatus).State != "scanning" {
		t.Fatalf("job did not start: %+v", value)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		value, err = request("pointer_chain_status", nil)
		if err != nil {
			t.Fatal(err)
		}
		status := value.(engine.PointerJobStatus)
		if status.State == "error" {
			t.Fatalf("scan failed: %s", status.Error)
		}
		if status.State == "done" {
			if status.Result == nil || len(status.Result.Chains) == 0 {
				t.Fatalf("completed without known pointer: %+v", status.Result)
			}
			value, err = request("pointer_chain_verify", map[string]any{"chains": status.Result.Chains})
			if err != nil {
				t.Fatal(err)
			}
			checks := value.([]engine.PointerChainCheck)
			for _, check := range checks {
				if check.Chain.ModulePath == bin && check.OK && check.Resolved == fmt.Sprintf("0x%X", target) {
					return
				}
			}
			t.Fatalf("no working fixture-root chain among %d results", len(checks))
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("background pointer scan did not finish")
}
