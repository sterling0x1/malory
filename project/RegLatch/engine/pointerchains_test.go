//go:build linux && amd64

package engine

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestPointerRegionMappingAndWidth(t *testing.T) {
	maps := []Region{{Start: 0x10000, End: 0x18000, Perm: "rw-p"}, {Start: 0x20000, End: 0x28000, Perm: "rw-p"}}
	if candidateRegion(maps, 0x20001) == nil || candidateRegion(maps, 0x18000) != nil {
		t.Fatal("half-open mapped region lookup failed")
	}
	if got := pointerValue([]byte{0x34, 0x12, 0, 0, 0xFF, 0xEE, 0xDD, 0xCC}, 0, 4); got != 0x1234 {
		t.Fatalf("32-bit pointer = 0x%X", got)
	}
	if got := pointerValue([]byte{0x34, 0x12, 0, 0, 0xFF, 0xEE, 0xDD, 0xCC}, 0, 8); got != 0xCCDDEEFF00001234 {
		t.Fatalf("64-bit pointer = 0x%X", got)
	}
}

func TestPointerOptionsBounded(t *testing.T) {
	r := PointerChainRequest{MaxDepth: 100, BudgetMB: 1 << 20, MaxFrontier: 9000000, MaxResults: 5000, PointerSize: 3}.normalized()
	if r.MaxDepth != 7 || r.BudgetMB != 32768 || r.MaxFrontier != 300000 || r.MaxResults != 200 || r.PointerSize != 0 {
		t.Fatalf("unsafe bounds: %+v", r)
	}
}

func TestPointerJobCancellationIsNonBlocking(t *testing.T) {
	maps, err := Maps(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	var addr uint64
	for _, r := range maps {
		if len(r.Perm) >= 2 && r.Perm[:2] == "rw" {
			addr = r.Start
			break
		}
	}
	if addr == 0 {
		t.Fatal("no writable test region")
	}
	job := StartPointerJob(os.Getpid(), PointerChainRequest{Address: addr, BudgetMB: 512})
	job.Cancel()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		status := job.Status()
		if status.State == "cancelled" {
			return
		}
		if status.State == "error" {
			t.Fatalf("cancel turned into an error: %s", status.Error)
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("cancelled scan did not finish promptly")
}

func TestPointerChainIncludesGameRootDespiteLibraryNoise(t *testing.T) {
	testPointerFixture(t, "testdata/pointer_chain_target.c", 8)
}

func TestPointerChainSupports32BitSlot(t *testing.T) {
	testPointerFixture(t, "testdata/pointer_chain_target_32.c", 4)
}

func testPointerFixture(t *testing.T, source string, width int) {
	if os.Getenv("MALORY_POINTER_V2_TEST") != "1" {
		t.Skip("opt-in fixture requiring child process memory reads")
	}
	fixture := filepath.Join(t.TempDir(), "fixture")
	if output, err := exec.Command("cc", "-O0", "-no-pie", "-o", fixture, source).CombinedOutput(); err != nil {
		t.Fatalf("compile fixture: %s: %v", output, err)
	}
	child := exec.Command(fixture)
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
	fields := strings.Fields(line)
	if len(fields) != 2 {
		t.Fatalf("fixture output %q", line)
	}
	target, err := strconv.ParseUint(strings.TrimPrefix(fields[0], "0x"), 16, 64)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	res, err := SearchPointerChains(ctx, child.Process.Pid, PointerChainRequest{
		Address: target, MaxDepth: 3, MaxOffset: 0x1000, BudgetMB: 64, MaxResults: 32, PointerSize: width,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Chains) == 0 {
		t.Fatalf("missed known static chain, scan: %+v", res.PointerChainProgress)
	}
	var rooted *PointerChain
	for i := range res.Chains {
		if filepath.Base(res.Chains[i].ModulePath) == "fixture" {
			rooted = &res.Chains[i]
			break
		}
	}
	if rooted == nil {
		t.Fatalf("game root not in top %d results; first=%+v", len(res.Chains), res.Chains[0])
	}
	if rooted.Depth != 1 {
		t.Fatalf("game root chain depth %d", rooted.Depth)
	}
	checks := VerifyPointerChains(child.Process.Pid, []PointerChain{*rooted}, target)
	if len(checks) != 1 || !checks[0].OK || !checks[0].Matches || checks[0].Resolved != fmt.Sprintf("0x%X", target) {
		t.Fatalf("verification failed: %+v", checks)
	}
	t.Logf("scanned %d/%d bytes per level, returned %d chains; game root %s + %s",
		res.BytesScanned, res.EligibleBytes, len(res.Chains), rooted.Module, rooted.ModuleOffset)
}
