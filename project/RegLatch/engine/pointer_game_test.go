//go:build linux && amd64

package engine

// Pointer scanner against testdata/pointer_game.c, a game-like process (Malory 0.9.4-alpha.72): a Wine-style
// Game.exe image, a large ELF .bss root, a noisy heap, and restarts with fresh ASLR. Set MALORY_POINTER_NOISE_MB
// for a heavier heap (default 32).

import (
	"bufio"
	"context"
	"time"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

type pointerGame struct {
	cmd       *exec.Cmd
	pid       int
	hp        uint64
	elfRoot   string
	peRoot    string
	exeName   string
	noiseObjs int
}

func buildPointerGame(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	exe := filepath.Join(dir, "pointer_game")
	out, err := exec.Command("cc", "-O1", "-fPIE", "-pie", "-o", exe, "testdata/pointer_game.c").CombinedOutput()
	if err != nil {
		t.Skipf("cannot build pointer_game: %v %s", err, out)
	}
	return exe
}

func startPointerGame(t *testing.T, exe string, noiseMB int) *pointerGame {
	t.Helper()
	dir := t.TempDir()
	cmd := exec.Command(exe, dir, strconv.Itoa(noiseMB))
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _, _ = cmd.Process.Wait() })
	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("pointer_game did not start: %v", err)
	}
	g := &pointerGame{cmd: cmd, pid: cmd.Process.Pid, exeName: filepath.Base(exe)}
	for _, field := range strings.Fields(line) {
		k, v, _ := strings.Cut(field, "=")
		switch k {
		case "hp":
			g.hp, _ = strconv.ParseUint(strings.TrimPrefix(v, "0x"), 16, 64)
		case "elf_root_off":
			g.elfRoot = strings.ToUpper(strings.TrimPrefix(v, "0x"))
		case "pe_root_off":
			g.peRoot = strings.ToUpper(strings.TrimPrefix(v, "0x"))
		case "noise_objects":
			g.noiseObjs, _ = strconv.Atoi(v)
		}
	}
	return g
}

func noiseMB() int {
	if n, err := strconv.Atoi(os.Getenv("MALORY_POINTER_NOISE_MB")); err == nil && n >= 0 {
		return n
	}
	return 32
}

func hasChain(chains []PointerChain, module, offset string, offsets ...string) bool {
	for _, c := range chains {
		if c.Module == module && strings.EqualFold(c.ModuleOffset, "0x"+offset) && strings.Join(c.Offsets, ",") == strings.Join(offsets, ",") {
			return true
		}
	}
	return false
}

func describe(r PointerChainResult) string {
	return fmt.Sprintf("%d chains (%d total), %.0f MiB per level of %.0f eligible, %d modules, levels %d, truncated=%v (%s)",
		len(r.Chains), r.Total, float64(r.BytesScanned)/(1<<20), float64(r.EligibleBytes)/(1<<20), r.Modules, r.DepthScanned,
		r.Truncated, r.Reason)
}

func TestPointerGameFindsWineAndBssRootsAndSurvivesRestart(t *testing.T) {
	exe := buildPointerGame(t)
	noise := noiseMB()
	first := startPointerGame(t, exe, noise)
	store := filepath.Join(t.TempDir(), "candidates.json")
	start := time.Now()
	res, err := SearchPointerChains(context.Background(), first.pid, PointerChainRequest{Address: first.hp, MaxDepth: 4,
		MaxOffset: 0x1000, SaveTo: store}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("noise %d MiB (%d objects): %s in %v", noise, first.noiseObjs, describe(res), time.Since(start).Round(time.Millisecond))
	if res.Truncated {
		t.Logf("note: %s", res.Reason)
	}
	saved, err := LoadPointerCandidates(store)
	if err != nil {
		t.Fatal(err)
	}
	if !hasChain(saved.Chains, first.exeName, first.elfRoot, "0x30", "0x8", "0x18C") {
		t.Fatalf("ELF .bss root %s+0x%s missing", first.exeName, first.elfRoot)
	}
	if !hasChain(saved.Chains, "Game.exe", first.peRoot, "0x30", "0x8", "0x18C") {
		t.Fatalf("Wine-style Game.exe+0x%s root missing", first.peRoot)
	}
	if res.Chains[0].Module != "Game.exe" && res.Chains[0].Module != first.exeName {
		t.Fatalf("a game module should rank first, got %s", res.Chains[0].Module)
	}

	// Restart: new heap, new ASLR. Keep the candidates that land on the new HP.
	_ = first.cmd.Process.Kill()
	_, _ = first.cmd.Process.Wait()
	second := startPointerGame(t, exe, noise)
	if second.hp == first.hp {
		t.Fatal("ASLR did not move the heap; restart proves nothing")
	}
	filtered, err := FilterPointerChains(second.pid, store, second.hp, 50)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("restart filter: %d -> %d", filtered.Before, filtered.Kept)
	if !hasChain(filtered.Chains, first.exeName, first.elfRoot, "0x30", "0x8", "0x18C") ||
		!hasChain(filtered.Chains, "Game.exe", first.peRoot, "0x30", "0x8", "0x18C") {
		t.Fatalf("true chains lost by the restart filter: %+v", filtered.Chains)
	}
	if filtered.Kept > 12 {
		t.Fatalf("restart filter kept %d chains; noise should not survive a restart", filtered.Kept)
	}
	checks := VerifyPointerChains(second.pid, filtered.Chains, second.hp)
	for _, c := range checks {
		if !c.Matches {
			t.Fatalf("kept chain does not land on the new HP: %+v", c)
		}
	}
}
