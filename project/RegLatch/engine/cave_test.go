//go:build linux && amd64

package engine

import (
	"bufio"
	"encoding/binary"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/sterling0x1/reglatch/x86asm"
)

// The Deck game (Malory 0.9.4-alpha.69): a shared damage routine
//
//	sub r10d, dword [rbp-0x4c] ; mov dword [rbp-0x60], r10d ; mov dword [r9+0x18c], r10d
//
// runs for the player and every enemy (r9 = the object). NOP stops all damage; the cave skips it for one object.

func decodeAll(t *testing.T, code []byte, at uint64) []string {
	t.Helper()
	var out []string
	for off := 0; off < len(code); {
		inst, err := x86asm.Decode(code[off:], 64)
		if err != nil {
			t.Fatalf("cave does not decode at +%d: %v (%s)", off, err, hex.EncodeToString(code))
		}
		out = append(out, x86asm.IntelSyntax(inst, at+uint64(off), nil))
		off += inst.Len
	}
	return out
}

func TestPlanCaveForTheDeckDamageRoutine(t *testing.T) {
	// sub r10d,[rbp-0x4c] ; mov [rbp-0x60],r10d ; mov [r9+0x18c],r10d
	code, _ := hex.DecodeString("442b55b4448955a04589918c010000" + strings.Repeat("90", 17))
	hook, base := uint64(0x7FB4E9FBC91C), uint64(0x7FB4E0000000)
	lay, err := PlanCave(CaveSpec{ID: "x", Hook: hook, Register: "r9", Match: "address", Value: 0x7FB400001234,
		When: "match"}, code, base)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(lay.Moved) != "442b55b4448955a0" {
		t.Fatalf("moved %x, want the sub and the first mov (8 bytes)", lay.Moved)
	}
	if lay.Hook[0] != 0xE9 || len(lay.Hook) != 8 || lay.Hook[5] != 0x90 || lay.Hook[7] != 0x90 {
		t.Fatalf("hook %x", lay.Hook)
	}
	got := strings.Join(decodeAll(t, lay.Cave, base), " | ")
	for _, want := range []string{"lea rsp, ptr [rsp-0x80]", "push rax", "mov rax, 0x7fb400001234", "cmp r9, rax",
		"pop rax", "lea rsp, ptr [rsp+0x80]", "jz ", "sub r10d, dword ptr [rbp-0x4c]", "mov dword ptr [rbp-0x60], r10d",
		"jmp 0x7fb4e9fbc924"} {
		if !strings.Contains(got, want) {
			t.Fatalf("cave %q lacks %q", got, want)
		}
	}
	if lay.CaveAt[1] != lay.CaveAt[0]+4 {
		t.Fatalf("second moved instruction at cave +%d, want +%d", lay.CaveAt[1], lay.CaveAt[0]+4)
	}
	// type match, the other objects, rax as the object register (scratch becomes rcx)
	lay, err = PlanCave(CaveSpec{ID: "x", Hook: hook, Register: "rax", Match: "type", Value: 1, When: "other"}, code, base)
	if err != nil {
		t.Fatal(err)
	}
	got = strings.Join(decodeAll(t, lay.Cave, base), " | ")
	for _, want := range []string{"push rcx", "cmp qword ptr [rax], rcx", "jnz ", "pop rcx"} {
		if !strings.Contains(got, want) {
			t.Fatalf("cave %q lacks %q", got, want)
		}
	}
	for _, reg := range []string{"rbp", "r13", "r12", "rbx"} {
		lay, err = PlanCave(CaveSpec{ID: "x", Hook: hook, Register: reg, Match: "type", Value: 1, When: "match"}, code, base)
		if err != nil {
			t.Fatal(err)
		}
		if got = strings.Join(decodeAll(t, lay.Cave, base), " | "); !strings.Contains(got, "cmp qword ptr ["+reg) {
			t.Fatalf("%s: %q", reg, got)
		}
	}
}

func TestPlanCaveRefusesRelativeCode(t *testing.T) {
	for name, code := range map[string]string{
		"rip-relative": "8b0500000000" + "90909090",   // mov eax,[rip+0]
		"jump":         "eb00" + "9090909090",         // jmp +0
		"call":         "e800000000" + "90",           // call
		"jcc":          "4885c0" + "7500" + "909090", // test rax,rax ; jnz
	} {
		raw, _ := hex.DecodeString(code)
		if _, err := PlanCave(CaveSpec{ID: "x", Hook: 0x1000, Register: "r9", Match: "address", When: "match"}, raw,
			0x2000); err == nil {
			t.Fatalf("%s: moved relative code into a cave", name)
		}
	}
	if _, err := PlanCave(CaveSpec{ID: "x", Hook: 0x1000, Register: "rsp", Match: "address", When: "match"},
		[]byte{0x90, 0x90, 0x90, 0x90, 0x90}, 0x2000); err == nil {
		t.Fatal("rsp accepted")
	}
}

const caveFixtureC = `
#include <stdio.h>
#include <stdint.h>
#include <unistd.h>
struct obj { const void *type; char pad[0x18c - 8]; int32_t hp; };
static const int PLAYER_T = 1, ENEMY_T = 2;
struct obj player = { &PLAYER_T, {0}, 1000000 }, enemy = { &ENEMY_T, {0}, 1000000 }, enemy2 = { &ENEMY_T, {0}, 1000000 };
void damage(struct obj *o, int d);
__asm__(".globl damage\n.type damage,@function\ndamage:\n"
        " mov %rdi, %r9\n mov 0x18c(%r9), %r10d\n"
        " sub %esi, %r10d\n mov %r10d, 0x18c(%r9)\n ret\n");
int main(void) {
    setbuf(stdout, NULL);
    printf("%p %p %p %p\n", (void *)&damage, (void *)&player, (void *)&enemy, (void *)&enemy2);
    for (;;) { damage(&player, 1); damage(&enemy, 1); damage(&enemy2, 1); usleep(200); }
}
`

func TestCaveSkipsDamageForOneObjectOnARunningChild(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace opt-in")
	}
	if _, err := exec.LookPath("cc"); err != nil {
		t.Skip("no compiler")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "cave.c"), filepath.Join(dir, "cave")
	if err := os.WriteFile(src, []byte(caveFixtureC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cc", "-O1", "-fno-pie", "-no-pie", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("compile: %s %s", err, out)
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	child := exec.Command(bin)
	out, _ := child.StdoutPipe()
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = child.Process.Kill(); _ = child.Wait() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	var addrs []uint64
	for _, f := range strings.Fields(line) {
		v, _ := strconv.ParseUint(f, 0, 64)
		addrs = append(addrs, v)
	}
	fn, player, enemy, enemy2 := addrs[0], addrs[1], addrs[2], addrs[3]
	pid := child.Process.Pid
	hp := func(obj uint64) int32 {
		raw, err := Read(pid, obj+0x18c, 4)
		if err != nil {
			t.Fatal(err)
		}
		return int32(binary.LittleEndian.Uint32(raw))
	}
	falling := func(obj uint64) bool {
		a := hp(obj)
		time.Sleep(60 * time.Millisecond)
		return hp(obj) < a
	}
	d := NewDebugger()
	if err = d.Attach(pid); err != nil {
		t.Fatal(err)
	}
	defer d.Detach()
	if err = d.Continue(); err != nil {
		t.Fatal(err)
	}
	hook := fn + 3 + 7 // after mov r9,rdi and mov r10d,[r9+0x18c]: the sub
	res, err := d.CaveApply(CaveSpec{ID: "cave1", Hook: hook, Register: "r9", Match: "address", Value: player,
		When: "match"})
	if err != nil {
		t.Fatal(err)
	}
	cave, _ := strconv.ParseUint(strings.TrimPrefix(res["cave"].(string), "0x"), 16, 64)
	if dist := int64(cave) - int64(hook); dist < -(1<<31) || dist >= 1<<31 {
		t.Fatalf("cave 0x%X out of rel32 reach of 0x%X", cave, hook)
	}
	if falling(player) {
		t.Fatal("the player still takes damage")
	}
	if !falling(enemy) || !falling(enemy2) {
		t.Fatal("enemies stopped taking damage too")
	}
	if _, err = d.CodePatchRestore("cave1"); err != nil {
		t.Fatal(err)
	}
	if !falling(player) {
		t.Fatal("restore did not bring damage back")
	}
	// by type: the player's class pointer; enemies share another one
	if _, err = d.CaveApply(CaveSpec{ID: "cave2", Hook: hook, Register: "r9", Match: "type", Value: player,
		When: "match"}); err != nil {
		t.Fatal(err)
	}
	if falling(player) || !falling(enemy) {
		t.Fatal("type match: wrong objects skipped")
	}
	if _, err = d.CodePatchRestore("cave2"); err != nil {
		t.Fatal(err)
	}
	// the inverse: only the player is damaged (every other object skipped)
	if _, err = d.CaveApply(CaveSpec{ID: "cave3", Hook: hook, Register: "r9", Match: "address", Value: player,
		When: "other"}); err != nil {
		t.Fatal(err)
	}
	if !falling(player) || falling(enemy) || falling(enemy2) {
		t.Fatal("when=other: wrong objects skipped")
	}
	if _, err = d.CodePatchRestore("cave3"); err != nil {
		t.Fatal(err)
	}
	if !falling(enemy) {
		t.Fatal("final restore failed")
	}
}
