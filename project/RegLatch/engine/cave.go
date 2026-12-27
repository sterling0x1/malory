//go:build linux && amd64

package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"syscall"

	"github.com/sterling0x1/reglatch/x86asm"
)

// Code caves (RegLatch 0.1.4, Malory 0.9.4-alpha.69).
//
// A shared function (a game's "take damage" routine used by the player and every enemy) can be patched for ONE
// object: the selected instruction is replaced by a 5-byte jump to a cave that compares a register (the object the
// routine is working on) and runs or skips that instruction accordingly:
//
//	hook:  jmp cave ; nop...                 (over the selected instruction and the ones after it, >= 5 bytes)
//	cave:  lea rsp,[rsp-128] ; push S        (S = rax, or rcx when the register is rax; below the red zone)
//	       mov S, value ; cmp REG, S         (or cmp qword [REG], S: the object's type pointer)
//	       pop S ; lea rsp,[rsp+128]         (neither changes the flags)
//	       je/jne skip                       (skip the selected instruction for the matching object, or for the others)
//	       <selected instruction>
//	skip:  <the other moved instructions>
//	       jmp hook+moved
//
// The cave is memory the game itself maps (an mmap system call run on a paused game thread, within +-2 GiB of the
// hook so rel32 jumps reach). Moved instructions must not be relative (jumps, calls, RIP-relative operands). A
// thread paused inside the moved bytes is moved to the same instruction in the cave. Restoring (CodePatchRestore)
// puts the original bytes back; the cave stays mapped, so a thread still in it simply jumps back.

const (
	caveSize     = 4096
	caveRedZone  = 128
	sysMmap      = 9
	sysMunmap    = 11
	mapPrivAnon  = 0x22
	mapNoReplace = 0x100000 // MAP_FIXED_NOREPLACE (Linux 4.17+)
	protRWX      = 7
)

// CaveSpec is one code-cave patch request.
type CaveSpec struct {
	ID       string
	Hook     uint64
	Register string // the register holding the object, e.g. "r9"
	Match    string // "address": REG == Value; "type": qword [REG] == Value
	Value    uint64
	When     string // "match": skip the instruction for the matching object; "other": skip it for every other one
}

var caveRegs = map[string]int{"rax": 0, "rcx": 1, "rdx": 2, "rbx": 3, "rsp": 4, "rbp": 5, "rsi": 6, "rdi": 7,
	"r8": 8, "r9": 9, "r10": 10, "r11": 11, "r12": 12, "r13": 13, "r14": 14, "r15": 15}

// cmpRegReg encodes cmp REG, S (both 64-bit): REX.W 39 /r with REG in r/m and S in reg.
func cmpRegReg(reg, s int) []byte {
	rex := byte(0x48)
	if reg >= 8 {
		rex |= 0x01
	}
	if s >= 8 {
		rex |= 0x04
	}
	return []byte{rex, 0x39, byte(0xC0 | (s&7)<<3 | reg&7)}
}

// cmpMemReg encodes cmp qword [REG], S.
func cmpMemReg(reg, s int) []byte {
	rex := byte(0x48)
	if reg >= 8 {
		rex |= 0x01
	}
	if s >= 8 {
		rex |= 0x04
	}
	switch reg & 7 {
	case 4: // rsp / r12 need a SIB byte
		return []byte{rex, 0x39, byte(0x04 | (s&7)<<3), 0x24}
	case 5: // rbp / r13 with mod 00 would be RIP-relative: use disp8 0
		return []byte{rex, 0x39, byte(0x45 | (s&7)<<3), 0x00}
	}
	return []byte{rex, 0x39, byte((s&7)<<3 | reg&7)}
}

func rel32(from, to uint64) ([]byte, error) {
	d := int64(to) - int64(from)
	if d < -(1<<31) || d >= 1<<31 {
		return nil, fmt.Errorf("0x%X is out of rel32 reach of 0x%X", to, from)
	}
	out := make([]byte, 4)
	binary.LittleEndian.PutUint32(out, uint32(int32(d)))
	return out, nil
}

// movable reports why an instruction cannot run from another address ("" when it can).
func movable(inst x86asm.Inst) string {
	switch inst.Op {
	case x86asm.JMP, x86asm.CALL, x86asm.RET, x86asm.LCALL, x86asm.LJMP, x86asm.LRET, x86asm.LOOP, x86asm.LOOPE,
		x86asm.LOOPNE, x86asm.JRCXZ, x86asm.JECXZ, x86asm.JCXZ, x86asm.INT, x86asm.SYSCALL:
		return "a jump, call or return"
	}
	if strings.HasPrefix(inst.Op.String(), "J") {
		return "a conditional jump"
	}
	for _, a := range inst.Args {
		switch v := a.(type) {
		case x86asm.Rel:
			return "a relative jump"
		case x86asm.Mem:
			if v.Base == x86asm.RIP {
				return "RIP-relative"
			}
		}
	}
	return ""
}

// CaveLayout is the planned patch: what moves, where every moved instruction lands in the cave.
type CaveLayout struct {
	Moved     []byte   // original bytes at the hook (whole instructions, >= 5)
	Starts    []int    // offset of each moved instruction at the hook
	CaveAt    []int    // offset of the same instruction in the cave
	Cave      []byte   // the cave image (for cave base `Base`)
	Hook      []byte   // jmp cave + nops, len(Moved)
	Base      uint64
	Mnemonics []string
}

// PlanCave builds the hook and the cave for code at `hook` (code = bytes read there) and a cave at `base`.
func PlanCave(spec CaveSpec, code []byte, base uint64) (*CaveLayout, error) {
	reg, ok := caveRegs[strings.ToLower(strings.TrimSpace(spec.Register))]
	if !ok {
		return nil, fmt.Errorf("unknown register %q", spec.Register)
	}
	if spec.Match != "address" && spec.Match != "type" {
		return nil, errors.New("match must be address or type")
	}
	if spec.When != "match" && spec.When != "other" {
		return nil, errors.New("when must be match or other")
	}
	if reg == 4 {
		return nil, errors.New("rsp cannot be the object register")
	}
	lay := &CaveLayout{Base: base}
	for off := 0; off < 5; {
		if off >= len(code) {
			return nil, errors.New("not enough code bytes read")
		}
		inst, err := x86asm.Decode(code[off:], 64)
		if err != nil || inst.Len == 0 {
			return nil, fmt.Errorf("cannot decode the instruction at +%d", off)
		}
		if why := movable(inst); why != "" {
			return nil, fmt.Errorf("the instruction at +%d (%s) is %s and cannot be moved into a cave", off,
				x86asm.IntelSyntax(inst, spec.Hook+uint64(off), nil), why)
		}
		lay.Starts = append(lay.Starts, off)
		lay.Mnemonics = append(lay.Mnemonics, x86asm.IntelSyntax(inst, spec.Hook+uint64(off), nil))
		off += inst.Len
		lay.Moved = code[:off]
	}
	scratch := 0
	if reg == 0 {
		scratch = 1
	}
	var c bytes.Buffer
	c.Write([]byte{0x48, 0x8D, 0x64, 0x24, 0x80})            // lea rsp,[rsp-128]
	c.WriteByte(byte(0x50 + scratch))                          // push S
	c.Write([]byte{0x48, byte(0xB8 + scratch)})                // mov S, imm64
	imm := make([]byte, 8)
	binary.LittleEndian.PutUint64(imm, spec.Value)
	c.Write(imm)
	if spec.Match == "address" {
		c.Write(cmpRegReg(reg, scratch))
	} else {
		c.Write(cmpMemReg(reg, scratch))
	}
	c.WriteByte(byte(0x58 + scratch))                          // pop S
	c.Write([]byte{0x48, 0x8D, 0xA4, 0x24, 0x80, 0, 0, 0})     // lea rsp,[rsp+128]
	first := lay.Starts[0]
	firstLen := len(lay.Moved)
	if len(lay.Starts) > 1 {
		firstLen = lay.Starts[1] - first
	}
	jcc := byte(0x84) // je: skip for the matching object
	if spec.When == "other" {
		jcc = 0x85 // jne: skip for every other object
	}
	c.Write([]byte{0x0F, jcc})
	skip := make([]byte, 4)
	binary.LittleEndian.PutUint32(skip, uint32(firstLen))
	c.Write(skip)
	lay.CaveAt = append(lay.CaveAt, c.Len())
	c.Write(lay.Moved[:firstLen])
	for i := 1; i < len(lay.Starts); i++ {
		lay.CaveAt = append(lay.CaveAt, c.Len()+lay.Starts[i]-lay.Starts[1])
	}
	c.Write(lay.Moved[firstLen:])
	back, err := rel32(base+uint64(c.Len())+5, spec.Hook+uint64(len(lay.Moved)))
	if err != nil {
		return nil, err
	}
	c.WriteByte(0xE9)
	c.Write(back)
	lay.Cave = c.Bytes()
	to, err := rel32(spec.Hook+5, base)
	if err != nil {
		return nil, err
	}
	lay.Hook = append([]byte{0xE9}, to...)
	for len(lay.Hook) < len(lay.Moved) {
		lay.Hook = append(lay.Hook, 0x90)
	}
	return lay, nil
}

// remoteSyscall runs one system call on a stopped thread: rip goes to a `syscall` instruction found in the game's
// executable memory, one single step runs it, the thread's registers are restored. The caller has stopped all threads.
func (d *Debugger) remoteSyscall(tid int, gadget uint64, nr uint64, args ...uint64) (uint64, error) {
	var orig syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &orig); err != nil {
		return 0, err
	}
	a := make([]uint64, 6)
	copy(a, args)
	r := orig
	r.Rip, r.Rax, r.Orig_rax = gadget, nr, ^uint64(0)
	r.Rdi, r.Rsi, r.Rdx, r.R10, r.R8, r.R9 = a[0], a[1], a[2], a[3], a[4], a[5]
	if err := syscall.PtraceSetRegs(tid, &r); err != nil {
		return 0, err
	}
	defer syscall.PtraceSetRegs(tid, &orig)
	for tries := 0; tries < 8; tries++ {
		if err := syscall.PtraceSingleStep(tid); err != nil {
			return 0, err
		}
		d.Threads[tid] = false
		var st syscall.WaitStatus
		if _, err := syscall.Wait4(tid, &st, waitWall, nil); err != nil {
			return 0, err
		}
		if !st.Stopped() {
			delete(d.Threads, tid)
			return 0, errors.New("the thread ended during the system call")
		}
		d.Threads[tid] = true
		var now syscall.PtraceRegs
		if err := syscall.PtraceGetRegs(tid, &now); err != nil {
			return 0, err
		}
		if now.Rip == gadget+2 {
			return now.Rax, nil
		}
		if st.StopSignal() != syscall.SIGTRAP && st.StopSignal() != syscall.SIGSTOP {
			d.Signals[tid] = int(st.StopSignal()) // keep it for the game, deliver on resume
		}
	}
	return 0, errors.New("the system call did not complete")
}

// syscallGadget finds a `syscall` (0F 05) instruction in the game's executable file mappings.
func syscallGadget(pid int) (uint64, error) {
	maps, err := Maps(pid)
	if err != nil {
		return 0, err
	}
	for _, m := range maps {
		if len(m.Perm) < 3 || m.Perm[2] != 'x' || m.Path == "" || strings.HasPrefix(m.Path, "[") {
			continue
		}
		size := m.End - m.Start
		if size > 1<<20 {
			size = 1 << 20
		}
		buf, err := Read(pid, m.Start, int(size))
		if err != nil {
			continue
		}
		if i := bytes.Index(buf, []byte{0x0F, 0x05}); i >= 0 {
			return m.Start + uint64(i), nil
		}
	}
	return 0, errors.New("no syscall instruction found in the game's code")
}

// allocNear maps caveSize bytes of RWX memory within +-2 GiB of `near` (MAP_FIXED_NOREPLACE at nearby hints).
func (d *Debugger) allocNear(tid int, near uint64) (uint64, error) {
	gadget, err := syscallGadget(d.PID)
	if err != nil {
		return 0, err
	}
	for step := uint64(1); step <= 24; step++ {
		for _, sign := range []int64{-1, 1} {
			hint := int64(near&^0xFFFF) + sign*int64(step)*0x4000000 // 64 MiB steps, up to 1.5 GiB away
			if hint <= 0x10000 {
				continue
			}
			got, err := d.remoteSyscall(tid, gadget, sysMmap, uint64(hint), caveSize, protRWX, mapPrivAnon|mapNoReplace,
				^uint64(0), 0)
			if err != nil {
				return 0, err
			}
			if int64(got) < 0 && int64(got) > -4096 {
				continue // that range is taken
			}
			if d0, e := rel32(near, got); e == nil && d0 != nil {
				if _, e2 := rel32(got+caveSize, near); e2 == nil {
					return got, nil
				}
			}
			_, _ = d.remoteSyscall(tid, gadget, sysMunmap, got, caveSize)
		}
	}
	return 0, errors.New("no free memory within 2 GiB of the code for a cave")
}

// CaveApply hooks spec.Hook into a new cave (see the top of this file).
func (d *Debugger) CaveApply(spec CaveSpec) (result map[string]any, resultErr error) {
	if err := d.assert(); err != nil {
		return nil, err
	}
	if spec.ID == "" {
		return nil, errors.New("missing patch ID")
	}
	if p := d.CodePatches[spec.ID]; p != nil && p.Enabled {
		return nil, errors.New("this instruction is already patched; undo it first")
	}
	if len(d.Watchpoints) > 0 {
		return nil, errors.New("disarm watchpoints before patching code")
	}
	wasRunning := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return nil, err
	}
	if wasRunning {
		defer func() {
			if d.PID != 0 {
				if err := d.Continue(); err != nil {
					d.emergencyRelease()
					if resultErr == nil {
						resultErr = fmt.Errorf("cannot resume the game after the cave patch; debugger released: %w", err)
					}
				}
			}
		}()
	}
	tid, err := d.anyStopped()
	if err != nil {
		return nil, err
	}
	code := make([]byte, 32)
	if _, err := syscall.PtracePeekText(tid, uintptr(spec.Hook), code); err != nil {
		return nil, err
	}
	if spec.Match == "type" {
		// Value names the object (the register's value at a hit); its type is the qword at its start.
		raw, err := Read(d.PID, spec.Value, 8)
		if err != nil {
			return nil, fmt.Errorf("cannot read the object's type at 0x%X: %w", spec.Value, err)
		}
		spec.Value = binary.LittleEndian.Uint64(raw)
	}
	if _, err := PlanCave(spec, code, spec.Hook); err != nil { // validate before mapping anything
		return nil, err
	}
	base, err := d.allocNear(tid, spec.Hook)
	if err != nil {
		return nil, err
	}
	lay, err := PlanCave(spec, code, base)
	if err != nil {
		return nil, err
	}
	if err := Write(d.PID, base, lay.Cave); err != nil {
		return nil, fmt.Errorf("could not write the cave: %w", err)
	}
	check, err := Read(d.PID, base, len(lay.Cave))
	if err != nil || !bytes.Equal(check, lay.Cave) {
		return nil, errors.New("cave readback failed")
	}
	// A thread paused inside the moved instructions continues at the same instruction in the cave.
	for t, stopped := range d.Threads {
		if !stopped {
			continue
		}
		var r syscall.PtraceRegs
		if syscall.PtraceGetRegs(t, &r) != nil {
			continue
		}
		if r.Rip > spec.Hook && r.Rip < spec.Hook+uint64(len(lay.Moved)) {
			moved := false
			for i, s := range lay.Starts {
				if spec.Hook+uint64(s) == r.Rip {
					r.Rip = base + uint64(lay.CaveAt[i])
					moved = syscall.PtraceSetRegs(t, &r) == nil
				}
			}
			if !moved {
				return nil, fmt.Errorf("thread %d is stopped in the middle of an instruction there; try again", t)
			}
		}
	}
	if _, err := syscall.PtracePokeText(tid, uintptr(spec.Hook), lay.Hook); err != nil {
		return nil, err
	}
	verify := make([]byte, len(lay.Hook))
	if _, err := syscall.PtracePeekText(tid, uintptr(spec.Hook), verify); err != nil || !bytes.Equal(verify, lay.Hook) {
		_, _ = syscall.PtracePokeText(tid, uintptr(spec.Hook), lay.Moved)
		return nil, errors.New("hook readback failed; original bytes put back")
	}
	p := Patch{ID: spec.ID, Address: spec.Hook, Original: hex.EncodeToString(lay.Moved),
		Replacement: hex.EncodeToString(lay.Hook), Enabled: true}
	d.CodePatches[spec.ID] = &p
	d.log(DebugEvent{TID: tid, Kind: "cave", Details: fmt.Sprintf("0x%X -> cave 0x%X", spec.Hook, base)})
	return map[string]any{"id": spec.ID, "address": fmt.Sprintf("0x%X", spec.Hook), "cave": fmt.Sprintf("0x%X", base),
		"before": p.Original, "after": p.Replacement, "moved": lay.Mnemonics, "value": fmt.Sprintf("0x%X", spec.Value),
		"cave_bytes": hex.EncodeToString(lay.Cave)}, nil
}
