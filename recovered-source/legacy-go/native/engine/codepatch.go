package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"syscall"
)

// Executable-memory patches require a stopped debugger session.
// Do not patch live executable memory while other threads run.
// CodePatchApplyChecked applies a temporary executable patch only if the
// executable bytes still match the selected disassembled instruction. Running
// tracees are resumed on every successful/failed code-patch path.
func (d *Debugger) CodePatchApplyChecked(id string, addr uint64, hexData, expectedHex string) (patch Patch, resultErr error) {
	if err := d.assert(); err != nil {
		return Patch{}, err
	}
	if id == "" {
		return Patch{}, errors.New("missing patch ID")
	}
	if len(d.Watchpoints) > 0 {
		return Patch{}, errors.New("disarm watchpoints before patching code")
	}
	if prior, ok := d.CodePatches[id]; ok && prior.Enabled {
		return Patch{}, errors.New("patch already active; restore it before editing again")
	}
	replacement, err := hex.DecodeString(hexData)
	if err != nil || len(replacement) < 1 || len(replacement) > 64 {
		return Patch{}, errors.New("patch requires 1..64 valid hex bytes")
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != len(replacement) {
		return Patch{}, errors.New("expected original bytes must be supplied and match patch length")
	}
	maps, err := Maps(d.PID)
	if err != nil {
		return Patch{}, err
	}
	executable := false
	for _, r := range maps {
		if addr >= r.Start && addr+uint64(len(replacement)) <= r.End && len(r.Perm) >= 3 && r.Perm[2] == 'x' {
			executable = true
			break
		}
	}
	if !executable {
		return Patch{}, errors.New("selected code address is not executable")
	}
	// A separate patch ID must not overwrite active patched bytes or its
	// restore record. Partial overlaps are just as unsafe as the same address.
	end := addr + uint64(len(replacement))
	for _, existing := range d.CodePatches {
		if !existing.Enabled {
			continue
		}
		existingBytes, decodeErr := hex.DecodeString(existing.Replacement)
		if decodeErr != nil || len(existingBytes) == 0 {
			return Patch{}, errors.New("active patch has invalid replacement bytes; detach safely")
		}
		otherEnd := existing.Address + uint64(len(existingBytes))
		if addr < otherEnd && existing.Address < end {
			return Patch{}, fmt.Errorf("code overlaps active patch %q; restore that patch first", existing.ID)
		}
	}
	wasRunning := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return Patch{}, err
	}
	if wasRunning {
		defer func() {
			if d.PID != 0 {
				if err := d.Continue(); err != nil {
					d.emergencyRelease()
					if resultErr == nil {
						resultErr = fmt.Errorf("cannot resume process after code edit; debugger released: %w", err)
					}
				}
			}
		}()
	}
	tid, err := d.anyStopped()
	if err != nil {
		return Patch{}, err
	}
	orig := make([]byte, len(replacement))
	if _, err = syscall.PtracePeekText(tid, uintptr(addr), orig); err != nil {
		return Patch{}, err
	}
	if hex.EncodeToString(orig) != hex.EncodeToString(expected) {
		return Patch{}, fmt.Errorf("instruction at 0x%X changed; preview again before applying", addr)
	}
	if _, err = syscall.PtracePokeText(tid, uintptr(addr), replacement); err != nil {
		return Patch{}, err
	}
	// Do not report success until the executable bytes can be read back
	// from the stopped tracee. A failed verification attempts restoration.
	verified := make([]byte, len(replacement))
	if _, err = syscall.PtracePeekText(tid, uintptr(addr), verified); err != nil || hex.EncodeToString(verified) != hex.EncodeToString(replacement) {
		_, rollbackErr := syscall.PtracePokeText(tid, uintptr(addr), orig)
		if rollbackErr != nil {
			return Patch{}, fmt.Errorf("instruction verification failed AND rollback failed: read=%v, rollback=%v; inspect target code", err, rollbackErr)
		}
		return Patch{}, fmt.Errorf("instruction write could not be verified (read error: %v); original bytes restored", err)
	}
	p := Patch{ID: id, Address: addr, Original: hex.EncodeToString(orig), Replacement: hex.EncodeToString(replacement), Enabled: true}
	d.CodePatches[id] = &p
	return p, nil
}

// Legacy raw-patch command requires explicit expected bytes for safe editing.
func (d *Debugger) CodePatchApply(id string, addr uint64, hexData string) (Patch, error) {
	return Patch{}, errors.New("use instruction preview + confirm (code_instruction_patch) to apply a checked code patch")
}

func (d *Debugger) CodePatchRestore(id string) (patch Patch, resultErr error) {
	if err := d.assert(); err != nil {
		return Patch{}, err
	}
	p, ok := d.CodePatches[id]
	if !ok {
		return Patch{}, errors.New("unknown patch or debugger has detached (temporary patches restore on detach)")
	}
	if !p.Enabled {
		return *p, nil
	}
	wasRunning := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return Patch{}, err
	}
	if wasRunning {
		defer func() {
			if d.PID != 0 {
				if err := d.Continue(); err != nil {
					d.emergencyRelease()
					if resultErr == nil {
						resultErr = fmt.Errorf("cannot resume process after code restore: %w", err)
					}
				}
			}
		}()
	}
	tid, err := d.anyStopped()
	if err != nil {
		return Patch{}, err
	}
	expected, _ := hex.DecodeString(p.Replacement)
	orig, _ := hex.DecodeString(p.Original)
	current := make([]byte, len(expected))
	if _, err = syscall.PtracePeekText(tid, uintptr(p.Address), current); err != nil {
		return Patch{}, err
	}
	if hex.EncodeToString(current) != hex.EncodeToString(expected) {
		return Patch{}, fmt.Errorf("code changed at 0x%X, refusing restore", p.Address)
	}
	if _, err = syscall.PtracePokeText(tid, uintptr(p.Address), orig); err != nil {
		return Patch{}, err
	}
	verified := make([]byte, len(orig))
	if _, err = syscall.PtracePeekText(tid, uintptr(p.Address), verified); err != nil || hex.EncodeToString(verified) != hex.EncodeToString(orig) {
		return Patch{}, fmt.Errorf("restore write not verified at 0x%X: %v; inspect target code", p.Address, err)
	}
	p.Enabled = false
	return *p, nil
}
