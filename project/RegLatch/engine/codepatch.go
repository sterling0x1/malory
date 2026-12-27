package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"syscall"
)

// validatePatchRevision is kept free of ptrace calls so its size, identity
// and overlap protections can be tested independently of debugger privileges.
func validatePatchRevision(patches map[string]*Patch, id string, addr uint64, replacement, expected []byte) (*Patch, error) {
	if addr+uint64(len(replacement)) < addr {
		return nil, errors.New("patch address range overflow")
	}
	prior := patches[id]
	if prior != nil {
		if !prior.Enabled || prior.Address != addr || len(prior.Replacement) != 2*len(replacement) {
			return nil, errors.New("tracked patch address or size changed; restore before editing")
		}
		if prior.Replacement != hex.EncodeToString(expected) {
			return nil, errors.New("tracked patch bytes differ from preview; preview again")
		}
	}
	for otherID, other := range patches {
		if otherID == id || !other.Enabled {
			continue
		}
		otherLen := uint64(len(other.Replacement) / 2)
		if addr < other.Address+otherLen && other.Address < addr+uint64(len(replacement)) {
			return nil, fmt.Errorf("instruction overlaps active patch %s at 0x%X; restore that patch first", otherID, other.Address)
		}
	}
	return prior, nil
}

// Executable-memory patches require a stopped debugger session.
// Do not patch live executable memory while other threads run.
// CodePatchApplyChecked applies or revises one tracked instruction slot.
// Every revision checks the exact current bytes and retains the first set of
// original bytes for restoration. Running tracees are resumed on every
// successful/failed code-patch path.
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
	replacement, err := hex.DecodeString(hexData)
	if err != nil || len(replacement) < 1 || len(replacement) > 64 {
		return Patch{}, errors.New("patch requires 1..64 valid hex bytes")
	}
	expected, err := hex.DecodeString(expectedHex)
	if err != nil || len(expected) != len(replacement) {
		return Patch{}, errors.New("expected original bytes must be supplied and match patch length")
	}
	prior, err := validatePatchRevision(d.CodePatches, id, addr, replacement, expected)
	if err != nil {
		return Patch{}, err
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
	verify := make([]byte, len(replacement))
	if _, err = syscall.PtracePeekText(tid, uintptr(addr), verify); err != nil || hex.EncodeToString(verify) != hex.EncodeToString(replacement) {
		_, _ = syscall.PtracePokeText(tid, uintptr(addr), orig)
		return Patch{}, errors.New("code edit readback failed; attempted to restore previous bytes")
	}
	if prior != nil {
		prior.Replacement = hex.EncodeToString(replacement)
		return *prior, nil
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
	p, ok := d.CodePatches[id]
	if !ok {
		return Patch{}, errors.New("unknown patch")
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
	if !p.Enabled {
		delete(d.CodePatches, id)
		return *p, nil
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
	verify := make([]byte, len(orig))
	if _, err = syscall.PtracePeekText(tid, uintptr(p.Address), verify); err != nil || hex.EncodeToString(verify) != p.Original {
		return Patch{}, errors.New("original instruction restore readback failed; patch retained for recovery")
	}
	p.Enabled = false
	delete(d.CodePatches, id)
	return *p, nil
}
