package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
)

type Patch struct {
	ID          string `json:"id"`
	Address     uint64 `json:"address"`
	Original    string `json:"original"`
	Replacement string `json:"replacement"`
	Enabled     bool   `json:"enabled"`
}
type PatchBook struct {
	mu    sync.Mutex
	items map[string]*Patch
}

func NewPatchBook() *PatchBook { return &PatchBook{items: map[string]*Patch{}} }
func (p *PatchBook) List() []Patch {
	p.mu.Lock()
	defer p.mu.Unlock()
	res := make([]Patch, 0, len(p.items))
	for _, v := range p.items {
		res = append(res, *v)
	}
	return res
}
func (p *PatchBook) Apply(pid int, id string, addr uint64, replaceHex string) (Patch, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == "" {
		return Patch{}, errors.New("patch requires id")
	}
	if _, ok := p.items[id]; ok {
		return Patch{}, fmt.Errorf("duplicate patch id %s", id)
	}
	b, err := hex.DecodeString(replaceHex)
	if err != nil || len(b) == 0 || len(b) > 256 {
		return Patch{}, errors.New("invalid hex or patch length (1..256 bytes)")
	}
	original, err := Read(pid, addr, len(b))
	if err != nil {
		return Patch{}, err
	}
	if err = Write(pid, addr, b); err != nil {
		return Patch{}, err
	}
	patch := Patch{id, addr, hex.EncodeToString(original), hex.EncodeToString(b), true}
	p.items[id] = &patch
	return patch, nil
}
func (p *PatchBook) Restore(pid int, id string) (Patch, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	v, ok := p.items[id]
	if !ok {
		return Patch{}, errors.New("patch not found")
	}
	if !v.Enabled {
		return *v, nil
	}
	want, _ := hex.DecodeString(v.Replacement)
	orig, _ := hex.DecodeString(v.Original)
	current, err := Read(pid, v.Address, len(want))
	if err != nil {
		return Patch{}, err
	}
	if hex.EncodeToString(current) != v.Replacement {
		return Patch{}, errors.New("target bytes changed; refusing unsafe restore")
	}
	if err = Write(pid, v.Address, orig); err != nil {
		return Patch{}, err
	}
	v.Enabled = false
	return *v, nil
}

// ApplyOrUpdate records the original bytes once, then permits repeated edits
// to the same address. Refuses a concurrent change before overwriting.
func (p *PatchBook) ApplyOrUpdate(pid int, id string, addr uint64, replaceHex string) (Patch, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if id == "" {
		return Patch{}, errors.New("missing patch ID")
	}
	b, err := hex.DecodeString(replaceHex)
	if err != nil || len(b) == 0 || len(b) > 256 {
		return Patch{}, errors.New("invalid replacement bytes")
	}
	old, exists := p.items[id]
	if exists && (old.Address != addr || len(old.Original) != len(replaceHex)) {
		return Patch{}, errors.New("typed edit address or width changed")
	}
	current, err := Read(pid, addr, len(b))
	if err != nil {
		return Patch{}, err
	}
	if exists {
		if !old.Enabled {
			return Patch{}, errors.New("edit already restored; start a new scan to edit again")
		}
		if hex.EncodeToString(current) != old.Replacement {
			return Patch{}, errors.New("game changed the value; refresh before editing again")
		}
		if err = Write(pid, addr, b); err != nil {
			return Patch{}, err
		}
		old.Replacement = hex.EncodeToString(b)
		return *old, nil
	}
	if err = Write(pid, addr, b); err != nil {
		return Patch{}, err
	}
	patch := Patch{ID: id, Address: addr, Original: hex.EncodeToString(current), Replacement: hex.EncodeToString(b), Enabled: true}
	p.items[id] = &patch
	return patch, nil
}

// RestoreAll checks every enabled patch before modifying any target memory.
// If another writer has changed a value, return an error so the user can
// inspect it rather than losing the original bytes during a manual reset.
func (p *PatchBook) RestoreAll(pid int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, patch := range p.items {
		if !patch.Enabled {
			continue
		}
		current, err := Read(pid, patch.Address, len(patch.Replacement)/2)
		if err != nil {
			return fmt.Errorf("patch %s: %w", patch.ID, err)
		}
		if hex.EncodeToString(current) != patch.Replacement {
			return fmt.Errorf("patch %s modified externally; restore it manually before resetting", patch.ID)
		}
	}
	for _, patch := range p.items {
		if !patch.Enabled {
			continue
		}
		original, err := hex.DecodeString(patch.Original)
		if err != nil {
			return err
		}
		if err := Write(pid, patch.Address, original); err != nil {
			return err
		}
		patch.Enabled = false
	}
	return nil
}
