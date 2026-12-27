package engine

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

type patchSnapshot struct {
	Version int     `json:"version"`
	PID     int     `json:"pid"`
	Start   string  `json:"start"`
	Patches []Patch `json:"patches"`
}

// SavePatchBook stores just the original and replacement bytes necessary to
// restore data patches. Never save debugger-only breakpoints here.
func SavePatchBook(path string, pid int, start string, p *PatchBook) error {
	if pid <= 0 || start == "" {
		return errors.New("no selected process")
	}
	current, err := ProcStart(pid)
	if err != nil || current != start {
		return errors.New("target is not the selected process")
	}
	data, err := json.Marshal(patchSnapshot{Version: 1, PID: pid, Start: start, Patches: p.List()})
	if err != nil {
		return err
	}
	if len(data) > 2<<20 {
		return errors.New("patch snapshot too large")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".patches-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// LoadPatchBook only restores metadata for patches whose memory still matches
// the recorded replacement. It NEVER writes to the game while loading.
func LoadPatchBook(path string, pid int, start string) (*PatchBook, error) {
	if pid <= 0 || start == "" {
		return nil, errors.New("no selected process")
	}
	current, err := ProcStart(pid)
	if err != nil || current != start {
		return nil, errors.New("target identity changed")
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > 2<<20 {
		return nil, errors.New("patch snapshot too large")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var snapshot patchSnapshot
	if err = json.Unmarshal(data, &snapshot); err != nil {
		return nil, err
	}
	if snapshot.Version != 1 || snapshot.PID != pid || snapshot.Start != start || len(snapshot.Patches) > 4096 {
		return nil, errors.New("stale or invalid patch snapshot")
	}
	book := NewPatchBook()
	for _, p := range snapshot.Patches {
		if len(p.ID) == 0 || len(p.ID) > 120 {
			continue
		}
		replacement, er := hex.DecodeString(p.Replacement)
		original, oe := hex.DecodeString(p.Original)
		if er != nil || oe != nil || len(replacement) == 0 || len(replacement) > 256 || len(original) != len(replacement) {
			continue
		}
		if p.Enabled {
			current, err := Read(pid, p.Address, len(replacement))
			if err != nil || hex.EncodeToString(current) != p.Replacement {
				continue
			}
		}
		if _, exists := book.items[p.ID]; exists {
			continue
		}
		patch := p
		book.items[p.ID] = &patch
	}
	return book, nil
}
