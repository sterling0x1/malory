package engine

import (
	"compress/gzip"
	"encoding/gob"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const scanBackupVersion = 1

type scanBackup struct {
	Version int
	Scan    Scanner
}

// SaveScan persists the complete candidate set rather than just the 50 displayed rows.
// The caller is responsible for choosing a private per-plugin path.
func SaveScan(path string, scan *Scanner) error {
	if scan == nil || scan.Pid <= 0 || scan.Rounds < 1 || len(scan.Found) > HardMaxMatches {
		return errors.New("no valid scan to save")
	}
	start, err := ProcStart(scan.Pid)
	if err != nil || start != scan.Start {
		return errors.New("scan target is no longer the same process")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".scan-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if err := f.Chmod(0600); err != nil {
		return err
	}
	zipped := gzip.NewWriter(f)
	if err := gob.NewEncoder(zipped).Encode(scanBackup{Version: scanBackupVersion, Scan: *scan}); err != nil {
		_ = zipped.Close()
		return err
	}
	if err := zipped.Close(); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}

// LoadScan rejects stale target identities, invalid types and unbounded snapshots.
func LoadScan(path string, pid int, start string) (Scanner, error) {
	var empty Scanner
	if pid <= 0 || start == "" {
		return empty, errors.New("no selected process")
	}
	current, err := ProcStart(pid)
	if err != nil || current != start {
		return empty, errors.New("process changed since scan was saved")
	}
	f, err := os.Open(path)
	if err != nil {
		return empty, err
	}
	defer f.Close()
	// Protect a privileged helper from oversized or corrupt snapshot files.
	zipped, err := gzip.NewReader(io.LimitReader(f, 128<<20))
	if err != nil {
		return empty, err
	}
	defer zipped.Close()
	var saved scanBackup
	if err := gob.NewDecoder(io.LimitReader(zipped, 128<<20)).Decode(&saved); err != nil {
		return empty, err
	}
	sc := saved.Scan
	if saved.Version != scanBackupVersion || sc.Pid != pid || sc.Start != start || sc.Rounds < 1 || Size(sc.Type) == 0 || len(sc.Found) > HardMaxMatches {
		return empty, fmt.Errorf("invalid scan snapshot for selected process")
	}
	sz := Size(sc.Type)
	for _, candidate := range sc.Found {
		if len(candidate.Value) != sz {
			return empty, errors.New("invalid candidate value size")
		}
	}
	return sc, nil
}
