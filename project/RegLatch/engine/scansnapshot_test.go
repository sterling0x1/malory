package engine

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanSnapshotPreservesAllCandidatesAndIdentity(t *testing.T) {
	pid := os.Getpid()
	start, err := ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "snapshot.gob.gz")
	scan := Scanner{Pid: pid, Start: start, Type: "i32", Rounds: 3, Truncated: true, TruncatedReason: "memory limit", Found: []Candidate{
		{Addr: 0x1000, Value: []byte{100, 0, 0, 0}},
		{Addr: 0x2000, Value: []byte{70, 0, 0, 0}},
	}}
	if err := SaveScan(file, &scan); err != nil {
		t.Fatal(err)
	}
	recovered, err := LoadScan(file, pid, start)
	if err != nil {
		t.Fatal(err)
	}
	if len(recovered.Found) != 2 || recovered.Rounds != 3 || !recovered.Truncated || recovered.Found[1].Addr != 0x2000 {
		t.Fatalf("snapshot incomplete: %+v", recovered)
	}
	if _, err := LoadScan(file, pid, "invalid-starttime"); err == nil {
		t.Fatal("stale identity accepted")
	}
	if _, err := LoadScan(file, pid+123456, start); err == nil {
		t.Fatal("changed PID accepted")
	}
}

func TestScanSnapshotRejectsMalformedAndStale(t *testing.T) {
	path := filepath.Join(t.TempDir(), "scan.gz")
	if err := os.WriteFile(path, []byte("not gzip"), 0600); err != nil {
		t.Fatal(err)
	}
	start, err := ProcStart(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LoadScan(path, os.Getpid(), start); err == nil {
		t.Fatal("invalid file accepted")
	}
}
