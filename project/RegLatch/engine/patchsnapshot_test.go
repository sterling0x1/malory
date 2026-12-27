package engine

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"
)

var patchTestMemory = []byte{0x11, 0x22, 0x33, 0x44}

func TestPatchBookSnapshotAndValidation(t *testing.T) {
	original := patchTestMemory
	defer func() { original[0] = 0x11 }()
	pid := os.Getpid()
	start, err := ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	addr := uint64(uintptr(unsafe.Pointer(&original[0])))
	book := NewPatchBook()
	book.items["my_patch"] = &Patch{ID: "my_patch", Address: addr, Original: "00000000", Replacement: "11223344", Enabled: true}
	path := filepath.Join(t.TempDir(), "patches.json")
	if err := SavePatchBook(path, pid, start, book); err != nil {
		t.Fatal(err)
	}
	loaded, err := LoadPatchBook(path, pid, start)
	if err != nil {
		t.Fatal(err)
	}
	if len(loaded.List()) != 1 || !loaded.List()[0].Enabled {
		t.Fatalf("lost active patch: %+v", loaded.List())
	}
	original[0] = 0xFF
	rejected, err := LoadPatchBook(path, pid, start)
	if err != nil {
		t.Fatal(err)
	}
	if len(rejected.List()) != 0 {
		t.Fatalf("accepted externally modified value")
	}
	if _, err = LoadPatchBook(path, pid, "invalid"); err == nil {
		t.Fatal("accepted recycled process identity")
	}
	runtime.KeepAlive(original)
}
