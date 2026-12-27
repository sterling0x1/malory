package engine

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestTrackedRevisionPreservesOriginalInstructionSlot(t *testing.T) {
	const original = "b8ffe0f505" // mov eax, 99999999 (five bytes)
	const first = "b8ffff0000"    // mov eax, 65535
	patches := map[string]*Patch{"asm_slot": {
		ID: "asm_slot", Address: 0x401000, Original: original, Replacement: first, Enabled: true,
	}}
	expected, _ := hex.DecodeString(first)
	replacement, _ := hex.DecodeString("b8ffffff00")
	prior, err := validatePatchRevision(patches, "asm_slot", 0x401000, replacement, expected)
	if err != nil || prior != patches["asm_slot"] {
		t.Fatalf("same-size live revision must reuse existing slot: %v", err)
	}
	if prior.Original != original {
		t.Fatal("original instruction changed while validating revision")
	}

	nops, err := PrepareInstructionPatch(original, "asm", "nop", 0x401000)
	if err != nil || nops != "9090909090" {
		t.Fatalf("five-byte instruction must become five NOPs: %s %v", nops, err)
	}
	backToMOV, err := PrepareInstructionPatch(original, "asm", "mov eax, 0xffffff", 0x401000)
	if err != nil || backToMOV != "B8FFFFFF00" {
		t.Fatalf("new instruction must use original five-byte span: %s %v", backToMOV, err)
	}
}

func TestTrackedRevisionRejectsStaleOverlappingOrWrongSize(t *testing.T) {
	const first = "b8ffff0000"
	patches := map[string]*Patch{"asm_slot": {
		ID: "asm_slot", Address: 0x401000, Original: "b8ffe0f505", Replacement: first, Enabled: true,
	}}
	five, _ := hex.DecodeString(first)
	replacement := bytes.Repeat([]byte{0x90}, 5)
	check := func(id string, addr uint64, next, expected []byte, want string) {
		t.Helper()
		_, err := validatePatchRevision(patches, id, addr, next, expected)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Fatalf("expected %q, got %v", want, err)
		}
	}
	check("asm_slot", 0x401000, replacement, []byte{0xB8, 0, 0, 0, 0}, "differ from preview")
	check("asm_slot", 0x401000, []byte{0x90}, []byte{0xB8}, "size changed")
	check("asm_slot", 0x401001, replacement, five, "address or size changed")
	check("other_id", 0x401001, []byte{0x90}, []byte{0x90}, "overlaps active patch")
	check("other_id", ^uint64(0), replacement, five, "range overflow")
	if _, err := validatePatchRevision(patches, "other_id", 0x401005, []byte{0x90}, []byte{0x00}); err != nil {
		t.Fatalf("adjacent distinct patch should be allowed: %v", err)
	}
}
