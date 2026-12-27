package engine

import (
	"encoding/hex"
	"testing"
)

func TestInstructionEncoderAndPreviewGuardrails(t *testing.T) {
	cases := []struct {
		asm string
		hex string
	}{
		{"nop", "90"}, {"xor eax, eax", "31c0"}, {"mov eax, 0x12", "b812000000"},
		{"jmp 0x401010", "e90b000000"}, {"je 0x401010", "0f840a000000"},
	}
	for _, tc := range cases {
		b, e := AssembleSingle(tc.asm, 0x401000)
		if e != nil {
			t.Fatalf("%s: %s", tc.asm, e)
		}
		if hex.EncodeToString(b) != tc.hex {
			t.Fatalf("%s: got %x want %s", tc.asm, b, tc.hex)
		}
	}
	if got, e := PrepareInstructionPatch("4889E5", "asm", "nop", 0x401000); e != nil || got != "909090" {
		t.Fatalf("NOP pad: %s %v", got, e)
	}
	if got, e := PrepareInstructionPatch("4889E5", "hex", "90 90 90", 0x401000); e != nil || got != "909090" {
		t.Fatalf("HEX bytes: %s %v", got, e)
	}
	for _, invalid := range []string{"xor qword ptr [rax], rsi", "mov eax, [rbx]", "nop; ret", "jmp 0xFFFFFFFFFFFFFFFF"} {
		if _, e := AssembleSingle(invalid, 0x401000); e == nil {
			t.Errorf("unsupported assembly accepted: %s", invalid)
		}
	}
	if _, e := PrepareInstructionPatch("90", "hex", "9090", 0x401000); e == nil {
		t.Fatal("oversized instruction accepted")
	}
	if _, e := PrepareInstructionPatch("4889E5", "hex", "ZZ", 0x401000); e == nil {
		t.Fatal("invalid hex accepted")
	}
}
