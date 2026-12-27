package engine

import (
	"encoding/hex"
	"math"
	"strings"
	"testing"
)

func TestDisassembler(t *testing.T) {
	b, _ := hex.DecodeString("4889d8e80200000090c3")
	inst, err := Disassemble(b, 0x1000, 64, 10)
	if err != nil || len(inst) != 4 {
		t.Fatalf("decode %v %v", inst, err)
	}
	if !strings.HasPrefix(inst[1].Mnemonic, "call") || inst[1].Target != "0x100A" {
		t.Fatalf("bad branch %#v", inst[1])
	}
}
func TestLeadingZeroDecimal(t *testing.T) {
	b, err := Encode("i32", "0099")
	if err != nil {
		t.Fatal(err)
	}
	v, err := Decode("i32", b)
	if err != nil || v != "99" {
		t.Fatalf("%q %v", v, err)
	}
}
func TestValues(t *testing.T) {
	cases := []struct{ kind, in string }{{"i8", "-3"}, {"u16", "65535"}, {"i32", "-100"}, {"u64", "18446744073709551615"}, {"f64", "3.125"}, {"f32", "1.5"}}
	for _, c := range cases {
		b, e := Encode(c.kind, c.in)
		if e != nil {
			t.Fatal(e)
		}
		s, e := Decode(c.kind, b)
		if e != nil || s != c.in {
			t.Fatalf("%v -> %v: %v", c, s, e)
		}
	}
	_, e := Encode("u8", "-1")
	if e == nil {
		t.Fatal("accepted negative unsigned")
	}
	_ = math.MaxInt8
}
func TestScanComparison(t *testing.T) {
	old, _ := Encode("i32", "100")
	more, _ := Encode("i32", "125")
	less, _ := Encode("i32", "-5")
	if !Match("increased", "i32", more, old, nil, nil) {
		t.Error("increased")
	}
	if !Match("decreased", "i32", less, old, nil, nil) {
		t.Error("decreased")
	}
	if Match("unchanged", "i32", more, old, nil, nil) {
		t.Error("unchanged")
	}
}
func TestPointerValidation(t *testing.T) {
	_, err := ResolvePointer(0, 0, []int64{-1})
	if err == nil {
		t.Fatal("underflow not rejected")
	}
}
func TestInvalidMemory(t *testing.T) {
	_, err := Read(0, 0, 12)
	if err == nil {
		t.Fatal("bad pid accepted")
	}
}

func TestLargeUnsignedCompare(t *testing.T) {
	old, _ := Encode("u64", "18446744073709551614")
	cur, _ := Encode("u64", "18446744073709551615")
	if !Match("increased", "u64", cur, old, nil, nil) {
		t.Fatal("large uint64 comparison lost precision")
	}
	if !Match("greater", "u64", cur, nil, old, nil) {
		t.Fatal("large uint64 greater comparison lost precision")
	}
}
