package main

import (
	"encoding/binary"
	"testing"
)

func TestExactAndFuzzy(t *testing.T) {
	memory := make([]byte, total)
	prev := make([]byte, total)
	binary.LittleEndian.PutUint16(memory[0x1010:], 60000)
	binary.LittleEndian.PutUint16(memory[ewram+0x20:], 60000)
	matches, e := scan("first-exact", 16, 60000, memory, nil, nil)
	if e != nil || len(matches) != 2 || matches[0] != 0x1010 || matches[1] != ewram+0x20 {
		t.Fatalf("matches=%v err=%v", matches, e)
	}
	binary.LittleEndian.PutUint16(prev[0x1010:], 59999)
	binary.LittleEndian.PutUint16(prev[ewram+0x20:], 60000)
	old := make([]byte, len(matches)*4)
	for i, m := range matches {
		binary.LittleEndian.PutUint32(old[i*4:], m)
	}
	matches, e = scan("next-increased", 16, 0, memory, prev, old)
	if e != nil || len(matches) != 1 || matches[0] != 0x1010 {
		t.Fatalf("refinement=%v err=%v", matches, e)
	}
}
func TestNoCrossBank(t *testing.T) {
	memory := make([]byte, total)
	memory[ewram-1] = 0x11
	memory[ewram] = 0x22
	m, e := scan("first-exact", 16, 0x2211, memory, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	for _, i := range m {
		if i == ewram-1 {
			t.Fatal("scan crossed bank")
		}
	}
}

func TestUnsigned32AndBytes(t *testing.T) {
	m := make([]byte, total)
	v := uint32(0xF0123456)
	binary.LittleEndian.PutUint32(m[0x400:], v)
	matches, e := scan("first-exact", 32, v, m, nil, nil)
	if e != nil || len(matches) != 1 || matches[0] != 0x400 {
		t.Fatalf("unsigned32 matches=%v err=%v", matches, e)
	}
	m[0x44] = 0xFE
	matches, e = scan("first-exact", 8, 254, m, nil, nil)
	if e != nil || len(matches) != 1 || matches[0] != 0x44 {
		t.Fatalf("uint8 matches=%v err=%v", matches, e)
	}
}

func TestUnalignedExactAndRefine(t *testing.T) {
	cur := make([]byte, total)
	prev := make([]byte, total)
	binary.LittleEndian.PutUint16(cur[0x125:], 1200)
	binary.LittleEndian.PutUint16(prev[0x125:], 1000)
	got, err := scan("first-exact", 16, 1200, cur, nil, nil)
	if err != nil || len(got) != 1 || got[0] != 0x125 {
		t.Fatalf("unaligned 16-bit: %v, %v", got, err)
	}
	packed := make([]byte, 4)
	binary.LittleEndian.PutUint32(packed, 0x125)
	got, err = scan("next-increased", 16, 0, cur, prev, packed)
	if err != nil || len(got) != 1 || got[0] != 0x125 {
		t.Fatalf("unaligned refinement: %v, %v", got, err)
	}
}

func TestUniversalXorWidths(t *testing.T) {
 for _,bits := range []int{8,16,32} {
   width:=bits/8
   oldValue:=uint32(17)
   newValue:=uint32(19)
   key:=uint32(0xAABBCCDD) & uint32((uint64(1)<<bits)-1)
   priorMem:=make([]byte,total)
   current:=make([]byte,total)
   offsets:=[]int{0x2040,ewram+0x88}
   for _,offset:=range offsets {
     for byteIndex:=0;byteIndex<width;byteIndex++ {
       priorMem[offset+byteIndex]=byte((oldValue^key)>>(8*byteIndex))
       current[offset+byteIndex]=byte((newValue^key)>>(8*byteIndex))
     }
   }
   candidates,err:=scan("first-unknown",bits,0,priorMem,nil,nil)
   if err!=nil {t.Fatal(err)}
   packed:=make([]byte,len(candidates)*4)
   for i,pos:=range candidates {binary.LittleEndian.PutUint32(packed[i*4:],pos)}
   got,err:=scan("next-xor",bits,oldValue^newValue,current,priorMem,packed)
   if err!=nil {t.Fatal(err)}
   for _,offset:=range offsets {found:=false; for _,at:=range got {if at==uint32(offset) {found=true}};if !found {t.Fatalf("%dbit XOR missing %X",bits,offset)}}
 }
}
