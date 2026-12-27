package engine

import (
	"encoding/hex"
	"fmt"
	"github.com/sterling0x1/reglatch/x86asm"
	"strings"
)

type Instruction struct {
	Address  string `json:"address"`
	Bytes    string `json:"bytes"`
	Mnemonic string `json:"mnemonic"`
	Size     int    `json:"size"`
	Target   string `json:"target,omitempty"`
}

func Disassemble(data []byte, start uint64, mode int, limit int) ([]Instruction, error) {
	if mode != 32 && mode != 64 {
		return nil, fmt.Errorf("unsupported mode %d", mode)
	}
	if limit <= 0 || limit > 512 {
		return nil, fmt.Errorf("invalid instruction limit %d", limit)
	}
	var out []Instruction
	for off := 0; off < len(data) && len(out) < limit; {
		inst, err := x86asm.Decode(data[off:], mode)
		if err != nil || inst.Len <= 0 || inst.Len > len(data)-off {
			out = append(out, Instruction{Address: fmt.Sprintf("0x%X", start+uint64(off)), Bytes: hex.EncodeToString(data[off : off+1]), Mnemonic: "db 0x" + strings.ToUpper(hex.EncodeToString(data[off:off+1])), Size: 1})
			off++
			continue
		}
		address := start + uint64(off)
		line := Instruction{Address: fmt.Sprintf("0x%X", address), Bytes: strings.ToUpper(hex.EncodeToString(data[off : off+inst.Len])), Mnemonic: x86asm.IntelSyntax(inst, address, nil), Size: inst.Len}
		for _, arg := range inst.Args {
			if rel, ok := arg.(x86asm.Rel); ok {
				dest := uint64(int64(address) + int64(inst.Len) + int64(rel))
				line.Target = fmt.Sprintf("0x%X", dest)
			}
		}
		out = append(out, line)
		off += inst.Len
	}
	return out, nil
}
