package engine

import "fmt"

func ResolvePointer(pid int, base uint64, offsets []int64) (string, error) {
	if len(offsets) > 32 {
		return "", fmt.Errorf("max 32 pointer levels")
	}
	addr := base
	for i, off := range offsets {
		if i > 0 {
			p, err := ReadU64(pid, addr)
			if err != nil {
				return "", err
			}
			addr = p
		}
		if off < 0 {
			delta := uint64(-off)
			if delta > addr {
				return "", fmt.Errorf("pointer underflow")
			}
			addr -= delta
		} else {
			if addr > ^uint64(0)-uint64(off) {
				return "", fmt.Errorf("pointer overflow")
			}
			addr += uint64(off)
		}
	}
	return fmt.Sprintf("0x%X", addr), nil
}
