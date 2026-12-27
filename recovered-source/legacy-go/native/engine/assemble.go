package engine

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// AssembleSingle encodes a deliberately bounded set of safe-to-parse x86-64
// instruction forms. Unsupported Intel syntax is rejected rather than guessed.
// Raw hexadecimal editing is available for all other instructions.
func AssembleSingle(input string, pc uint64) ([]byte, error) {
	s := strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(input)), " "))
	if s == "" || strings.ContainsAny(s, ";\n\r\t") {
		return nil, errors.New("enter exactly one Intel-syntax instruction")
	}
	switch s {
	case "nop":
		return []byte{0x90}, nil
	case "ret":
		return []byte{0xC3}, nil
	case "int3":
		return []byte{0xCC}, nil
	case "ud2":
		return []byte{0x0F, 0x0B}, nil
	case "xor eax, eax":
		return []byte{0x31, 0xC0}, nil
	case "xor ecx, ecx":
		return []byte{0x31, 0xC9}, nil
	case "xor edx, edx":
		return []byte{0x31, 0xD2}, nil
	case "inc eax":
		return []byte{0xFF, 0xC0}, nil
	case "dec eax":
		return []byte{0xFF, 0xC8}, nil
	}
	parts := strings.SplitN(s, " ", 2)
	if len(parts) != 2 {
		return nil, fmt.Errorf("unsupported assembly %q; use hex for other instructions", s)
	}
	op, args := parts[0], strings.TrimSpace(parts[1])
	parseImm := func(x string, bits int) (uint64, error) {
		x = strings.TrimSpace(x)
		if strings.HasPrefix(x, "+") {
			x = x[1:]
		}
		if strings.HasPrefix(x, "-") {
			n, e := strconv.ParseInt(x, 0, bits)
			return uint64(n), e
		}
		return strconv.ParseUint(x, 0, bits)
	}
	if op == "mov" {
		a := strings.Split(args, ",")
		if len(a) != 2 {
			return nil, errors.New("use mov reg, immediate")
		}
		reg := strings.TrimSpace(a[0])
		imm, e := parseImm(a[1], 64)
		if e != nil {
			return nil, fmt.Errorf("immediate: %w", e)
		}
		if reg == "eax" {
			if imm > 0xffffffff {
				return nil, errors.New("eax immediate must fit in 32 bits")
			}
			b := make([]byte, 5)
			b[0] = 0xB8
			binary.LittleEndian.PutUint32(b[1:], uint32(imm))
			return b, nil
		}
		if reg == "rax" {
			b := make([]byte, 10)
			b[0] = 0x48
			b[1] = 0xB8
			binary.LittleEndian.PutUint64(b[2:], imm)
			return b, nil
		}
	}
	if op == "jmp" || op == "call" || op == "je" || op == "jne" {
		target, e := parseImm(args, 64)
		if e != nil {
			return nil, fmt.Errorf("jump target: %w", e)
		}
		prefix := []byte{0xE9}
		if op == "call" {
			prefix = []byte{0xE8}
		}
		if op == "je" {
			prefix = []byte{0x0F, 0x84}
		}
		if op == "jne" {
			prefix = []byte{0x0F, 0x85}
		}
		// Calculate the relative displacement without signed uint64 overflow.
		base := pc + uint64(len(prefix)+4)
		if base < pc {
			return nil, errors.New("instruction address overflows")
		}
		var rel int64
		if target >= base {
			diff := target - base
			if diff > 2147483647 {
				return nil, errors.New("relative target exceeds signed 32-bit branch range")
			}
			rel = int64(diff)
		} else {
			diff := base - target
			if diff > 2147483648 {
				return nil, errors.New("relative target exceeds signed 32-bit branch range")
			}
			rel = -int64(diff)
		}
		b := append(prefix, 0, 0, 0, 0)
		binary.LittleEndian.PutUint32(b[len(prefix):], uint32(int32(rel)))
		return b, nil
	}
	return nil, fmt.Errorf("unsupported assembly %q; supported: nop, ret, int3, ud2, xor eax/ecx/edx, inc/dec eax, mov eax/rax immediate, jmp/call/je/jne absolute target; or use raw hex", s)
}

// PrepareInstructionPatch enforces a single original instruction's length.
// A shorter replacement receives NOP padding to avoid decoding leftover bytes.
func PrepareInstructionPatch(originalHex, mode, edited string, pc uint64) (string, error) {
	original, e := hex.DecodeString(strings.TrimSpace(originalHex))
	if e != nil || len(original) < 1 || len(original) > 15 {
		return "", errors.New("invalid original instruction bytes")
	}
	var proposed []byte
	if mode == "hex" {
		cleaned := strings.Join(strings.Fields(edited), "")
		proposed, e = hex.DecodeString(cleaned)
		if e != nil {
			return "", errors.New("invalid hex; enter complete bytes such as 90 or 31 C0")
		}
	} else if mode == "asm" {
		proposed, e = AssembleSingle(edited, pc)
		if e != nil {
			return "", e
		}
	} else {
		return "", errors.New("edit mode must be hex or asm")
	}
	if len(proposed) < 1 || len(proposed) > len(original) {
		return "", fmt.Errorf("replacement is %d bytes but selected instruction is %d; choose an equal-or-shorter instruction", len(proposed), len(original))
	}
	for len(proposed) < len(original) {
		proposed = append(proposed, 0x90)
	}
	return strings.ToUpper(hex.EncodeToString(proposed)), nil
}
