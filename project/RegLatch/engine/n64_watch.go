//go:build linux && amd64

package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/sterling0x1/reglatch/x86asm"
)

const n64StubSearch = 32 << 10
const n64NativePrefix = 8 << 10
const n64GuestBlock = 4096 * 4

// N64WatchRAM describes stock RMG's word-swapped RDRAM for watch attribution.
type N64WatchRAM struct {
	Base uint64
	Size uint64
}

// N64BlockHit describes a stock RMG block and a decoded host store captured
// while the watchpoint thread is stopped. GuestPC is set only for a block
// whose guest code has one simple store of the native width and no unsupported access.
type N64BlockHit struct {
	Start   uint32      `json:"start"`
	Words   string      `json:"words"`
	Writer  Instruction `json:"writer"`
	GuestPC uint32      `json:"guest_pc,omitempty"`
}

func signedTarget(end uint64, off []byte) uint64 {
	return uint64(int64(end) + int64(int32(binary.LittleEndian.Uint32(off))))
}

func (r N64WatchRAM) guestOffset(pc uint32) (uint64, bool) {
	if pc&3 != 0 || (pc&0xe0000000 != 0x80000000 && pc&0xe0000000 != 0xa0000000) {
		return 0, false
	}
	at := uint64(pc & 0x1fffffff)
	return at, at < r.Size
}

// The first dirty entry stub in this core starts with movabs rdi,record;
// call verify_code. The clean entry is either the guest body directly or the
// register reload sequence immediately after the call, ending in a jump.
func n64Body(stub, clean uint64, tail []byte) uint64 {
	if clean < stub {
		if len(tail) >= 20 && tail[15] == 0xe9 && signedTarget(stub+20, tail[16:20]) == clean {
			return clean
		}
		return 0
	}
	if clean != stub+15 {
		return 0
	}
	for off := 15; off < len(tail) && off < 143; {
		insn, err := x86asm.Decode(tail[off:], 64)
		if err != nil || insn.Len <= 0 {
			return 0
		}
		if insn.Op == x86asm.JMP && insn.Len == 5 && tail[off] == 0xe9 {
			return signedTarget(stub+uint64(off)+5, tail[off+1:off+5])
		}
		// Entry register reloads write only native registers.
		if _, ok := insn.Args[0].(x86asm.Reg); !ok || insn.Op != x86asm.MOV {
			return 0
		}
		off += insn.Len
	}
	return 0
}

func n64NativeStore(prefix []byte, body, rip uint64) (Instruction, int, bool) {
	straight := true
	for off := 0; off < len(prefix); {
		insn, err := x86asm.Decode(prefix[off:], 64)
		if err != nil || insn.Len <= 0 || off+insn.Len > len(prefix) {
			return Instruction{}, 0, false
		}
		at := body + uint64(off)
		if at+uint64(insn.Len) == rip {
			_, memory := insn.Args[0].(x86asm.Mem)
			if insn.Op != x86asm.MOV || !memory || insn.MemBytes == 0 {
				return Instruction{}, 0, false
			}
			rows, _ := Disassemble(prefix[off:], at, 64, 1)
			return rows[0], insn.MemBytes, straight
		}
		// Direct forward conditional exits are used by the RDRAM fast path.
		// Other control flow still permits block-scoped candidates.
		if rel, ok := insn.Args[0].(x86asm.Rel); ok {
			target := int64(at) + int64(insn.Len) + int64(rel)
			if !strings.HasPrefix(insn.Op.String(), "J") || insn.Op == x86asm.JMP || target < int64(rip) {
				straight = false
			}
		} else if name := insn.Op.String(); strings.HasPrefix(name, "J") || strings.HasPrefix(name, "RET") ||
			strings.HasPrefix(name, "LOOP") || strings.HasPrefix(name, "INT") || name == "CALL" ||
			name == "SYSCALL" || name == "SYSENTER" || name == "IRET" {
			straight = false
		}
		off += insn.Len
	}
	return Instruction{}, 0, false
}

// Keep the exact tier deliberately narrow. Memory-mapped I/O, multi-part
// stores, loads, and unclassified opcodes may run helpers or access RAM.
func n64UniqueStoreOfWidth(source []byte, start uint32, width int) uint32 {
	var pc uint32
	for i := 0; i < len(source); i += 4 {
		word := binary.LittleEndian.Uint32(source[i:])
		op := word >> 26
		switch op {
		case 0x28, 0x29, 0x2b: // SB, SH, SW
			if width != ([...]int{1, 2, 0, 4})[op-0x28] {
				continue
			}
			if pc != 0 {
				return 0
			}
			pc = start + uint32(i)
		case 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0x18, 0x19:
			// Direct branches and integer immediate instructions.
		case 0:
			switch word & 63 {
			case 0, 2, 3, 4, 6, 7, 8, 9, 0x10, 0x11, 0x12, 0x13, 0x14, 0x16, 0x17,
				0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f,
				0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x2a, 0x2b,
				0x2c, 0x2d, 0x2e, 0x2f, 0x38, 0x3a, 0x3b, 0x3c, 0x3e, 0x3f:
			default:
				return 0
			}
		default:
			return 0
		}
	}
	return pc
}

func captureN64Block(pid int, ram N64WatchRAM, rip uint64) *N64BlockHit {
	regions, err := Maps(pid)
	if err != nil {
		return nil
	}
	read := func(at uint64, n int) ([]byte, error) {
		index := sort.Search(len(regions), func(i int) bool { return regions[i].End > at })
		if index == len(regions) || n <= 0 {
			return nil, fmt.Errorf("unmapped N64 watch range")
		}
		region := regions[index]
		if at < region.Start || uint64(n) > region.End-at || !strings.HasPrefix(region.Perm, "r") {
			return nil, fmt.Errorf("unmapped N64 watch range")
		}
		data := make([]byte, n)
		_, err := accessMapped(pid, at, data, false)
		return data, err
	}
	return n64FindBlock(read, regions, ram, rip)
}

// n64CoreModule accepts stock RMG's libmupen64plus.so and RetroArch's
// Mupen64Plus-Next core, which carries the same new_dynarec.
func n64CoreModule(path string) bool {
	return strings.Contains(path, "/libmupen64plus.so") || strings.HasSuffix(path, "/mupen64plus_next_libretro.so")
}

func n64FindBlock(read func(uint64, int) ([]byte, error), regions []Region, ram N64WatchRAM, rip uint64) *N64BlockHit {
	if ram.Base == 0 || (ram.Size != 4<<20 && ram.Size != 8<<20) || ram.Base > ^uint64(0)-ram.Size {
		return nil
	}
	var code Region
	for _, r := range regions {
		if r.Start < rip && rip < r.End && strings.Contains(r.Perm, "x") &&
			(r.Path == "" || strings.HasPrefix(r.Path, "[anon:")) {
			code = r
			break
		}
	}
	if code.End == 0 {
		return nil
	}
	forward, err := read(rip, int(min(code.End-rip, n64StubSearch)))
	if err != nil {
		return nil
	}
	for off := 0; off+15 <= len(forward); {
		n := bytes.Index(forward[off:], []byte{0x48, 0xbf})
		if n < 0 || off+n+15 > len(forward) {
			break
		}
		at := off + n
		off = at + 2
		if forward[at+10] != 0xe8 {
			continue
		}
		stub := rip + uint64(at)
		call := signedTarget(stub+15, forward[at+11:at+15])
		inCore := false
		for _, r := range regions {
			if r.Start <= call && call < r.End && strings.Contains(r.Perm, "x") && n64CoreModule(r.Path) {
				inCore = true
				break
			}
		}
		if !inCore {
			continue
		}
		// Stock SysV x64 verify_code: align stack, call verify_dirty,
		// test eax, then branch. Skip unknown versions conservatively.
		entry, err := read(call, 11)
		if err != nil || len(entry) != 11 ||
			!bytes.Equal(entry[:5], []byte{0x48, 0x83, 0xc4, 0xf8, 0xe8}) ||
			!bytes.Equal(entry[9:], []byte{0x85, 0xc0}) {
			continue
		}
		ptr := binary.LittleEndian.Uint64(forward[at+2:])
		record, err := read(ptr, 48)
		if err != nil || len(record) != 48 || binary.LittleEndian.Uint64(record) != stub {
			continue
		}
		clean := binary.LittleEndian.Uint64(record[8:])
		copyAt := binary.LittleEndian.Uint64(record[16:])
		vaddr := binary.LittleEndian.Uint32(record[32:])
		start := binary.LittleEndian.Uint32(record[40:])
		length := uint64(binary.LittleEndian.Uint32(record[44:]))
		offset, ok := ram.guestOffset(start)
		// Later entry stubs in the same block don't establish its body start.
		if !ok || vaddr != start || length == 0 || length%4 != 0 ||
			length > n64GuestBlock || length > ram.Size-offset {
			continue
		}
		body := n64Body(stub, clean, forward[at:])
		if body < code.Start || body >= rip || rip-body > n64NativePrefix {
			continue
		}
		source, err := read(copyAt, int(length))
		if err != nil || len(source) != int(length) {
			continue
		}
		current, err := read(ram.Base+offset, int(length))
		if err != nil || !bytes.Equal(source, current) {
			continue
		}
		prefix, err := read(body, int(rip-body))
		if err != nil || len(prefix) != int(rip-body) {
			continue
		}
		writer, width, straight := n64NativeStore(prefix, body, rip)
		if width == 0 {
			continue
		}
		hit := &N64BlockHit{Start: start, Words: hex.EncodeToString(source), Writer: writer}
		if straight {
			hit.GuestPC = n64UniqueStoreOfWidth(source, start, width)
		}
		return hit
	}
	return nil
}
