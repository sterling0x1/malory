//go:build linux && amd64

package engine

import (
	"encoding/binary"
	"fmt"
	"testing"
)

func TestN64StockBlock(t *testing.T) {
	const code, core, record, copyAt, rdram = 0x10000000, 0x10100000, 0x10200000, 0x10200080, 0x20000000
	const guest = 0x80001000
	regions := []Region{
		{Start: code, End: code + 256, Perm: "rwxp"},
		{Start: core, End: core + 16, Perm: "r-xp", Path: "/app/lib/libmupen64plus.so"},
	}
	for _, test := range []struct {
		name       string
		otherStore uint32
		branch     bool
		staleCopy  bool
		badJump    bool
		wantBlock  bool
		wantPC     uint32
	}{
		{name: "branch delay slot", wantBlock: true, wantPC: guest + 8},
		{name: "same-width stores remain ambiguous", otherStore: 0xad4b0000, wantBlock: true},
		{name: "different-width store", otherStore: 0xa54b0000, wantBlock: true, wantPC: guest + 8},
		{name: "jump inside native prefix retains block without exact PC", branch: true, wantBlock: true},
		{name: "guest code changed", staleCopy: true},
		{name: "false entry", badJump: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			body := make([]byte, 256)
			// The RDRAM fast-path guard can branch forward, past the store.
			copy(body, []byte{0x0f, 0x81, 0x1a, 0, 0, 0, 0x89, 0x04, 0x39})
			if test.branch {
				copy(body, []byte{0xe9, 1, 0, 0, 0, 0x90})
			}
			const rip = code + 9
			const stub = code + 64
			body[64], body[65], body[74], body[79] = 0x48, 0xbf, 0xe8, 0xe9
			binary.LittleEndian.PutUint64(body[66:], record)
			binary.LittleEndian.PutUint32(body[75:], core-(stub+15))
			target := int64(code)
			if test.badJump {
				target += 3
			}
			binary.LittleEndian.PutUint32(body[80:], uint32(target-(stub+20)))
			head := make([]byte, 48)
			binary.LittleEndian.PutUint64(head, stub)
			binary.LittleEndian.PutUint64(head[8:], code)
			binary.LittleEndian.PutUint64(head[16:], copyAt)
			binary.LittleEndian.PutUint32(head[32:], guest)
			binary.LittleEndian.PutUint32(head[40:], guest)
			binary.LittleEndian.PutUint32(head[44:], 12)
			source := make([]byte, 12)
			binary.LittleEndian.PutUint32(source, 0x256b0001)
			if test.otherStore != 0 {
				binary.LittleEndian.PutUint32(source, test.otherStore)
			}
			binary.LittleEndian.PutUint32(source[4:], 0x1000fffe)
			binary.LittleEndian.PutUint32(source[8:], 0xad4b0000)
			current := append([]byte(nil), source...)
			if test.staleCopy {
				current[8] ^= 1
			}
			memory := map[uint64][]byte{
				code: body, record: head, copyAt: source, rdram + 0x1000: current,
				core: {0x48, 0x83, 0xc4, 0xf8, 0xe8, 0, 0, 0, 0, 0x85, 0xc0},
			}
			read := func(at uint64, n int) ([]byte, error) {
				for base, data := range memory {
					if at >= base && at-base+uint64(n) <= uint64(len(data)) {
						return data[at-base : at-base+uint64(n)], nil
					}
				}
				return nil, fmt.Errorf("unmapped %#x", at)
			}
			result := n64FindBlock(read, regions, N64WatchRAM{Base: rdram, Size: 8 << 20}, rip)
			if !test.wantBlock {
				if result != nil {
					t.Fatalf("incorrectly accepted block: %+v", result)
				}
				return
			}
			if result == nil || result.GuestPC != test.wantPC || result.Start != guest || result.Writer.Size != 3 {
				t.Fatalf("unexpected block: %+v", result)
			}
		})
	}
}

func TestN64CoreModules(t *testing.T) {
	for path, want := range map[string]bool{
		"/app/lib/libmupen64plus.so": true,
		"/home/deck/.var/app/org.libretro.RetroArch/config/retroarch/cores/mupen64plus_next_libretro.so": true,
		"/app/lib/retroarch/cores/parallel_n64_libretro.so":                                              false,
		"/usr/lib/libc.so.6": false,
	} {
		if got := n64CoreModule(path); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}
