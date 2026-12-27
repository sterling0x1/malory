// Copyright 2026 Reroll+ contributors. GPL-3.0-or-later.
// mGBA RAM adapter: Kayon's scanner.Scanner for exact scans, and a bounded
// byte comparison for unknown/fuzzy refinement on RAM snapshots.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/kayon/memscan/scanner"
)

const ewram = 0x40000
const total = ewram + 0x8000

func fail(format string, a ...any) { fmt.Fprintf(os.Stderr, format+"\n", a...); os.Exit(1) }
func unpack(b []byte, width int) uint32 {
	switch width {
	case 1:
		return uint32(b[0])
	case 2:
		return uint32(binary.LittleEndian.Uint16(b))
	default:
		return binary.LittleEndian.Uint32(b)
	}
}
func matches(mode string, now, old, v uint32) bool {
	switch mode {
	case "exact":
		return now == v
	case "xor":
		return now^old == v
	case "changed":
		return now != old
	case "unchanged":
		return now == old
	case "increased":
		return now > old
	case "decreased":
		return now < old
	}
	return false
}
func scan(op string, bits int, value uint32, cur, prev, prior []byte) ([]uint32, error) {
	width := bits / 8
	if bits != 8 && bits != 16 && bits != 32 {
		return nil, fmt.Errorf("invalid bit width")
	}
	if len(cur) != total {
		return nil, fmt.Errorf("incorrect RAM length")
	}
	if bits != 32 && uint64(value) >= (uint64(1)<<bits) {
		return nil, fmt.Errorf("value out of range")
	}
	first := strings.HasPrefix(op, "first-")
	if !first && !strings.HasPrefix(op, "next-") {
		return nil, fmt.Errorf("invalid operation")
	}
	mode := strings.TrimPrefix(strings.TrimPrefix(op, "first-"), "next-")
	if mode == "xor" && first {
		return nil, fmt.Errorf("XOR refinement requires next scan")
	}
	if first {
		if len(prev) != 0 || len(prior) != 0 || (mode != "exact" && mode != "unknown") {
			return nil, fmt.Errorf("invalid first scan")
		}
	} else if len(prev) != total || len(prior)%4 != 0 || mode == "unknown" {
		return nil, fmt.Errorf("invalid refinement")
	}
	out := make([]uint32, 0, 1024)
	if first && mode == "exact" {
		// This is Kayon's ORIGINAL optimized scanner, working on GBA guest bytes
		// instead of the process VM region pipe. Bank boundaries are isolated.
		raw := make([]byte, width)
		switch width {
		case 1:
			raw[0] = byte(value)
		case 2:
			binary.LittleEndian.PutUint16(raw, uint16(value))
		case 4:
			binary.LittleEndian.PutUint32(raw, value)
		}
		// Kayon's original byte-pattern scanner searches every offset, including packed
		// (unaligned) 16/32-bit values that the previous adapter silently missed.
		v := scanner.NewBytes(raw)
		for _, r := range []struct{ start, end int }{{0, ewram}, {ewram, total}} {
			base := r.start
			reader := bytes.NewReader(cur[r.start:r.end])
			s := scanner.NewScanner(context.Background(), *v)
			s.ScanCollector(reader, func(offset int) bool {
				if offset >= 0 && offset+width <= r.end-r.start {
					out = append(out, uint32(base+offset))
				}
				return true
			}, nil)
		}
	} else if first {
		for _, r := range []struct{ start, end int }{{0, ewram}, {ewram, total}} {
			for pos := r.start; pos+width <= r.end; pos += width {
				out = append(out, uint32(pos))
			}
		}
	} else {
		for k := 0; k < len(prior); k += 4 {
			i := int(binary.LittleEndian.Uint32(prior[k : k+4]))
			if i < 0 || i+width > total || (i < ewram && i+width > ewram) {
				return nil, fmt.Errorf("invalid prior candidate")
			}
			now := unpack(cur[i:i+width], width)
			old := unpack(prev[i:i+width], width)
			if matches(mode, now, old, value) {
				out = append(out, uint32(i))
			}
		}
	}
	return out, nil
}
func main() {
	if len(os.Args) != 4 {
		fail("usage: mgba-fastscan first-exact|first-unknown|next-* bits value")
	}
	bits, e := strconv.Atoi(os.Args[2])
	if e != nil {
		fail("invalid width")
	}
	val, e := strconv.ParseUint(os.Args[3], 10, 32)
	if e != nil {
		fail("invalid value")
	}
	header := make([]byte, 12)
	if _, e = io.ReadFull(os.Stdin, header); e != nil {
		fail("missing input header")
	}
	n, p, c := int(binary.LittleEndian.Uint32(header)), int(binary.LittleEndian.Uint32(header[4:])), int(binary.LittleEndian.Uint32(header[8:]))
	if n != total || (p != 0 && p != total) || c > total*4 || c%4 != 0 {
		fail("invalid input sizes")
	}
	buf := make([]byte, n+p+c)
	if _, e = io.ReadFull(os.Stdin, buf); e != nil {
		fail("truncated input")
	}
	positions, e := scan(os.Args[1], bits, uint32(val), buf[:n], buf[n:n+p], buf[n+p:])
	if e != nil {
		fail("scan error: %v", e)
	}
	w := make([]byte, 4+4*len(positions))
	binary.LittleEndian.PutUint32(w, uint32(len(positions)))
	for i, pos := range positions {
		binary.LittleEndian.PutUint32(w[4+i*4:], pos)
	}
	if _, e = os.Stdout.Write(w); e != nil {
		fail("write result: %v", e)
	}
}
