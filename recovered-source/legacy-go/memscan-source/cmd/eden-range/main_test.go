// SPDX-License-Identifier: GPL-3.0-or-later
package main

import (
	"encoding/binary"
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

func readBuffer(b []byte) func(int, []byte, int64) (int, error) {
	return func(_ int, d []byte, a int64) (int, error) {
		if a < 0 || uint64(a) > uint64(len(b)) {
			return 0, io.EOF
		}
		return copy(d, b[a:]), nil
	}
}
func oracle(b []byte, s spec) (v []uint64) {
	v = []uint64{}
	var enc [8]byte
	binary.LittleEndian.PutUint64(enc[:], s.value)
	for i := s.offset + ((-s.offset) & (s.width - 1)); i+s.width <= s.offset+s.length; i += s.width {
		if string(b[i:i+s.width]) == string(enc[:s.width]) {
			v = append(v, i)
			if uint64(len(v)) == s.capacity {
				break
			}
		}
	}
	return
}
func TestScannerDifferential(t *testing.T) {
	g := rand.New(rand.NewSource(42))
	b := make([]byte, 3*scanBuffer+31)
	for _, width := range []uint64{1, 2, 4, 8} {
		mask := ^uint64(0)
		if width < 8 {
			mask = (1 << (width * 8)) - 1
		}
		for _, val := range []uint64{0, 1, 8, 0xa5511827f1234567 & mask, mask} {
			for _, offset := range []uint64{0, 1, 7} {
				g.Read(b)
				var x [8]byte
				binary.LittleEndian.PutUint64(x[:], val)
				for i := 0; i < len(b); i += 37 {
					copy(b[i:], x[:width])
				}
				for _, off := range []int{scanBuffer - 8, scanBuffer, scanBuffer + 8, len(b) - 9} {
					copy(b[off:], x[:width])
				}
				for _, cap := range []uint64{7, maxHits} {
					s := spec{9, offset, uint64(len(b)) - offset, width, val, cap}
					out := response{Offsets: []uint64{}, Engine: "memscan full"}
					if e := scan(s, &out, []span{{s.offset, s.offset + s.length, false}}, readBuffer(b)); e != nil {
						t.Fatal(e)
					}
					want := oracle(b, s)
					if !reflect.DeepEqual(want, out.Offsets) || out.Processed != s.length || out.ReadBytes != s.length || out.SkippedBytes != 0 {
						t.Fatalf("width=%d value=%x offset=%d cap=%d want %d got %d", width, val, offset, cap, len(want), len(out.Offsets))
					}
				}
			}
		}
	}
}
func TestSparsePlan(t *testing.T) {
	s := spec{9, 5, 32767, 4, 8, maxHits}
	data := []span{{5, 4096, true}, {4096, 8192, false}, {8192, 24576, true}, {24576, 28672, false}, {28672, 32772, true}}
	seek := func(_ int, a int64, w int) (int64, error) {
		if w == unix.SEEK_DATA {
			switch a {
			case 5:
				return 4096, nil
			case 8192:
				return 24576, nil
			case 28672:
				return 0, unix.ENXIO
			}
		} else {
			switch a {
			case 4096:
				return 8192, nil
			case 24576:
				return 28672, nil
			}
		}
		return 0, errors.New("unexpected seek")
	}
	spans, e := plan(s, seek)
	if e != nil || !reflect.DeepEqual(spans, data) {
		t.Fatal(spans, e)
	}
	b := make([]byte, 32772)
	b[4096] = 8
	b[8192-4] = 8
	b[24576+4] = 8
	out := response{Offsets: []uint64{}, Engine: "memscan full"}
	if e = scan(s, &out, spans, readBuffer(b)); e != nil || !reflect.DeepEqual(out.Offsets, oracle(b, s)) || out.ReadBytes != 8192 || out.SkippedBytes != s.length-8192 || out.Engine != "memscan sparse" {
		t.Fatal(out, e)
	}
	for _, kind := range []error{unix.ENOSYS, unix.EINVAL, unix.EOPNOTSUPP} {
		spans, e := plan(s, func(_ int, _ int64, _ int) (int64, error) { return 0, kind })
		if e != nil || !reflect.DeepEqual(spans, []span{{s.offset, s.offset + s.length, false}}) {
			t.Fatal(kind, spans, e)
		}
	}
	spans, e = plan(s, func(_ int, _ int64, _ int) (int64, error) { return 4097, nil })
	if e != nil || len(spans) != 1 || spans[0].hole {
		t.Fatal(spans, e)
	}
	if _, e = plan(s, func(_ int, _ int64, _ int) (int64, error) { return 0, unix.EIO }); !errors.Is(e, unix.EIO) {
		t.Fatal(e)
	}
	s.value = 0
	spans, e = plan(s, func(_ int, _ int64, _ int) (int64, error) { panic("zero cannot skip holes") })
	if e != nil || !reflect.DeepEqual(spans, []span{{s.offset, s.offset + s.length, false}}) {
		t.Fatal(spans, e)
	}
}
func TestFailureAfterSaturationAndShortRead(t *testing.T) {
	s := spec{9, 0, 4 * scanBuffer, 4, 0, 1}
	out := response{Offsets: []uint64{}, Engine: "memscan full"}
	// Dense zero first chunk satisfies output cap. Later chunk must still be read
	// and error rather than pretending complete coverage.
	e := scan(s, &out, []span{{0, s.length, false}}, func(_ int, p []byte, o int64) (int, error) {
		if o >= 2*scanBuffer {
			return 4, unix.EIO
		}
		clear(p)
		return len(p), nil
	})
	if !errors.Is(e, unix.EIO) || out.Processed != 2*scanBuffer+4 || len(out.Offsets) != 1 {
		t.Fatal(out, e)
	}
	out = response{Offsets: []uint64{}, Engine: "memscan full"}
	e = scan(s, &out, []span{{0, s.length, false}}, func(_ int, p []byte, _ int64) (int, error) { return len(p) - 1, nil })
	if !errors.Is(e, io.ErrUnexpectedEOF) || out.Processed >= s.length {
		t.Fatal(out, e)
	}
}
func TestDecodeStrict(t *testing.T) {
	const good = `{"pid":100,"backing":14,"offset":0,"length":100,"width":8,"value":18446744073709551615,"capacity":3,"fd":5}`
	if _, e := decode(strings.NewReader(good)); e != nil {
		t.Fatal(e)
	}
	for _, bad := range []string{"{}", good + " {}", "[]", strings.Replace(good, `"fd":5`, `"fd":0`, 1), strings.Replace(good, `"length":100`, `"length":268435457`, 1), strings.Replace(good, `"width":8`, `"width":2`, 1), strings.Replace(good, `"value":18446744073709551615`, `"value":18446744073709551616`, 1), strings.Replace(good, `"offset":0`, `"offset":9223372036854775807`, 1), strings.Replace(good, `"capacity":3`, `"capacity":40001`, 1), strings.Replace(good, `"fd":5`, `"fd":null`, 1), strings.Repeat(" ", requestLimit+1) + good} {
		if _, e := decode(strings.NewReader(bad)); e == nil {
			t.Fatal(bad)
		}
	}
}
