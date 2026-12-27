// SPDX-License-Identifier: GPL-3.0-or-later
// Malory's new compatible Eden range helper, based on Kayon's GPL memscan
// scanner package. This is not the missing historical cmd/eden-range source.
//
// No process memory routines: read only an inherited, caller-validated fd.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"

	"github.com/kayon/memscan/scanner"
	"golang.org/x/sys/unix"
)

const (
	maxRange     = 256 << 20
	maxHits      = 40000
	requestLimit = 4096
	scanBuffer   = 1 << 20
)

type request struct {
	PID      *uint64 `json:"pid"`
	Backing  *uint64 `json:"backing"`
	Offset   *uint64 `json:"offset"`
	Length   *uint64 `json:"length"`
	Width    *uint64 `json:"width"`
	Value    *uint64 `json:"value"`
	Capacity *uint64 `json:"capacity"`
	FD       *int    `json:"fd"`
}
type response struct {
	Offsets      []uint64 `json:"offsets"`
	Processed    uint64   `json:"processed"`
	Failures     uint64   `json:"failures"`
	ReadBytes    uint64   `json:"read_bytes"`
	SkippedBytes uint64   `json:"skipped_bytes"`
	Engine       string   `json:"engine"`
	Error        string   `json:"error,omitempty"`
}
type spec struct {
	fd                                     int
	offset, length, width, value, capacity uint64
}
type span struct {
	start, end uint64
	hole       bool
}

func decode(r io.Reader) (spec, error) {
	b, e := io.ReadAll(io.LimitReader(r, requestLimit+1))
	if e != nil {
		return spec{}, e
	}
	if len(b) > requestLimit {
		return spec{}, errors.New("request too large")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	var q request
	if e = d.Decode(&q); e != nil {
		return spec{}, e
	}
	var trailing any
	if e = d.Decode(&trailing); e != io.EOF {
		return spec{}, errors.New("expected a single JSON request")
	}
	if q.PID == nil || q.Backing == nil || q.Offset == nil || q.Length == nil || q.Width == nil || q.Value == nil || q.Capacity == nil || q.FD == nil {
		return spec{}, errors.New("missing required field")
	}
	s := spec{fd: *q.FD, offset: *q.Offset, length: *q.Length, width: *q.Width, value: *q.Value, capacity: *q.Capacity}
	if *q.PID == 0 || *q.PID > math.MaxInt32 || *q.Backing == 0 || s.fd < 3 || s.length == 0 || s.length > maxRange || s.capacity == 0 || s.capacity > maxHits ||
		s.width != 1 && s.width != 2 && s.width != 4 && s.width != 8 || s.width < 8 && s.value >= uint64(1)<<(s.width*8) ||
		s.offset > math.MaxInt64 || s.length > math.MaxInt64-s.offset || *q.Backing > math.MaxUint64-(s.offset+s.length) {
		return spec{}, errors.New("invalid bounded range, width, capacity or descriptor")
	}
	return s, nil
}

// The caller validates device/inode, VMA, sharing, PID identity and fd
// selection. The helper additionally rejects non-read-only or non-HostMemory
// descriptors and bounds all reads to the requested window and file size.
// PID/backing are compatibility metadata only; never open /proc/PID/mem.
func validateFD(s spec) (unix.Stat_t, error) {
	var stat unix.Stat_t
	if err := unix.Fstat(s.fd, &stat); err != nil {
		return stat, err
	}
	if stat.Mode&unix.S_IFMT != unix.S_IFREG || stat.Nlink != 0 || stat.Size < 0 || s.offset+s.length > uint64(stat.Size) {
		return stat, errors.New("not a suitable backing file or range extends past its size")
	}
	flags, e := unix.FcntlInt(uintptr(s.fd), unix.F_GETFL, 0)
	if e != nil {
		return stat, e
	}
	if flags&unix.O_ACCMODE != unix.O_RDONLY || flags&unix.O_PATH != 0 {
		return stat, errors.New("HostMemory descriptor must be readable and read-only")
	}
	name, e := os.Readlink("/proc/self/fd/" + strconv.Itoa(s.fd))
	if e != nil {
		return stat, e
	}
	if name != "/memfd:HostMemory (deleted)" {
		return stat, errors.New("expected exact inherited HostMemory memfd")
	}
	var fs unix.Statfs_t
	if e = unix.Fstatfs(s.fd, &fs); e != nil {
		return stat, e
	}
	// Linux TMPFS_MAGIC (regular memfd) or HUGETLBFS_MAGIC (hugepage memfd).
	if fs.Type != 0x01021994 && fs.Type != 0x958458f6 {
		return stat, errors.New("unexpected HostMemory filesystem")
	}
	return stat, nil
}
func unsupported(e error) bool {
	return errors.Is(e, unix.EINVAL) || errors.Is(e, unix.ENOSYS) || errors.Is(e, unix.EOPNOTSUPP)
}

// Plan before reading. On an unsupported extent query, read the full window.
// A nonzero naturally aligned value cannot cross a hole boundary when that
// boundary is width-aligned. If the kernel returns odd boundaries, the whole
// range is scanned. No guessing sparsity from sampled zeros or mapped size.
func plan(s spec, seek func(int, int64, int) (int64, error)) ([]span, error) {
	end := s.offset + s.length
	full := []span{{s.offset, end, false}}
	if s.value == 0 {
		return full, nil
	}
	var spans []span
	pos := s.offset
	limit := maxRange/4096*2 + 4
	for pos < end {
		data, e := seek(s.fd, int64(pos), unix.SEEK_DATA)
		if errors.Is(e, unix.ENXIO) {
			spans = append(spans, span{pos, end, true})
			break
		}
		if unsupported(e) {
			return full, nil
		}
		if e != nil {
			return nil, e
		}
		if data < 0 || uint64(data) < pos {
			return nil, errors.New("non-monotonic data extent")
		}
		d := min(end, uint64(data))
		if d > pos {
			if d < end && d%s.width != 0 {
				return full, nil
			}
			spans = append(spans, span{pos, d, true})
			pos = d
		}
		if pos == end {
			break
		}
		hole, e := seek(s.fd, int64(pos), unix.SEEK_HOLE)
		if unsupported(e) {
			return full, nil
		}
		if e != nil {
			return nil, e
		}
		if hole < 0 || uint64(hole) <= pos {
			return nil, errors.New("invalid hole extent")
		}
		h := min(end, uint64(hole))
		if h < end && h%s.width != 0 {
			return full, nil
		}
		spans = append(spans, span{pos, h, false})
		pos = h
		if len(spans) > limit {
			return full, nil
		} // Bound extent metadata, not coverage.
	}
	return spans, nil
}

// Scanner.ScanCollector historically has no error return. This wrapper ensures
// every read error/short read is observable, and counts actual returned bytes.
// The kernel receives exactly one width-aligned section, independent of how
// the file is positioned by SEEK_DATA/HOLE.
type strictReader struct {
	fd       int
	pos, end uint64
	err      error
	stats    *response
	pread    func(int, []byte, int64) (int, error)
}

func (r *strictReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	if r.pos == r.end {
		return 0, io.EOF
	}
	p = p[:min(uint64(len(p)), r.end-r.pos)]
	if len(p) == 0 {
		return 0, nil
	}
	for {
		n, e := r.pread(r.fd, p, int64(r.pos))
		if n < 0 {
			n = 0
		}
		if n > len(p) {
			n = 0
			e = errors.New("invalid read count")
		}
		r.pos += uint64(n)
		r.stats.ReadBytes += uint64(n)
		r.stats.Processed += uint64(n)
		if errors.Is(e, unix.EINTR) && n == 0 {
			continue
		}
		if e == nil && n != len(p) {
			e = io.ErrUnexpectedEOF
		}
		if e != nil {
			r.err = fmt.Errorf("read at %#x: %w", r.pos-uint64(n), e)
		}
		return n, r.err
	}
}
func value(s spec) *scanner.Value {
	switch s.width {
	case 1:
		return scanner.NewInt8(int8(s.value))
	case 2:
		return scanner.NewInt16(int16(s.value))
	case 4:
		return scanner.NewInt32(int32(s.value))
	default:
		return scanner.NewInt64(int64(s.value))
	}
}
func scan(s spec, out *response, spans []span, pread func(int, []byte, int64) (int, error)) error {
	kernel := scanner.NewScannerBuffer(context.Background(), *value(s), scanBuffer)
	scratch := make([]byte, scanBuffer)
	for _, x := range spans {
		if x.hole {
			out.Engine = "memscan sparse"
			n := x.end - x.start
			out.SkippedBytes += n
			out.Processed += n
			continue
		}
		rd := strictReader{s.fd, x.start, x.end, nil, out, pread}
		// Reading the prefix moves the original scanner's relative alignment origin
		// to the absolute guest offset's proper width boundary.
		prefix := min(x.end-x.start, (-x.start)&(s.width-1))
		if prefix > 0 {
			if _, e := io.ReadFull(&rd, scratch[:prefix]); e != nil {
				return e
			}
		}
		base := rd.pos
		if rd.end-rd.pos >= s.width && uint64(len(out.Offsets)) < s.capacity {
			kernel.ScanCollector(&rd, func(off int) bool {
				h := base + uint64(off)
				out.Offsets = append(out.Offsets, h)
				return uint64(len(out.Offsets)) < s.capacity
			}, nil)
		}
		if rd.err != nil {
			return rd.err
		}
		// Capacity is the existing protocol's explicit saturation signal: the
		// Python adapter rescans the range without the per-call output ceiling.
		// Read every selected data byte even after saturation, so errors can't be
		// hidden and processed/read_bytes always describe actual coverage.
		for rd.pos < rd.end {
			if _, e := rd.Read(scratch); e != nil {
				return e
			}
		}
	}
	if out.Processed != s.length || out.ReadBytes+out.SkippedBytes != s.length {
		return errors.New("incomplete backing coverage")
	}
	return nil
}
func run(s spec, out *response) error {
	before, e := validateFD(s)
	if e != nil {
		return e
	}
	spans, e := plan(s, unix.Seek)
	if e != nil {
		return e
	}
	if e = scan(s, out, spans, unix.Pread); e != nil {
		return e
	}
	after, e := validateFD(s)
	if e != nil {
		return e
	}
	if before.Dev != after.Dev || before.Ino != after.Ino || before.Size != after.Size {
		return errors.New("HostMemory fd identity or size changed during scan")
	}
	return nil
}
func main() {
	out := response{Offsets: []uint64{}, Engine: "memscan full"}
	s, e := decode(os.Stdin)
	if e == nil {
		e = run(s, &out)
	}
	if e != nil {
		out.Error = e.Error()
		out.Failures = 1
		out.Offsets = []uint64{}
	}
	if e = json.NewEncoder(os.Stdout).Encode(out); e != nil {
		os.Exit(1)
	}
}
