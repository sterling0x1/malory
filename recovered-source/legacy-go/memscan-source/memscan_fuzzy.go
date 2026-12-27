// Reroll+ fuzzy scanning extension to Kayon's memscan.
// Copyright (C) 2026 Reroll+ contributors. GPL-3.0-or-later.
package memscan

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/kayon/memscan/scanner"
	"golang.org/x/sys/unix"
)

const (
	fuzzyChunkSize             = 1 << 20
	fuzzyDefaultSnapshot int64 = 2048 << 20
	fuzzyMaximumSnapshot int64 = 4096 << 20
	fuzzyMaxCandidates         = 2_000_000
)

// These hooks normally use upstream process_vm_readv readers. Tests replace
// them because the sandbox blocks process_vm_readv with ENOSYS.
var fuzzyRegionRead = func(pid int, address uint64, dst []byte) (int, error) {
	r := getRegionReader(pid, address, address+uint64(len(dst)))
	defer r.Close()
	return r.Read(dst)
}

// Unlike upstream's exact-value read, fuzzy comparisons must track whether
// each candidate was actually read. A placeholder byte is not sufficient:
// an unreadable address could otherwise appear Increased/Decreased by chance.
var fuzzyBatchRead = func(m *Memscan, addresses []uint64, size int, dst []byte, valid []bool) {
	if size == 0 || len(addresses) == 0 {
		return
	}
	local := make([]unix.Iovec, len(addresses))
	remote := make([]unix.RemoteIovec, len(addresses))
	for pos := 0; pos < len(addresses); {
		for i := pos; i < len(addresses); i++ {
			local[i].Base = &dst[i*size]
			local[i].Len = uint64(size)
			remote[i].Base = uintptr(addresses[i])
			remote[i].Len = size
		}
		n, err := unix.ProcessVMReadv(m.proc.PID, local[pos:], remote[pos:], 0)
		read := n / size
		for i := pos; i < pos+read && i < len(valid); i++ {
			valid[i] = true
		}
		pos += read
		if pos >= len(addresses) {
			break
		}
		// Advance past the unreadable/partially-read iovec without
		// treating its contents as a valid integer or float.
		pos++
		if err != nil && err != unix.EFAULT && n == 0 {
			break
		}
	}
}

type fuzzySegment struct {
	addr       uint64
	fileOffset int64
	length     int
}

func fuzzyProcessIdentity(pid int) string {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return ""
	}
	right := bytes.LastIndexByte(b, ')')
	if right < 0 {
		return ""
	}
	parts := bytes.Fields(b[right+1:])
	if len(parts) < 20 {
		return ""
	}
	return string(parts[19])
}

type fuzzyState struct {
	startTime string
	file      *os.File
	segments  []fuzzySegment
	typ       scanner.Type
	initial   bool
	budget    int64
	eligible  uint64
	faults    uint64
	values    []uint64 // previous measurement per candidate, aligned with m.results
	total     int
	bytes     int64
	limited   bool
	truncated bool
}

type FuzzyInfo struct {
	Active        bool   `json:"Active"`
	Initial       bool   `json:"Initial"`
	Count         int    `json:"Count"`
	Round         uint   `json:"Round"`
	Bytes         int64  `json:"Bytes"`
	Limited       bool   `json:"Limited"`
	Truncated     bool   `json:"Truncated"`
	MaxBytes      int64  `json:"MaxBytes"`
	MaxCandidates int    `json:"MaxCandidates"`
	EligibleBytes uint64 `json:"EligibleBytes"`
	FaultBytes    uint64 `json:"FaultBytes"`
	Segments      int    `json:"Segments"`
}

func (m *Memscan) closeFuzzy() {
	if m.fuzzy != nil && m.fuzzy.file != nil {
		name := m.fuzzy.file.Name()
		_ = m.fuzzy.file.Close()
		_ = os.Remove(name)
	}
	m.fuzzy = nil
}

func (m *Memscan) FuzzyStatus() FuzzyInfo {
	x := FuzzyInfo{MaxBytes: m.fuzzyBudgetBytes(), MaxCandidates: fuzzyMaxCandidates}
	if m.fuzzy != nil {
		x.Active = true
		x.Initial = m.fuzzy.initial
		x.Count = m.Count()
		x.Round = m.round
		x.Bytes = m.fuzzy.bytes
		x.Limited = m.fuzzy.limited
		x.Truncated = m.fuzzy.truncated
		x.EligibleBytes = m.fuzzy.eligible
		x.FaultBytes = m.fuzzy.faults
		x.Segments = len(m.fuzzy.segments)
		x.MaxBytes = m.fuzzy.budget
	}
	return x
}

// FuzzySetBudget chooses the next initial snapshot limit. It never changes an
// already-running scan and cannot silently expand an incomplete baseline.
func (m *Memscan) FuzzySetBudget(mebibytes int) error {
	switch mebibytes {
	case 512, 2048, 4096:
		m.fuzzyBudget = int64(mebibytes) << 20
		return nil
	default:
		return errors.New("snapshot budget must be 512, 2048 or 4096 MiB")
	}
}
func (m *Memscan) fuzzyBudgetBytes() int64 {
	if m.fuzzyBudget > 0 {
		return m.fuzzyBudget
	}
	return fuzzyDefaultSnapshot
}

// FuzzyCoverage checks a known Exact-search address against the ORIGINAL
// baseline segments, not just today's surviving fuzzy candidates. The address
// is never read or modified by this diagnostic.
type FuzzyCoverageResult struct {
	Address  string `json:"Address"`
	Covered  bool   `json:"Covered"`
	Eligible bool   `json:"Eligible"`
	Reason   string `json:"Reason"`
}

func (m *Memscan) FuzzyCoverage(address string) (FuzzyCoverageResult, error) {
	x := FuzzyCoverageResult{Address: address}
	if m.fuzzy == nil {
		return x, errors.New("no active unknown scan")
	}
	raw := strings.TrimSpace(address)
	if raw == "" {
		return x, errors.New("enter an exact-search address")
	}
	raw = strings.TrimPrefix(strings.ToLower(raw), "0x")
	addr, err := strconv.ParseUint(raw, 16, 64)
	if err != nil {
		return x, errors.New("invalid hexadecimal address")
	}
	if m.fuzzy.startTime != "" && fuzzyProcessIdentity(m.proc.PID) != m.fuzzy.startTime {
		return x, errors.New("game process changed")
	}
	x.Address = fmt.Sprintf("0x%X", addr)
	for _, seg := range m.fuzzy.segments {
		if addr >= seg.addr && addr <= ^uint64(0)-uint64(m.fuzzy.typ.ByteSize()) && addr+uint64(m.fuzzy.typ.ByteSize()) <= seg.addr+uint64(seg.length) {
			x.Covered = true
			x.Eligible = true
			x.Reason = "This entire value was included in the unknown baseline"
			return x, nil
		}
	}
	for _, region := range m.maps.Parse(REGION_ALL_RW) {
		if addr >= region.Start && addr <= ^uint64(0)-uint64(m.fuzzy.typ.ByteSize()) && addr+uint64(m.fuzzy.typ.ByteSize()) <= region.End {
			x.Eligible = true
			x.Reason = "Eligible address missed by the snapshot (budget limit or unreadable memory)"
			return x, nil
		}
	}
	x.Reason = "Not in an eligible writable region of the currently selected process"
	return x, nil
}

// FuzzyFirstScan captures a bounded, disk-backed baseline. No match addresses
// are allocated until the first comparison, preventing unknown scans from
// consuming gigabytes of pointer memory. Exact scanning is unchanged.
func (m *Memscan) FuzzyFirstScan(t scanner.Type) (time.Duration, error) {
	if m.proc == nil || !m.proc.Alive() || m.maps == nil {
		return 0, errors.New("game process unavailable")
	}
	_ = m.proc.Refresh()
	if m.proc.State == 'T' || m.proc.State == 't' {
		return 0, errors.New("game process is already stopped; detach debugger before scanning")
	}
	size := t.ByteSize()
	if size != 1 && size != 2 && size != 4 && size != 8 {
		return 0, errors.New("unsupported fuzzy value type")
	}
	m.Reset()
	f, err := os.CreateTemp("", "rerollplus-fuzzy-*.snapshot")
	if err != nil {
		return 0, err
	}
	// Unlink immediately: if the plugin crashes, game memory snapshots cannot
	// be left behind in /tmp. The open descriptor remains usable for ReadAt.
	_ = os.Remove(f.Name())
	m.fuzzy = &fuzzyState{file: f, typ: t, initial: true, budget: m.fuzzyBudgetBytes(), startTime: fuzzyProcessIdentity(m.proc.PID)}
	st := time.Now()
	if err := m.proc.Pause(); err != nil {
		m.closeFuzzy()
		return 0, fmt.Errorf("cannot pause selected process: %w", err)
	}
	defer m.proc.Resume()
	regions := m.maps.Parse(REGION_ALL_RW)
	// Prefer game heap and anonymous writable pages over large Wine allocations.
	// Results are sorted after refinement, preserving original memscan semantics.
	sort.SliceStable(regions, func(i, j int) bool {
		rank := func(r Region) int {
			if r.Type == REGION_TYPE_HEAP {
				return 0
			}
			if r.Filename == "" {
				return 1
			}
			if r.Type == REGION_TYPE_STACK {
				return 2
			}
			if r.Type == REGION_TYPE_EXE {
				return 3
			}
			return 4
		}
		return rank(regions[i]) < rank(regions[j])
	})
	buf := make([]byte, fuzzyChunkSize)
	var pos int64
	for _, r := range regions {
		m.fuzzy.eligible += r.Size
	}
	for _, r := range regions {
		if pos >= m.fuzzy.budget {
			m.fuzzy.limited = true
			break
		}
		// A short read or EFAULT must NOT discard the remainder of a VMA.
		// Wine/Proton mappings can contain holes after otherwise valid data.
		for off := uint64(0); off < r.Size && pos < m.fuzzy.budget; {
			nreq := len(buf)
			if remaining := r.Size - off; remaining < uint64(nreq) {
				nreq = int(remaining)
			}
			if remaining := m.fuzzy.budget - pos; remaining < int64(nreq) {
				nreq = int(remaining)
			}
			n, readErr := fuzzyRegionRead(m.proc.PID, r.Start+off, buf[:nreq])
			if n > nreq {
				n = nreq
			}
			if n > 0 {
				written, writeErr := f.Write(buf[:n])
				if writeErr != nil || written != n {
					m.closeFuzzy()
					return time.Since(st), errors.New("snapshot storage full (check available disk space)")
				}
				m.fuzzy.segments = append(m.fuzzy.segments, fuzzySegment{addr: r.Start + off, fileOffset: pos, length: n})
				pos += int64(n)
				off += uint64(n)
				first := int((uint64(size) - (r.Start+off-uint64(n))%uint64(size)) % uint64(size))
				if first+size <= n {
					m.fuzzy.total += (n - first) / size
				}
			}
			if n == nreq {
				continue
			}
			if readErr == nil && n > 0 {
				continue
			} // short but successful read
			// Sandbox/policy failures make the whole process unreadable;
			// retrying each page would be extremely slow and misleading.
			if n <= 0 && (errors.Is(readErr, unix.ENOSYS) || errors.Is(readErr, unix.EPERM) || errors.Is(readErr, unix.EACCES)) {
				m.fuzzy.faults += r.Size - off
				break
			}
			// Skip only the failing page (or remaining bytes in it), then try
			// the NEXT page in the SAME region. Do not turn unreadable data
			// into zero-valued baseline entries or abandon the whole region.
			addr := r.Start + off
			skip := uint64(4096) - addr%4096
			if skip > r.Size-off {
				skip = r.Size - off
			}
			off += skip
			m.fuzzy.faults += skip
		}
	}
	if uint64(pos)+m.fuzzy.faults < m.fuzzy.eligible {
		m.fuzzy.limited = true
	}
	if len(m.fuzzy.segments) == 0 {
		m.closeFuzzy()
		return time.Since(st), errors.New("no readable writable memory captured")
	}
	m.fuzzy.bytes = pos
	m.round = 1
	return time.Since(st), nil
}

func fuzzyMatch(t scanner.Type, prev, next uint64, mode string) bool {
	if mode == "changed" {
		return prev != next
	}
	if mode == "unchanged" {
		return prev == next
	}
	var less, greater bool
	switch t {
	case scanner.Int8:
		less = int8(prev) < int8(next)
		greater = int8(prev) > int8(next)
	case scanner.Int16:
		less = int16(prev) < int16(next)
		greater = int16(prev) > int16(next)
	case scanner.Int32:
		less = int32(prev) < int32(next)
		greater = int32(prev) > int32(next)
	case scanner.Int64:
		less = int64(prev) < int64(next)
		greater = int64(prev) > int64(next)
	case scanner.Float32:
		a, b := math.Float32frombits(uint32(prev)), math.Float32frombits(uint32(next))
		less = a < b
		greater = a > b
	case scanner.Float64:
		a, b := math.Float64frombits(prev), math.Float64frombits(next)
		less = a < b
		greater = a > b
	}
	return (mode == "increased" && less) || (mode == "decreased" && greater)
}

func fuzzyNumber(b []byte) uint64 {
	switch len(b) {
	case 1:
		return uint64(b[0])
	case 2:
		return uint64(binary.LittleEndian.Uint16(b))
	case 4:
		return uint64(binary.LittleEndian.Uint32(b))
	case 8:
		return binary.LittleEndian.Uint64(b)
	}
	return 0
}

// FuzzyNextScan compares to the last measurement, not to the original first
// snapshot. Result addresses remain sorted, matching original memscan APIs.
// Parsed bounds apply to BOTH prior and current measurements. This removes
// float-shaped / pointer-shaped Int32 candidates without changing exact scans.
// The filter is opt-in because legitimate game values may be negative or large.
type fuzzyBounds struct {
	enabled          bool
	minimum, maximum int64
}

func fuzzyParseMode(raw string, typ scanner.Type) (string, fuzzyBounds, error) {
	var bounds fuzzyBounds
	parts := strings.Split(raw, "@")
	if len(parts) > 2 {
		return "", bounds, errors.New("invalid fuzzy range")
	}
	mode := parts[0]
	if mode != "changed" && mode != "unchanged" && mode != "increased" && mode != "decreased" {
		return "", bounds, errors.New("invalid change mode")
	}
	if len(parts) == 1 || parts[1] == "any" {
		return mode, bounds, nil
	}
	if typ != scanner.Int8 && typ != scanner.Int16 && typ != scanner.Int32 && typ != scanner.Int64 {
		return "", bounds, errors.New("integer ranges require an integer scan type")
	}
	var min, max int64
	switch parts[1] {
	case "0-9999":
		min, max = 0, 9999
	case "0-999999":
		min, max = 0, 999999
	default:
		return "", bounds, errors.New("unsupported fuzzy range")
	}
	bounds = fuzzyBounds{enabled: true, minimum: min, maximum: max}
	return mode, bounds, nil
}
func fuzzyWithinBounds(typ scanner.Type, raw uint64, bounds fuzzyBounds) bool {
	if !bounds.enabled {
		return true
	}
	var num int64
	switch typ {
	case scanner.Int8:
		num = int64(int8(raw))
	case scanner.Int16:
		num = int64(int16(raw))
	case scanner.Int32:
		num = int64(int32(raw))
	case scanner.Int64:
		num = int64(raw)
	default:
		return false
	}
	return num >= bounds.minimum && num <= bounds.maximum
}

// FuzzyApplyRange filters the saved candidate readings immediately, without
// comparing them to a new game frame. Changing the range in the UI must not
// leave previously displayed out-of-range candidates visible until the next
// Decreased/Unchanged scan. It is intentionally irreversible until reset.
func (m *Memscan) FuzzyApplyRange(valueRange string) (time.Duration, error) {
	s := m.fuzzy
	if s == nil || s.initial || m.round < 2 {
		return 0, errors.New("Refine an unknown scan before applying a range")
	}
	if m.proc == nil || !m.proc.Alive() ||
		(s.startTime != "" && fuzzyProcessIdentity(m.proc.PID) != s.startTime) {
		return 0, errors.New("Game process exited or changed")
	}
	_, bounds, err := fuzzyParseMode("unchanged@"+valueRange, s.typ)
	if err != nil {
		return 0, err
	}
	if !bounds.enabled {
		return 0, errors.New("Select a finite integer range to filter candidates")
	}
	addresses := m.results.Data()
	if len(addresses) != len(s.values) {
		return 0, errors.New("Fuzzy candidate state mismatch")
	}
	dest := m.prevResults
	dest.Clear()
	filtered := make([]uint64, 0, len(s.values))
	var batch [collectBatchSize]uint64
	count := 0
	for i, prior := range s.values {
		if !fuzzyWithinBounds(s.typ, prior, bounds) {
			continue
		}
		batch[count] = addresses[i]
		count++
		filtered = append(filtered, prior)
		if count == len(batch) {
			if err := dest.Put(batch[:]...); err != nil {
				return 0, err
			}
			count = 0
		}
	}
	if count > 0 {
		if err := dest.Put(batch[:count]...); err != nil {
			return 0, err
		}
	}
	m.results, m.prevResults = dest, m.results
	s.values = filtered
	m.canUndo = false
	return 0, nil
}

func (m *Memscan) FuzzyNextScan(mode string) (time.Duration, error) {
	if m.fuzzy == nil || m.round < 1 {
		return 0, errors.New("start an unknown scan first")
	}
	if m.proc == nil || !m.proc.Alive() {
		return 0, errors.New("game process exited")
	}
	mode, bounds, rangeErr := fuzzyParseMode(mode, m.fuzzy.typ)
	if rangeErr != nil {
		return 0, rangeErr
	}
	if m.fuzzy.startTime != "" && fuzzyProcessIdentity(m.proc.PID) != m.fuzzy.startTime {
		return 0, errors.New("game process restarted; start a new unknown scan")
	}
	_ = m.proc.Refresh()
	if m.proc.State == 'T' || m.proc.State == 't' {
		return 0, errors.New("game is stopped; resume/detach debugger before refining")
	}
	st := time.Now()
	if err := m.proc.Pause(); err != nil {
		return 0, fmt.Errorf("cannot pause selected process: %w", err)
	}
	defer m.proc.Resume()
	s := m.fuzzy
	size := s.typ.ByteSize()
	dest := m.prevResults
	dest.Clear()
	type matched struct {
		addr  uint64
		value uint64
	}
	matches := make([]matched, 0, min(m.Count(), fuzzyMaxCandidates))
	appendHit := func(addr, current uint64) {
		if len(matches) >= fuzzyMaxCandidates {
			s.truncated = true
			return
		}
		matches = append(matches, matched{addr, current})
	}
	if s.initial {
		prev := make([]byte, fuzzyChunkSize)
		current := make([]byte, fuzzyChunkSize)
		for _, seg := range s.segments {
			if len(matches) >= fuzzyMaxCandidates {
				s.truncated = true
				break
			}
			_, err := s.file.ReadAt(prev[:seg.length], seg.fileOffset)
			if err != nil && err != io.EOF {
				return time.Since(st), fmt.Errorf("baseline read: %w", err)
			}
			n, _ := fuzzyRegionRead(m.proc.PID, seg.addr, current[:seg.length])
			if n <= 0 {
				continue
			} // never compare unreadable bytes
			skip := int((uint64(size) - seg.addr%uint64(size)) % uint64(size))
			for i := skip; i+size <= n; i += size {
				a := fuzzyNumber(prev[i : i+size])
				b := fuzzyNumber(current[i : i+size])
				if fuzzyWithinBounds(s.typ, a, bounds) && fuzzyWithinBounds(s.typ, b, bounds) && fuzzyMatch(s.typ, a, b, mode) {
					appendHit(seg.addr+uint64(i), b)
				}
				if len(matches) >= fuzzyMaxCandidates {
					s.truncated = true
					break
				}
			}
		}
		s.initial = false
		if s.file != nil {
			_ = s.file.Close()
			_ = os.Remove(s.file.Name())
			s.file = nil
		}
		// Keep only the compact segment metadata for later coverage diagnostics.
	} else {
		addresses := m.results.Data()
		if len(addresses) != len(s.values) {
			return time.Since(st), errors.New("fuzzy candidate state mismatch")
		}
		readBuf := make([]byte, IOV_MAX*size)
		for start := 0; start < len(addresses); start += IOV_MAX {
			end := start + IOV_MAX
			if end > len(addresses) {
				end = len(addresses)
			}
			// Native original memscan uses batched process_vm_readv for sparse reads.
			valid := make([]bool, end-start)
			fuzzyBatchRead(m, addresses[start:end], size, readBuf, valid)
			for i := start; i < end; i++ {
				if !valid[i-start] {
					continue
				}
				b := fuzzyNumber(readBuf[(i-start)*size : (i-start+1)*size])
				if fuzzyWithinBounds(s.typ, s.values[i], bounds) && fuzzyWithinBounds(s.typ, b, bounds) && fuzzyMatch(s.typ, s.values[i], b, mode) {
					appendHit(addresses[i], b)
				}
			}
		}
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].addr < matches[j].addr })
	newValues := make([]uint64, 0, len(matches))
	var batch [collectBatchSize]uint64
	var batchCount int
	for _, x := range matches {
		batch[batchCount] = x.addr
		batchCount++
		newValues = append(newValues, x.value)
		if batchCount == len(batch) {
			_ = dest.Put(batch[:]...)
			batchCount = 0
		}
	}
	if batchCount > 0 {
		_ = dest.Put(batch[:batchCount]...)
	}
	m.results, m.prevResults = dest, m.results
	s.values = newValues
	m.round++
	m.canUndo = false
	return time.Since(st), nil
}
