package engine

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Scan limits balance memory pressure against coverage. They are configurable
// per scan; never silently treat truncated results as a complete search.
const DefaultScanBudgetMB = 1024
const DefaultMaxMatches = 750000
const HardMaxScanBudgetMB = 4096
const HardMaxMatches = 1500000
const MaxPausedScanDuration = 20 * time.Second

type ScanOptions struct {
	BudgetMB     int
	MaxMatches   int
	RegionFilter string
}

func (o ScanOptions) Normalize() ScanOptions {
	if o.BudgetMB <= 0 {
		o.BudgetMB = DefaultScanBudgetMB
	}
	if o.BudgetMB > HardMaxScanBudgetMB {
		o.BudgetMB = HardMaxScanBudgetMB
	}
	if o.MaxMatches <= 0 {
		o.MaxMatches = DefaultMaxMatches
	}
	if o.MaxMatches > HardMaxMatches {
		o.MaxMatches = HardMaxMatches
	}
	if o.RegionFilter != "heap" {
		o.RegionFilter = "all"
	}
	return o
}

type Candidate struct {
	Addr  uint64
	Value []byte
}
type Scanner struct {
	Pid             int
	Start           string
	Type            string
	Found           []Candidate
	Rounds          int
	Duration        string
	Truncated       bool
	TruncatedReason string
	ScannedBytes    uint64
	BudgetBytes     uint64
	EligibleBytes   uint64
	ReadBytes       uint64
	ReadFailures    int
	LastReadError   string
	Paused          bool
}
type ScanResult struct {
	Type            string           `json:"type"`
	Count           int              `json:"count"`
	Rounds          int              `json:"rounds"`
	Duration        string           `json:"duration"`
	Truncated       bool             `json:"truncated"`
	TruncatedReason string           `json:"truncated_reason,omitempty"`
	ScannedBytes    uint64           `json:"scanned_bytes"`
	BudgetBytes     uint64           `json:"budget_bytes"`
	EligibleBytes   uint64           `json:"eligible_bytes"`
	ReadBytes       uint64           `json:"read_bytes"`
	ReadFailures    int              `json:"read_failures"`
	LastReadError   string           `json:"last_read_error,omitempty"`
	Paused          bool             `json:"paused"`
	Samples         []map[string]any `json:"samples"`
}

func (s *Scanner) Clear() { *s = Scanner{} }
func (s *Scanner) Result() ScanResult {
	r := ScanResult{Type: s.Type, Count: len(s.Found), Rounds: s.Rounds, Duration: s.Duration, Truncated: s.Truncated, TruncatedReason: s.TruncatedReason, ScannedBytes: s.ScannedBytes, BudgetBytes: s.BudgetBytes, EligibleBytes: s.EligibleBytes, ReadBytes: s.ReadBytes, ReadFailures: s.ReadFailures, LastReadError: s.LastReadError, Paused: s.Paused, Samples: []map[string]any{}}
	for i, v := range s.Found {
		if i >= 50 {
			break
		}
		val, _ := Decode(s.Type, v.Value)
		r.Samples = append(r.Samples, map[string]any{"address": fmt.Sprintf("0x%X", v.Addr), "value": val})
	}
	return r
}
func Match(mode, kind string, cur, old, target, target2 []byte) bool {
	if mode == "unknown" {
		return true
	}
	if mode == "equal" {
		return bytes.Equal(cur, target)
	}
	if mode == "changed" {
		return !bytes.Equal(cur, old)
	}
	if mode == "unchanged" {
		return bytes.Equal(cur, old)
	}
	compare := func(a, b []byte) int {
		av, _ := Decode(kind, a)
		bv, _ := Decode(kind, b)
		if strings.HasPrefix(kind, "f") {
			af, _ := strconv.ParseFloat(av, 64)
			bf, _ := strconv.ParseFloat(bv, 64)
			if af > bf {
				return 1
			}
			if af < bf {
				return -1
			}
			return 0
		}
		ai, _ := new(big.Int).SetString(av, 10)
		bi, _ := new(big.Int).SetString(bv, 10)
		if ai == nil || bi == nil {
			return 0
		}
		return ai.Cmp(bi)
	}
	switch mode {
	case "increased":
		return compare(cur, old) > 0
	case "decreased":
		return compare(cur, old) < 0
	case "greater":
		return compare(cur, target) > 0
	case "less":
		return compare(cur, target) < 0
	case "between":
		return compare(cur, target) >= 0 && compare(cur, target2) <= 0
	}

	return false
}
func (s *Scanner) First(pid int, kind, mode, v1, v2 string) (ScanResult, error) {
	return s.FirstWithOptions(pid, kind, mode, v1, v2, ScanOptions{})
}
func (s *Scanner) FirstWithOptions(pid int, kind, mode, v1, v2 string, options ScanOptions) (ScanResult, error) {
	s.Clear()
	options = options.Normalize()
	sz := Size(kind)
	if sz == 0 {
		return s.Result(), errors.New("unsupported scan type")
	}
	start, err := ProcStart(pid)
	if err != nil {
		return s.Result(), err
	}
	if mode != "equal" && mode != "unknown" && mode != "between" && mode != "greater" && mode != "less" {
		return s.Result(), errors.New("invalid first scan mode")
	}
	var target, target2 []byte
	if mode != "unknown" {
		target, err = Encode(kind, v1)
		if err != nil {
			return s.Result(), err
		}
	}
	if mode == "between" {
		target2, err = Encode(kind, v2)
		if err != nil {
			return s.Result(), err
		}
	}
	regions, err := Maps(pid)
	if err != nil {
		return s.Result(), err
	}
	s.Pid = pid
	s.Start = start
	s.Type = kind
	s.Rounds = 1
	startTime := time.Now()
	budget := options.BudgetMB * (1 << 20)
	s.BudgetBytes = uint64(budget)
	// Prefer writable private anonymous / heap mappings. Proton maps large
	// file-backed and shared regions that can consume a scan budget before
	// the game's actual values are reached. Mirror Reroll's focused region
	// selection rather than trusting /proc/maps address ordering.
	eligible := make([]Region, 0, len(regions))
	for _, r := range regions {
		if !strings.HasPrefix(r.Perm, "rw") || (len(r.Perm) > 3 && r.Perm[3] == 's') {
			continue
		}
		if options.RegionFilter == "heap" && r.Path != "" && r.Path != "[heap]" && !strings.HasPrefix(r.Path, "[anon") {
			continue
		}
		s.EligibleBytes += r.End - r.Start
		eligible = append(eligible, r)
	}
	sort.SliceStable(eligible, func(i, j int) bool {
		priority := func(r Region) int {
			if r.Path == "[heap]" {
				return 0
			}
			if r.Path == "" || strings.HasPrefix(r.Path, "[anon") {
				return 1
			}
			if r.Path == "[stack]" {
				return 2
			}
			return 3
		}
		a, b := priority(eligible[i]), priority(eligible[j])
		if a != b {
			return a < b
		}
		return eligible[i].Start < eligible[j].Start
	})
	for _, r := range eligible {
		for addr := r.Start; addr < r.End && budget >= sz; {
			// A paused game must not remain unresponsive throughout an
			// unbounded first scan. Report partial results after this limit.
			if time.Since(startTime) >= MaxPausedScanDuration {
				return s.finishFirst(startTime, "scan time limit reached (20 seconds); results are partial")
			}
			n := int(r.End - addr)
			if n > 65536 {
				n = 65536
			}
			if n > budget {
				n = budget
			}
			n -= n % sz
			if n <= 0 {
				break
			}
			b, er := Read(pid, addr, n)
			if er != nil {
				s.ReadFailures++
				if s.LastReadError == "" {
					s.LastReadError = er.Error()
				}
				// A single unreadable 64KiB block should not cause the rest
				// of a region to be silently omitted. Retry a page at a time.
				for offset := 0; offset < n; offset += 4096 {
					piece := n - offset
					if piece > 4096 {
						piece = 4096
					}
					page, pageErr := Read(pid, addr+uint64(offset), piece)
					if pageErr != nil {
						continue
					}
					s.ReadBytes += uint64(len(page))
					for j := 0; j+sz <= len(page); j += sz {
						value := page[j : j+sz]
						if Match(mode, kind, value, nil, target, target2) {
							s.Found = append(s.Found, Candidate{addr + uint64(offset+j), append([]byte{}, value...)})
							if len(s.Found) >= options.MaxMatches {
								return s.finishFirst(startTime, "match limit reached; refine your scan or choose a higher match limit")
							}
						}
					}
				}
			} else {
				s.ReadBytes += uint64(len(b))
				for i := 0; i+sz <= len(b); i += sz {
					value := b[i : i+sz]
					if Match(mode, kind, value, nil, target, target2) {
						s.Found = append(s.Found, Candidate{addr + uint64(i), append([]byte{}, value...)})
						if len(s.Found) >= options.MaxMatches {
							return s.finishFirst(startTime, "match limit reached; refine your scan or choose a higher match limit")
						}
					}
				}
			}
			addr += uint64(n)
			s.ScannedBytes += uint64(n)
			budget -= n
		}
		if budget < sz {
			break
		}
	}
	if s.ReadBytes == 0 && s.EligibleBytes > 0 {
		s.Duration = time.Since(startTime).String()
		return s.Result(), fmt.Errorf("could not read any game memory from PID %d: %s (check process selection and ptrace permissions)", pid, s.LastReadError)
	}
	if s.ScannedBytes < s.EligibleBytes {
		s.Truncated = true
		s.TruncatedReason = "scan memory budget reached; select more memory or use heap region filter"
	}
	s.Duration = time.Since(startTime).String()
	return s.Result(), nil
}
func (s *Scanner) finishFirst(start time.Time, reason string) (ScanResult, error) {
	s.Truncated = true
	s.TruncatedReason = reason
	s.Duration = time.Since(start).String()
	return s.Result(), nil
}
func (s *Scanner) Next(mode, v1, v2 string) (ScanResult, error) {
	if s.Pid <= 0 || s.Rounds == 0 {
		return s.Result(), errors.New("no scan active")
	}
	start, err := ProcStart(s.Pid)
	if err != nil || start != s.Start {
		s.Clear()
		return s.Result(), errors.New("game process changed or exited")
	}
	kind := s.Type
	var target, target2 []byte
	if mode == "equal" || mode == "greater" || mode == "less" || mode == "between" {
		target, err = Encode(kind, v1)
		if err != nil {
			return s.Result(), err
		}
	}
	if mode == "between" {
		target2, err = Encode(kind, v2)
		if err != nil {
			return s.Result(), err
		}
	}
	valid := map[string]bool{"equal": true, "changed": true, "unchanged": true, "increased": true, "decreased": true, "greater": true, "less": true, "between": true}
	if !valid[mode] {
		return s.Result(), errors.New("invalid next scan mode")
	}
	st := time.Now()
	next := make([]Candidate, 0, len(s.Found)/2)
	const batch = 256
	for i := 0; i < len(s.Found); i += batch {
		end := i + batch
		if end > len(s.Found) {
			end = len(s.Found)
		}
		addresses := make([]uint64, end-i)
		for j, e := range s.Found[i:end] {
			addresses[j] = e.Addr
		}
		values := ReadMany(s.Pid, addresses, Size(kind))
		for j, b := range values {
			if b == nil {
				continue
			}
			entry := s.Found[i+j]
			if Match(mode, kind, b, entry.Value, target, target2) {
				next = append(next, Candidate{entry.Addr, b})
			}
		}
	}

	s.Found = next
	s.Rounds++
	s.Duration = time.Since(st).String()
	return s.Result(), nil
}

// Update a scanner snapshot after an intentional editor write. It does not
// modify other candidates, and never invents a match that was not scanned.
func (s *Scanner) UpdateAfterWrite(address uint64, value []byte) {
	if len(value) != Size(s.Type) {
		return
	}
	for i := range s.Found {
		if s.Found[i].Addr == address {
			s.Found[i].Value = append([]byte{}, value...)
		}
	}
}
