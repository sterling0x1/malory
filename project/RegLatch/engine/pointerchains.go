//go:build linux && amd64

package engine

// Pointer chains v3 (Malory 0.9.4-alpha.72).
//
// v2 indexed every pointer-looking word into a 2 M entry table and stopped reading when it was full: on a real game
// heap that happened after ~25 MiB, and it found nothing. It also took a module's base as "mapping start - file
// offset" and only accepted roots in mappings that have a path, so Wine games (.exe sections mapped at their RVA,
// .data/.bss nameless) and any large ELF .bss never produced a root.
//
// v3:
//   - Modules come from their headers: ELF program headers / PE SizeOfImage give the real image span, so nameless
//     .data/.bss inside it are part of the module. The pointer width follows the game module (PE32 = 4 bytes).
//   - The search is level by level, each level one native pass over the game's writable memory, matching every
//     aligned word against the previous level's addresses (value <= address <= value + max offset). Memory use is
//     the frontier, not the heap, so the whole game is covered.
//   - Every chain found is kept in a candidates file; FilterPointerChains narrows it after a restart (resolve each
//     chain in the new process, keep those that land on the value's new address).

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type PointerChain struct {
	Module       string   `json:"module"`
	ModulePath   string   `json:"module_path"`
	ModuleOffset string   `json:"module_offset"`
	BaseAddress  string   `json:"base_address"`
	Offsets      []string `json:"offsets"`
	Depth        int      `json:"depth"`
	Target       string   `json:"target"`
	PointerSize  int      `json:"pointer_size"`
	Rank         int      `json:"rank"`
}

type PointerChainRequest struct {
	Address     uint64
	MaxDepth    int
	MaxOffset   uint64
	BudgetMB    int // bytes read per level
	PointerSize int // 0 = follow the game module
	MaxResults  int // returned
	MaxStore    int // kept in SaveTo
	MaxFrontier int // addresses carried to the next level
	Deadline    time.Duration
	SaveTo      string
	Workers     int
}

type PointerChainProgress struct {
	Phase          string `json:"phase"`
	BytesScanned   uint64 `json:"bytes_scanned"`
	BudgetBytes    uint64 `json:"budget_bytes"`
	EligibleBytes  uint64 `json:"eligible_bytes"`
	Level          int    `json:"level"`
	DepthScanned   int    `json:"depth_scanned"`
	CandidatePaths int    `json:"candidate_paths"` // addresses in the current level
	Roots          int    `json:"roots"`           // chains found so far
	Modules        int    `json:"modules"`
	PartialReads   int    `json:"partial_reads"`
	PointerSize    int    `json:"pointer_size"`
}

type PointerChainResult struct {
	PointerChainProgress
	Chains    []PointerChain `json:"chains"`
	Total     int            `json:"total"`
	SavedTo   string         `json:"saved_to,omitempty"`
	Truncated bool           `json:"truncated"`
	Reason    string         `json:"reason,omitempty"`
}

func (r PointerChainRequest) normalized() PointerChainRequest {
	if r.MaxDepth < 1 {
		r.MaxDepth = 4
	}
	if r.MaxDepth > 7 {
		r.MaxDepth = 7
	}
	if r.MaxOffset == 0 {
		r.MaxOffset = 0x1000
	}
	if r.MaxOffset > 0x10000 {
		r.MaxOffset = 0x10000
	}
	if r.BudgetMB < 1 {
		r.BudgetMB = 8192
	}
	if r.BudgetMB > 32768 {
		r.BudgetMB = 32768
	}
	if r.PointerSize != 4 && r.PointerSize != 8 {
		r.PointerSize = 0
	}
	if r.MaxResults < 1 || r.MaxResults > 1000 {
		r.MaxResults = 200
	}
	if r.MaxStore < 1 || r.MaxStore > 500_000 {
		r.MaxStore = 100_000
	}
	if r.MaxFrontier < 1 || r.MaxFrontier > 2_000_000 {
		r.MaxFrontier = 300_000
	}
	if r.Deadline <= 0 || r.Deadline > 10*time.Minute {
		r.Deadline = 4 * time.Minute
	}
	if r.Workers < 1 || r.Workers > 8 {
		r.Workers = min(4, max(1, runtime.NumCPU()-1))
	}
	return r
}

// ---------------------------------------------------------------------------------------------------------- modules

type moduleSpan struct {
	path  string
	base  uint64
	end   uint64
	rank  int // 0 game executable, 1 game library, 2 other, 3 system / Wine / Proton
	width int
	kind  string
}

func le16(b []byte, o int) int    { return int(binary.LittleEndian.Uint16(b[o:])) }
func le32(b []byte, o int) uint64 { return uint64(binary.LittleEndian.Uint32(b[o:])) }
func le64(b []byte, o int) uint64 { return binary.LittleEndian.Uint64(b[o:]) }

// imageSpan reads an ELF or PE header: the size of the whole loaded image (including nameless .data/.bss) and its
// pointer width.
func imageSpan(h []byte) (size uint64, width int, kind string) {
	if len(h) >= 0x40 && string(h[:4]) == "\x7fELF" && h[5] == 1 {
		var phoff uint64
		var phent, phnum int
		switch h[4] {
		case 2:
			phoff, phent, phnum, width = le64(h, 0x20), le16(h, 0x36), le16(h, 0x38), 8
		case 1:
			phoff, phent, phnum, width = le32(h, 0x1C), le16(h, 0x2A), le16(h, 0x2C), 4
		default:
			return 0, 0, ""
		}
		lo, hi := ^uint64(0), uint64(0)
		for i := 0; i < phnum && phent > 0; i++ {
			o := int(phoff) + i*phent
			if o < 0 || o+phent > len(h) || o+0x30 > len(h) {
				break
			}
			if le32(h, o) != 1 { // PT_LOAD
				continue
			}
			var va, mem uint64
			if width == 8 {
				va, mem = le64(h, o+0x10), le64(h, o+0x28)
			} else {
				va, mem = le32(h, o+8), le32(h, o+0x14)
			}
			lo, hi = min(lo, va&^0xFFF), max(hi, va+mem)
		}
		if hi > lo && hi-lo < 1<<34 {
			return hi - lo, width, "elf"
		}
		return 0, 0, ""
	}
	if len(h) >= 0x40 && h[0] == 'M' && h[1] == 'Z' {
		lf := int(le32(h, 0x3C))
		if lf > 0 && lf+24+60 <= len(h) && string(h[lf:lf+4]) == "PE\x00\x00" {
			opt := lf + 24
			size := le32(h, opt+56)
			width = 8
			if le16(h, opt) == 0x10B {
				width = 4
			}
			if size > 0 && size < 1<<32 {
				return size, width, "pe"
			}
		}
	}
	return 0, 0, ""
}

func moduleRank(path, exe string) int {
	low := strings.ToLower(path)
	switch {
	case strings.Contains(low, "/wine") || strings.Contains(low, "proton") || strings.Contains(low, "/system32/") ||
		strings.Contains(low, "/syswow64/") || strings.HasPrefix(low, "/usr/") || strings.HasPrefix(low, "/lib"):
		return 3
	case path == exe || strings.HasSuffix(low, ".exe"):
		return 0
	case strings.HasSuffix(low, ".dll") || strings.Contains(low, "/steamapps/") || strings.HasPrefix(low, "/home/"):
		return 1
	}
	return 2
}

func moduleSpans(pid int, maps []Region) []moduleSpan {
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	header := make([]byte, 0x1000)
	var spans []moduleSpan
	for _, r := range maps {
		if !strings.HasPrefix(r.Path, "/") || r.Offset != 0 || len(r.Perm) < 1 || r.Perm[0] != 'r' ||
			strings.HasPrefix(r.Path, "/dev/") || strings.HasPrefix(r.Path, "/memfd:") {
			continue
		}
		n := min(uint64(len(header)), r.End-r.Start)
		got, err := accessMapped(pid, r.Start, header[:n], false)
		if err != nil || got < 0x40 {
			continue
		}
		size, width, kind := imageSpan(header[:got])
		if kind == "" {
			continue // a data file mapped into the game (fonts, archives): not a module
		}
		spans = append(spans, moduleSpan{r.Path, r.Start, r.Start + size, moduleRank(r.Path, exe), width, kind})
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].base < spans[j].base })
	out := spans[:0]
	for _, s := range spans {
		if len(out) > 0 && s.base < out[len(out)-1].end {
			continue // overlapping header mappings of the same image
		}
		out = append(out, s)
	}
	return out
}

func findSpan(spans []moduleSpan, address uint64) *moduleSpan {
	i := sort.Search(len(spans), func(i int) bool { return spans[i].end > address })
	if i < len(spans) && spans[i].base <= address {
		return &spans[i]
	}
	return nil
}

func candidateRegion(regions []Region, address uint64) *Region {
	idx := sort.Search(len(regions), func(i int) bool { return regions[i].End > address })
	if idx < len(regions) && regions[idx].Start <= address {
		return &regions[idx]
	}
	return nil
}

func pointerValue(data []byte, index int, width int) uint64 {
	if width == 4 {
		return uint64(binary.LittleEndian.Uint32(data[index:]))
	}
	return binary.LittleEndian.Uint64(data[index:])
}

// gameWidth: the pointer width of the best-ranked module (a 32-bit Windows game under Wine is PE32: 4 bytes).
func gameWidth(spans []moduleSpan) int {
	best, width := 99, 8
	for _, s := range spans {
		if s.rank < best {
			best, width = s.rank, s.width
		}
	}
	return width
}

// ---------------------------------------------------------------------------------------------------------- passes

type scanChunk struct{ address, size uint64 }
type pointerHit struct{ slot, value, target uint64 }

type pointerSearch struct {
	regions  []Region // memory a target can be in (sorted, non-overlapping)
	pid      int
	opt      PointerChainRequest
	width    int
	chunks   []scanChunk
	progress *PointerChainProgress
	scanned  atomic.Uint64
	partial  atomic.Int64
}

// Writable memory the game owns: heap, anonymous memory, module .data/.bss. Not device memory or emulator guest RAM.
func scanRegions(maps []Region) (eligible []Region, total uint64) {
	for _, r := range maps {
		if len(r.Perm) < 2 || r.Perm[0] != 'r' || r.Perm[1] != 'w' {
			continue
		}
		low := strings.ToLower(r.Path)
		if strings.HasPrefix(low, "/dev/") || strings.Contains(low, "hostmemory") || r.Path == "[vvar]" ||
			r.Path == "[vsyscall]" || r.Path == "[vvar_vclock]" {
			continue
		}
		eligible = append(eligible, r)
		total += r.End - r.Start
	}
	return eligible, total
}

func (s *pointerSearch) plan(regions []Region, spans []moduleSpan) (truncated bool) {
	// Module data first (where roots live), then everything else, smallest first, so a single huge mapping cannot use
	// up the budget before the rest was seen.
	sort.SliceStable(regions, func(i, j int) bool {
		a, b := findSpan(spans, regions[i].Start) != nil, findSpan(spans, regions[j].Start) != nil
		if a != b {
			return a
		}
		return regions[i].End-regions[i].Start < regions[j].End-regions[j].Start
	})
	budget := uint64(s.opt.BudgetMB) << 20
	for _, r := range regions {
		for at := r.Start; at < r.End; at += MaxReadSize {
			size := min(uint64(MaxReadSize), r.End-at)
			if budget < size {
				return true
			}
			budget -= size
			s.chunks = append(s.chunks, scanChunk{at, size})
		}
	}
	return false
}

// pass reads every planned chunk once and returns the words whose value lands 0..MaxOffset below a target.
// Hits in module memory (static roots, the answers) are always kept. Other hits feed the next level; when there are
// more than `limit`, an offset cutoff is lowered so the smallest offsets (likeliest real struct fields) are kept, and
// the whole of memory is still read. On the last level (`rootsOnly`) other hits are not collected at all.
func (s *pointerSearch) pass(ctx context.Context, targets []uint64, spans []moduleSpan, limit int, rootsOnly bool,
	startCut uint64, histogram []uint64) (roots, hits []pointerHit, cutoff uint64, err error) {
	if len(targets) == 0 {
		return nil, nil, 0, nil
	}
	lo := uint64(0)
	if targets[0] > s.opt.MaxOffset {
		lo = targets[0] - s.opt.MaxOffset
	}
	hi := targets[len(targets)-1]
	width := s.width
	// Page index over the memory targets live in: first[g] = first target at or after page g's start, so a value
	// finds its candidate targets with one small region search and two loads (no search over all targets).
	nreg := len(s.regions)
	regStart, regEnd, regPage := make([]uint64, nreg), make([]uint64, nreg), make([]int, nreg+1)
	for i, r := range s.regions {
		regStart[i], regEnd[i] = r.Start&^0xFFF, r.End
		regPage[i+1] = regPage[i] + int((r.End-regStart[i]+0xFFF)>>12)
	}
	first := make([]int32, regPage[nreg]+1)
	{
		t := 0
		for i := 0; i < nreg; i++ {
			for p := 0; p < regPage[i+1]-regPage[i]; p++ {
				pageStart := regStart[i] + uint64(p)<<12
				for t < len(targets) && targets[t] < pageStart {
					t++
				}
				first[regPage[i]+p] = int32(t)
			}
		}
		first[regPage[nreg]] = int32(len(targets))
	}
	var cut atomic.Uint64
	cut.Store(min(startCut, s.opt.MaxOffset))
	sampling := histogram != nil
	var histMu sync.Mutex
	var next atomic.Int64
	var mu sync.Mutex
	var wg sync.WaitGroup
	compact := func() { // mu held
		offs := make([]uint64, len(hits))
		for i, h := range hits {
			offs[i] = h.target - h.value
		}
		sort.Slice(offs, func(i, j int) bool { return offs[i] < offs[j] })
		c := offs[limit/2]
		if c == 0 {
			c = 0 // keep exact hits only
		}
		kept := hits[:0]
		for _, h := range hits {
			if h.target-h.value <= c {
				kept = append(kept, h)
			}
		}
		if len(kept) > limit { // many identical offsets: keep the first `limit`
			kept = kept[:limit]
		}
		hits = kept
		if c < cut.Load() {
			cut.Store(c)
		}
	}
	for w := 0; w < s.opt.Workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buffer := make([]byte, MaxReadSize)
			local := make([]pointerHit, 0, 4096)
			localRoots := make([]pointerHit, 0, 64)
			var localHist []uint64
			if sampling {
				localHist = make([]uint64, len(histogram))
			}
			flush := func() {
				mu.Lock()
				roots = append(roots, localRoots...)
				c := cut.Load()
				for _, h := range local {
					if h.target-h.value <= c {
						hits = append(hits, h)
					}
				}
				if len(hits) > limit {
					compact()
				}
				mu.Unlock()
				local, localRoots = local[:0], localRoots[:0]
			}
			for {
				i := int(next.Add(1) - 1)
				if sampling {
					i *= 16
				}
				if i >= len(s.chunks) || ctx.Err() != nil {
					break
				}
				c := s.chunks[i]
				data := buffer[:c.size]
				n, err := accessMapped(s.pid, c.address, data, false)
				if err != nil || n <= 0 {
					s.partial.Add(1)
					continue
				}
				s.scanned.Add(uint64(n))
				inModule := findSpan(spans, c.address) != nil || findSpan(spans, c.address+c.size-1) != nil
				maxOff := cut.Load()
				if rootsOnly || inModule {
					maxOff = s.opt.MaxOffset
				}
				if rootsOnly && !inModule {
					continue // the last level only needs static roots
				}
				data = data[:n-n%width]
				start := int((uint64(width) - c.address%uint64(width)) % uint64(width))
				for o := start; o+width <= len(data); o += width {
					var v uint64
					if width == 8 {
						v = binary.LittleEndian.Uint64(data[o:])
					} else {
						v = uint64(binary.LittleEndian.Uint32(data[o:]))
					}
					if v < lo || v > hi {
						continue
					}
					// region holding v (pointers into unmapped or foreign memory are not struct bases)
					ra, rb := 0, nreg
					for ra < rb {
						m := int(uint(ra+rb) >> 1)
						if regStart[m] <= v {
							ra = m + 1
						} else {
							rb = m
						}
					}
					if ra == 0 || v >= regEnd[ra-1] {
						continue
					}
					g := regPage[ra-1] + int((v-regStart[ra-1])>>12)
					a := int(first[g])
					for a < len(targets) && targets[a] < v {
						a++
					}
					if sampling {
						for k := 0; a < len(targets) && targets[a]-v <= s.opt.MaxOffset && k < 4; a, k = a+1, k+1 {
							localHist[(targets[a]-v)>>3]++
						}
						continue
					}
					for k := 0; a < len(targets) && targets[a]-v <= s.opt.MaxOffset && k < 4; a, k = a+1, k+1 {
						h := pointerHit{c.address + uint64(o), v, targets[a]}
						if inModule && findSpan(spans, h.slot) != nil {
							localRoots = append(localRoots, h)
						} else if !rootsOnly && targets[a]-v <= maxOff {
							local = append(local, h)
						}
					}
				}
				if len(local) > 8192 || len(localRoots) > 1024 {
					flush()
				}
			}
			flush()
			if sampling {
				histMu.Lock()
				for k, n := range localHist {
					histogram[k] += n
				}
				histMu.Unlock()
			}
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	<-done
	return roots, hits, cut.Load(), ctx.Err()
}

// ---------------------------------------------------------------------------------------------------------- search

type pointerNode struct {
	address uint64
	depth   int
	parents []pointerLink
}
type pointerLink struct {
	node   int32
	offset uint64
}

// offsetPaths lists the offset sequences from node toward the target (at most `limit`).
func offsetPaths(nodes []pointerNode, idx int32, limit int) [][]uint64 {
	n := nodes[idx]
	if n.depth == 0 {
		return [][]uint64{{}}
	}
	var out [][]uint64
	for _, p := range n.parents {
		for _, rest := range offsetPaths(nodes, p.node, limit-len(out)) {
			out = append(out, append([]uint64{p.offset}, rest...))
			if len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func chainRank(rank, depth int, offsets []uint64) int {
	var sum uint64
	for _, o := range offsets {
		sum += o
	}
	return rank*1000 + depth*100 + int(min(sum/0x80, 99))
}

func makeChain(span *moduleSpan, slot uint64, offsets []uint64, target uint64, width int) PointerChain {
	values := make([]string, len(offsets))
	for i, o := range offsets {
		values[i] = fmt.Sprintf("0x%X", o)
	}
	return PointerChain{Module: filepath.Base(span.path), ModulePath: span.path, ModuleOffset: fmt.Sprintf("0x%X", slot-span.base),
		BaseAddress: fmt.Sprintf("0x%X", slot), Offsets: values, Depth: len(offsets), Target: fmt.Sprintf("0x%X", target),
		PointerSize: width, Rank: chainRank(span.rank, len(offsets), offsets)}
}

func sortChains(chains []PointerChain) {
	sort.SliceStable(chains, func(i, j int) bool {
		if chains[i].Rank != chains[j].Rank {
			return chains[i].Rank < chains[j].Rank
		}
		if chains[i].ModulePath != chains[j].ModulePath {
			return chains[i].ModulePath < chains[j].ModulePath
		}
		return chains[i].ModuleOffset < chains[j].ModuleOffset
	})
}

// SearchPointerChains reads the game's memory (no ptrace, no pause, no writes) and returns module-rooted chains.
func SearchPointerChains(parent context.Context, pid int, request PointerChainRequest,
	report func(PointerChainProgress)) (PointerChainResult, error) {
	if pid <= 0 {
		return PointerChainResult{}, errors.New("no process selected")
	}
	opt := request.normalized()
	ctx, cancel := context.WithTimeout(parent, opt.Deadline)
	defer cancel()
	if report == nil {
		report = func(PointerChainProgress) {}
	}
	result := PointerChainResult{Chains: []PointerChain{}}
	maps, err := Maps(pid)
	if err != nil {
		return result, err
	}
	targetRegion := candidateRegion(maps, opt.Address)
	if targetRegion == nil {
		return result, fmt.Errorf("target 0x%X is not mapped in PID %d; select a host virtual address", opt.Address, pid)
	}
	if strings.Contains(strings.ToLower(targetRegion.Path), "hostmemory") {
		return result, errors.New("target belongs to emulator guest-RAM backing; native host pointer chains cannot resolve guest virtual pointers yet")
	}
	started, err := ProcStart(pid)
	if err != nil {
		return result, err
	}
	spans := moduleSpans(pid, maps)
	progress := PointerChainProgress{Phase: "planning", Modules: len(spans)}
	width := opt.PointerSize
	if width == 0 {
		width = gameWidth(spans)
	}
	progress.PointerSize = width
	s := &pointerSearch{pid: pid, opt: opt, width: width, progress: &progress}
	regions, eligible := scanRegions(maps)
	progress.EligibleBytes = eligible
	s.regions = append([]Region(nil), regions...)
	if candidateRegion(s.regions, opt.Address) == nil {
		s.regions = append(s.regions, *targetRegion)
	}
	sort.Slice(s.regions, func(i, j int) bool { return s.regions[i].Start < s.regions[j].Start })
	progress.BudgetBytes = uint64(opt.BudgetMB) << 20
	if s.plan(regions, spans) {
		result.Truncated, result.Reason = true, "the game has more writable memory than the per-level budget; raise Coverage"
	}

	found := map[string]PointerChain{}
	add := func(c PointerChain) {
		key := c.ModulePath + "|" + c.ModuleOffset + "|" + strings.Join(c.Offsets, ",")
		if _, ok := found[key]; ok {
			return
		}
		if len(found) >= opt.MaxStore {
			result.Truncated = true
			if result.Reason == "" {
				result.Reason = "candidate store full; the best-ranked chains were kept"
			}
			return
		}
		found[key] = c
	}
	if span := findSpan(spans, opt.Address); span != nil { // the value itself is static
		add(makeChain(span, opt.Address, nil, opt.Address, width))
	}

	nodes := []pointerNode{{address: opt.Address}}
	index := map[uint64]int32{opt.Address: 0}
	frontier := []int32{0}
	for level := 1; level <= opt.MaxDepth && len(frontier) > 0; level++ {
		if now, e := ProcStart(pid); e != nil || now != started {
			return result, errors.New("the game restarted or exited during the pointer scan")
		}
		targets := make([]uint64, len(frontier))
		for i, n := range frontier {
			targets[i] = nodes[n].address
		}
		sort.Slice(targets, func(i, j int) bool { return targets[i] < targets[j] })
		progress.Phase, progress.Level, progress.CandidatePaths = "searching", level, len(targets)
		s.scanned.Store(0)
		stop := make(chan struct{})
		go func() { // live progress while the pass runs
			t := time.NewTicker(300 * time.Millisecond)
			defer t.Stop()
			for {
				select {
				case <-stop:
					return
				case <-t.C:
					report(progress)
				}
			}
		}()
		limit, startCut := opt.MaxFrontier*4, opt.MaxOffset
		if level < opt.MaxDepth && len(s.chunks) >= 64 {
			// Pick the offset cutoff before the pass: count offsets on 1/16 of memory, keep the largest cutoff whose
			// expected hits fit (instead of collecting everything and throwing most of it away).
			hist := make([]uint64, opt.MaxOffset/8+1)
			if _, _, _, err := s.pass(ctx, targets, spans, limit, false, opt.MaxOffset, hist); err == nil {
				var total uint64
				for k, n := range hist {
					if (total+n)*16 > uint64(limit)*3/4 {
						startCut = uint64(k)*8 + 7
						if k > 0 {
							startCut = uint64(k)*8 - 1
						}
						break
					}
					total += n
				}
			}
			s.scanned.Store(0)
		}
		roots, hits, cutoff, err := s.pass(ctx, targets, spans, limit, level == opt.MaxDepth, startCut, nil)
		close(stop)
		progress.BytesScanned = s.scanned.Load()
		progress.PartialReads = int(s.partial.Load())
		if err != nil {
			if parent.Err() != nil {
				return result, parent.Err()
			}
			result.Truncated, result.Reason = true, "time limit reached; showing the levels finished"
			break
		}
		if cutoff < opt.MaxOffset && level < opt.MaxDepth {
			result.Truncated = true
			if result.Reason == "" {
				result.Reason = fmt.Sprintf("level %d matched too many addresses: only offsets up to 0x%X were followed", level, cutoff)
			}
		}
		for _, h := range roots {
			for _, rest := range offsetPaths(nodes, index[h.target], 8) {
				add(makeChain(findSpan(spans, h.slot), h.slot, append([]uint64{h.target - h.value}, rest...), opt.Address, width))
			}
		}
		// Small offsets first: the likeliest real struct fields survive any cap.
		sort.Slice(hits, func(i, j int) bool {
			oi, oj := hits[i].target-hits[i].value, hits[j].target-hits[j].value
			if oi != oj {
				return oi < oj
			}
			// equal offsets: values on a 16-byte boundary first (allocators return 16-aligned struct bases)
			if ai, aj := hits[i].value&15 == 0, hits[j].value&15 == 0; ai != aj {
				return ai
			}
			return hits[i].slot < hits[j].slot
		})
		next := []int32{}
		for _, h := range hits {
			parentIdx := index[h.target]
			offset := h.target - h.value
			if idx, ok := index[h.slot]; ok {
				if n := &nodes[idx]; n.depth == level && len(n.parents) < 3 {
					n.parents = append(n.parents, pointerLink{parentIdx, offset})
				}
				continue
			}
			if len(next) >= opt.MaxFrontier {
				result.Truncated = true
				if result.Reason == "" {
					result.Reason = fmt.Sprintf("level %d had more than %d addresses; smaller offsets were kept", level, opt.MaxFrontier)
				}
				continue
			}
			index[h.slot] = int32(len(nodes))
			next = append(next, int32(len(nodes)))
			nodes = append(nodes, pointerNode{address: h.slot, depth: level, parents: []pointerLink{{parentIdx, offset}}})
		}
		frontier = next
		progress.DepthScanned, progress.Roots = level, len(found)
		report(progress)
	}

	all := make([]PointerChain, 0, len(found))
	for _, c := range found {
		all = append(all, c)
	}
	sortChains(all)
	result.Total = len(all)
	if opt.SaveTo != "" && len(all) > 0 {
		if err := saveCandidates(opt.SaveTo, opt.Address, width, all, 0); err != nil {
			return result, fmt.Errorf("chains found but not saved: %w", err)
		}
		result.SavedTo = opt.SaveTo
	}
	if len(all) > opt.MaxResults {
		all = all[:opt.MaxResults]
	}
	result.Chains = all
	result.PointerChainProgress = progress
	result.Phase = "done"
	return result, nil
}

// ---------------------------------------------------------------------------------------------------------- candidates

type PointerCandidates struct {
	Version     int            `json:"version"`
	Target      string         `json:"target"`
	PointerSize int            `json:"pointer_size"`
	Created     string         `json:"created"`
	Filters     int            `json:"filters"`
	Chains      []PointerChain `json:"chains"`
}

func saveCandidates(path string, target uint64, width int, chains []PointerChain, filters int) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.Marshal(PointerCandidates{1, fmt.Sprintf("0x%X", target), width, time.Now().UTC().Format(time.RFC3339), filters, chains})
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func LoadPointerCandidates(path string) (PointerCandidates, error) {
	var c PointerCandidates
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(data, &c)
	return c, err
}

type PointerFilterResult struct {
	Before  int            `json:"before"`
	Kept    int            `json:"kept"`
	Filters int            `json:"filters"`
	Target  string         `json:"target"`
	Chains  []PointerChain `json:"chains"`
}

// FilterPointerChains: after a restart, keep only the saved candidates that resolve to `address` in this process.
func FilterPointerChains(pid int, path string, address uint64, show int) (PointerFilterResult, error) {
	saved, err := LoadPointerCandidates(path)
	if err != nil {
		return PointerFilterResult{}, fmt.Errorf("no pointer candidates for this game (scan first): %w", err)
	}
	r := newResolver(pid)
	if r.err != nil {
		return PointerFilterResult{}, r.err
	}
	kept := saved.Chains[:0:0]
	for _, c := range saved.Chains {
		if got, err := r.resolve(c); err == nil && got == address {
			c.Target = fmt.Sprintf("0x%X", address)
			kept = append(kept, c)
		}
	}
	out := PointerFilterResult{Before: len(saved.Chains), Kept: len(kept), Filters: saved.Filters + 1, Target: fmt.Sprintf("0x%X", address)}
	if len(kept) > 0 {
		if err := saveCandidates(path, address, saved.PointerSize, kept, out.Filters); err != nil {
			return out, err
		}
	}
	if show < 1 {
		show = 200
	}
	out.Chains = kept[:min(len(kept), show)]
	return out, nil
}

// ---------------------------------------------------------------------------------------------------------- resolving

type chainResolver struct {
	pid   int
	maps  []Region
	spans []moduleSpan
	cache map[uint64]uint64
	err   error
}

func newResolver(pid int) *chainResolver {
	maps, err := Maps(pid)
	r := &chainResolver{pid: pid, maps: maps, err: err, cache: map[uint64]uint64{}}
	if err == nil {
		r.spans = moduleSpans(pid, maps)
	}
	return r
}

func (r *chainResolver) base(c PointerChain) (uint64, error) {
	var found *moduleSpan
	count := 0
	for i := range r.spans {
		if r.spans[i].path == c.ModulePath {
			found, count = &r.spans[i], 1
			break
		}
		if filepath.Base(r.spans[i].path) == c.Module {
			found = &r.spans[i]
			count++
		}
	}
	if found == nil || count != 1 {
		return 0, errors.New("module not loaded (or more than one with that name)")
	}
	var offset uint64
	if _, err := fmt.Sscanf(c.ModuleOffset, "0x%X", &offset); err != nil {
		return 0, errors.New("invalid module offset")
	}
	return found.base + offset, nil
}

func (r *chainResolver) read(address uint64, width int) (uint64, error) {
	if v, ok := r.cache[address]; ok {
		return v, nil
	}
	if candidateRegion(r.maps, address) == nil {
		return 0, fmt.Errorf("0x%X is not mapped", address)
	}
	b := make([]byte, width)
	if _, err := accessMapped(r.pid, address, b, false); err != nil {
		return 0, fmt.Errorf("cannot read pointer at 0x%X: %w", address, err)
	}
	v := pointerValue(b, 0, width)
	r.cache[address] = v
	return v, nil
}

func (r *chainResolver) resolve(c PointerChain) (uint64, error) {
	address, err := r.base(c)
	if err != nil {
		return 0, err
	}
	width := c.PointerSize
	if width != 4 {
		width = 8
	}
	if len(c.Offsets) > 8 {
		return 0, errors.New("invalid chain depth")
	}
	for _, raw := range c.Offsets {
		value, err := r.read(address, width)
		if err != nil {
			return 0, err
		}
		if value < 0x10000 {
			return 0, errors.New("null/invalid pointer")
		}
		var delta uint64
		if _, err := fmt.Sscanf(raw, "0x%X", &delta); err != nil {
			return 0, errors.New("invalid chain offset")
		}
		address = value + delta
	}
	if candidateRegion(r.maps, address) == nil {
		return address, errors.New("resolved address is not mapped")
	}
	return address, nil
}

type PointerChainCheck struct {
	Chain    PointerChain `json:"chain"`
	Resolved string       `json:"resolved,omitempty"`
	OK       bool         `json:"ok"`
	Matches  bool         `json:"matches"`
	Error    string       `json:"error,omitempty"`
}

// VerifyPointerChains resolves chains in the current process. With expect != 0, Matches tells whether each one lands
// on that address (the check that matters after a restart).
func VerifyPointerChains(pid int, chains []PointerChain, expect uint64) []PointerChainCheck {
	r := newResolver(pid)
	if r.err != nil {
		return []PointerChainCheck{{Error: r.err.Error()}}
	}
	out := make([]PointerChainCheck, 0, len(chains))
	for _, c := range chains {
		check := PointerChainCheck{Chain: c}
		got, err := r.resolve(c)
		if got != 0 {
			check.Resolved = fmt.Sprintf("0x%X", got)
		}
		if err != nil {
			check.Error = err.Error()
		} else {
			check.OK = true
			check.Matches = expect != 0 && got == expect
		}
		out = append(out, check)
	}
	return out
}
