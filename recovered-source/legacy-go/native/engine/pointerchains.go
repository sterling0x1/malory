//go:build linux && amd64

package engine

// Bounded, read-only reverse pointer search. The exact/fuzzy scanner is not used
// or modified; this operates only on the optional helper's selected process.
import (
	"encoding/binary"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	pointerFrontierLimit = 512
	pointerResultLimit   = 80
)

type PointerChain struct {
	Module       string   `json:"module"`
	ModulePath   string   `json:"module_path"`
	ModuleOffset string   `json:"module_offset"`
	BaseAddress  string   `json:"base_address"`
	Offsets      []string `json:"offsets"`
	Depth        int      `json:"depth"`
	Target       string   `json:"target"`
}
type PointerChainScanResult struct {
	Chains       []PointerChain `json:"chains"`
	BytesScanned uint64         `json:"bytes_scanned"`
	BudgetBytes  uint64         `json:"budget_bytes"`
	DepthScanned int            `json:"depth_scanned"`
	PartialReads int            `json:"partial_reads"`
	Truncated    bool           `json:"truncated"`
	Reason       string         `json:"reason,omitempty"`
}
type PointerChainCheck struct {
	Chain    PointerChain `json:"chain"`
	Resolved string       `json:"resolved,omitempty"`
	OK       bool         `json:"ok"`
	Error    string       `json:"error,omitempty"`
}

type pointerNode struct {
	slot    uint64
	offsets []uint64
	trail   []uint64
}

func ptrHex(n uint64) string { return fmt.Sprintf("0x%X", n) }
func pointerModulePath(s string) string {
	return strings.TrimSuffix(s, " (deleted)")
}
func pointerImageBases(regions []Region) map[string]uint64 {
	bases := make(map[string]uint64)
	for _, r := range regions {
		path := pointerModulePath(r.Path)
		if !strings.HasPrefix(path, "/") || r.Start < r.Offset {
			continue
		}
		base := r.Start - r.Offset
		old, ok := bases[path]
		if !ok || base < old {
			bases[path] = base
		}
	}
	return bases
}
func nodeContains(n pointerNode, slot uint64) bool {
	for _, a := range n.trail {
		if a == slot {
			return true
		}
	}
	return false
}

// PointerChainScan finds rooted chains in mapped file-backed module storage.
// maxDepth is the number of dereferences (1..5). Only 8-byte aligned pointer
// slots in readable/writable regions are inspected. Scan coverage and limits
// are reported; an empty result must never imply no pointers exist elsewhere.
func PointerChainScan(pid int, target uint64, maxDepth int, maxOffset uint64, budgetMiB int) (PointerChainScanResult, error) {
	if pid <= 0 {
		return PointerChainScanResult{}, fmt.Errorf("select a game process first")
	}
	if target < 0x10000 {
		return PointerChainScanResult{}, fmt.Errorf("invalid target address")
	}
	if maxDepth < 1 || maxDepth > 5 {
		return PointerChainScanResult{}, fmt.Errorf("depth must be 1–5")
	}
	if maxOffset < 8 || maxOffset > 0x10000 {
		return PointerChainScanResult{}, fmt.Errorf("offset range must be 8–65536 bytes")
	}
	if budgetMiB != 64 && budgetMiB != 128 && budgetMiB != 256 {
		return PointerChainScanResult{}, fmt.Errorf("budget must be 64, 128 or 256 MiB")
	}
	regions, err := Maps(pid)
	if err != nil {
		return PointerChainScanResult{}, err
	}
	bases := pointerImageBases(regions)
	res := PointerChainScanResult{Chains: []PointerChain{}, BudgetBytes: uint64(budgetMiB) << 20}
	current := []pointerNode{{slot: target}}
	found := make(map[string]bool)
	for depth := 1; depth <= maxDepth && len(current) > 0; depth++ {
		sort.Slice(current, func(i, j int) bool { return current[i].slot < current[j].slot })
		next := make([]pointerNode, 0, 128)
		seen := make(map[string]bool)
		remaining := res.BudgetBytes
		for _, region := range regions {
			if len(region.Perm) < 2 || region.Perm[0] != 'r' || region.Perm[1] != 'w' {
				continue
			}
			// Enforce the same global memory budget on every depth; bounded
			// rescans are more predictable than an enormous pointer index.
			for addr := region.Start; addr+8 <= region.End && remaining >= 8; {
				count := uint64(65536)
				if count > region.End-addr {
					count = region.End - addr
				}
				if count > remaining {
					count = remaining
				}
				count -= count % 8
				if count < 8 {
					break
				}
				// Align candidate pointer slots to the process's 8-byte
				// alignment, regardless of how a mapping starts.
				b, readErr := Read(pid, addr, int(count))
				if readErr != nil {
					// Retry each page rather than discarding an entire chunk
					// when an individual page fails to read.
					for off := uint64(0); off < count; off += 4096 {
						n := uint64(4096)
						if n > count-off {
							n = count - off
						}
						part, e := Read(pid, addr+off, int(n))
						if e != nil {
							res.PartialReads++
							continue
						}
						scanPointerBytes(part, addr+off, maxOffset, current, depth, target, region, bases, &res, found, seen, &next)
						res.BytesScanned += n
					}
				} else {
					scanPointerBytes(b, addr, maxOffset, current, depth, target, region, bases, &res, found, seen, &next)
					res.BytesScanned += count
				}
				addr += count
				remaining -= count
				if len(res.Chains) >= pointerResultLimit {
					res.DepthScanned = depth
					res.Truncated = true
					res.Reason = "chain results limit reached"
					return res, nil
				}
			}
			if remaining < 8 {
				res.Truncated = true
				if res.Reason == "" {
					res.Reason = "scan memory budget reached"
				}
				break
			}
		}
		res.DepthScanned = depth
		if len(next) > pointerFrontierLimit {
			res.Truncated = true
			if res.Reason == "" {
				res.Reason = "intermediate pointer limit reached; increase specificity"
			}
			next = next[:pointerFrontierLimit]
		}
		current = next
	}
	if res.PartialReads > 0 {
		res.Truncated = true
		if res.Reason == "" {
			res.Reason = "some memory pages were unreadable"
		}
	}
	return res, nil
}
func scanPointerBytes(buf []byte, addr, maxOffset uint64, current []pointerNode, depth int, target uint64, region Region, bases map[string]uint64,
	res *PointerChainScanResult, found map[string]bool, seen map[string]bool, next *[]pointerNode) {
	path := pointerModulePath(region.Path)
	imageBase, isModule := bases[path]
	if !strings.HasPrefix(path, "/") {
		isModule = false
	}
	alignment := (8 - addr%8) % 8
	for i := alignment; i+8 <= uint64(len(buf)); i += 8 {
		value := binary.LittleEndian.Uint64(buf[i : i+8])
		if value < 0x10000 || value > ^uint64(0)-maxOffset {
			continue
		}
		position := addr + i
		first := sort.Search(len(current), func(k int) bool { return current[k].slot >= value })
		for j := first; j < len(current) && current[j].slot-value <= maxOffset; j++ {
			node := current[j]
			if nodeContains(node, position) {
				continue
			}
			delta := node.slot - value
			offsets := append([]uint64{delta}, node.offsets...)
			if isModule && position >= imageBase {
				stringsOffsets := make([]string, len(offsets))
				for k, o := range offsets {
					stringsOffsets[k] = ptrHex(o)
				}
				chain := PointerChain{Module: filepath.Base(path), ModulePath: path, ModuleOffset: ptrHex(position - imageBase),
					BaseAddress: ptrHex(position), Offsets: stringsOffsets, Depth: depth, Target: ptrHex(target)}
				key := fmt.Sprintf("%s/%s/%v", chain.ModulePath, chain.ModuleOffset, chain.Offsets)
				if !found[key] {
					found[key] = true
					res.Chains = append(res.Chains, chain)
				}
			}
			if depth < 5 && len(*next) < pointerFrontierLimit*2 {
				key := fmt.Sprintf("%X:%X", position, node.slot)
				if seen[key] {
					continue
				}
				seen[key] = true
				trail := append(append([]uint64{}, node.trail...), position)
				*next = append(*next, pointerNode{slot: position, offsets: offsets, trail: trail})
			}
		}
	}
}

// PointerChainVerify is independent of the original absolute addresses. It
// locates the matching module on the currently selected game process and
// follows all pointer offsets in order, without writing memory.
func PointerChainVerify(pid int, chains []PointerChain) ([]PointerChainCheck, error) {
	if pid <= 0 {
		return nil, fmt.Errorf("select a game process first")
	}
	if len(chains) > 80 {
		return nil, fmt.Errorf("too many chains")
	}
	regions, err := Maps(pid)
	if err != nil {
		return nil, err
	}
	bases := pointerImageBases(regions)
	out := make([]PointerChainCheck, 0, len(chains))
	for _, chain := range chains {
		entry := PointerChainCheck{Chain: chain}
		if len(chain.Offsets) < 1 || len(chain.Offsets) > 5 || chain.Module == "" || len(chain.ModulePath) > 1024 {
			entry.Error = "invalid chain"
			out = append(out, entry)
			continue
		}
		modPath := pointerModulePath(chain.ModulePath)
		base, ok := bases[modPath]
		if !ok {
			matchCount := 0
			for p, b := range bases {
				if filepath.Base(p) == chain.Module {
					matchCount++
					base = b
				}
			}
			if matchCount != 1 {
				entry.Error = "module missing or ambiguous"
				out = append(out, entry)
				continue
			}
		}
		off, err := strconv.ParseUint(chain.ModuleOffset, 0, 64)
		if err != nil || base > ^uint64(0)-off {
			entry.Error = "invalid module offset"
			out = append(out, entry)
			continue
		}
		slot := base + off
		valid := true
		for _, offText := range chain.Offsets {
			delta, e := strconv.ParseUint(offText, 0, 64)
			if e != nil || delta > 0x10000 {
				entry.Error = "invalid pointer offset"
				valid = false
				break
			}
			pointer, e := ReadU64(pid, slot)
			if e != nil || pointer < 0x10000 || pointer > ^uint64(0)-delta {
				entry.Error = "unreadable pointer"
				valid = false
				break
			}
			slot = pointer + delta
		}
		if valid {
			entry.OK = true
			entry.Resolved = ptrHex(slot)
		}
		out = append(out, entry)
	}
	return out, nil
}
