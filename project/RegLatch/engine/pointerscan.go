package engine

import (
	"encoding/binary"
	"fmt"
	"strings"
)

type PointerMatch struct {
	Address string `json:"address"`
	Value   string `json:"points_to"`
	Offset  uint64 `json:"offset"`
	Region  string `json:"region"`
}
type PointerScanResult struct {
	Matches      []PointerMatch `json:"matches"`
	BytesScanned uint64         `json:"bytes_scanned"`
	Truncated    bool           `json:"truncated"`
}

// Scan immediate one-level 64-bit pointers whose pointee is within maxOffset bytes before target.
// This deliberately does not claim to discover all multi-level chains.
func PointerScan(pid int, target uint64, maxOffset uint64, limit int) (PointerScanResult, error) {
	if limit <= 0 || limit > 2000 {
		limit = 200
	}
	if maxOffset > 65536 {
		return PointerScanResult{}, fmt.Errorf("maximum pointer offset is 65536")
	}
	regions, err := Maps(pid)
	if err != nil {
		return PointerScanResult{}, err
	}
	result := PointerScanResult{Matches: []PointerMatch{}}
	budget := uint64(64 << 20)
	for _, r := range regions {
		if len(r.Perm) < 2 || !strings.HasPrefix(r.Perm, "rw") {
			continue
		}
		for addr := r.Start; addr+8 <= r.End && budget >= 8; {
			count := uint64(65536)
			if count > r.End-addr {
				count = r.End - addr
			}
			if count > budget {
				count = budget
			}
			count -= count % 8
			if count == 0 {
				break
			}
			b, err := Read(pid, addr, int(count))
			if err == nil {
				for i := 0; i+8 <= len(b); i += 8 {
					candidate := binary.LittleEndian.Uint64(b[i : i+8])
					if candidate <= target && target-candidate <= maxOffset && candidate > 0x10000 {
						result.Matches = append(result.Matches, PointerMatch{fmt.Sprintf("0x%X", addr+uint64(i)), fmt.Sprintf("0x%X", candidate), target - candidate, r.Path})
						if len(result.Matches) >= limit {
							result.Truncated = true
							return result, nil
						}
					}
				}
			}
			addr += count
			budget -= count
			result.BytesScanned += count
		}
		if budget < 8 {
			result.Truncated = true
			break
		}
	}
	return result, nil
}
