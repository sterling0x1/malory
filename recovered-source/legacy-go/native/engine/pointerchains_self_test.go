//go:build linux && amd64
package engine
import (
    "os"
    "strings"
    "testing"
    "unsafe"
)
// Keep the target alive through the test: the global module pointer is the
// pointer-chain root, not a transient stack allocation.
var moduleRootPointer *uint64
func TestPointerChainOneLevelAndVerify(t *testing.T) {
    target := new(uint64)
    *target = 0xFAFBBDADED
    moduleRootPointer = target
    address := uint64(uintptr(unsafe.Pointer(target)))
    result, err := PointerChainScan(os.Getpid(), address, 1, 0x100, 64)
    if err != nil {t.Fatal(err)}
    found := false
    for _, c := range result.Chains {
        if c.Depth != 1 || c.Target != ptrHex(address) || !strings.HasPrefix(c.ModulePath,"/") {continue}
        checked, err := PointerChainVerify(os.Getpid(), []PointerChain{c})
        if err != nil {t.Fatal(err)}
        if checked[0].OK && checked[0].Resolved == ptrHex(address) {found = true;break}
    }
    if !found {t.Fatalf("expected to find a 1-level module anchored root. candidates=%d bytes=%d, limited=%v reason=%s",len(result.Chains),result.BytesScanned,result.Truncated,result.Reason)}
}
var moduleTwoLevelPointer *uint64
func TestPointerChainTwoLevelsAndVerify(t *testing.T) {
    leaf := new(uint64)
    *leaf = 0xBAADF00D
    middle := new(uint64)
    *middle = uint64(uintptr(unsafe.Pointer(leaf)))
    moduleTwoLevelPointer = middle
    target := uint64(uintptr(unsafe.Pointer(leaf)))
    result, err := PointerChainScan(os.Getpid(),target,2,0x100,64)
    if err != nil { t.Fatal(err) }
    found := false
    for _, c := range result.Chains {
        if c.Depth != 2 {continue}
        checked, err := PointerChainVerify(os.Getpid(),[]PointerChain{c})
        if err == nil && checked[0].OK && checked[0].Resolved == ptrHex(target) {found = true;break}
    }
    if !found {t.Fatalf("expected two level anchored root, chains=%d depth_scanned=%d reason=%s",len(result.Chains),result.DepthScanned,result.Reason)}
}
