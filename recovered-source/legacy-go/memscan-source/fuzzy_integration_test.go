package memscan

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/kayon/memscan/deck"
	"github.com/kayon/memscan/scanner"
)

func TestFuzzySnapshotRefinementsAndReset(t *testing.T) {
	// Real process mapping and stop/resume, controlled memory reader because this
	// sandbox disables process_vm_readv with ENOSYS (not a Steam Deck limitation).
	script := `import ctypes,sys
x=ctypes.c_int32(100)
print(hex(ctypes.addressof(x)),flush=True)
for c in sys.stdin:
 if c.strip()=='+': x.value+=7
 if c.strip()=='-': x.value-=4
 print(x.value,flush=True)
`
	cmd := exec.Command("python3", "-u", "-c", script)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	reader := bufio.NewReader(stdout)
	var addr uint64
	line, err := reader.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if _, err = fmt.Sscanf(strings.TrimSpace(line), "0x%x", &addr); err != nil {
		t.Fatal(err)
	}
	currentValue := int32(100)
	decoyValue := uint32(1062289422)
	var targetStart, targetEnd uint64
	var mapping, _ = OpenMaps(cmd.Process.Pid)
	for _, r := range mapping.Parse(REGION_ALL_RW) {
		if addr >= r.Start && addr < r.End {
			targetStart, targetEnd = r.Start, r.End
			break
		}
	}
	mapping.Close()
	if targetEnd == 0 {
		t.Fatal("target not in writable region")
	}
	oldRegion, oldBatch := fuzzyRegionRead, fuzzyBatchRead
	defer func() { fuzzyRegionRead, fuzzyBatchRead = oldRegion, oldBatch }()
	fuzzyRegionRead = func(pid int, base uint64, buf []byte) (int, error) {
		if base < targetStart || base >= targetEnd {
			return -1, syscall.ENOSYS
		}
		clear(buf)
		if base <= addr && uint64(len(buf)) >= addr-base+8 {
			binary.LittleEndian.PutUint32(buf[addr-base:addr-base+4], uint32(currentValue))
			binary.LittleEndian.PutUint32(buf[addr-base+4:addr-base+8], decoyValue)
		}
		return len(buf), nil
	}
	fuzzyBatchRead = func(_ *Memscan, addresses []uint64, size int, dst []byte, valid []bool) {
		for i, address := range addresses {
			valid[i] = true
			if address == addr {
				binary.LittleEndian.PutUint32(dst[i*size:i*size+4], uint32(currentValue))
			} else if address == addr+4 {
				binary.LittleEndian.PutUint32(dst[i*size:i*size+4], decoyValue)
			}
		}
	}
	p, err := deck.NewProcess(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	maps, _ := OpenMaps(p.PID)
	regions := maps.Parse(REGION_ALL_RW)
	found := false
	for _, r := range regions {
		if addr >= r.Start && addr < r.End {
			found = true
			t.Logf("target map 0x%x-0x%x %s, target 0x%x", r.Start, r.End, r.Filename, addr)
		}
	}
	t.Logf("target map in writable=%v regions=%d", found, len(regions))
	maps.Close()
	scan := NewMemscan()
	defer scan.Close()
	if err = scan.Open(p); err != nil {
		t.Fatal(err)
	}
	if _, err = scan.FuzzyFirstScan(scanner.Int32); err != nil {
		t.Fatal(err)
	}
	info := scan.FuzzyStatus()
	if !info.Active || !info.Initial || info.Bytes == 0 || info.Count == 0 {
		t.Fatalf("incomplete baseline: %+v", info)
	}
	t.Logf("captured %d bytes, estimated %d aligned candidates", info.Bytes, info.Count)
	if _, err = fmt.Fprintln(stdin, "+"); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	currentValue = 107
	decoyValue = 1073351328
	if _, err = scan.FuzzyNextScan("increased@0-9999"); err != nil {
		t.Fatal(err)
	}
	if scan.SearchInResults(addr) < 0 {
		t.Fatalf("missing increased 0x%x, %d results", addr, scan.Count())
	}
	if scan.SearchInResults(addr+4) >= 0 {
		t.Fatal("float-shaped decoy survived ammo range filter")
	}
	if _, err = scan.FuzzyNextScan("unchanged"); err != nil {
		t.Fatal(err)
	}
	if scan.SearchInResults(addr) < 0 {
		t.Fatal("missing unchanged value")
	}
	if _, err = fmt.Fprintln(stdin, "-"); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.ReadString('\n'); err != nil {
		t.Fatal(err)
	}
	currentValue = 103
	if _, err = scan.FuzzyNextScan("decreased"); err != nil {
		t.Fatal(err)
	}
	if scan.SearchInResults(addr) < 0 {
		t.Fatal("missing decreased value")
	}
	// Regression: a game mapping can become unreadable between refinements.
	// The old placeholder-byte method interpreted that failure as a changed
	// value, creating false positives. An unreadable candidate must disappear.
	fuzzyBatchRead = func(_ *Memscan, _ []uint64, _ int, _ []byte, _ []bool) {
		// Deliberately leave valid flags false, as a failed process read would.
	}
	if _, err = scan.FuzzyNextScan("changed"); err != nil {
		t.Fatal(err)
	}
	if scan.Count() != 0 {
		t.Fatalf("unreadable candidate incorrectly retained: %d", scan.Count())
	}
	scan.Reset()
	if scan.FuzzyStatus().Active {
		t.Fatal("reset did not clear fuzzy session")
	}
	if _, err = fmt.Fprintln(stdin, "+"); err != nil {
		t.Fatal(err)
	}
	if _, err = reader.ReadString('\n'); err != nil {
		t.Fatalf("process not resumed: %v", err)
	}
}

func TestFuzzyComparators(t *testing.T) {
	cases := []struct {
		t    scanner.Type
		a, b uint64
		mode string
		want bool
	}{
		{scanner.Int8, 255, 0, "increased", true}, // signed -1 -> 0
		{scanner.Int32, 100, 102, "increased", true},
		{scanner.Int32, 100, 98, "decreased", true},
		{scanner.Int32, 12, 12, "unchanged", true},
		{scanner.Int32, 12, 13, "changed", true},
		{scanner.Int32, 12, 12, "changed", false},
		{scanner.Float32, 0x3f800000, 0x40000000, "increased", true},
		{scanner.Float64, 0x3ff0000000000000, 0x4000000000000000, "increased", true},
	}
	for _, tc := range cases {
		got := fuzzyMatch(tc.t, tc.a, tc.b, tc.mode)
		if got != tc.want {
			t.Errorf("%+v got=%v", tc, got)
		}
	}
}

func TestFuzzyIntegerRanges(t *testing.T) {
	cases := []struct {
		raw   string
		typ   scanner.Type
		good  bool
		bound uint64
		keep  bool
	}{
		{"decreased@0-9999", scanner.Int32, true, 999, true},
		{"unchanged@0-9999", scanner.Int32, true, uint64(uint32(1062289422)), false},
		{"increased@0-999999", scanner.Int32, true, 12000, true},
		{"changed@any", scanner.Float32, true, 0x3f800000, true},
		{"increased@0-9999", scanner.Float32, false, 0, false},
		{"increased@-1:10", scanner.Int32, false, 0, false},
	}
	for _, c := range cases {
		mode, b, err := fuzzyParseMode(c.raw, c.typ)
		if (err == nil) != c.good {
			t.Errorf("%s unexpected error %v", c.raw, err)
			continue
		}
		if !c.good {
			continue
		}
		if mode == "" {
			t.Errorf("empty mode for %s", c.raw)
		}
		if got := fuzzyWithinBounds(c.typ, c.bound, b); got != c.keep {
			t.Errorf("%s: got %v expected %v", c.raw, got, c.keep)
		}
	}
	mode, b, err := fuzzyParseMode("decreased@0-9999", scanner.Int32)
	if err != nil || !fuzzyWithinBounds(scanner.Int32, 1000, b) || !fuzzyWithinBounds(scanner.Int32, 999, b) || !fuzzyMatch(scanner.Int32, 1000, 999, mode) {
		t.Fatal("valid ammo decrease rejected")
	}
	if fuzzyWithinBounds(scanner.Int32, uint64(uint32(0xBF800000)), b) {
		t.Fatal("negative float-shaped candidate accepted")
	}
}

func TestFuzzyApplyRangeNoNewProcessRead(t *testing.T) {
	scan := NewMemscan()
	defer scan.Close()
	scan.round = 3
	scan.results.Clear()
	scan.prevResults.Clear()
	if err := scan.results.Put(0x1000, 0x2000, 0x3000); err != nil {
		t.Fatal(err)
	}
	scan.fuzzy = &fuzzyState{typ: scanner.Int32, initial: false,
		values: []uint64{uint64(20), uint64(1062289422), uint64(10000)}}
	// For pure candidate filtering, use the current process as an identity token.
	proc, err := deck.NewProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	scan.proc = proc
	if _, err := scan.FuzzyApplyRange("0-9999"); err != nil {
		t.Fatal(err)
	}
	if scan.round != 3 || scan.Count() != 1 || scan.Results()[0] != 0x1000 || len(scan.fuzzy.values) != 1 || scan.fuzzy.values[0] != 20 {
		t.Fatalf("unexpected range-filtered result count=%d values=%v rounds=%d", scan.Count(), scan.fuzzy.values, scan.round)
	}
	if _, err := scan.FuzzyApplyRange("any"); err == nil {
		t.Fatal("any range should not recover previously removed candidates")
	}
}

// Regression: the old snapshot loop stopped scanning an entire mapping after
// an unreadable page. A later writable ammo address then disappeared from the
// baseline and no amount of Increased/Decreased refinement could find it.
func TestFuzzyHoleDoesNotDiscardRestOfMapping(t *testing.T) {
	cmd := exec.Command("sleep", "10")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	proc, err := deck.NewProcess(cmd.Process.Pid)
	if err != nil {
		t.Fatal(err)
	}
	maps, err := OpenMaps(proc.PID)
	if err != nil {
		t.Fatal(err)
	}
	var region Region
	found := false
	for _, r := range maps.Parse(REGION_ALL_RW) {
		if r.Size >= 4*4096 && r.Size < 64<<20 {
			region = r
			found = true
			break
		}
	}
	_ = maps.Close()
	if !found {
		t.Skip("no suitable writable child mapping")
	}
	target := region.Start + 3*4096
	old := fuzzyRegionRead
	defer func() { fuzzyRegionRead = old }()
	fuzzyRegionRead = func(_ int, addr uint64, out []byte) (int, error) {
		if addr < region.Start || addr >= region.End {
			return -1, syscall.ENOSYS
		}
		if addr == region.Start {
			return 4096, syscall.EFAULT
		}
		if addr == region.Start+8192 {
			return 0, syscall.EFAULT
		}
		for i := range out {
			out[i] = 0
		}
		if addr <= target && target+4 <= addr+uint64(len(out)) {
			binary.LittleEndian.PutUint32(out[target-addr:target-addr+4], 20)
		}
		return len(out), nil
	}
	scan := NewMemscan()
	defer scan.Close()
	if err := scan.Open(proc); err != nil {
		t.Fatal(err)
	}
	if err := scan.FuzzySetBudget(512); err != nil {
		t.Fatal(err)
	}
	if _, err := scan.FuzzyFirstScan(scanner.Int32); err != nil {
		t.Fatal(err)
	}
	probe, err := scan.FuzzyCoverage(fmt.Sprintf("0x%X", target))
	if err != nil {
		t.Fatal(err)
	}
	if !probe.Covered {
		t.Fatalf("target after memory hole missing from baseline: %+v", probe)
	}
	hole, _ := scan.FuzzyCoverage(fmt.Sprintf("0x%X", region.Start+8192))
	if hole.Covered {
		t.Fatalf("unreadable page unexpectedly in baseline: %+v", hole)
	}
	info := scan.FuzzyStatus()
	if info.FaultBytes < 4096 || info.MaxBytes != 512<<20 || info.Segments == 0 {
		t.Fatalf("bad coverage accounting: %+v", info)
	}
	if err := scan.FuzzySetBudget(123); err == nil {
		t.Fatal("invalid budget accepted")
	}
}
