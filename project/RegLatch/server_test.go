//go:build linux && amd64

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"github.com/sterling0x1/reglatch/engine"
	"testing"
	"unsafe"
)

var liveValue int32 = 123456

func req(action string, arguments map[string]any) Request {
	r := Request{Action: action, Args: map[string]json.RawMessage{}}
	for k, v := range arguments {
		b, _ := json.Marshal(v)
		r.Args[k] = b
	}
	return r
}
func TestTypedValueEditingAndRestore(t *testing.T) {
	pid := os.Getpid()
	start, err := engine.ProcStart(pid)
	if err != nil {
		t.Fatal(err)
	}
	addr := uint64(uintptr(unsafe.Pointer(&liveValue)))
	server := NewServer()
	defer server.Shutdown()
	server.Pid = pid
	server.SelectedStart = start
	server.Scan = engine.Scanner{Pid: pid, Start: start, Type: "i32", Rounds: 1, Found: []engine.Candidate{{Addr: addr, Value: []byte{0x40, 0xE2, 1, 0}}}}
	address := fmt.Sprintf("0x%X", addr)
	for _, x := range []string{"987654", "222222"} {
		response, err := server.Handle(req("value_write", map[string]any{"address": address, "type": "i32", "value": x}))
		if err != nil {
			t.Fatal(err)
		}
		if liveValue == 123456 {
			t.Fatalf("write %s was ignored: %+v", x, response)
		}
	}
	if liveValue != 222222 {
		t.Fatalf("got %d", liveValue)
	}
	response, err := server.Handle(req("value_restore", map[string]any{"address": address}))
	if err != nil {
		t.Fatal(err)
	}
	if liveValue != 123456 {
		t.Fatalf("restore failed %d %+v", liveValue, response)
	}
	wrong := req("value_write", map[string]any{"address": address, "type": "f64", "value": "3.1"})
	if _, err = server.Handle(wrong); err == nil {
		t.Fatal("accepted wrong scan type")
	}
}
func TestScanBudgetConfiguration(t *testing.T) {
	options := engine.ScanOptions{BudgetMB: 4096, MaxMatches: 1500000, RegionFilter: "heap"}.Normalize()
	if options.BudgetMB != 4096 || options.MaxMatches != 1500000 || options.RegionFilter != "heap" {
		t.Fatal(options)
	}
	options = engine.ScanOptions{BudgetMB: 9999, MaxMatches: 9999999}.Normalize()
	if options.BudgetMB != 4096 || options.MaxMatches != 1500000 {
		t.Fatal(options)
	}
	var scan engine.Scanner
	result, err := scan.FirstWithOptions(os.Getpid(), "i32", "equal", "314159265", "", engine.ScanOptions{BudgetMB: 1, MaxMatches: 10000})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Truncated || result.TruncatedReason == "" || result.ScannedBytes > result.BudgetBytes {
		t.Fatalf("expected explicit budget warning: %+v", result)
	}
}
