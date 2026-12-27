//go:build linux && amd64

// Reroll+ standalone native command server. One request per JSON line.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"rerollplus/engine"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type Request struct {
	ID     int                        `json:"id"`
	Action string                     `json:"action"`
	Args   map[string]json.RawMessage `json:"args"`
}
type Response struct {
	ID     int    `json:"id"`
	OK     bool   `json:"ok"`
	Result any    `json:"result,omitempty"`
	Error  string `json:"error,omitempty"`
}
type Server struct {
	Pid           int
	SelectedStart string
	Scan          engine.Scanner
	Debug         *engine.Debugger
	Cheats        *engine.Cheats
	Patches       *engine.PatchBook
}

func NewServer() *Server {
	return &Server{Debug: engine.NewDebugger(), Cheats: engine.NewCheats(), Patches: engine.NewPatchBook()}
}
func (s *Server) Shutdown() { s.Cheats.Stop(); _ = s.Debug.Detach() }

// currentTarget verifies both process existence and start tick identity.
// A recycled PID must never silently become a new memory editing target.
func (s *Server) currentTarget() (any, error) {
	if s.Pid <= 0 {
		return nil, nil
	}
	started, err := engine.ProcStart(s.Pid)
	if err != nil || started != s.SelectedStart || started == "" ||
		(isDeckHost() && !engine.IsDeckProcess(s.Pid)) {
		s.Cheats.Stop()
		_ = s.Debug.Detach()
		s.Scan.Clear()
		s.Patches = engine.NewPatchBook()
		s.Pid, s.SelectedStart = 0, ""
		return nil, nil
	}
	return map[string]any{"pid": s.Pid, "name": func() string { n, _ := engine.DisplayProcess(s.Pid); return n }(),
		"starttime": started, "appid": engine.AssociatedAppID(s.Pid)}, nil
}
func isDeckHost() bool                { _, err := os.Stat("/home/deck"); return err == nil }
func (r Request) str(k string) string { var s string; _ = json.Unmarshal(r.Args[k], &s); return s }
func (r Request) num(k string) int    { var n int; _ = json.Unmarshal(r.Args[k], &n); return n }
func (r Request) flag(k string) bool  { var v bool; _ = json.Unmarshal(r.Args[k], &v); return v }
func (r Request) address(k string) (uint64, error) {
	raw, ok := r.Args[k]
	if !ok {
		return 0, fmt.Errorf("missing %s", k)
	}
	var text string
	if err := json.Unmarshal(raw, &text); err != nil {
		text = string(raw)
	}
	return strconv.ParseUint(strings.TrimSpace(text), 0, 64)
}
func (r Request) offsets() ([]int64, error) {
	var result []int64
	if raw, ok := r.Args["offsets"]; ok {
		var strs []string
		if json.Unmarshal(raw, &strs) == nil {
			for _, v := range strs {
				x, err := strconv.ParseInt(v, 0, 64)
				if err != nil {
					return nil, err
				}
				result = append(result, x)
			}
			return result, nil
		}
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, err
		}
	}
	return result, nil
}
func (s *Server) Handle(r Request) (any, error) {
	// Revalidate the process before all operations: no stale PID access.
	if s.Pid > 0 && r.Action != "select" && r.Action != "auto_select" {
		_, _ = s.currentTarget()
	}
	switch r.Action {
	case "session_get":
		return s.currentTarget()
	case "session_reset":
		// Explicit user-requested reset. Preserve the selected target but clear
		// all editable session objects and debugger state.
		s.Cheats.Stop()
		if err := s.Debug.Detach(); err != nil {
			return nil, err
		}
		if s.Pid > 0 {
			if err := s.Patches.RestoreAll(s.Pid); err != nil {
				return nil, err
			}
		}
		s.Scan.Clear()
		s.Cheats = engine.NewCheats()
		s.Patches = engine.NewPatchBook()
		s.Debug = engine.NewDebugger()
		return true, nil
	case "patch_save":
		return true, engine.SavePatchBook(r.str("path"), s.Pid, s.SelectedStart, s.Patches)
	case "patch_load":
		book, err := engine.LoadPatchBook(r.str("path"), s.Pid, s.SelectedStart)
		if err != nil {
			return nil, err
		}
		s.Patches = book
		return s.Patches.List(), nil
	case "scan_state":
		if s.Scan.Pid != s.Pid || s.Scan.Start != s.SelectedStart || s.Scan.Rounds == 0 {
			return nil, nil
		}
		return s.Scan.Result(), nil
	case "scan_save":
		if s.Scan.Pid != s.Pid || s.Scan.Start != s.SelectedStart || s.Scan.Rounds == 0 {
			return nil, errors.New("no active scan")
		}
		return true, engine.SaveScan(r.str("path"), &s.Scan)
	case "scan_load":
		scan, err := engine.LoadScan(r.str("path"), s.Pid, s.SelectedStart)
		if err != nil {
			return nil, err
		}
		s.Scan = scan
		return s.Scan.Result(), nil

	case "ping":
		return map[string]any{"version": "0.2.9-alpha.1", "architecture": "linux/amd64", "features": []string{"disasm", "patch", "freeze", "pointer", "debugger", "watchpoint", "profiles", "ct_import", "pointer_scan", "pointer_chain_scan", "pointer_chain_verify", "code_patch", "single_instruction_edit", "asm_subset_encoder"}}, nil
	case "processes":
		return engine.Processes()
	case "game_processes":
		return engine.GameProcesses(int64(r.num("appid")))
	case "auto_select":
		procs, err := engine.GameProcesses(int64(r.num("appid")))
		if err != nil {
			return nil, err
		}
		if len(procs) == 0 {
			return nil, errors.New("no matching running game process; use manual selection")
		}
		selected := procs[0]
		start, err := engine.ProcStart(selected.PID)
		if err != nil {
			return nil, err
		}
		if s.Pid != selected.PID || s.SelectedStart != start {
			s.Cheats.Stop()
			if err := s.Debug.Detach(); err != nil {
				return nil, err
			}
			s.Scan.Clear()
			s.Patches = engine.NewPatchBook()
		}
		s.Pid, s.SelectedStart = selected.PID, start
		return map[string]any{"pid": selected.PID, "name": selected.Name, "appid": selected.AppID, "starttime": start}, nil
	case "select":
		pid := r.num("pid")
		if pid <= 0 {
			return nil, errors.New("invalid PID")
		}
		if _, err := os.Stat("/home/deck"); err == nil && !engine.IsDeckProcess(pid) {
			return nil, errors.New("only the deck user's processes can be selected")
		}
		start, err := engine.ProcStart(pid)
		if err != nil {
			return nil, fmt.Errorf("process %d is no longer running: %w", pid, err)
		}
		if expected := r.str("starttime"); expected != "" && expected != start {
			return nil, errors.New("process has changed since refresh; reload the process list")
		}
		if s.Pid != pid || s.SelectedStart != start {
			s.Cheats.Stop()
			if err := s.Debug.Detach(); err != nil {
				return nil, fmt.Errorf("cannot switch while debugger is attached: %w", err)
			}
			s.Scan.Clear()
			s.Patches = engine.NewPatchBook()
		}
		s.Pid, s.SelectedStart = pid, start
		return map[string]any{"pid": pid, "name": func() string { n, _ := engine.DisplayProcess(pid); return n }(), "starttime": start, "appid": engine.AssociatedAppID(pid)}, nil
	case "maps":
		return engine.Maps(s.Pid)
	case "read":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		b, err := engine.Read(s.Pid, addr, r.num("length"))
		return map[string]any{"hex": strings.ToUpper(hex.EncodeToString(b))}, err
	case "write":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		b, err := hex.DecodeString(r.str("hex"))
		if err != nil {
			return nil, err
		}
		if len(b) > 256 {
			return nil, errors.New("write limited to 256 bytes")
		}
		return true, engine.Write(s.Pid, addr, b)
	case "disasm":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		length := r.num("length")
		if length <= 0 {
			length = 256
		}
		if length > 4096 {
			return nil, errors.New("disassembly read exceeds 4096 bytes")
		}
		buf, err := engine.Read(s.Pid, addr, length)
		if err != nil {
			return nil, err
		}
		mode := r.num("mode")
		if mode == 0 {
			mode = 64
		}
		limit := r.num("limit")
		if limit == 0 {
			limit = 40
		}
		return engine.Disassemble(buf, addr, mode, limit)
	case "disasm_bytes":
		data, err := hex.DecodeString(r.str("hex"))
		if err != nil {
			return nil, err
		}
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		mode := r.num("mode")
		if mode == 0 {
			mode = 64
		}
		limit := r.num("limit")
		if limit == 0 {
			limit = 40
		}
		return engine.Disassemble(data, addr, mode, limit)
	case "scan_first":
		if s.Pid <= 0 {
			return nil, errors.New("select the real game process before scanning")
		}
		if s.Debug.PID != 0 {
			return nil, errors.New("detach debugger before scanning; ptrace owns the stopped process")
		}
		opts := engine.ScanOptions{BudgetMB: r.num("budget_mb"), MaxMatches: r.num("max_matches"), RegionFilter: r.str("regions")}
		var result engine.ScanResult
		paused, err := engine.WithPausedProcess(s.Pid, func() error {
			var scanErr error
			result, scanErr = s.Scan.FirstWithOptions(s.Pid, r.str("type"), r.str("mode"), r.str("value"), r.str("value2"), opts)
			return scanErr
		})
		s.Scan.Paused = paused
		result.Paused = paused
		return result, err
	case "scan_next":
		return s.Scan.Next(r.str("mode"), r.str("value"), r.str("value2"))
	case "scan_refresh":
		if s.Scan.Pid != s.Pid || s.Scan.Rounds == 0 {
			return nil, errors.New("no active scan")
		}
		// Refresh only the rendered sample; preserve the rest of the scan snapshot.
		for i := 0; i < len(s.Scan.Found) && i < 50; i++ {
			if b, err := engine.Read(s.Pid, s.Scan.Found[i].Addr, engine.Size(s.Scan.Type)); err == nil {
				s.Scan.Found[i].Value = b
			}
		}
		return s.Scan.Result(), nil
	case "value_write":
		if s.Scan.Pid != s.Pid || s.Scan.Rounds == 0 {
			return nil, errors.New("scan a value before editing")
		}
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		kind := r.str("type")
		if kind != s.Scan.Type {
			return nil, errors.New("value type differs from scanned type")
		}
		valid := false
		for _, candidate := range s.Scan.Found {
			if candidate.Addr == addr {
				valid = true
				break
			}
		}
		if !valid {
			return nil, errors.New("address is not in the active scan results")
		}
		encoded, err := engine.Encode(kind, r.str("value"))
		if err != nil {
			return nil, err
		}
		id := fmt.Sprintf("scan:%X:%s", addr, kind)
		patched, err := s.Patches.ApplyOrUpdate(s.Pid, id, addr, hex.EncodeToString(encoded))
		if err != nil {
			return nil, err
		}
		s.Scan.UpdateAfterWrite(addr, encoded)
		return map[string]any{"patch": patched, "scan": s.Scan.Result()}, nil
	case "value_restore":
		if s.Scan.Pid != s.Pid || s.Scan.Rounds == 0 {
			return nil, errors.New("no active scan")
		}
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		id := fmt.Sprintf("scan:%X:%s", addr, s.Scan.Type)
		restored, err := s.Patches.Restore(s.Pid, id)
		if err != nil {
			return nil, err
		}
		orig, err := hex.DecodeString(restored.Original)
		if err != nil {
			return nil, err
		}
		s.Scan.UpdateAfterWrite(addr, orig)
		return map[string]any{"patch": restored, "scan": s.Scan.Result()}, nil
	case "scan_clear":
		s.Scan.Clear()
		return true, nil
	case "cheat_set":
		var c engine.Cheat
		if err := json.Unmarshal(r.Args["cheat"], &c); err != nil {
			return nil, err
		}
		return true, s.Cheats.Set(c)
	case "cheats":
		return s.Cheats.List(), nil
	case "cheat_delete":
		s.Cheats.Delete(r.str("id"))
		return true, nil
	case "freeze_status":
		return map[string]any{"running": s.Cheats.Running()}, nil
	case "freeze_start":
		if s.Debug.PID != 0 {
			return nil, errors.New("cannot start freeze manager during debugging")
		}
		return true, s.Cheats.Start(s.Pid)
	case "freeze_stop":
		s.Cheats.Stop()
		return true, nil
	case "profile_save":
		return true, s.Cheats.Save(r.str("path"))
	case "profile_load":
		return true, s.Cheats.Load(r.str("path"))
	case "patch_apply":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		return s.Patches.Apply(s.Pid, r.str("id"), addr, r.str("hex"))
	case "code_instruction_preview":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		buf, err := engine.Read(s.Pid, addr, 15)
		if err != nil {
			return nil, err
		}
		decoded, err := engine.Disassemble(buf, addr, 64, 1)
		if err != nil || len(decoded) < 1 {
			return nil, errors.New("cannot decode instruction; use another address")
		}
		original := decoded[0]
		if strings.HasPrefix(original.Mnemonic, "db ") {
			return nil, errors.New("invalid instruction boundary; select a decoded instruction")
		}
		replacement, err := engine.PrepareInstructionPatch(original.Bytes, r.str("mode"), r.str("text"), addr)
		if err != nil {
			return nil, err
		}
		return map[string]any{"address": original.Address, "before": original.Bytes, "after": replacement, "mnemonic": original.Mnemonic, "size": original.Size}, nil
	case "code_instruction_patch":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		original := r.str("before")
		replacement := r.str("after")
		if len(original) > 30 || len(replacement) > 30 {
			return nil, errors.New("patch size exceeds one x86 instruction")
		}
		// Confirm exactly the previewed instruction bytes. Do not let the
		// frontend silently change the target or overwrite another patch.
		before, err := hex.DecodeString(original)
		if err != nil || len(before) < 1 {
			return nil, errors.New("invalid preview original")
		}
		current, err := engine.Read(s.Pid, addr, len(before))
		if err != nil {
			return nil, err
		}
		ins, err := engine.Disassemble(current, addr, 64, 1)
		if err != nil || len(ins) != 1 || ins[0].Size != len(before) {
			return nil, errors.New("instruction boundary changed; preview again")
		}
		return s.Debug.CodePatchApplyChecked(r.str("id"), addr, replacement, original)
	case "code_patch_apply":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		return s.Debug.CodePatchApply(r.str("id"), addr, r.str("hex"))
	case "code_patch_restore":
		return s.Debug.CodePatchRestore(r.str("id"))
	case "patch_restore":
		return s.Patches.Restore(s.Pid, r.str("id"))
	case "patches":
		return s.Patches.List(), nil
	case "pointer_chain_scan":
		target, err := r.address("address")
		if err != nil {
			return nil, err
		}
		if s.Pid <= 0 {
			return nil, errors.New("select a game process first")
		}
		// Bounded scan: no debugger attach, ptrace, writes or memscan reset.
		result, err := engine.PointerChainScan(s.Pid, target, r.num("max_depth"), uint64(r.num("max_offset")), r.num("budget_mb"))
		if err != nil {
			return nil, err
		}
		if _, err := s.currentTarget(); err != nil || s.Pid <= 0 {
			return nil, errors.New("game process changed during pointer search")
		}
		return result, nil
	case "pointer_chain_verify":
		if s.Pid <= 0 {
			return nil, errors.New("select a game process first")
		}
		var chains []engine.PointerChain
		if err := json.Unmarshal(r.Args["chains"], &chains); err != nil {
			return nil, errors.New("invalid chains")
		}
		return engine.PointerChainVerify(s.Pid, chains)
	case "pointer_scan":
		target, err := r.address("address")
		if err != nil {
			return nil, err
		}
		maxOffset := r.num("max_offset")
		if maxOffset <= 0 {
			maxOffset = 4096
		}
		return engine.PointerScan(s.Pid, target, uint64(maxOffset), r.num("limit"))
	case "ct_import":
		return s.Cheats.ImportCT(r.str("path"))
	case "profile_names":
		return true, nil
	case "pointer_resolve":
		base, err := r.address("address")
		if err != nil {
			return nil, err
		}
		offsets, err := r.offsets()
		if err != nil {
			return nil, err
		}
		return engine.ResolvePointer(s.Pid, base, offsets)
	case "debug_attach":
		if s.Pid <= 0 {
			return nil, errors.New("select a process")
		}
		s.Cheats.Stop()
		if err := s.Debug.Attach(s.Pid); err != nil {
			return nil, err
		}
		// Merely attaching should not halt gameplay. The user can explicitly
		// press Pause later when inspecting registers or stepping.
		if err := s.Debug.Continue(); err != nil {
			_ = s.Debug.Detach()
			return nil, fmt.Errorf("could not resume game after attach: %w", err)
		}
		return true, nil
	case "debug_detach":
		return true, s.Debug.Detach()
	case "debug_step_over":
		return s.Debug.StepOver(r.num("tid"))
	case "debug_pause":
		return true, s.Debug.Pause()
	case "debug_continue":
		return true, s.Debug.Continue()
	case "debug_step":
		tid := r.num("tid")
		if tid == 0 {
			tid = s.Pid
		}
		return true, s.Debug.Step(tid)
	case "debug_regs":
		return s.Debug.Registers(r.num("tid"))
	case "debug_poll":
		return s.Debug.PollWatchEvents(), nil
	case "debug_events":
		// Event history is populated even when the Decky side panel is closed.
		return append([]engine.DebugEvent{}, s.Debug.Events...), nil
	case "debug_state":
		return map[string]any{"pid": s.Debug.PID, "threads": s.Debug.Threads, "breakpoints": s.Debug.Breakpoints, "watchpoints": s.Debug.Watchpoints, "events": len(s.Debug.Events)}, nil
	case "break_set":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		return true, s.Debug.BreakpointSet(addr)
	case "break_remove":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		return true, s.Debug.BreakpointRemove(addr)
	case "watch_set":
		addr, err := r.address("address")
		if err != nil {
			return nil, err
		}
		return true, s.Debug.WatchSet(r.num("slot"), addr, r.num("length"), r.str("mode"))
	case "watch_remove":
		return true, s.Debug.WatchRemove(r.num("slot"))
	default:
		return nil, fmt.Errorf("unknown action %q", r.Action)
	}
}
func main() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	s := NewServer()
	defer s.Shutdown()
	// stdin is read asynchronously; all ptrace work stays on this same
	// LockOSThread() goroutine. A 10ms heartbeat captures watchpoint traps and
	// resumes their threads even when Decky Quick Access is not visible.
	lines := make(chan []byte, 32)
	go func() {
		defer close(lines)
		reader := bufio.NewScanner(os.Stdin)
		reader.Buffer(make([]byte, 4096), 2<<20)
		for reader.Scan() {
			lines <- append([]byte(nil), reader.Bytes()...)
		}
	}()
	w := bufio.NewWriter(os.Stdout)
	defer w.Flush()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			if s.Debug.PID != 0 {
				s.Debug.PollWatchEvents()
				s.Debug.CheckTraceExpiry()
				_ = s.Debug.AutoDetachTrace()
			}
		case line, open := <-lines:
			if !open {
				return
			}
			line = bytes.TrimSpace(line)
			if len(line) == 0 {
				continue
			}
			var req Request
			err := json.Unmarshal(line, &req)
			resp := Response{ID: req.ID, OK: err == nil}
			if err == nil {
				var out any
				out, err = s.Handle(req)
				if err == nil {
					resp.Result = out
				}
			}
			if err != nil {
				resp.OK = false
				resp.Error = err.Error()
			}
			encoded, e := json.Marshal(resp)
			if e != nil {
				encoded, _ = json.Marshal(Response{ID: req.ID, Error: "encode failed"})
			}
			_, _ = w.Write(encoded)
			_ = w.WriteByte('\n')
			_ = w.Flush()
		}
	}
}
