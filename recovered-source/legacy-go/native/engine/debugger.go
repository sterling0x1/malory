//go:build linux && amd64

package engine

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const ptraceSeize = 0x4206
const ptraceInterrupt = 0x4207
const ptracePokeUser = 6
const ptracePeekUser = 3
const waitWall = 0x40000000
const debugRegOffset = 848

// Tested safe thread-count ceiling for experimental all-thread hardware watchpoints.
// This is a defensive bound, not a Linux or CPU hardware limit.
const MaxHardwareWatchThreads = 128

// A bounded four-access trace is safer than leaving a high-frequency hardware
// watchpoint armed indefinitely. The helper automatically detaches after this
// many hits; users can re-arm for a new sample if needed.
const MaxWatchHitsPerArm = 4
const MaxWatchArmedTime = 30 * time.Second

type DebugEvent struct {
	Sequence     uint64 `json:"sequence"`
	UnixMillis   int64  `json:"timestamp_ms"`
	Module       string `json:"module,omitempty"`
	ModuleOffset string `json:"module_offset,omitempty"`
	WatchSlot    int    `json:"watch_slot,omitempty"`
	TID          int    `json:"tid"`
	Kind         string `json:"kind"`
	Signal       int    `json:"signal,omitempty"`
	RIP          string `json:"rip,omitempty"`
	Address      string `json:"address,omitempty"`
	Details      string `json:"details,omitempty"`
}
type Breakpoint struct {
	Address   uint64 `json:"address"`
	Original  byte   `json:"original"`
	Enabled   bool   `json:"enabled"`
	Temporary bool   `json:"temporary"`
	Hits      uint64 `json:"hits"`
}
type Watchpoint struct {
	Address uint64 `json:"address"`
	Length  int    `json:"length"`
	Mode    string `json:"mode"`
	Slot    int    `json:"slot"`
	Hits    uint64 `json:"hits"`
}
type Debugger struct {
	PID           int
	Start         string
	Threads       map[int]bool
	Breakpoints   map[uint64]*Breakpoint
	Watchpoints   map[int]*Watchpoint
	Pending       map[int]uint64
	Signals       map[int]int
	CodePatches   map[string]*Patch
	Events        []DebugEvent
	MaxEvents     int
	EventSequence uint64
	NewThreads    map[int]bool
	Hold          bool // an explicit Pause or software breakpoint must remain stopped
	WatchHits     int
	AutoRelease   bool
	WatchArmedAt  time.Time
}

func NewDebugger() *Debugger {
	return &Debugger{Threads: map[int]bool{}, Breakpoints: map[uint64]*Breakpoint{}, Watchpoints: map[int]*Watchpoint{}, Pending: map[int]uint64{}, Signals: map[int]int{}, CodePatches: map[string]*Patch{}, MaxEvents: 512, NewThreads: map[int]bool{}}
}
func trace(req uintptr, tid int, addr, data uintptr) error {
	_, _, errno := syscall.RawSyscall6(syscall.SYS_PTRACE, req, uintptr(tid), addr, data, 0, 0)
	if errno != 0 {
		return errno
	}
	return nil
}
func readDebugReg(tid, reg int) (uint64, error) {
	var value uint64
	err := trace(ptracePeekUser, tid, uintptr(debugRegOffset+8*reg), uintptr(unsafe.Pointer(&value)))
	return value, err
}
func (d *Debugger) log(e DebugEvent) {
	d.EventSequence++
	e.Sequence = d.EventSequence
	e.UnixMillis = time.Now().UnixMilli()
	d.Events = append(d.Events, e)
	if len(d.Events) > d.MaxEvents {
		d.Events = append([]DebugEvent{}, d.Events[len(d.Events)-d.MaxEvents:]...)
	}
}
func (d *Debugger) threadList(pid int) ([]int, error) {
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil, err
	}
	var ids []int
	for _, e := range entries {
		id, err := strconv.Atoi(e.Name())
		if err == nil {
			ids = append(ids, id)
		}
	}
	return ids, nil
}
func (d *Debugger) Attach(pid int) error {
	if d.PID != 0 {
		return errors.New("debugger already attached")
	}
	start, err := ProcStart(pid)
	if err != nil {
		return err
	}
	ids, err := d.threadList(pid)
	if err != nil {
		return err
	}
	if len(ids) == 0 {
		return errors.New("process has no threads")
	}
	for _, tid := range ids {
		if err = trace(ptraceSeize, tid, 0, uintptr(syscall.PTRACE_O_TRACECLONE|syscall.PTRACE_O_TRACEEXIT)); err != nil {
			d.detachAttached()
			return fmt.Errorf("seize thread %d: %w", tid, err)
		}
		d.Threads[tid] = false
	}
	d.PID = pid
	d.Start = start
	for tid := range d.Threads {
		if err = trace(ptraceInterrupt, tid, 0, 0); err != nil {
			d.detachAttached()
			return err
		}
	}
	for tid := range d.Threads {
		var st syscall.WaitStatus
		_, err = syscall.Wait4(tid, &st, waitWall, nil)
		if err != nil {
			d.detachAttached()
			return err
		}
		d.Threads[tid] = st.Stopped()
	}
	d.Hold = true
	d.log(DebugEvent{Kind: "attached", TID: pid})
	return nil
}
func (d *Debugger) detachAttached() {
	for tid := range d.Threads {
		_ = syscall.PtraceDetach(tid)
	}
	d.Threads = map[int]bool{}
	d.NewThreads = map[int]bool{}
	d.PID = 0
	d.Start = ""
}
func (d *Debugger) assert() error {
	if d.PID == 0 {
		return errors.New("not attached")
	}
	s, err := ProcStart(d.PID)
	if err != nil || s != d.Start {
		return errors.New("target exited or PID reused")
	}
	return nil
}
func (d *Debugger) anyStopped() (int, error) {
	for tid, st := range d.Threads {
		if st {
			return tid, nil
		}
	}
	return 0, errors.New("debugger must be stopped")
}
func (d *Debugger) regs(tid int) (*syscall.PtraceRegs, error) {
	if !d.Threads[tid] {
		return nil, errors.New("thread not stopped")
	}
	var r syscall.PtraceRegs
	err := syscall.PtraceGetRegs(tid, &r)
	return &r, err
}
func (d *Debugger) Registers(tid int) (map[string]string, error) {
	if tid == 0 {
		var err error
		tid, err = d.anyStopped()
		if err != nil {
			return nil, err
		}
	}
	r, err := d.regs(tid)
	if err != nil {
		return nil, err
	}
	result := map[string]string{"tid": fmt.Sprint(tid)}
	for k, v := range map[string]uint64{"rax": r.Rax, "rbx": r.Rbx, "rcx": r.Rcx, "rdx": r.Rdx, "rsi": r.Rsi, "rdi": r.Rdi, "rbp": r.Rbp, "rsp": r.Rsp, "rip": r.Rip, "r8": r.R8, "r9": r.R9, "r10": r.R10, "r11": r.R11, "r12": r.R12, "r13": r.R13, "r14": r.R14, "r15": r.R15, "eflags": r.Eflags} {
		result[k] = fmt.Sprintf("0x%X", v)
	}
	return result, nil
}
func (d *Debugger) BreakpointSet(addr uint64) error {
	if err := d.assert(); err != nil {
		return err
	}
	if err := d.stopAll(); err != nil {
		return err
	}
	if _, ok := d.Breakpoints[addr]; ok {
		return errors.New("breakpoint already exists")
	}
	tid, err := d.anyStopped()
	if err != nil {
		return err
	}
	b := make([]byte, 1)
	if _, err = syscall.PtracePeekText(tid, uintptr(addr), b); err != nil {
		return err
	}
	if _, err = syscall.PtracePokeText(tid, uintptr(addr), []byte{0xCC}); err != nil {
		return err
	}
	d.Breakpoints[addr] = &Breakpoint{Address: addr, Original: b[0], Enabled: true}
	return nil
}
func (d *Debugger) BreakpointRemove(addr uint64) error {
	if err := d.stopAll(); err != nil {
		return err
	}
	bp, ok := d.Breakpoints[addr]
	if !ok {
		return errors.New("breakpoint not found")
	}
	tid, err := d.anyStopped()
	if err != nil {
		return err
	}
	if bp.Enabled {
		if _, err = syscall.PtracePokeText(tid, uintptr(addr), []byte{bp.Original}); err != nil {
			return err
		}
	}
	delete(d.Breakpoints, addr)
	for tid, a := range d.Pending {
		if a == addr {
			delete(d.Pending, tid)
		}
	}
	return nil
}

// emergencyRelease is a last-resort safety path: an incomplete stop must
// never leave the game indefinitely halted behind a broken UI request.
// Do not call Detach here: Detach calls stopAll and would recurse.
func (d *Debugger) emergencyRelease() {
	for tid, stopped := range d.Threads {
		if !stopped {
			_ = trace(ptraceInterrupt, tid, 0, 0)
		}
	}
	until := time.Now().Add(750 * time.Millisecond)
	for time.Now().Before(until) {
		d.Poll()
		all := true
		for _, stopped := range d.Threads {
			if !stopped {
				all = false
				break
			}
		}
		if all {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	for tid, stopped := range d.Threads {
		if stopped {
			_ = writeDebugReg(tid, 7, 0)
			_ = syscall.PtraceCont(tid, d.Signals[tid])
		}
	}
	for tid := range d.Threads {
		// When running, an interrupted thread may not yet be at a ptrace
		// stop, but the kernel will release it when the helper exits.
		_ = trace(ptraceInterrupt, tid, 0, 0)
	}
	until = time.Now().Add(500 * time.Millisecond)
	for time.Now().Before(until) {
		d.Poll()
		time.Sleep(10 * time.Millisecond)
	}
	for tid := range d.Threads {
		_ = syscall.PtraceDetach(tid)
	}
	d.Threads = map[int]bool{}
	d.NewThreads = map[int]bool{}
	d.Breakpoints = map[uint64]*Breakpoint{}
	d.Watchpoints = map[int]*Watchpoint{}
	d.Pending = map[int]uint64{}
	d.Signals = map[int]int{}
	d.PID, d.Start = 0, ""
	d.Hold = false
	d.AutoRelease = false
	d.WatchArmedAt = time.Time{}
	d.log(DebugEvent{Kind: "emergency_detach", Details: "Timed out stopping threads; debugger released. Restart the helper if the game remains paused."})
}

func (d *Debugger) stopAll() error {
	if err := d.assert(); err != nil {
		return err
	}
	deadline := time.Now().Add(4 * time.Second)
	for {
		// Poll can discover new threads via PTRACE_EVENT_CLONE while stopping.
		// Newly discovered threads need their own interrupt / stop observation.
		d.Poll()
		all := true
		for tid, stopped := range d.Threads {
			if stopped {
				continue
			}
			all = false
			err := trace(ptraceInterrupt, tid, 0, 0)
			if err == syscall.ESRCH {
				// The thread may have exited during a clone/exit event.
				if _, statErr := os.Stat(fmt.Sprintf("/proc/%d/task/%d", d.PID, tid)); os.IsNotExist(statErr) {
					delete(d.Threads, tid)
				}
			}
		}
		if len(d.Threads) == 0 {
			d.emergencyRelease()
			return errors.New("debugged process exited while stopping threads; debugger detached")
		}
		if all {
			return nil
		}
		if time.Now().After(deadline) {
			d.emergencyRelease()
			return errors.New("timeout stopping game threads; debugger emergency-detached and resumed. No watchpoint was installed")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
func (d *Debugger) wasRunning() bool {
	for _, stopped := range d.Threads {
		if !stopped {
			return true
		}
	}
	return false
}

func (d *Debugger) Poll() []DebugEvent { return d.poll(false) }

// PollWatchEvents consumes asynchronous ptrace stops on the one OS thread
// that owns the tracee. Watchpoint hits are recorded and resumed even if
// Steam Quick Access is closed, preventing the game being indefinitely frozen.
func (d *Debugger) PollWatchEvents() []DebugEvent { return d.poll(true) }

func (d *Debugger) poll(resumeWatchHits bool) []DebugEvent {
	var collected []DebugEvent
	for i := 0; i < 200; i++ {
		var st syscall.WaitStatus
		tid, err := syscall.Wait4(-1, &st, waitWall|syscall.WNOHANG, nil)
		if err != nil || tid <= 0 {
			break
		}
		if st.Exited() || st.Signaled() {
			delete(d.Threads, tid)
			e := DebugEvent{TID: tid, Kind: "thread_exit"}
			d.log(e)
			collected = append(collected, d.Events[len(d.Events)-1])
			continue
		}
		if !st.Stopped() {
			continue
		}
		d.Threads[tid] = true
		sig := st.StopSignal()
		event := DebugEvent{TID: tid, Signal: int(sig), Kind: "stopped"}
		if st.TrapCause() == syscall.PTRACE_EVENT_CLONE {
			id, er := syscall.PtraceGetEventMsg(tid)
			if er == nil {
				d.Threads[int(id)] = false
				d.NewThreads[int(id)] = true
			}
			event.Kind = "clone"
		} else if st.TrapCause() == syscall.PTRACE_EVENT_EXIT {
			event.Kind = "thread_exit_pending"
		} else if d.NewThreads[tid] && (sig == syscall.SIGSTOP || sig == syscall.SIGTRAP) {
			delete(d.NewThreads, tid)
			event.Kind = "new_thread"
			if er := d.writeWatchpointsForThread(tid); er != nil {
				d.log(DebugEvent{TID: tid, Kind: "thread_setup_error", Details: er.Error()})
			}
		}
		if sig == syscall.SIGTRAP && st.TrapCause() == 0 && event.Kind == "stopped" {
			r, er := d.regs(tid)
			if er == nil {
				event.RIP = fmt.Sprintf("0x%X", r.Rip)
				if bp, ok := d.Breakpoints[r.Rip-1]; ok && bp.Enabled {
					event.Kind = "breakpoint"
					event.Address = fmt.Sprintf("0x%X", r.Rip-1)
					bp.Hits++
					if _, er = syscall.PtracePokeText(tid, uintptr(r.Rip-1), []byte{bp.Original}); er == nil {
						bp.Enabled = false
						r.Rip--
						_ = syscall.PtraceSetRegs(tid, r)
						if bp.Temporary {
							delete(d.Breakpoints, r.Rip)
						} else {
							d.Pending[tid] = r.Rip
						}
					}
				} else {
					event.Kind = "trap"
					dr6, er := readDebugReg(tid, 6)
					if er == nil {
						slots := make([]int, 0, len(d.Watchpoints))
						for slot := range d.Watchpoints {
							slots = append(slots, slot)
						}
						sort.Ints(slots)
						for _, slot := range slots {
							wp := d.Watchpoints[slot]
							if dr6&(1<<uint(slot)) != 0 {
								wp.Hits++
								event.Kind = "watchpoint"
								event.Address = fmt.Sprintf("0x%X", wp.Address)
								event.WatchSlot = slot
								event.Details = "Hardware " + wp.Mode + " trap; RIP points just AFTER the triggering instruction"
								break
							}
						}
						_ = writeDebugReg(tid, 6, 0)
					}
				}
			}
		}
		if event.Kind == "stopped" && sig != syscall.SIGSTOP && sig != syscall.SIGTRAP {
			d.Signals[tid] = int(sig)
		}
		// Forward ordinary signal-delivery stops (including Wine's handled
		// exceptions) instead of leaving them paused. PTRACE_EVENT_STOP is a
		// debugger-originated trap: it must not be reinjected as SIGTRAP.
		shouldResume := resumeWatchHits && !d.Hold && event.Kind != "breakpoint"
		if shouldResume {
			forward := 0
			if event.Kind == "stopped" && st.TrapCause() <= 0 &&
				sig != syscall.SIGSTOP {
				forward = int(sig)
			}
			if event.Kind == "trap" {
				if len(d.Watchpoints) > 0 {
					// A hardware trap can be missed if the debug register read
					// fails. Never deliver a potentially debugger-created SIGTRAP
					// to the game (whose default disposition is to crash).
					// Stop tracing and release all threads after this poll.
					event.Kind = "unclassified_trap"
					event.Details = "Unexpected SIGTRAP during hardware tracing; automatically detaching for safety"
					d.AutoRelease = true
					forward = 0
				} else {
					forward = int(syscall.SIGTRAP)
				}
			}
			if err := syscall.PtraceCont(tid, forward); err == nil {
				d.Threads[tid] = false
				delete(d.Signals, tid)
			} else {
				d.log(DebugEvent{TID: tid, Kind: "resume_error", Details: err.Error()})
				d.AutoRelease = true
			}
		}
		// While detaching a completed trace, ignore additional queued hardware
		// traps so the result list contains only the bounded sample.
		if !resumeWatchHits && d.AutoRelease && event.Kind == "watchpoint" {
			event.Kind = "trace_stopping"
		}
		// Resume first, then do comparatively expensive /proc/maps lookups;
		// the debugger must never block game execution to format UI output.
		if event.Kind == "watchpoint" {
			d.WatchHits++
			if event.RIP != "" {
				if rip, err := strconv.ParseUint(event.RIP, 0, 64); err == nil {
					event.Module, event.ModuleOffset = moduleOffset(d.PID, rip)
				}
			}
			if d.WatchHits >= MaxWatchHitsPerArm {
				d.AutoRelease = true
			}
		}
		d.log(event)
		collected = append(collected, d.Events[len(d.Events)-1])
		if d.AutoRelease && resumeWatchHits {
			break
		}
	}
	return collected
}

// moduleOffset produces the conventional "module + RVA" form for mapped
// executable code. RIP on a data watchpoint is the post-instruction RIP;
// it is not necessarily the starting address of the writing instruction.
func moduleOffset(pid int, rip uint64) (string, string) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		bounds := strings.SplitN(fields[0], "-", 2)
		if len(bounds) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(bounds[0], 16, 64)
		end, e2 := strconv.ParseUint(bounds[1], 16, 64)
		if e1 != nil || e2 != nil || rip < start || rip >= end {
			continue
		}
		offset, e3 := strconv.ParseUint(fields[2], 16, 64)
		if e3 != nil || start < offset {
			return "", ""
		}
		if len(fields) >= 6 && strings.HasPrefix(fields[5], "/") {
			return filepath.Base(strings.Join(fields[5:], " ")), fmt.Sprintf("0x%X", rip-(start-offset))
		}
		return "[anonymous mapping]", fmt.Sprintf("0x%X", rip-start)
	}
	return "", ""
}

func (d *Debugger) Step(tid int) error {
	if err := d.assert(); err != nil {
		return err
	}
	if !d.Threads[tid] {
		return errors.New("target thread not stopped")
	}
	if err := syscall.PtraceSingleStep(tid); err != nil {
		return err
	}
	d.Threads[tid] = false
	var st syscall.WaitStatus
	_, err := syscall.Wait4(tid, &st, waitWall, nil)
	if err != nil {
		return err
	}
	if !st.Stopped() {
		return errors.New("thread exited during step")
	}
	d.Threads[tid] = true
	if addr, ok := d.Pending[tid]; ok {
		bp := d.Breakpoints[addr]
		if bp != nil {
			if _, err = syscall.PtracePokeText(tid, uintptr(addr), []byte{0xCC}); err != nil {
				return err
			}
			bp.Enabled = true
		}
		delete(d.Pending, tid)
	}
	return nil
}
func (d *Debugger) Continue() error {
	if err := d.assert(); err != nil {
		return err
	}
	for tid := range d.Pending {
		if err := d.Step(tid); err != nil {
			return err
		}
	}
	for tid, st := range d.Threads {
		if st {
			sig := d.Signals[tid]
			if err := syscall.PtraceCont(tid, sig); err != nil {
				return err
			}
			d.Threads[tid] = false
			delete(d.Signals, tid)
		}
	}
	d.Hold = false
	return nil
}
func (d *Debugger) Pause() error {
	if err := d.assert(); err != nil {
		return err
	}
	d.Hold = true
	return d.stopAll()
}
func (d *Debugger) WatchSet(slot int, addr uint64, length int, mode string) (resultErr error) {
	if err := d.assert(); err != nil {
		return err
	}
	if slot < 0 || slot > 3 {
		return errors.New("slot must be 0..3")
	}
	if length != 1 && length != 2 && length != 4 && length != 8 {
		return errors.New("watchpoint length must be 1/2/4/8")
	}
	if addr%uint64(length) != 0 {
		return errors.New("watch address must be aligned")
	}
	if mode != "write" && mode != "access" {
		return errors.New("watch mode must be write or access")
	}
	// A target with too many rapidly changing threads is currently not safe
	// for our experimental ptrace watcher. Refuse before stopping anything.
	if len(d.Threads) > MaxHardwareWatchThreads {
		return fmt.Errorf("watchpoints currently limited to %d traced threads; this game has %d. No threads were stopped", MaxHardwareWatchThreads, len(d.Threads))
	}
	resume := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return err
	}
	if resume {
		defer func() {
			if d.PID != 0 {
				if err := d.Continue(); err != nil {
					d.emergencyRelease()
					if resultErr == nil {
						resultErr = fmt.Errorf("watchpoint created but could not resume game; debugger released: %w", err)
					}
				}
			}
		}()
	}
	previous, existed := d.Watchpoints[slot]
	d.WatchHits = 0
	d.AutoRelease = false
	d.WatchArmedAt = time.Now()
	d.Watchpoints[slot] = &Watchpoint{Address: addr, Length: length, Mode: mode, Slot: slot}
	if err := d.updateWatchpoints(0); err != nil {
		if existed {
			d.Watchpoints[slot] = previous
		} else {
			delete(d.Watchpoints, slot)
		}
		_ = d.updateWatchpoints(0)
		return fmt.Errorf("install hardware watchpoint: %w", err)
	}
	return nil
}
func (d *Debugger) WatchRemove(slot int) (resultErr error) {
	if err := d.assert(); err != nil {
		return err
	}
	if slot < 0 || slot > 3 {
		return errors.New("slot must be 0..3")
	}
	resume := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return err
	}
	if resume {
		defer func() {
			if d.PID != 0 {
				if err := d.Continue(); err != nil {
					d.emergencyRelease()
					if resultErr == nil {
						resultErr = fmt.Errorf("could not resume game; debugger released: %w", err)
					}
				}
			}
		}()
	}
	previous, exists := d.Watchpoints[slot]
	if !exists {
		return errors.New("watchpoint slot is empty")
	}
	delete(d.Watchpoints, slot)
	if len(d.Watchpoints) == 0 {
		d.WatchArmedAt = time.Time{}
	}
	if err := d.updateWatchpoints(0); err != nil {
		d.Watchpoints[slot] = previous
		_ = d.updateWatchpoints(0)
		return fmt.Errorf("remove hardware watchpoint: %w", err)
	}
	return nil
}
func writeDebugReg(tid, reg int, value uint64) error {
	off := uintptr(debugRegOffset + 8*reg)
	return trace(ptracePokeUser, tid, off, uintptr(value))
}
func (d *Debugger) writeWatchpointsForThread(tid int) error {
	var dr7 uint64
	for slot, wp := range d.Watchpoints {
		rw := uint64(1)
		if wp.Mode == "access" {
			rw = 3
		}
		ln := uint64(0)
		switch wp.Length {
		case 2:
			ln = 1
		case 4:
			ln = 3
		case 8:
			ln = 2
		}
		dr7 |= 1 << (2 * slot)
		dr7 |= (rw | (ln << 2)) << uint(16+4*slot)
		if err := writeDebugReg(tid, slot, wp.Address); err != nil {
			return err
		}
	}
	return writeDebugReg(tid, 7, dr7)
}
func (d *Debugger) updateWatchpoints(_ uint64) error {
	for tid := range d.Threads {
		if err := d.writeWatchpointsForThread(tid); err != nil {
			return err
		}
	}
	return nil
}

// Expire a watchpoint that has not reached its hit budget. A stale trace must
// not remain armed forever after the user closes the Quick Access panel.
func (d *Debugger) CheckTraceExpiry() {
	if d.PID != 0 && len(d.Watchpoints) > 0 && !d.WatchArmedAt.IsZero() &&
		time.Since(d.WatchArmedAt) >= MaxWatchArmedTime {
		d.AutoRelease = true
	}
}

// AutoDetachTrace shuts down a bounded trace without requiring a UI request.
// The captured hits remain in Events after detaching.
func (d *Debugger) AutoDetachTrace() error {
	if !d.AutoRelease || d.PID == 0 {
		return nil
	}
	hits := d.WatchHits
	reason := fmt.Sprintf("Captured %d watch hits; tracing automatically detached to protect gameplay", hits)
	if hits < MaxWatchHitsPerArm && !d.WatchArmedAt.IsZero() && time.Since(d.WatchArmedAt) >= MaxWatchArmedTime {
		reason = fmt.Sprintf("Trace expired after %d seconds; captured %d hits and automatically detached", int(MaxWatchArmedTime.Seconds()), hits)
	}
	d.log(DebugEvent{Kind: "trace_auto_stop", Details: reason})
	if err := d.Detach(); err != nil {
		if d.PID != 0 {
			d.emergencyRelease()
		}
		return fmt.Errorf("automatic trace detach: %w", err)
	}
	return nil
}

// detachHardwareOnly releases threads individually once their debug registers
// are cleared. Unlike stopAll, it does not hold *every* game thread while
// waiting for a slow Proton thread to stop. That reduces interruption of the
// game's input/update loops at the moment a data watchpoint fires.
// Software breakpoints and code patches still use the conservative stopAll
// path because their executable-byte restoration requires synchronization.
func (d *Debugger) detachHardwareOnly() error {
	deadline := time.Now().Add(3 * time.Second)
	for len(d.Threads) > 0 {
		d.Poll()
		for tid, stopped := range d.Threads {
			if !stopped {
				if err := trace(ptraceInterrupt, tid, 0, 0); err != nil && err != syscall.ESRCH {
					d.log(DebugEvent{TID: tid, Kind: "detach_interrupt_error", Details: err.Error()})
				}
				continue
			}
			if err := writeDebugReg(tid, 7, 0); err != nil && err != syscall.ESRCH {
				d.log(DebugEvent{TID: tid, Kind: "detach_register_error", Details: err.Error()})
				continue
			}
			// Forward any ordinary signal-delivery stop seen while detaching.
			if err := trace(uintptr(syscall.PTRACE_DETACH), tid, 0, uintptr(d.Signals[tid])); err != nil && err != syscall.ESRCH {
				d.log(DebugEvent{TID: tid, Kind: "detach_error", Details: err.Error()})
				continue
			}
			delete(d.Threads, tid)
			delete(d.Signals, tid)
			delete(d.NewThreads, tid)
		}
		if len(d.Threads) == 0 {
			break
		}
		if time.Now().After(deadline) {
			d.emergencyRelease()
			return errors.New("timeout releasing hardware watchpoints; emergency detach invoked")
		}
		time.Sleep(2 * time.Millisecond)
	}
	d.Threads = map[int]bool{}
	d.NewThreads = map[int]bool{}
	d.Watchpoints = map[int]*Watchpoint{}
	d.Pending = map[int]uint64{}
	d.Signals = map[int]int{}
	d.PID, d.Start = 0, ""
	d.Hold = false
	d.AutoRelease = false
	d.WatchArmedAt = time.Time{}
	d.log(DebugEvent{Kind: "detached", Details: "Released hardware watchpoints thread-by-thread"})
	return nil
}

func (d *Debugger) Detach() error {
	if d.PID == 0 {
		return nil
	}
	if len(d.Breakpoints) == 0 && len(d.CodePatches) == 0 && len(d.Pending) == 0 {
		return d.detachHardwareOnly()
	}
	if err := d.stopAll(); err != nil {
		// stopAll already releases the debugger on a timeout.
		return fmt.Errorf("detach safely: %w", err)
	}
	tid, err := d.anyStopped()
	if err == nil {
		for _, p := range d.CodePatches {
			if p.Enabled {
				orig, _ := hex.DecodeString(p.Original)
				_, _ = syscall.PtracePokeText(tid, uintptr(p.Address), orig)
				p.Enabled = false
			}
		}
		for addr, bp := range d.Breakpoints {
			if bp.Enabled {
				_, _ = syscall.PtracePokeText(tid, uintptr(addr), []byte{bp.Original})
			}
		}
	}
	for tid := range d.Threads {
		_ = writeDebugReg(tid, 7, 0)
		_ = syscall.PtraceDetach(tid)
	}
	d.Threads = map[int]bool{}
	d.NewThreads = map[int]bool{}
	d.CodePatches = map[string]*Patch{}
	d.Breakpoints = map[uint64]*Breakpoint{}
	d.Watchpoints = map[int]*Watchpoint{}
	d.Pending = map[int]uint64{}
	d.Signals = map[int]int{}
	d.PID = 0
	d.Start = ""
	d.Hold = false
	d.AutoRelease = false
	d.WatchArmedAt = time.Time{}
	d.log(DebugEvent{Kind: "detached"})
	return nil
}

// keep import unsafe? use nil to satisfy compiler

func (d *Debugger) StepOver(tid int) (string, error) {
	if err := d.assert(); err != nil {
		return "", err
	}
	if tid == 0 {
		tid = d.PID
	}
	regs, err := d.regs(tid)
	if err != nil {
		return "", err
	}
	raw := make([]byte, 15)
	if _, err = syscall.PtracePeekText(tid, uintptr(regs.Rip), raw); err != nil {
		return "", err
	}
	ins, err := Disassemble(raw, regs.Rip, 64, 1)
	if err != nil || len(ins) == 0 {
		return "", errors.New("cannot decode instruction")
	}
	if !strings.HasPrefix(ins[0].Mnemonic, "call ") {
		if err := d.Step(tid); err != nil {
			return "", err
		}
		return "step", nil
	}
	target := regs.Rip + uint64(ins[0].Size)
	if _, ok := d.Breakpoints[target]; !ok {
		if err = d.BreakpointSet(target); err != nil {
			return "", err
		}
		d.Breakpoints[target].Temporary = true
	}
	if err = d.Continue(); err != nil {
		return "", err
	}
	return fmt.Sprintf("run until 0x%X", target), nil
}
