//go:build linux && amd64

package engine

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Stray tracees (0.1.4 / Malory 0.9.5-alpha.57).
//
// A thread the game creates while a detach is in progress is attached to us by PTRACE_O_TRACECLONE but can be
// missed by the detach loop (its first stop arrives after the thread list was emptied). It then stays traced by
// RegLatch with nobody waiting on it. The game keeps running, but when it quits, each such thread stops at
// PTRACE_EVENT_EXIT and its zombie can only be reaped by its tracer, so the process never finishes exiting:
// the game "freezes on exit". Lab: a thread-churning process plus 40 attach/watch/detach cycles left two
// threads traced and the process hung on exit.
//
// ReleaseStrays detaches (or reaps) every thread of a formerly debugged process that still names us as its
// tracer. It runs right after every detach and on the idle heartbeat, only while no debug session is active, so
// it never takes a wait status the debugger needs.

// Remember marks a process whose threads we attached to.
func (d *Debugger) Remember(pid int) {
	if d.Former == nil {
		d.Former = map[int]bool{}
	}
	d.Former[pid] = true
}

func tracerOf(pid, tid int) (int, bool) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/task/%d/status", pid, tid))
	if err != nil {
		return 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "TracerPid:") {
			n, err := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "TracerPid:")))
			return n, err == nil
		}
	}
	return 0, false
}

// strayThreads lists the threads of pid that we still trace.
func strayThreads(pid int) []int {
	self := os.Getpid()
	entries, err := os.ReadDir(fmt.Sprintf("/proc/%d/task", pid))
	if err != nil {
		return nil
	}
	var out []int
	for _, e := range entries {
		tid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if tracer, ok := tracerOf(pid, tid); ok && tracer == self {
			out = append(out, tid)
		}
	}
	return out
}

// releaseOne consumes any pending stop of tid and detaches it, forwarding an ordinary signal. A running stray is
// interrupted (seized tracees accept PTRACE_INTERRUPT) and detached once its stop is seen.
func releaseOne(tid int) (done bool) {
	for i := 0; i < 50; i++ {
		var ws syscall.WaitStatus
		got, err := syscall.Wait4(tid, &ws, syscall.WNOHANG|waitWall, nil)
		if err == syscall.ECHILD {
			return true // already gone or no longer ours
		}
		if got == tid {
			if ws.Exited() || ws.Signaled() {
				return true // reaped: an exiting thread can now finish
			}
			if ws.Stopped() {
				sig := 0
				if s := ws.StopSignal(); s != syscall.SIGSTOP && s != syscall.SIGTRAP && ws.TrapCause() <= 0 {
					sig = int(s)
				}
				if err := trace(uintptr(syscall.PTRACE_DETACH), tid, 0, uintptr(sig)); err == nil || err == syscall.ESRCH {
					return true
				}
			}
			continue
		}
		// No status pending: the thread is running (or stopped with its status already taken). Try detaching
		// directly (works when it is in a ptrace stop), else interrupt it and wait for the stop.
		if err := trace(uintptr(syscall.PTRACE_DETACH), tid, 0, 0); err == nil || err == syscall.ESRCH {
			return true
		}
		_ = trace(ptraceInterrupt, tid, 0, 0)
		time.Sleep(2 * time.Millisecond)
	}
	return false
}

// ReleaseStrays detaches every thread of a formerly debugged process still traced by us. Only call it with no
// debug session active. Returns the number of threads released.
func (d *Debugger) ReleaseStrays() int {
	if d.PID != 0 || len(d.Former) == 0 {
		return 0
	}
	released := 0
	for pid := range d.Former {
		if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
			delete(d.Former, pid)
			continue
		}
		strays := strayThreads(pid)
		for _, tid := range strays {
			if releaseOne(tid) {
				released++
			}
		}
		if len(strays) == 0 {
			// keep watching a while: a late clone stop may still arrive; forget after a quiet minute
			if d.FormerQuiet == nil {
				d.FormerQuiet = map[int]time.Time{}
			}
			if t, ok := d.FormerQuiet[pid]; !ok {
				d.FormerQuiet[pid] = time.Now()
			} else if time.Since(t) > time.Minute {
				delete(d.Former, pid)
				delete(d.FormerQuiet, pid)
			}
		} else if d.FormerQuiet != nil {
			delete(d.FormerQuiet, pid)
		}
	}
	if released > 0 {
		d.log(DebugEvent{Kind: "strays_released", Details: fmt.Sprintf("%d thread(s) left traced after a detach were released", released)})
	}
	return released
}

// settleStrays runs ReleaseStrays for a short while after a detach, so threads whose first stop is still in
// flight are caught before control returns to the caller.
func (d *Debugger) settleStrays() {
	until := time.Now().Add(150 * time.Millisecond)
	for {
		d.ReleaseStrays()
		if time.Now().After(until) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}
