//go:build linux && amd64

package engine

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"syscall"
	"time"
)

// WithPausedProcess samples a stable view of a running game's memory. The
// selected process is stopped using SIGSTOP, and always resumed on return.
// It is not used while ptrace debugging because ptrace owns stop/resume.
// If the process is already stopped, do not resume someone else's stop.
func WithPausedProcess(pid int, run func() error) (paused bool, err error) {
	if pid <= 1 {
		return false, errors.New("select the game executable before scanning")
	}
	identity, err := ProcStart(pid)
	if err != nil {
		return false, err
	}
	state, e := processState(pid)
	if e != nil {
		return false, e
	}
	if state == 'T' || state == 't' {
		return false, errors.New("game is already stopped or being debugged; detach before scanning")
	}
	if e = syscall.Kill(pid, syscall.SIGSTOP); e != nil {
		return false, fmt.Errorf("cannot pause target PID %d: %w", pid, e)
	}
	defer func() {
		// Do not signal a process whose PID has been recycled.
		if now, e := ProcStart(pid); e == nil && now == identity {
			if resumeErr := syscall.Kill(pid, syscall.SIGCONT); resumeErr != nil && err == nil {
				err = fmt.Errorf("could not resume game PID %d: %w", pid, resumeErr)
			}
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st, e := processState(pid)
		if e != nil {
			return false, e
		}
		if st == 'T' || st == 't' {
			return true, run()
		}
		time.Sleep(8 * time.Millisecond)
	}
	return false, errors.New("game did not acknowledge pause within two seconds; sent resume")
}
func processState(pid int) (byte, error) {
	data, e := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if e != nil {
		return 0, e
	}
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(ln, "State:") {
			parts := strings.Fields(ln)
			if len(parts) >= 2 {
				return parts[1][0], nil
			}
		}
	}
	return 0, errors.New("no process state in /proc status")
}
