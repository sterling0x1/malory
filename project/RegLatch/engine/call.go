//go:build linux && amd64

package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"syscall"
	"time"
)

// Call runs one function inside the traced process and returns its rax (0.1.3, for Malory N64: mupen64plus's
// exported CoreAddCheat / CoreCheatEnabled, whose cheat writes make the recompiler drop changed code).
//
// One thread (tid, default the main thread) runs it while every other thread stays stopped. The arguments go in
// rdi, rsi, rdx, rcx, r8, r9 (System V); blobs are copied below that thread's stack (past the red zone) and an
// argument may name one (BlobArg). The return address is 0, so the call ends with a SIGSEGV stop at rip 0, which is
// swallowed. The thread's registers are then restored exactly (orig_rax too, so a system call it was blocked in is
// restarted by the kernel as usual), and the process is resumed if it was running.
// If the function has not returned after `alone`, the other threads are resumed too (it may wait for a lock one of
// them holds) and the call gets until `total`; after that the thread is restored anyway and an error returned.
type CallArg struct {
	Value uint64
	Blob  int // >= 0: the address of blobs[Blob] instead of Value
}

func BlobArg(i int) CallArg     { return CallArg{Blob: i} }
func ValueArg(v uint64) CallArg { return CallArg{Value: v, Blob: -1} }

const callStackGap = 0x4000

func (d *Debugger) Call(tid int, fn uint64, args []CallArg, blobs [][]byte, alone, total time.Duration) (rax uint64, resultErr error) {
	if err := d.assert(); err != nil {
		return 0, err
	}
	if len(args) > 6 {
		return 0, errors.New("at most 6 arguments")
	}
	if fn == 0 {
		return 0, errors.New("no function address")
	}
	if tid == 0 {
		tid = d.PID
	}
	if _, ok := d.Threads[tid]; !ok {
		return 0, fmt.Errorf("thread %d is not traced", tid)
	}
	resume := d.wasRunning()
	if err := d.stopAll(); err != nil {
		return 0, err
	}
	defer func() {
		if resume && d.PID != 0 {
			if err := d.Continue(); err != nil && resultErr == nil {
				resultErr = fmt.Errorf("call done but the game could not be resumed: %w", err)
			}
		}
	}()
	var orig syscall.PtraceRegs
	if err := syscall.PtraceGetRegs(tid, &orig); err != nil {
		return 0, err
	}
	// Blobs below the stack (16-byte aligned), then the return address 0 just under them.
	top := (orig.Rsp - callStackGap) &^ 0xF
	at := top
	addrs := make([]uint64, len(blobs))
	for i := len(blobs) - 1; i >= 0; i-- {
		at = (at - uint64(len(blobs[i]))) &^ 0xF
		if err := Write(d.PID, at, blobs[i]); err != nil {
			return 0, fmt.Errorf("could not place call data: %w", err)
		}
		addrs[i] = at
	}
	sp := (at &^ 0xF) - 8 // at entry rsp % 16 == 8, as after a call instruction
	if err := Write(d.PID, sp, make([]byte, 8)); err != nil {
		return 0, fmt.Errorf("could not place the return address: %w", err)
	}
	values := make([]uint64, 6)
	for i, a := range args {
		if a.Blob >= 0 {
			if a.Blob >= len(addrs) {
				return 0, fmt.Errorf("argument %d names blob %d, which is missing", i, a.Blob)
			}
			values[i] = addrs[a.Blob]
		} else {
			values[i] = a.Value
		}
	}
	r := orig
	r.Rip, r.Rsp, r.Rax = fn, sp, 0
	r.Rdi, r.Rsi, r.Rdx, r.Rcx, r.R8, r.R9 = values[0], values[1], values[2], values[3], values[4], values[5]
	r.Orig_rax = ^uint64(0) // not in a system call: no restart logic on our way in
	r.Eflags &^= 1 << 10    // DF clear, as the ABI requires
	if err := syscall.PtraceSetRegs(tid, &r); err != nil {
		return 0, err
	}
	restore := func() error { return syscall.PtraceSetRegs(tid, &orig) }
	if err := syscall.PtraceCont(tid, 0); err != nil {
		_ = restore()
		return 0, err
	}
	d.Threads[tid] = false
	others := false
	start := time.Now()
	for {
		var st syscall.WaitStatus
		got, err := syscall.Wait4(tid, &st, waitWall|syscall.WNOHANG, nil)
		if err != nil {
			return 0, fmt.Errorf("lost the calling thread: %w", err)
		}
		if got == tid {
			if st.Exited() || st.Signaled() {
				delete(d.Threads, tid)
				return 0, errors.New("the calling thread exited")
			}
			if st.Stopped() {
				d.Threads[tid] = true
				var now syscall.PtraceRegs
				if err := syscall.PtraceGetRegs(tid, &now); err != nil {
					return 0, err
				}
				if st.StopSignal() == syscall.SIGSEGV && now.Rip == 0 {
					rax = now.Rax
					if err := restore(); err != nil {
						return rax, fmt.Errorf("call returned %d but the thread could not be restored: %w", rax, err)
					}
					d.log(DebugEvent{TID: tid, Kind: "call", Details: fmt.Sprintf("0x%X returned 0x%X", fn, rax)})
					if others {
						// The other threads ran meanwhile; stop them again so the deferred Continue sees a
						// consistent picture (and a not-running game stays not running).
						if err := d.stopAll(); err != nil {
							return rax, err
						}
						if !resume {
							return rax, nil
						}
					}
					return rax, nil
				}
				if st.StopSignal() == syscall.SIGSEGV || st.StopSignal() == syscall.SIGBUS ||
					st.StopSignal() == syscall.SIGILL {
					_ = restore()
					return 0, fmt.Errorf("the called function crashed (signal %d at 0x%X); thread restored", st.StopSignal(), now.Rip)
				}
				// Any other stop (group stop, a signal for the game): keep the call going, the signal is not lost
				// for good (it is not delivered to our call either).
				if err := syscall.PtraceCont(tid, 0); err != nil {
					_ = restore()
					return 0, err
				}
				d.Threads[tid] = false
			}
		}
		elapsed := time.Since(start)
		if !others && elapsed > alone {
			others = true
			for t, stopped := range d.Threads {
				if t != tid && stopped {
					if err := syscall.PtraceCont(t, d.Signals[t]); err == nil {
						d.Threads[t] = false
						delete(d.Signals, t)
					}
				}
			}
		}
		if elapsed > total {
			_ = trace(ptraceInterrupt, tid, 0, 0)
			for wait := time.Now().Add(time.Second); time.Now().Before(wait); time.Sleep(time.Millisecond) {
				if got, _ := syscall.Wait4(tid, &st, waitWall|syscall.WNOHANG, nil); got == tid {
					break
				}
			}
			d.Threads[tid] = true
			_ = restore()
			return 0, fmt.Errorf("the called function did not return within %v; thread restored", total)
		}
		time.Sleep(200 * time.Microsecond)
	}
}

// putU32 is a little helper for building call data (m64p_cheat_code arrays).
func PutU32s(values ...uint32) []byte {
	out := make([]byte, 4*len(values))
	for i, v := range values {
		binary.LittleEndian.PutUint32(out[4*i:], v)
	}
	return out
}
