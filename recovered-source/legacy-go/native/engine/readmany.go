//go:build linux && amd64

package engine

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

const scatterSize = 256

// ReadMany uses process_vm_readv scatter/gather to avoid thousands of syscalls
// during next-scan. Unreadable addresses produce nil entries.
func ReadMany(pid int, addresses []uint64, size int) [][]byte {
	out := make([][]byte, len(addresses))
	if size <= 0 || size > 8 || pid <= 0 {
		return out
	}
	for start := 0; start < len(addresses); start += scatterSize {
		end := start + scatterSize
		if end > len(addresses) {
			end = len(addresses)
		}
		buf := make([]byte, (end-start)*size)
		locals := make([]iovec, end-start)
		remotes := make([]iovec, end-start)
		for i := range locals {
			locals[i] = iovec{Base: uintptr(unsafe.Pointer(&buf[i*size])), Len: uint64(size)}
			remotes[i] = iovec{Base: uintptr(addresses[start+i]), Len: uint64(size)}
		}
		pos := 0
		for pos < len(locals) {
			n, _, errno := syscall.Syscall6(sysRead, uintptr(pid), uintptr(unsafe.Pointer(&locals[pos])), uintptr(len(locals)-pos), uintptr(unsafe.Pointer(&remotes[pos])), uintptr(len(remotes)-pos), 0)
			if errno == syscall.ENOSYS || errno == syscall.EPERM {
				f, err := os.Open(fmt.Sprintf("/proc/%d/mem", pid))
				if err == nil {
					for j, addr := range addresses[start:end] {
						if addr > uint64(1<<63-1) {
							continue
						}
						b := make([]byte, size)
						if _, e := f.ReadAt(b, int64(addr)); e == nil {
							out[start+j] = b
						}
					}
					_ = f.Close()
				}
				break
			}
			count := int(n) / size
			if errno != 0 && count < 0 {
				count = 0
			}
			if count > len(locals)-pos {
				count = len(locals) - pos
			}
			for i := 0; i < count; i++ {
				offset := (pos + i) * size
				out[start+pos+i] = append([]byte{}, buf[offset:offset+size]...)
			}
			pos += count
			if pos < len(locals) {
				pos++
			} // Skip the next bad mapping and retry survivors.
			if errno != 0 && errno != syscall.EFAULT && count == 0 {
				break
			}
		}
		runtime.KeepAlive(buf)
		runtime.KeepAlive(locals)
		runtime.KeepAlive(remotes)
	}
	return out
}
