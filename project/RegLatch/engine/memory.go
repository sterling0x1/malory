//go:build linux && amd64

package engine

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const sysRead = 310  // process_vm_readv on Linux x86_64
const sysWrite = 311 // process_vm_writev on Linux x86_64
const MaxReadSize = 1 << 20

type iovec struct {
	Base uintptr
	Len  uint64
}

type Region struct {
	Start  uint64 `json:"start"`
	End    uint64 `json:"end"`
	Perm   string `json:"perms"`
	Path   string `json:"path"`
	Offset uint64 `json:"offset"`
}

func Maps(pid int) ([]Region, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	var result []Region
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		rg := strings.SplitN(f[0], "-", 2)
		if len(rg) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(rg[0], 16, 64)
		end, e2 := strconv.ParseUint(rg[1], 16, 64)
		offset, e3 := strconv.ParseUint(f[2], 16, 64)
		if e1 != nil || e2 != nil || e3 != nil || end <= start {
			continue
		}
		path := ""
		if len(f) > 5 {
			path = strings.Join(f[5:], " ")
		}
		result = append(result, Region{start, end, f[1], path, offset})
	}
	return result, nil
}
func ProcStart(pid int) (string, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return "", err
	}
	s := string(b)
	idx := strings.LastIndex(s, ")")
	if idx < 0 {
		return "", errors.New("malformed proc stat")
	}
	fields := strings.Fields(s[idx+1:])
	if len(fields) <= 19 {
		return "", errors.New("truncated proc stat")
	}
	return fields[19], nil // field 22 starttime; first field here is field 3
}
func ProcessName(pid int) string {
	b, _ := os.ReadFile(fmt.Sprintf("/proc/%d/comm", pid))
	return strings.TrimSpace(string(b))
}

// Processes lists running processes owned by the Steam Deck user (or, outside
// SteamOS, the current user). This is a view for selecting a target, not a
// permission bypass. Never return system/root processes to the Decky picker.
func Processes() ([]map[string]any, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	targetUID := uint32(os.Geteuid())
	if _, err := os.Stat("/home/deck"); err == nil {
		targetUID, err = DeckUID()
		if err != nil {
			return nil, err
		}
	}
	res := make([]map[string]any, 0, 128)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		dir := filepath.Join("/proc", e.Name())
		info, err := os.Stat(dir)
		if err != nil {
			continue
		}
		stat, ok := info.Sys().(*syscall.Stat_t)
		if !ok || stat.Uid != targetUID {
			continue
		}
		name := ProcessName(pid)
		if name == "" {
			continue
		}
		exe, _ := os.Readlink(filepath.Join(dir, "exe"))
		// Linux comm truncates process names at 15 characters. A full
		// executable path is more helpful for identifying Proton games.
		displayName, _ := DisplayProcess(pid)
		start, err := ProcStart(pid)
		if err != nil {
			continue
		} // process exited while enumerating
		var rssKB uint64
		if status, err := os.ReadFile(filepath.Join(dir, "status")); err == nil {
			for _, line := range strings.Split(string(status), "\n") {
				if strings.HasPrefix(line, "VmRSS:") {
					fields := strings.Fields(line)
					if len(fields) > 1 {
						rssKB, _ = strconv.ParseUint(fields[1], 10, 64)
					}
					break
				}
			}
		}
		res = append(res, map[string]any{
			"pid": pid, "name": displayName, "exe": exe, "appid": AssociatedAppID(pid),
			"score":  ProcessIdentityScore(pid, displayName, exe),
			"rss_mb": rssKB / 1024, "starttime": start,
		})
	}
	// /proc/<pid>/stat field 22 is the process start time in clock ticks
	// since boot. Sort numerically, newest first (not by PID or name).
	// Processes in the same clock tick are ordered by descending PID.
	sort.Slice(res, func(i, j int) bool {
		si, _ := strconv.ParseUint(res[i]["starttime"].(string), 10, 64)
		sj, _ := strconv.ParseUint(res[j]["starttime"].(string), 10, 64)
		if si != sj {
			return si > sj
		}
		return res[i]["pid"].(int) > res[j]["pid"].(int)
	})
	return res, nil
}

func allowed(pid int, addr uint64, n int, write bool) error {
	if pid <= 0 || n < 0 || n > MaxReadSize || addr > ^uint64(0)-uint64(n) {
		return errors.New("invalid pid/address/size")
	}
	regions, err := Maps(pid)
	if err != nil {
		return err
	}
	for _, r := range regions {
		if addr >= r.Start && addr+uint64(n) <= r.End && len(r.Perm) >= 2 && r.Perm[0] == 'r' && (!write || r.Perm[1] == 'w') {
			return nil
		}
	}
	return fmt.Errorf("memory range %x+%x unmapped or lacks %s permissions", addr, n, map[bool]string{false: "read", true: "write"}[write])
}
func access(pid int, addr uint64, data []byte, write bool) (int, error) {
	if len(data) == 0 {
		return 0, nil
	}
	if err := allowed(pid, addr, len(data), write); err != nil {
		return 0, err
	}
	return accessMapped(pid, addr, data, write)
}

// accessMapped operates on a range already checked against /proc/PID/maps.
func accessMapped(pid int, addr uint64, data []byte, write bool) (int, error) {
	local := iovec{uintptr(unsafe.Pointer(&data[0])), uint64(len(data))}
	remote := iovec{uintptr(addr), uint64(len(data))}
	op := uintptr(sysRead)
	if write {
		op = sysWrite
	}
	n, _, errno := syscall.Syscall6(op, uintptr(pid), uintptr(unsafe.Pointer(&local)), 1, uintptr(unsafe.Pointer(&remote)), 1, 0)
	if errno == syscall.ENOSYS || errno == syscall.EPERM { // Linux namespace/seccomp fallback
		if addr > uint64(1<<63-1) {
			return 0, errors.New("address too large for proc mem")
		}
		flag := os.O_RDONLY
		if write {
			flag = os.O_RDWR
		}
		f, err := os.OpenFile(fmt.Sprintf("/proc/%d/mem", pid), flag, 0)
		if err != nil {
			return 0, fmt.Errorf("process_vm unavailable; /proc/pid/mem: %w", err)
		}
		defer f.Close()
		if write {
			return f.WriteAt(data, int64(addr))
		}
		return f.ReadAt(data, int64(addr))
	}
	if errno != 0 {
		return int(n), errno
	}
	if int(n) != len(data) {
		return int(n), io.ErrUnexpectedEOF
	}
	return int(n), nil
}
func Read(pid int, addr uint64, n int) ([]byte, error) {
	if n < 0 || n > MaxReadSize {
		return nil, errors.New("read size over 1 MiB")
	}
	b := make([]byte, n)
	_, err := access(pid, addr, b, false)
	return b, err
}
func Write(pid int, addr uint64, b []byte) error { _, err := access(pid, addr, b, true); return err }
func ReadU64(pid int, addr uint64) (uint64, error) {
	b, err := Read(pid, addr, 8)
	if err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint64(b), nil
}
func HexAddress(r Region, addr uint64) string { return fmt.Sprintf("0x%X", addr) }
