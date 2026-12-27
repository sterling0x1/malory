package engine

import (
	"bytes"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

func DeckUID() (uint32, error) {
	b, err := os.ReadFile("/etc/passwd")
	if err != nil {
		return 0, err
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, ":")
		if len(f) > 2 && f[0] == "deck" {
			n, e := strconv.ParseUint(f[2], 10, 32)
			return uint32(n), e
		}
	}
	return 1000, nil
}
func IsDeckProcess(pid int) bool {
	uid, err := DeckUID()
	if err != nil {
		return false
	}
	st, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uid
}

// Running as Decky root on SteamOS: only target deck-owned game processes.
// In ordinary Linux integration tests: use the current user's processes.
func IsGameUserProcess(pid int) bool {
	if _, err := os.Stat("/home/deck"); err == nil {
		return IsDeckProcess(pid)
	}
	st, err := os.Stat(fmt.Sprintf("/proc/%d", pid))
	if err != nil {
		return false
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	return ok && sys.Uid == uint32(os.Geteuid())
}
func appIDFromEnv(data []byte) int64 {
	for _, item := range bytes.Split(data, []byte{0}) {
		for _, prefix := range []string{"SteamAppId=", "SteamGameId=", "STEAM_COMPAT_APP_ID=", "SteamOverlayGameId="} {
			if bytes.HasPrefix(item, []byte(prefix)) {
				n, _ := strconv.ParseInt(string(item[len(prefix):]), 10, 64)
				if n > 0 {
					return n
				}
			}
		}
	}
	return 0
}
func EnvAppID(pid int) int64 {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/environ", pid))
	if err != nil {
		return 0
	}
	return appIDFromEnv(b)
}

// Some Proton/Steam launches don't preserve an AppID in their final Wine process.
// Walk only its own parent chain, never infer a game from some unrelated process.
func AssociatedAppID(pid int) int64 {
	seen := map[int]bool{}
	for depth := 0; depth < 12 && pid > 1 && !seen[pid]; depth++ {
		seen[pid] = true
		if id := EnvAppID(pid); id > 0 {
			return id
		}
		p, err := ProcessParent(pid)
		if err != nil || p <= 1 || p == pid {
			break
		}
		pid = p
	}
	return 0
}
func ProcessParent(pid int) (int, error) {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, err
	}
	pos := strings.LastIndexByte(string(b), ')')
	if pos < 0 {
		return 0, errors.New("malformed process stat")
	}
	fields := strings.Fields(string(b[pos+1:]))
	if len(fields) < 2 {
		return 0, errors.New("truncated process stat")
	}
	return strconv.Atoi(fields[1]) // PPID is field 4, fields[0] is state
}
func wineHelperName(name string) bool {
	n := strings.ToLower(name)
	return strings.Contains(n, "wine") || strings.Contains(n, "preloader") || n == "steam" || strings.Contains(n, "pressure-vessel")
}
func pathBase(path string) string {
	path = strings.Trim(strings.TrimSpace(path), "\"'")
	path = strings.ReplaceAll(path, "\\", "/")
	return filepath.Base(path)
}
func windowsExecutable(name string) bool {
	n := strings.ToLower(pathBase(name))
	return strings.HasSuffix(n, ".exe") && len(n) > 4
}
func backgroundProcess(name string) bool {
	n := strings.ToLower(pathBase(name))
	for _, bad := range []string{"steamwebhelper", "wineserver", "explorer.exe", "services.exe", "svchost.exe", "winedevice.exe", "plugplay.exe", "conhost.exe", "rpcss.exe", "spoolsv.exe", "wineboot.exe", "steam.exe", "steam", "steam-runtime", "start.exe", "reaper", "xalia.exe", "crashhandler", "gamemoderun"} {
		if n == bad || strings.HasPrefix(n, bad+"-") {
			return true
		}
	}
	return false
}

// The kernel /proc/PID/comm (15 chars max) and /proc/PID/exe (usually the
// Wine preloader) are often NOT the Windows game filename. Read argv instead.
func DisplayProcess(pid int) (string, string) {
	kernel := ProcessName(pid)
	exe, _ := os.Readlink(fmt.Sprintf("/proc/%d/exe", pid))
	argvRaw, _ := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", pid))
	argv := bytes.Split(bytes.TrimRight(argvRaw, "\x00"), []byte{0})
	for _, arg := range argv {
		str := string(arg)
		if windowsExecutable(str) && !backgroundProcess(str) {
			return pathBase(str), exe
		}
	}
	// Proton may expose only wine64-preloader in argv. The PE image can
	// still appear as a file-backed executable mapping under /proc/PID/maps.
	if windowsExecutable(kernel) && !backgroundProcess(kernel) {
		return kernel, exe
	}
	if mapped := mappedGameExecutable(pid); mapped != "" {
		return mapped, exe
	}
	if len(argv) > 0 {
		name := pathBase(string(argv[0]))
		if name != "" && name != "." && !wineHelperName(name) {
			return name, exe
		}
	}
	if base := pathBase(exe); base != "" && base != "." && !wineHelperName(base) {
		return base, exe
	}
	return kernel, exe
}

// Port of the original memscan's process ranking principles: prefer the real
// GUI game over Steam/Wine helpers, and use GPU render node, thread count and
// virtual data size. Linux start time only breaks ties, not game identity.
func mappedGameExecutable(pid int) string {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return ""
	}
	for _, ln := range strings.Split(string(data), "\n") {
		parts := strings.Fields(ln)
		if len(parts) < 6 || !strings.Contains(parts[1], "x") {
			continue
		}
		candidate := strings.Join(parts[5:], " ")
		if windowsExecutable(candidate) && !backgroundProcess(candidate) {
			return pathBase(candidate)
		}
	}
	return ""
}
func ProcessIdentityScore(pid int, name, exe string) int {
	score := 0
	if windowsExecutable(name) {
		score += 650
	}
	if backgroundProcess(name) {
		return -20000
	}
	if wineHelperName(name) {
		score -= 1800
	}
	if !wineHelperName(pathBase(exe)) {
		score += 120
	}
	// The original Reroll memscan scores GPU renderD128, thread count, VmData.
	fds, err := os.ReadDir(fmt.Sprintf("/proc/%d/fd", pid))
	if err == nil {
		for _, fd := range fds {
			dest, e := os.Readlink(fmt.Sprintf("/proc/%d/fd/%s", pid, fd.Name()))
			if e == nil && strings.Contains(dest, "renderD128") {
				score += 500
				break
			}
		}
	}
	status, _ := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	for _, line := range strings.Split(string(status), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		switch fields[0] {
		case "Threads:":
			n, _ := strconv.Atoi(fields[1])
			if n > 0 {
				score += min(n, 300) * 10
			}
		case "VmData:":
			n, _ := strconv.ParseFloat(fields[1], 64)
			if n > 1024 {
				score += int(math.Log2(n/1024) * 20)
			}
		}
	}
	return score
}

type GameCandidate struct {
	PID       int    `json:"pid"`
	Name      string `json:"name"`
	AppID     int64  `json:"appid"`
	Score     int    `json:"score"`
	StartTime string `json:"starttime"`
	Exe       string `json:"exe"`
}

func GameProcesses(appid int64) ([]GameCandidate, error) {
	if appid <= 0 {
		return nil, errors.New("missing Steam AppID")
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	found := make([]GameCandidate, 0, 32)
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || !IsGameUserProcess(pid) {
			continue
		}
		if AssociatedAppID(pid) != appid {
			continue
		}
		start, err := ProcStart(pid)
		if err != nil {
			continue
		}
		name, exe := DisplayProcess(pid)
		score := ProcessIdentityScore(pid, name, exe)
		if score < -10000 {
			continue
		}
		found = append(found, GameCandidate{PID: pid, Name: name, AppID: appid, Score: score, StartTime: start, Exe: exe})
	}
	sort.Slice(found, func(i, j int) bool {
		if found[i].Score != found[j].Score {
			return found[i].Score > found[j].Score
		}
		a, _ := strconv.ParseUint(found[i].StartTime, 10, 64)
		b, _ := strconv.ParseUint(found[j].StartTime, 10, 64)
		if a != b {
			return a > b
		}
		return found[i].PID > found[j].PID
	})
	return found, nil
}
