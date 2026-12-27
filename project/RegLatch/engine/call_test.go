//go:build linux && amd64

package engine

import (
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// 0.1.3: Call runs a function inside a game-like process (not RegLatch's child) whose main thread is blocked in a
// system call and whose other thread keeps working; both must carry on normally afterwards.
const callTargetC = `
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
typedef struct { unsigned int address; int value; } code_t;
char got_name[64]; code_t got_codes[8]; volatile int got_count = -1; volatile unsigned long ticks = 0, sleeps = 0;
int add_cheat(const char *name, code_t *codes, int count) {
  strncpy(got_name, name, 63);
  for (int i = 0; i < count && i < 8; i++) got_codes[i] = codes[i];
  got_count = count;
  return 0x1234 + count;
}
static void *worker(void *arg) { (void)arg; for (;;) ticks++; return 0; }
int main(void) {
  pthread_t t; pthread_create(&t, 0, worker, 0);
  setbuf(stdout, NULL);
  printf("%p\n", (void*)&got_count);
  for (;;) { struct timespec ts = {0, 20000000}; nanosleep(&ts, 0); sleeps++; }
}
`

func symbols(t *testing.T, bin string) map[string]uint64 {
	out, err := exec.Command("nm", bin).Output()
	if err != nil {
		t.Skip("nm unavailable")
	}
	syms := map[string]uint64{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 3 {
			if v, err := strconv.ParseUint(f[0], 16, 64); err == nil {
				syms[f[2]] = v
			}
		}
	}
	return syms
}

func TestCallRunsAFunctionInTheGame(t *testing.T) {
	if os.Getenv("MALORY_PTRACE_TEST") != "1" {
		t.Skip("ptrace integration opt-in")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc unavailable")
	}
	dir := t.TempDir()
	src, bin := filepath.Join(dir, "call.c"), filepath.Join(dir, "call")
	if err := os.WriteFile(src, []byte(callTargetC), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(cc, "-O1", "-no-pie", "-pthread", src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v %s", err, out)
	}
	syms := symbols(t, bin)
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pid, _ := startDetached(t, dir, bin)
	defer syscall.Kill(pid, syscall.SIGKILL)
	time.Sleep(50 * time.Millisecond)
	d := NewDebugger()
	if err := d.Attach(pid); err != nil {
		t.Fatal(err)
	}
	if err := d.Continue(); err != nil {
		t.Fatal(err)
	}
	readU := func(name string) uint64 {
		b, err := Read(pid, syms[name], 8)
		if err != nil {
			t.Fatal(err)
		}
		return binary.LittleEndian.Uint64(b)
	}
	sleepsBefore := readU("sleeps")
	codes := PutU32s(0x81100204, 0x2442, 0x81100206, 0x0002)
	for round := 0; round < 3; round++ {
		rax, err := d.Call(0, syms["add_cheat"], []CallArg{BlobArg(0), BlobArg(1), ValueArg(2)},
			[][]byte{[]byte("Malory live 0x80100204\x00"), codes}, 300*time.Millisecond, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if rax != 0x1236 {
			t.Fatalf("rax 0x%X", rax)
		}
	}
	name, _ := Read(pid, syms["got_name"], 24)
	if string(name[:22]) != "Malory live 0x80100204" {
		t.Fatalf("name %q", name)
	}
	got, _ := Read(pid, syms["got_codes"], 16)
	if binary.LittleEndian.Uint32(got[0:]) != 0x81100204 || binary.LittleEndian.Uint32(got[12:]) != 2 {
		t.Fatalf("codes %X", got)
	}
	// the game carries on: the main thread's nanosleep loop (restarted system call) and the worker
	ticks := readU("ticks")
	time.Sleep(200 * time.Millisecond)
	for i := 0; i < 20; i++ {
		d.Poll()
	}
	if readU("sleeps") <= sleepsBefore+3 || readU("ticks") <= ticks {
		t.Fatalf("game did not carry on: sleeps %d -> %d, ticks %d -> %d", sleepsBefore, readU("sleeps"), ticks, readU("ticks"))
	}
	if err := d.Detach(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatal("the game died after the calls")
	}
}
