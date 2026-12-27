package engine

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProtonAppDetectionAndFullExeName(t *testing.T) {
	if _, err := os.Stat("/home/deck"); err == nil {
		t.Skip("target-user test applies only to a local host")
	}
	cc, err := exec.LookPath("cc")
	if err != nil {
		t.Skip("cc not installed")
	}
	root := t.TempDir()
	src := filepath.Join(root, "loop.c")
	bin := filepath.Join(root, "target")
	os.WriteFile(src, []byte(`#include <unistd.h>
#include <sys/prctl.h>
int main(){prctl(PR_SET_NAME,"wine64-preloader",0,0,0);for(;;){sleep(1);}}`), 0600)
	if out, err := exec.Command(cc, src, "-o", bin).CombinedOutput(); err != nil {
		t.Fatalf("cc: %v: %s", err, out)
	}
	cmd := exec.Command(bin, `Z:\Games\Test Game\Example-Windows-Game.exe`)
	cmd.Args[0] = "wine64-preloader"
	cmd.Env = append(os.Environ(), "SteamAppId=765432111")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	time.Sleep(70 * time.Millisecond)
	name, _ := DisplayProcess(cmd.Process.Pid)
	if name != "Example-Windows-Game.exe" {
		t.Fatalf("got %q instead of game exe", name)
	}
	if got := AssociatedAppID(cmd.Process.Pid); got != 765432111 {
		t.Fatalf("appid=%d", got)
	}
	candidates, err := GameProcesses(765432111)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range candidates {
		if c.PID == cmd.Process.Pid {
			found = true
			if !strings.HasSuffix(c.Name, "Game.exe") {
				t.Fatal(c.Name)
			}
		}
	}
	if !found {
		t.Fatalf("missing Wine game process in %+v", candidates)
	}
}
func TestProcessScoreRejectsWineServices(t *testing.T) {
	if score := ProcessIdentityScore(os.Getpid(), "services.exe", "/usr/bin/wine64-preloader"); score > -10000 {
		t.Fatalf("Wine service should be rejected: %d", score)
	}
	if score := ProcessIdentityScore(os.Getpid(), "Cyberpunk2077.exe", "/usr/bin/wine64-preloader"); score < 0 {
		t.Fatalf("Windows game incorrectly penalized: %d", score)
	}
}
func TestScanPauseAlwaysResumes(t *testing.T) {
	child := exec.Command("sleep", "8")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { child.Process.Kill(); child.Wait() }()
	wasPaused, err := WithPausedProcess(child.Process.Pid, func() error {
		state, e := processState(child.Process.Pid)
		if e != nil {
			return e
		}
		if state != 'T' && state != 't' {
			t.Errorf("target not stopped during scan: %c", state)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if !wasPaused {
		t.Fatal("pause not acknowledged")
	}
	for n := 0; n < 50; n++ {
		state, e := processState(child.Process.Pid)
		if e == nil && state != 'T' && state != 't' {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("target not resumed after scan")
}
