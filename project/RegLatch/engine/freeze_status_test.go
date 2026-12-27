package engine

import (
	"os"
	"testing"
)

func TestFreezeManagerRunningState(t *testing.T) {
	c := NewCheats()
	if c.Running() {
		t.Fatal("new manager cannot be running")
	}
	if err := c.Start(os.Getpid()); err != nil {
		t.Fatal(err)
	}
	if !c.Running() {
		t.Fatal("start not reflected in status")
	}
	c.Stop()
	if c.Running() {
		t.Fatal("stop not reflected in status")
	}
}
