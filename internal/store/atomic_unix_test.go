//go:build unix

package store

import (
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestReadFileNoFollowRejectsFIFOWithoutBlocking(t *testing.T) {
	fifoPath := filepath.Join(t.TempDir(), "pipe.json")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Skipf("mkfifo unsupported: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := ReadFileNoFollow(fifoPath, 1024)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected ReadFileNoFollow to reject FIFO")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFileNoFollow blocked on FIFO")
	}
}
