//go:build unix

package scan

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func TestRunSkipsFIFO(t *testing.T) {
	root := t.TempDir()
	if err := syscall.Mkfifo(filepath.Join(root, "pipe.age"), 0o644); err != nil {
		t.Skipf("mkfifo not available: %v", err)
	}
	got, err := Run(context.Background(), root, fakeInspector{}, Options{MaxSize: 1000})
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Status != Skipped {
		t.Fatalf("got %+v, want the FIFO skipped", got)
	}
}

func TestOpenNoFollowRefusesSymlinksAndFIFOs(t *testing.T) {
	root := t.TempDir()
	write(t, root, "real.age", "PQ")
	link := filepath.Join(root, "link.age")
	if err := os.Symlink(filepath.Join(root, "real.age"), link); err != nil {
		t.Fatal(err)
	}
	if f, err := openNoFollow(link); err == nil {
		f.Close()
		t.Error("openNoFollow followed a symlink")
	}
	fifo := filepath.Join(root, "pipe.age")
	if err := syscall.Mkfifo(fifo, 0o644); err != nil {
		t.Skipf("mkfifo not available: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openNoFollow(fifo)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("openNoFollow blocked on a FIFO")
	}
}
