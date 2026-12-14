package growth

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func samplesOf(sizes ...int64) []sample {
	start := time.Unix(0, 0)
	s := make([]sample, len(sizes))
	for i, size := range sizes {
		s[i] = sample{at: start.Add(time.Duration(i) * time.Second), size: size}
	}
	return s
}

func TestSummarize(t *testing.T) {
	r := summarize(samplesOf(100, 200, 300, 400), 3000)
	if r.Seconds != 3 || r.BytesPerSecond != 100 || r.Truncated {
		t.Errorf("steady growth: %+v", r)
	}
	if r.SecondsToFull == nil || *r.SecondsToFull != 30 {
		t.Errorf("SecondsToFull = %v, want 30", r.SecondsToFull)
	}

	r = summarize(samplesOf(500, 600, 0, 100), 1000)
	if !r.Truncated || r.BytesPerSecond != 200.0/3 {
		t.Errorf("truncated: %+v", r)
	}

	for _, sizes := range [][]int64{{100, 100, 100}, {100}, {100, 50}} {
		if r := summarize(samplesOf(sizes...), 1000); r.SecondsToFull != nil {
			t.Errorf("%v: SecondsToFull = %v, want nil", sizes, *r.SecondsToFull)
		}
	}
}

func TestMeasureSeesActiveWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	active, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	defer active.Close()
	idle, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()

	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		line := make([]byte, 1024)
		for {
			select {
			case <-stop:
				return
			case <-time.After(10 * time.Millisecond):
				active.Write(line)
			}
		}
	}()

	pid := os.Getpid()
	activeFD := Descriptor{pid, int(active.Fd())}
	idleFD := Descriptor{pid, int(idle.Fd())}
	r, err := Measure(context.Background(), path, 300*time.Millisecond, 50*time.Millisecond, []Descriptor{activeFD, idleFD})
	close(stop)
	<-done
	if err != nil {
		t.Fatal(err)
	}

	if r.BytesPerSecond <= 0 || r.EndSize <= r.StartSize || r.SecondsToFull == nil {
		t.Errorf("no growth seen: %+v", r)
	}
	if !r.IsActive(activeFD.PID, activeFD.FD) || r.IsActive(idleFD.PID, idleFD.FD) {
		t.Errorf("ActiveWriters = %v, want only %v", r.ActiveWriters, activeFD)
	}
}

func TestMeasureSurvivesDeletion(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(50*time.Millisecond, func() { os.Remove(path) })

	r, err := Measure(context.Background(), path, 200*time.Millisecond, 20*time.Millisecond, nil)
	if err != nil || r.EndSize != 5 {
		t.Errorf("Measure = %+v, %v", r, err)
	}
}

func TestMeasureMissingFile(t *testing.T) {
	if _, err := Measure(context.Background(), filepath.Join(t.TempDir(), "nope"), time.Millisecond, time.Millisecond, nil); !os.IsNotExist(err) {
		t.Errorf("err = %v, want not-exist", err)
	}
}

func TestMeasureStopsWhenCancelled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)

	start := time.Now()
	r, err := Measure(ctx, path, 10*time.Second, 50*time.Millisecond, nil)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second || !r.Interrupted || r.Seconds <= 0 {
		t.Errorf("after %s: %+v, want an interrupted result of about 0.1s", elapsed, r)
	}
}

func TestBetween(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, []byte("12345"), 0o644); err != nil {
		t.Fatal(err)
	}
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		t.Fatal(err)
	}
	since := time.Now().Add(-2 * time.Second)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("67890")
	f.Close()

	r, err := Between(path, st.Ino, 5, since)
	if err != nil || r.StartSize != 5 || r.EndSize != 10 || r.BytesPerSecond <= 0 || r.SecondsToFull == nil {
		t.Errorf("Between = %+v, %v", r, err)
	}

	// Rotate the way logrotate does: the old file keeps existing under
	// another name, so the new one cannot reuse its inode number. A file
	// deleted outright may have its number reused at once, as on ext4.
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Between(path, st.Ino, 5, since); err == nil {
		t.Error("Between accepted a rotated file")
	}
}
