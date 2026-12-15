package watch

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func tempFile(t *testing.T) *os.File {
	t.Helper()
	f, err := os.Create(filepath.Join(t.TempDir(), "x.log"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

func event(mask uint64, f *os.File, pid int) unix.FanotifyEventMetadata {
	return unix.FanotifyEventMetadata{Mask: mask, Fd: int32(f.Fd()), Pid: int32(pid)}
}

func TestHandleRecordsWritersOnly(t *testing.T) {
	f := tempFile(t)
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { child.Process.Kill(); child.Wait() })
	pid := child.Process.Pid

	w := newWatcher(-1)
	var announced []int
	w.onWriter = func(wr Writer) { announced = append(announced, wr.Process.PID) }
	t0 := time.Now()
	w.handle(event(unix.FAN_OPEN_PERM, f, pid), t0)
	if r := w.result(0); len(r.Writers) != 0 {
		t.Fatalf("an open alone made a writer: %+v", r.Writers)
	}
	w.handle(event(unix.FAN_MODIFY, f, pid), t0.Add(time.Second))
	w.handle(event(unix.FAN_MODIFY, f, pid), t0.Add(2*time.Second))

	r := w.result(3 * time.Second)
	if len(r.Writers) != 1 {
		t.Fatalf("writers = %+v, want the child", r.Writers)
	}
	wr := r.Writers[0]
	if wr.Process.PID != pid || wr.Process.Comm != "sleep" || wr.Origin.Kind == "" {
		t.Errorf("writer = %+v", wr)
	}
	if wr.ModifyEvents != 2 || !wr.First.Equal(t0.Add(time.Second)) || !wr.Last.Equal(t0.Add(2*time.Second)) {
		t.Errorf("events %d, first %v, last %v", wr.ModifyEvents, wr.First, wr.Last)
	}
	if !slices.Equal(wr.Files, []string{f.Name()}) {
		t.Errorf("files = %q, want %q", wr.Files, f.Name())
	}
	if !slices.Equal(announced, []int{pid}) {
		t.Errorf("announced %v, want the child once", announced)
	}
}

// A process identified when it opened the file is still reported after it
// exits, which is the point of watching.
func TestHandleKeepsWritersThatExited(t *testing.T) {
	f := tempFile(t)
	child := exec.Command("sleep", "60")
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	pid := child.Process.Pid

	w := newWatcher(-1)
	w.handle(event(unix.FAN_OPEN_PERM, f, pid), time.Now())
	child.Process.Kill()
	child.Wait()
	w.handle(event(unix.FAN_MODIFY, f, pid), time.Now())

	if r := w.result(0); len(r.Writers) != 1 || r.Writers[0].Process.Comm != "sleep" || r.Unidentified != 0 {
		t.Errorf("result = %+v, want the exited child", r)
	}
}

func TestHandleCountsUnidentified(t *testing.T) {
	f := tempFile(t)
	child := exec.Command("true")
	if err := child.Run(); err != nil {
		t.Fatal(err)
	}
	w := newWatcher(-1)
	for range 2 {
		w.handle(event(unix.FAN_MODIFY, f, child.Process.Pid), time.Now())
	}
	if r := w.result(0); len(r.Writers) != 0 || r.Unidentified != 1 {
		t.Errorf("result = %+v, want one unidentified writer", r)
	}
}

// In `date >> file`, the shell opens the file and date, which inherits it,
// writes and exits. Only the open waits, so date can be gone before it is
// looked at; the shell is reported as the file's opener instead.
func TestHandleNamesOpenersOfUnidentifiedWrites(t *testing.T) {
	f := tempFile(t)
	shell := exec.Command("sleep", "60")
	if err := shell.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { shell.Process.Kill(); shell.Wait() })
	date := exec.Command("true")
	if err := date.Run(); err != nil {
		t.Fatal(err)
	}

	w := newWatcher(-1)
	w.handle(event(unix.FAN_OPEN_PERM, f, shell.Process.Pid), time.Now())
	w.handle(event(unix.FAN_MODIFY, f, date.Process.Pid), time.Now())

	r := w.result(0)
	if len(r.Writers) != 0 || r.Unidentified != 1 || len(r.UnidentifiedFiles) != 1 {
		t.Fatalf("result = %+v, want one unidentified writer", r)
	}
	u := r.UnidentifiedFiles[0]
	if u.File != f.Name() || u.Writers != 1 || len(u.OpenedBy) != 1 || u.OpenedBy[0].Process.PID != shell.Process.Pid {
		t.Errorf("unidentified = %+v, want 1 writer to %s opened by PID %d", u, f.Name(), shell.Process.Pid)
	}
}

func TestWatchWithoutRoot(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	_, err := Watch(context.Background(), t.TempDir(), time.Millisecond, Hooks{})
	if !errors.Is(err, ErrNeedsRoot) {
		t.Errorf("err = %v, want ErrNeedsRoot", err)
	}
}

// The tests below need root; CI runs them with sudo.
func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

func TestWatchCatchesShortLivedWriter(t *testing.T) {
	needRoot(t)
	dir := t.TempDir()
	log := filepath.Join(dir, "sub", "x.log")
	if err := os.MkdirAll(filepath.Dir(log), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(log, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{log, dir} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			done := make(chan Result)
			go func() {
				r, err := Watch(context.Background(), path, 2*time.Second, Hooks{})
				if err != nil {
					t.Error(err)
				}
				done <- r
			}()
			time.Sleep(500 * time.Millisecond)
			writer := exec.Command("sh", "-c", "date >> "+log)
			if err := writer.Run(); err != nil {
				t.Fatal(err)
			}

			// Depending on the shell, sh writes itself or forks date to do it.
			// A forked date inherits the file, so it can exit before it is
			// looked at; then sh must be named as the file's opener.
			r := <-done
			sh := writer.Process.Pid
			if i := slices.IndexFunc(r.Writers, func(w Writer) bool { return w.Process.PID == sh || w.Process.PPID == sh }); i >= 0 {
				if w := r.Writers[i]; !slices.Equal(w.Files, []string{log}) || len(w.Origin.Chain) == 0 {
					t.Errorf("writer = %+v", w)
				}
				return
			}
			i := slices.IndexFunc(r.UnidentifiedFiles, func(u UnidentifiedFile) bool { return u.File == log })
			if i < 0 {
				t.Fatalf("sh -c date (PID %d) or its child not caught: %+v", sh, r)
			}
			opened := r.UnidentifiedFiles[i].OpenedBy
			j := slices.IndexFunc(opened, func(o Opener) bool { return o.Process.PID == sh })
			if j < 0 || len(opened[j].Origin.Chain) == 0 {
				t.Errorf("unidentified = %+v, want %s opened by sh -c date (PID %d) with its origin", r.UnidentifiedFiles[i], log, sh)
			}
		})
	}
}

// Identifying a writer reads /etc/passwd and /proc, which a watch must not
// wait on itself for.
func TestWatchDoesNotBlockOnItself(t *testing.T) {
	needRoot(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		time.Sleep(300 * time.Millisecond)
		exec.Command("sh", "-c", "cat /etc/passwd > /dev/null").Run()
	}()
	if _, err := Watch(ctx, "/etc/passwd", time.Second, Hooks{}); err != nil {
		t.Fatal(err)
	}
	if ctx.Err() != nil {
		t.Error("watch hung")
	}
}
