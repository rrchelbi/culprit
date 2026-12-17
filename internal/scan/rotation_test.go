package scan

import (
	"os"
	"testing"
)

func TestRotatedBase(t *testing.T) {
	tests := map[string]string{
		"/var/log/app.log.1":             "/var/log/app.log",
		"/var/log/app.log.12":            "/var/log/app.log",
		"/var/log/app.log-20261217":      "/var/log/app.log",
		"/var/log/app.log-2026121713":    "/var/log/app.log",
		"/var/log/app.log-20261217-1734": "/var/log/app.log",
		"/var/log/app.log.2026-12-17":    "/var/log/app.log",
		"/var/log/app.log.old":           "/var/log/app.log",
		"/var/log/app-20261217.log":      "/var/log/app.log",
		"/var/log/syslog.1":              "/var/log/syslog",
		"/var/log/app.log":               "",
		"/var/log/app.log.1.gz":          "",
		"/var/log/.1":                    "",
		"/var/log.1/app.log":             "",
	}
	for in, want := range tests {
		got, ok := RotatedBase(in)
		if got != want || ok != (want != "") {
			t.Errorf("RotatedBase(%q) = %q, %t; want %q", in, got, ok, want)
		}
	}
}

// rotate does what logrotate does without copytruncate: it renames the log
// and creates a new, empty one in its place.
func rotate(t *testing.T, path, to string) {
	t.Helper()
	if err := os.Rename(path, to); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestRotatedFrom(t *testing.T) {
	path := emptyFile(t)
	rotate(t, path, path+".1")
	old, err := Stat(path + ".1")
	if err != nil {
		t.Fatal(err)
	}
	if name, ok := RotatedFrom(old); !ok || name != path {
		t.Errorf("RotatedFrom(%s) = %q, %t; want %s", old.Path, name, ok, path)
	}

	current, err := Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := RotatedFrom(current); ok {
		t.Error("the new log counts as rotated")
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, ok := RotatedFrom(old); ok {
		t.Error("rotated with nothing at the original name")
	}
}

func TestRotatedFromDeleted(t *testing.T) {
	path := emptyFile(t)
	old, err := Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	old.Deleted = true
	if _, ok := RotatedFrom(old); ok {
		t.Error("a deleted file whose name holds the same inode counts as rotated")
	}
	// Held open, as by its writer, the deleted file keeps its inode, which
	// the new file could otherwise reuse.
	openFile(t, path, os.O_WRONLY|os.O_APPEND)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if name, ok := RotatedFrom(old); !ok || name != path {
		t.Errorf("RotatedFrom = %q, %t; want %s", name, ok, path)
	}
}

// The log is rotated twice: first renamed to .1, then its replacement is
// deleted outright. A writer of each old file is still writing to it.
func TestRotatedAway(t *testing.T) {
	path := emptyFile(t)
	renamedWriter := startHolder(t, openFile(t, path, os.O_WRONLY|os.O_APPEND))
	rotate(t, path, path+".1")
	deletedWriter := startHolder(t, openFile(t, path, os.O_WRONLY|os.O_APPEND))
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	reader := startHolder(t, openFile(t, path+".1", os.O_RDONLY))

	target, err := Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	res, err := RotatedAway(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 2 {
		t.Fatalf("found %+v, want %s.1 and the deleted %s", res, path, path)
	}
	for _, r := range res {
		want := renamedWriter.Process.Pid
		if r.Target.Deleted {
			want = deletedWriter.Process.Pid
		}
		if _, ok := find(r, want); !ok {
			t.Errorf("%s (deleted %t) not held by PID %d: %+v", r.Target.Path, r.Target.Deleted, want, r.Matches)
		}
		if _, ok := find(r, reader.Process.Pid); ok {
			t.Errorf("%s lists the reader", r.Target.Path)
		}
	}
	if res[0].Target.Path != path || !res[0].Target.Deleted || res[1].Target.Path != path+".1" {
		t.Errorf("order: %s (deleted %t), %s", res[0].Target.Path, res[0].Target.Deleted, res[1].Target.Path)
	}
}
