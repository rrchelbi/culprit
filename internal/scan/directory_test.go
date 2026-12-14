package scan

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func heldPaths(res DirectoryResult) []string {
	var paths []string
	for _, r := range res.Held {
		paths = append(paths, r.Target.Path)
	}
	slices.Sort(paths)
	return paths
}

func writeFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestDirectory(t *testing.T) {
	dir := t.TempDir()
	held := filepath.Join(dir, "held.log")
	nested := filepath.Join(dir, "sub", "nested.log")
	idle := filepath.Join(dir, "idle.log")
	for _, p := range []string{held, nested, idle} {
		writeFile(t, p)
	}
	outside := emptyFile(t)
	if err := os.Symlink(outside, filepath.Join(dir, "link.log")); err != nil {
		t.Fatal(err)
	}

	openFile(t, held, os.O_WRONLY|os.O_APPEND)
	startHolder(t, openFile(t, nested, os.O_WRONLY))
	openFile(t, outside, os.O_WRONLY)

	res, err := Directory(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if got, want := heldPaths(res), []string{held, nested}; !slices.Equal(got, want) {
		t.Errorf("held = %v, want %v", got, want)
	}
	if len(res.Unheld) != 1 || res.Unheld[0].Path != idle {
		t.Errorf("unheld = %+v, want only %s", res.Unheld, idle)
	}
}

func TestDirectoryCountsUnreadableSubdirectories(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can read any directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "locked")
	writeFile(t, filepath.Join(locked, "x.log"))
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })

	res, err := Directory(dir, Options{})
	if err != nil || res.Unreadable != 1 {
		t.Errorf("Directory = %+v, %v; want 1 unreadable directory", res, err)
	}
}

func TestDirectoryTooManyFiles(t *testing.T) {
	defer func(limit int) { maxDirectoryFiles = limit }(maxDirectoryFiles)
	maxDirectoryFiles = 2
	dir := t.TempDir()
	for _, name := range []string{"a", "b", "c"} {
		writeFile(t, filepath.Join(dir, name))
	}
	if _, err := Directory(dir, Options{}); !errors.As(err, new(TooManyFilesError)) {
		t.Errorf("err = %v, want TooManyFilesError", err)
	}
}

func TestDirectoryMissing(t *testing.T) {
	if _, err := Directory(filepath.Join(t.TempDir(), "nope"), Options{}); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v, want not-exist", err)
	}
}
