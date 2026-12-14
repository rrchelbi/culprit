package report

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rrchelbi/culprit/internal/advise"
)

func TestBuildFindsOwnWriter(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	r, err := Build(context.Background(), path, Options{WritersOnly: true, Sample: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(r.Entries, func(e Entry) bool { return e.Process.PID == os.Getpid() })
	if i < 0 {
		t.Fatalf("own process missing: %+v", r.Entries)
	}
	if r.Entries[i].Origin.Kind == "" {
		t.Error("origin not detected")
	}
	if !slices.ContainsFunc(r.Advice, func(a advise.Advice) bool { return slices.Contains(a.PIDs, os.Getpid()) }) {
		t.Errorf("no advice covers our own process: %+v", r.Advice)
	}
	if r.Growth == nil {
		t.Error("growth not sampled")
	}
}

func TestBuildWithoutSampling(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := Build(context.Background(), path, Options{})
	if err != nil || r.Growth != nil || len(r.Entries) != 0 || r.Advice == nil {
		t.Errorf("Build = %+v, %v; want no entries, no growth, empty advice", r, err)
	}
}

func TestBuildRejectsDirectory(t *testing.T) {
	dir := t.TempDir()
	_, err := Build(context.Background(), dir, Options{})
	if _, ok := errors.AsType[DirectoryError](err); !ok {
		t.Errorf("err = %v, want DirectoryError", err)
	}
}

func TestBuildMissingFile(t *testing.T) {
	if _, err := Build(context.Background(), filepath.Join(t.TempDir(), "nope"), Options{}); !os.IsNotExist(err) {
		t.Errorf("err = %v, want not-exist", err)
	}
}
