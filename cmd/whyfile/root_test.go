package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rrchelbi/whyfile/internal/output"
)

func TestRunJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var stdout, stderr bytes.Buffer
	if ec := run([]string{"-w", "--json", "--sample", "100ms", path}, &stdout, &stderr); ec != ExitOK {
		t.Fatalf("exit %d: %s", ec, stderr.String())
	}
	var res output.Report
	if err := json.Unmarshal(stdout.Bytes(), &res); err != nil {
		t.Fatalf("stdout is not JSON: %v\n%s", err, stdout.String())
	}
	found := false
	for _, m := range res.Entries {
		found = found || m.Process.PID == os.Getpid()
	}
	if !found {
		t.Errorf("own process missing from %s", stdout.String())
	}
	if res.Growth == nil || res.Growth.Seconds < 0.1 {
		t.Errorf("growth missing or too short: %+v", res.Growth)
	}
}

func TestRunText(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var stdout, stderr bytes.Buffer
	if ec := run([]string{"--sample", "0", path}, &stdout, &stderr); ec != ExitOK {
		t.Fatalf("exit %d: %s", ec, stderr.String())
	}
	if !strings.Contains(stdout.String(), strconv.Itoa(os.Getpid())) {
		t.Errorf("own PID missing from:\n%s", stdout.String())
	}
}

func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}, {"--nope", "a"}} {
		var stdout, stderr bytes.Buffer
		if ec := run(args, &stdout, &stderr); ec != ExitUsage {
			t.Errorf("run(%q) = %d, want %d", args, ec, ExitUsage)
		}
	}
}

func TestRunMissingFile(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if ec := run([]string{"/nonexistent/whyfile"}, &stdout, &stderr); ec != ExitFailure {
		t.Errorf("exit %d, want %d", ec, ExitFailure)
	}
}
