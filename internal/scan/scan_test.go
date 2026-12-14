package scan

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func emptyFile(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "target.log")
	if err := os.WriteFile(p, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func openFile(t *testing.T, path string, flag int) *os.File {
	t.Helper()
	f, err := os.OpenFile(path, flag, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f
}

// The child gets f as fd 3, the first slot after stdin, stdout and stderr.
func startHolder(t *testing.T, f *os.File) *exec.Cmd {
	t.Helper()
	cmd := exec.Command("sleep", "60")
	cmd.ExtraFiles = []*os.File{f}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	return cmd
}

func find(r Result, pid int) (Match, bool) {
	i := slices.IndexFunc(r.Matches, func(m Match) bool { return m.Process.PID == pid })
	if i < 0 {
		return Match{}, false
	}
	return r.Matches[i], true
}

func mustScan(t *testing.T, path string, opts Options) Result {
	t.Helper()
	r, err := Scan(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestScanFindsOwnWriter(t *testing.T) {
	path := emptyFile(t)
	f := openFile(t, path, os.O_WRONLY|os.O_APPEND)

	m, ok := find(mustScan(t, path, Options{}), os.Getpid())
	if !ok {
		t.Fatal("own process not found")
	}
	want := Handle{FD: int(f.Fd()), Mode: ModeWrite, Append: true}
	if len(m.Handles) != 1 || m.Handles[0] != want {
		t.Errorf("handles = %+v, want [%+v]", m.Handles, want)
	}
	if m.Process.PPID != os.Getppid() || m.Process.UID != os.Geteuid() {
		t.Errorf("process = %+v", m.Process)
	}
}

func TestScanWritersOnly(t *testing.T) {
	path := emptyFile(t)
	openFile(t, path, os.O_RDONLY)

	m, ok := find(mustScan(t, path, Options{}), os.Getpid())
	if !ok || m.Handles[0].Mode != ModeRead {
		t.Fatalf("reader not reported: %+v", m)
	}
	if _, ok := find(mustScan(t, path, Options{WritersOnly: true}), os.Getpid()); ok {
		t.Error("reader reported with WritersOnly")
	}
}

func TestScanMatchesInodeNotName(t *testing.T) {
	path := emptyFile(t)
	link := path + ".link"
	if err := os.Link(path, link); err != nil {
		t.Fatal(err)
	}
	openFile(t, link, os.O_RDWR)

	m, ok := find(mustScan(t, path, Options{}), os.Getpid())
	if !ok || m.Handles[0].Mode != ModeReadWrite {
		t.Fatalf("open via hard link not found: %+v", m)
	}
}

func TestScanChildProcess(t *testing.T) {
	path := emptyFile(t)
	f := openFile(t, path, os.O_WRONLY)
	child := startHolder(t, f)

	m, ok := find(mustScan(t, path, Options{}), child.Process.Pid)
	if !ok {
		t.Fatal("child not found")
	}
	if m.Process.PPID != os.Getpid() || m.Process.Comm != "sleep" ||
		!slices.Equal(m.Process.Cmdline, []string{"sleep", "60"}) {
		t.Errorf("process = %+v", m.Process)
	}
	if len(m.Handles) != 1 || m.Handles[0].FD != 3 {
		t.Errorf("handles = %+v", m.Handles)
	}
}

// lsof also lists cwd, txt and mem entries, which have no numeric FD;
// only numeric ones are compared.
func TestScanAgreesWithLsof(t *testing.T) {
	lsof, err := exec.LookPath("lsof")
	if err != nil {
		t.Skip("lsof not installed")
	}
	path := emptyFile(t)
	startHolder(t, openFile(t, path, os.O_WRONLY|os.O_APPEND))
	startHolder(t, openFile(t, path, os.O_RDONLY))

	out, err := exec.Command(lsof, "-n", "-F", "pf", "--", path).Output()
	if err != nil {
		t.Fatalf("lsof: %v", err)
	}
	var want []string
	pid := ""
	for line := range strings.Lines(string(out)) {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "p"):
			pid = line[1:]
		case strings.HasPrefix(line, "f"):
			if _, err := strconv.Atoi(line[1:]); err == nil {
				want = append(want, pid+":"+line[1:])
			}
		}
	}

	var got []string
	for _, m := range mustScan(t, path, Options{}).Matches {
		for _, h := range m.Handles {
			got = append(got, strconv.Itoa(m.Process.PID)+":"+strconv.Itoa(h.FD))
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if len(want) < 3 || !slices.Equal(got, want) {
		t.Errorf("whyfile found %v, lsof found %v", got, want)
	}
}

func TestScanMissingFile(t *testing.T) {
	if _, err := Scan(filepath.Join(t.TempDir(), "nope"), Options{}); !os.IsNotExist(err) {
		t.Errorf("err = %v, want not-exist", err)
	}
}

func TestParseFDInfo(t *testing.T) {
	tests := []struct {
		in   string
		want Handle
	}{
		{"pos:\t0\nflags:\t0100000\nmnt_id:\t31\n", Handle{Mode: ModeRead}},
		{"pos:\t42\nflags:\t02102001\n", Handle{Pos: 42, Mode: ModeWrite, Append: true}},
		{"pos:\t7\nflags:\t02\n", Handle{Pos: 7, Mode: ModeReadWrite}},
	}
	for _, tt := range tests {
		got, err := parseFDInfo(0, tt.in)
		if err != nil || got != tt.want {
			t.Errorf("parseFDInfo(%q) = %+v, %v; want %+v", tt.in, got, err, tt.want)
		}
	}
	for _, bad := range []string{"pos:\t0\n", "flags:\t9\n"} {
		if _, err := parseFDInfo(0, bad); err == nil {
			t.Errorf("parseFDInfo(%q) succeeded", bad)
		}
	}
}

func TestParseStatus(t *testing.T) {
	// A command name with spaces and a parenthesis, which breaks naive
	// parsing of /proc/<pid>/stat.
	in := "Name:\tmy (evil) cmd\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t17\nUid:\t1000\t0\t0\t0\n"
	got, err := parseStatus(in)
	want := Process{Comm: "my (evil) cmd", PPID: 17, UID: 0}
	if err != nil || got.Comm != want.Comm || got.PPID != want.PPID || got.UID != want.UID {
		t.Errorf("parseStatus = %+v, %v; want %+v", got, err, want)
	}
	if _, err := parseStatus("Name:\tx\n"); err == nil {
		t.Error("incomplete status accepted")
	}
}

func TestParseCmdline(t *testing.T) {
	if got := parseCmdline([]byte("python3\x00-c\x00print(1)\x00")); !slices.Equal(got, []string{"python3", "-c", "print(1)"}) {
		t.Errorf("got %q", got)
	}
	if got := parseCmdline(nil); got != nil {
		t.Errorf("empty cmdline = %q", got)
	}
}
