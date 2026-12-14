package proc

import (
	"os"
	"slices"
	"testing"
)

func TestParseStatus(t *testing.T) {
	// A command name with spaces and a parenthesis, which breaks naive
	// parsing of /proc/<pid>/stat.
	in := "Name:\tmy (evil) cmd\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t17\nUid:\t1000\t0\t0\t0\n"
	got, err := ParseStatus(in)
	want := Status{Comm: "my (evil) cmd", PPID: 17, UID: 0}
	if err != nil || got != want {
		t.Errorf("ParseStatus = %+v, %v; want %+v", got, err, want)
	}
	if _, err := ParseStatus("Name:\tx\n"); err == nil {
		t.Error("incomplete status accepted")
	}
}

func TestParseCmdline(t *testing.T) {
	if got := ParseCmdline([]byte("python3\x00-c\x00print(1)\x00")); !slices.Equal(got, []string{"python3", "-c", "print(1)"}) {
		t.Errorf("got %q", got)
	}
	if got := ParseCmdline(nil); got != nil {
		t.Errorf("empty cmdline = %q", got)
	}
}

func TestReadStatusSelf(t *testing.T) {
	st, err := ReadStatus(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if st.PPID != os.Getppid() || st.UID != os.Geteuid() {
		t.Errorf("ReadStatus(self) = %+v", st)
	}
}

func TestPIDsIncludesSelf(t *testing.T) {
	pids, err := PIDs()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(pids, os.Getpid()) {
		t.Error("own PID missing")
	}
}

func TestParseFDInfo(t *testing.T) {
	got, err := ParseFDInfo("pos:\t42\nflags:\t02102001\nmnt_id:\t31\n")
	if want := (FDInfo{Pos: 42, Flags: 02102001}); err != nil || got != want {
		t.Errorf("ParseFDInfo = %+v, %v; want %+v", got, err, want)
	}
	for _, bad := range []string{"pos:\t0\n", "flags:\t9\n"} {
		if _, err := ParseFDInfo(bad); err == nil {
			t.Errorf("ParseFDInfo(%q) succeeded", bad)
		}
	}
}
