package proc

import (
	"os"
	"slices"
	"testing"

	"golang.org/x/sys/unix"
)

func TestParseStatus(t *testing.T) {
	// A command name with spaces and a parenthesis, which breaks naive
	// parsing of /proc/<pid>/stat.
	in := "Name:\tmy (evil) cmd\nUmask:\t0022\nState:\tS (sleeping)\nPPid:\t17\nUid:\t1000\t0\t0\t0\nSigCgt:\t0000000000010001\n"
	got, err := ParseStatus(in)
	want := Status{Comm: "my (evil) cmd", PPID: 17, UID: 0, Caught: 0x10001}
	if err != nil || got != want {
		t.Errorf("ParseStatus = %+v, %v; want %+v", got, err, want)
	}
	if !got.Catches(unix.SIGHUP) || !got.Catches(unix.SIGCHLD) || got.Catches(unix.SIGTERM) {
		t.Errorf("Caught %x: want SIGHUP and SIGCHLD only", got.Caught)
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

func TestParseFileMappings(t *testing.T) {
	maps := "55d0a8a00000-55d0a8a22000 r--p 00000000 08:02 525346                     /usr/bin/my prog\n" +
		"7f1c00000000-7f1c00400000 rw-s 00000000 fd:01 1234                       /var/lib/db/data (deleted)\n" +
		"7f1c00400000-7f1c00500000 rw-p 00000000 00:00 0 \n" +
		"7ffd5a1e0000-7ffd5a201000 rw-p 00000000 00:00 0                          [stack]\n"
	got, err := ParseFileMappings(maps)
	want := []Mapping{
		{Start: 0x55d0a8a00000, End: 0x55d0a8a22000, Perms: "r--p", Dev: unix.Mkdev(8, 2), Ino: 525346, Path: "/usr/bin/my prog"},
		{Start: 0x7f1c00000000, End: 0x7f1c00400000, Perms: "rw-s", Dev: unix.Mkdev(0xfd, 1), Ino: 1234, Path: "/var/lib/db/data (deleted)"},
	}
	if err != nil || !slices.Equal(got, want) {
		t.Errorf("ParseFileMappings = %+v, %v; want %+v", got, err, want)
	}
	if got[0].SharedWritable() || !got[1].SharedWritable() {
		t.Error("SharedWritable is wrong")
	}
	if _, err := ParseFileMappings("not a mapping\n"); err == nil {
		t.Error("ParseFileMappings accepted garbage")
	}
}

func TestReadFileMappingsOfSelf(t *testing.T) {
	maps, err := ReadFileMappings(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(maps, func(m Mapping) bool { return m.Path == exe }) {
		t.Errorf("own executable %s is not among the mappings", exe)
	}
}
