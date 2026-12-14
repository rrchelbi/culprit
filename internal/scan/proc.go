package scan

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"github.com/rrchelbi/whyfile/internal/proc"
)

func readFDInfo(pid, fd int) (Handle, error) {
	b, err := os.ReadFile(proc.Path(pid, "fdinfo", strconv.Itoa(fd)))
	if err != nil {
		return Handle{}, err
	}
	return parseFDInfo(fd, string(b))
}

func parseFDInfo(fd int, s string) (Handle, error) {
	h := Handle{FD: fd}
	haveFlags := false
	for line := range strings.Lines(s) {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "pos":
			h.Pos, _ = strconv.ParseInt(val, 10, 64)
		case "flags":
			flags, err := strconv.ParseUint(val, 8, 64) // fdinfo prints flags in octal
			if err != nil {
				return Handle{}, fmt.Errorf("fdinfo flags %q: %w", val, err)
			}
			haveFlags = true
			switch flags & syscall.O_ACCMODE {
			case syscall.O_WRONLY:
				h.Mode = ModeWrite
			case syscall.O_RDWR:
				h.Mode = ModeReadWrite
			default:
				h.Mode = ModeRead
			}
			h.Append = flags&syscall.O_APPEND != 0
		}
	}
	if !haveFlags {
		return Handle{}, fmt.Errorf("fdinfo for fd %d has no flags line", fd)
	}
	return h, nil
}

func readProcess(pid int, userNames map[int]string) (Process, error) {
	st, err := proc.ReadStatus(pid)
	if err != nil {
		return Process{}, err
	}
	p := Process{PID: pid, PPID: st.PPID, UID: st.UID, Comm: st.Comm}
	p.Cmdline, _ = proc.ReadCmdline(pid)

	name, ok := userNames[p.UID]
	if !ok {
		name = strconv.Itoa(p.UID)
		if u, err := user.LookupId(name); err == nil {
			name = u.Username
		}
		userNames[p.UID] = name
	}
	p.User = name
	return p, nil
}
