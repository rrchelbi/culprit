package scan

import (
	"bytes"
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

func readFDInfo(pid, fd int) (Handle, error) {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "fdinfo", strconv.Itoa(fd)))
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
	dir := filepath.Join(procRoot, strconv.Itoa(pid))
	status, err := os.ReadFile(filepath.Join(dir, "status"))
	if err != nil {
		return Process{}, err
	}
	p, err := parseStatus(string(status))
	if err != nil {
		return Process{}, err
	}
	p.PID = pid

	if cmdline, err := os.ReadFile(filepath.Join(dir, "cmdline")); err == nil {
		p.Cmdline = parseCmdline(cmdline)
	}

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

// parseStatus reads status rather than stat: stat puts the command name, which
// may hold spaces and parentheses, in the middle of a space-separated line.
func parseStatus(s string) (Process, error) {
	var p Process
	var haveName, havePPid, haveUid bool
	for line := range strings.Lines(s) {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		var err error
		switch key {
		case "Name":
			p.Comm, haveName = val, true
		case "PPid":
			p.PPID, err = strconv.Atoi(val)
			havePPid = err == nil
		case "Uid":
			realUID, rest, _ := strings.Cut(val, "\t")
			effectiveUID, _, _ := strings.Cut(rest, "\t")
			if realUID == "" || effectiveUID == "" {
				return Process{}, fmt.Errorf("status Uid line %q", val)
			}
			p.UID, err = strconv.Atoi(effectiveUID)
			haveUid = err == nil
		}
		if err != nil {
			return Process{}, fmt.Errorf("status %s: %w", key, err)
		}
	}
	if !haveName || !havePPid || !haveUid {
		return Process{}, fmt.Errorf("status is missing Name, PPid or Uid")
	}
	return p, nil
}

func parseCmdline(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), "\x00")
}
