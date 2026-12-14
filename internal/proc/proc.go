// Package proc reads process information from procfs.
package proc

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const root = "/proc"

func Path(pid int, elem ...string) string {
	return filepath.Join(append([]string{root, strconv.Itoa(pid)}, elem...)...)
}

func PIDs() ([]int, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, err
	}
	var pids []int
	for _, e := range entries {
		if pid, err := strconv.Atoi(e.Name()); err == nil && pid > 0 {
			pids = append(pids, pid)
		}
	}
	return pids, nil
}

type Status struct {
	Comm string
	PPID int
	UID  int
}

func ReadStatus(pid int) (Status, error) {
	b, err := os.ReadFile(Path(pid, "status"))
	if err != nil {
		return Status{}, err
	}
	return ParseStatus(string(b))
}

// ParseStatus reads status rather than stat: stat puts the command name, which
// may hold spaces and parentheses, in the middle of a space-separated line.
func ParseStatus(s string) (Status, error) {
	var st Status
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
			st.Comm, haveName = val, true
		case "PPid":
			st.PPID, err = strconv.Atoi(val)
			havePPid = err == nil
		case "Uid":
			realUID, rest, _ := strings.Cut(val, "\t")
			effectiveUID, _, _ := strings.Cut(rest, "\t")
			if realUID == "" || effectiveUID == "" {
				return Status{}, fmt.Errorf("status Uid line %q", val)
			}
			st.UID, err = strconv.Atoi(effectiveUID)
			haveUid = err == nil
		}
		if err != nil {
			return Status{}, fmt.Errorf("status %s: %w", key, err)
		}
	}
	if !haveName || !havePPid || !haveUid {
		return Status{}, fmt.Errorf("status is missing Name, PPid or Uid")
	}
	return st, nil
}

func ReadCmdline(pid int) ([]string, error) {
	b, err := os.ReadFile(Path(pid, "cmdline"))
	if err != nil {
		return nil, err
	}
	return ParseCmdline(b), nil
}

func ParseCmdline(b []byte) []string {
	b = bytes.TrimRight(b, "\x00")
	if len(b) == 0 {
		return nil
	}
	return strings.Split(string(b), "\x00")
}

type FDInfo struct {
	Pos   int64
	Flags uint64
}

func ReadFDInfo(pid, fd int) (FDInfo, error) {
	b, err := os.ReadFile(Path(pid, "fdinfo", strconv.Itoa(fd)))
	if err != nil {
		return FDInfo{}, err
	}
	return ParseFDInfo(string(b))
}

func ParseFDInfo(s string) (FDInfo, error) {
	var info FDInfo
	haveFlags := false
	for line := range strings.Lines(s) {
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "pos":
			info.Pos, _ = strconv.ParseInt(val, 10, 64)
		case "flags":
			flags, err := strconv.ParseUint(val, 8, 64) // fdinfo prints flags in octal
			if err != nil {
				return FDInfo{}, fmt.Errorf("fdinfo flags %q: %w", val, err)
			}
			info.Flags, haveFlags = flags, true
		}
	}
	if !haveFlags {
		return FDInfo{}, fmt.Errorf("fdinfo has no flags line")
	}
	return info, nil
}
