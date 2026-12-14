// Package scan finds the processes that hold a file open. Descriptors are
// matched by device and inode, not by path, so hard links, symlinks and bind
// mounts all resolve to one file.
package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
)

var procRoot = "/proc"

type Target struct {
	Path string `json:"path"`
	Dev  uint64 `json:"dev"`
	Ino  uint64 `json:"inode"`
}

type Mode string

const (
	ModeRead      Mode = "r"
	ModeWrite     Mode = "w"
	ModeReadWrite Mode = "rw"
)

func (m Mode) Writes() bool { return m == ModeWrite || m == ModeReadWrite }

type Handle struct {
	FD     int   `json:"fd"`
	Mode   Mode  `json:"mode"`
	Append bool  `json:"append"`
	Pos    int64 `json:"pos"`
}

type Process struct {
	PID     int      `json:"pid"`
	PPID    int      `json:"ppid"`
	UID     int      `json:"uid"`
	User    string   `json:"user"`
	Comm    string   `json:"comm"`
	Cmdline []string `json:"cmdline"`
}

func (p Process) Command() string {
	if len(p.Cmdline) == 0 {
		return "[" + p.Comm + "]"
	}
	return strings.Join(p.Cmdline, " ")
}

type Match struct {
	Process Process  `json:"process"`
	Handles []Handle `json:"handles"`
}

type Result struct {
	Target  Target  `json:"target"`
	Matches []Match `json:"matches"`
	// Denied counts processes owned by other users, unreadable without root.
	Denied int `json:"denied"`
}

type Options struct {
	WritersOnly bool
}

func Stat(path string) (Target, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return Target{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Target{}, fmt.Errorf("%s: no device or inode information", path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	return Target{Path: abs, Dev: st.Dev, Ino: st.Ino}, nil
}

func Scan(path string, opts Options) (Result, error) {
	t, err := Stat(path)
	if err != nil {
		return Result{}, err
	}
	entries, err := os.ReadDir(procRoot)
	if err != nil {
		return Result{}, fmt.Errorf("read %s: %w", procRoot, err)
	}

	res := Result{Target: t, Matches: []Match{}}
	userNames := map[int]string{}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		handles, err := handlesOn(pid, t, opts)
		switch {
		case errors.Is(err, fs.ErrPermission):
			if !isKernelThreadOrZombie(pid) {
				res.Denied++
			}
			continue
		case err != nil, len(handles) == 0:
			continue
		}
		proc, err := readProcess(pid, userNames)
		if err != nil {
			continue
		}
		res.Matches = append(res.Matches, Match{Process: proc, Handles: handles})
	}
	slices.SortFunc(res.Matches, func(a, b Match) int { return a.Process.PID - b.Process.PID })
	return res, nil
}

func handlesOn(pid int, t Target, opts Options) ([]Handle, error) {
	dir := filepath.Join(procRoot, strconv.Itoa(pid), "fd")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var hs []Handle
	for _, e := range entries {
		fd, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		// Stat follows the fd link to the open file itself, even when the
		// name in the link is stale.
		var st syscall.Stat_t
		if err := syscall.Stat(filepath.Join(dir, e.Name()), &st); err != nil {
			continue
		}
		if st.Dev != t.Dev || st.Ino != t.Ino {
			continue
		}
		h, err := readFDInfo(pid, fd)
		if err != nil {
			continue
		}
		if opts.WritersOnly && !h.Mode.Writes() {
			continue
		}
		hs = append(hs, h)
	}
	slices.SortFunc(hs, func(a, b Handle) int { return a.FD - b.FD })
	return hs, nil
}

// Kernel threads and zombies always deny access to their descriptors, but
// hold no files, so they are not worth a warning.
func isKernelThreadOrZombie(pid int) bool {
	b, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "cmdline"))
	return err == nil && len(b) == 0
}
