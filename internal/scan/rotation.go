package scan

import (
	"cmp"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"syscall"
)

// The names logrotate and most other rotators give the old file: app.log.1,
// app.log-20261217, app.log.2026-12-17, app.log.old, or with logrotate's
// extension option, app-20261217.log. Compressed ones are left out, since
// nothing writes to them.
var (
	rotatedSuffix   = regexp.MustCompile(`^(.+?)(\.[0-9]+|-[0-9]{8}(-?[0-9]{2,10})?|\.[0-9]{4}-[0-9]{2}-[0-9]{2}|\.old)$`)
	rotatedInfixDay = regexp.MustCompile(`^(.+?)-[0-9]{8}(-?[0-9]{2,10})?(\.[^./]+)$`)
)

// RotatedBase gives the name a rotated file had before it was rotated.
func RotatedBase(path string) (string, bool) {
	dir, name := filepath.Split(path)
	if m := rotatedSuffix.FindStringSubmatch(name); m != nil {
		return dir + m[1], true
	}
	if m := rotatedInfixDay.FindStringSubmatch(name); m != nil {
		return dir + m[1] + m[3], true
	}
	return "", false
}

// RotatedFrom tells whether t has been rotated away: renamed to a rotated
// name, or deleted, while another file now has its original name. Whatever
// opens the log by name gets that other file, but a process that held t open
// keeps writing to t. It returns the original name.
func RotatedFrom(t Target) (string, bool) {
	name := t.Path
	if !t.Deleted {
		base, ok := RotatedBase(t.Path)
		if !ok {
			return "", false
		}
		name = base
	}
	var st syscall.Stat_t
	if err := syscall.Stat(name, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", false
	}
	if st.Dev == t.Dev && st.Ino == t.Ino {
		return "", false
	}
	return name, true
}

// RotatedAway finds the files rotated away from t's name that processes still
// write to: those beside it with a rotated name, and deleted ones that had
// its name.
func RotatedAway(t Target) ([]Result, error) {
	targets := map[fileKey]Target{}
	dir := filepath.Dir(t.Path)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		path := filepath.Join(dir, e.Name())
		if base, ok := RotatedBase(path); !ok || base != t.Path || !e.Type().IsRegular() {
			continue
		}
		var st syscall.Stat_t
		if err := syscall.Stat(path, &st); err == nil {
			targets[fileKey{st.Dev, st.Ino}] = targetOf(path, &st)
		}
	}

	found, _, err := collect(Options{WritersOnly: true}, func(pid int, f descriptor) bool {
		if _, ok := targets[f.key()]; ok {
			return true
		}
		if f.st.Mode&syscall.S_IFMT != syscall.S_IFREG || f.st.Nlink != 0 {
			return false
		}
		if name, ok := deletedName(pid, f.fd); ok && name == t.Path {
			old := targetOf(name, &f.st)
			old.Deleted = true
			targets[f.key()] = old
			return true
		}
		return false
	})
	if err != nil {
		return nil, err
	}

	var res []Result
	for k, matches := range found {
		res = append(res, Result{Target: targets[k], Matches: matches})
	}
	slices.SortFunc(res, func(a, b Result) int {
		return cmp.Or(cmp.Compare(a.Target.Path, b.Target.Path), cmp.Compare(a.Target.Ino, b.Target.Ino))
	})
	return res, nil
}
