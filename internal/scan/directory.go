package scan

import (
	"cmp"
	"fmt"
	"io/fs"
	"path/filepath"
	"slices"
	"syscall"
)

type DirectoryResult struct {
	// Held are the files under the directory that a process has open.
	Held []Result `json:"held"`
	// Unheld are the other regular files, kept to spot ones that grow
	// anyway because their writer opens and closes them each time.
	Unheld []Target `json:"-"`
	// Unreadable counts subdirectories that could not be listed.
	Unreadable int `json:"unreadable_dirs"`
	Denied     int `json:"denied"`
}

// maxDirectoryFiles keeps a walk of a huge tree such as / from running for
// minutes; a narrower directory is the better question anyway.
var maxDirectoryFiles = 100_000

type TooManyFilesError struct {
	Dir   string
	Limit int
}

func (e TooManyFilesError) Error() string {
	return fmt.Sprintf("%s holds more than %d files; pick a narrower directory", e.Dir, e.Limit)
}

// Directory finds the processes holding open any regular file under dir.
// Files are matched by device and inode, like Scan, so a file reached
// through a bind mount or another hard link still counts. Symlinks are not
// followed: the file they point to is not under dir.
func Directory(dir string, opts Options) (DirectoryResult, error) {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return DirectoryResult{}, err
	}
	targets, unreadable, err := filesUnder(dir)
	if err != nil {
		return DirectoryResult{}, err
	}

	found, denied, err := collect(opts, func(_ int, f descriptor) bool {
		_, ok := targets[f.key()]
		return ok
	})
	if err != nil {
		return DirectoryResult{}, err
	}
	if err := addMappings(found, targets, opts); err != nil {
		return DirectoryResult{}, err
	}

	res := DirectoryResult{Held: []Result{}, Unreadable: unreadable, Denied: denied}
	for k, t := range targets {
		if matches, ok := found[k]; ok {
			res.Held = append(res.Held, Result{Target: t, Matches: matches})
		} else {
			res.Unheld = append(res.Unheld, t)
		}
	}
	slices.SortFunc(res.Held, func(a, b Result) int {
		return cmp.Or(cmp.Compare(b.Target.DiskUsage, a.Target.DiskUsage), cmp.Compare(a.Target.Path, b.Target.Path))
	})
	slices.SortFunc(res.Unheld, func(a, b Target) int { return cmp.Compare(a.Path, b.Path) })
	return res, nil
}

func filesUnder(dir string) (map[fileKey]Target, int, error) {
	targets := map[fileKey]Target{}
	unreadable := 0
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil && path == dir:
			return err
		case err != nil:
			unreadable++
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		case !d.Type().IsRegular():
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return nil
		}
		if len(targets) >= maxDirectoryFiles {
			return TooManyFilesError{dir, maxDirectoryFiles}
		}
		t := targetOf(path, st)
		targets[fileKey{t.Dev, t.Ino}] = t
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return targets, unreadable, nil
}
