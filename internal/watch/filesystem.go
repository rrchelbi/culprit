package watch

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"

	"github.com/rrchelbi/culprit/internal/origin"
	"github.com/rrchelbi/culprit/internal/scan"
)

type FileWriter struct {
	Process scan.Process  `json:"process"`
	Origin  origin.Origin `json:"origin"`
}

type GrownFile struct {
	Path    string `json:"path"`
	Dev     uint64 `json:"dev"`
	Ino     uint64 `json:"inode"`
	Deleted bool   `json:"deleted,omitempty"`
	Size    int64  `json:"size"`
	// Grew adds up the increases in size between writes, so a file truncated
	// meanwhile still counts what was written to it. The bytes of the first
	// write seen are not counted: there is no size from before it.
	Grew           int64        `json:"grew"`
	BytesPerSecond float64      `json:"bytes_per_second"`
	ModifyEvents   int          `json:"modify_events"`
	Writers        []FileWriter `json:"writers"`
	// Unidentified counts writers that exited before culprit looked at them.
	Unidentified int `json:"unidentified"`
}

type FilesystemResult struct {
	Dev            uint64      `json:"dev"`
	Seconds        float64     `json:"seconds"`
	Files          []GrownFile `json:"files"`
	AvailableBytes uint64      `json:"available_bytes"`
	Overflowed     bool        `json:"overflowed"`
}

// Filesystem reports the files written to anywhere on the filesystem that
// holds path, until ctx ends or, if duration is not 0, for that long. Files
// that grew most come first.
//
// Unlike Watch, nothing waits for culprit: holding up every open on a whole
// filesystem could hang the machine. A writer that exits at once may
// therefore go unidentified, though its file is still counted.
func Filesystem(ctx context.Context, path string, duration time.Duration, started func()) (FilesystemResult, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_LARGEFILE|unix.O_CLOEXEC|unix.O_NONBLOCK)
	if errors.Is(err, unix.EPERM) {
		return FilesystemResult{}, ErrNeedsRoot
	} else if err != nil {
		return FilesystemResult{}, fmt.Errorf("fanotify: %w", err)
	}
	defer unix.Close(fd)

	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return FilesystemResult{}, &os.PathError{Op: "stat", Path: path, Err: err}
	}
	if err := unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_FILESYSTEM, unix.FAN_MODIFY, unix.AT_FDCWD, path); err != nil {
		return FilesystemResult{}, fmt.Errorf("watch the filesystem holding %s: %w", path, err)
	}

	if started != nil {
		started()
	}
	if duration > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, duration)
		defer cancel()
	}
	fw := newFSWatcher()
	start := time.Now()
	err = readEvents(ctx, fd, fw.dispatch)
	fw.identifying.Wait()
	if err != nil {
		return FilesystemResult{}, err
	}

	r := fw.result(time.Since(start))
	r.Dev = st.Dev
	var fs unix.Statfs_t
	if err := unix.Statfs(path, &fs); err != nil {
		return FilesystemResult{}, fmt.Errorf("statfs %s: %w", path, err)
	}
	r.AvailableBytes = fs.Bavail * uint64(cmp.Or(fs.Frsize, fs.Bsize))
	return r, nil
}

type fileKey struct{ dev, ino uint64 }

type grownFile struct {
	GrownFile
	pids []int
}

type identity struct {
	ok     bool
	writer FileWriter
}

type fsWatcher struct {
	self        int
	identifying sync.WaitGroup

	mu         sync.Mutex
	files      map[fileKey]*grownFile
	procs      map[int]*identity
	overflowed bool
}

func newFSWatcher() *fsWatcher {
	return &fsWatcher{self: os.Getpid(), files: map[fileKey]*grownFile{}, procs: map[int]*identity{}}
}

func (fw *fsWatcher) dispatch(meta unix.FanotifyEventMetadata) {
	if meta.Mask&unix.FAN_Q_OVERFLOW != 0 {
		fw.mu.Lock()
		fw.overflowed = true
		fw.mu.Unlock()
	}
	if meta.Fd < 0 {
		return
	}
	defer unix.Close(int(meta.Fd))
	pid := int(meta.Pid)
	if pid == fw.self {
		return
	}
	var st unix.Stat_t
	if err := unix.Fstat(int(meta.Fd), &st); err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG {
		return
	}
	path, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(int(meta.Fd)))
	if err != nil {
		return
	}
	fw.record(fileKey{st.Dev, st.Ino}, path, st.Size, pid)
	fw.identify(pid)
}

func (fw *fsWatcher) record(key fileKey, path string, size int64, pid int) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	f, ok := fw.files[key]
	if !ok {
		f = &grownFile{GrownFile: GrownFile{Dev: key.dev, Ino: key.ino}}
		fw.files[key] = f
	} else if size > f.Size {
		f.Grew += size - f.Size
	}
	f.Size = size
	f.Path, f.Deleted = strings.CutSuffix(path, " (deleted)")
	f.ModifyEvents++
	if !slices.Contains(f.pids, pid) {
		f.pids = append(f.pids, pid)
	}
}

// identify looks at each process once, away from the event loop, so the
// kernel's queue keeps draining meanwhile.
func (fw *fsWatcher) identify(pid int) {
	fw.mu.Lock()
	id, ok := fw.procs[pid]
	if !ok {
		id = &identity{}
		fw.procs[pid] = id
	}
	fw.mu.Unlock()
	if ok {
		return
	}
	fw.identifying.Go(func() {
		p, err := scan.Describe(pid)
		if err != nil {
			return
		}
		o, err := origin.Detect(pid)
		if err != nil {
			return
		}
		fw.mu.Lock()
		id.ok, id.writer = true, FileWriter{Process: p, Origin: o}
		fw.mu.Unlock()
	})
}

func (fw *fsWatcher) result(took time.Duration) FilesystemResult {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	r := FilesystemResult{Seconds: took.Seconds(), Files: []GrownFile{}, Overflowed: fw.overflowed}
	for _, f := range fw.files {
		g := f.GrownFile
		g.Writers = []FileWriter{}
		for _, pid := range f.pids {
			if id := fw.procs[pid]; id != nil && id.ok {
				g.Writers = append(g.Writers, id.writer)
			} else {
				g.Unidentified++
			}
		}
		if r.Seconds > 0 {
			g.BytesPerSecond = float64(g.Grew) / r.Seconds
		}
		r.Files = append(r.Files, g)
	}
	slices.SortFunc(r.Files, func(a, b GrownFile) int {
		return cmp.Or(cmp.Compare(b.Grew, a.Grew), cmp.Compare(b.ModifyEvents, a.ModifyEvents), strings.Compare(a.Path, b.Path))
	})
	return r
}
