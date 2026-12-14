// Package report runs the whole investigation of a file: who has it open,
// what started them, how fast it grows and how to stop the writers.
package report

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/rrchelbi/culprit/internal/advise"
	"github.com/rrchelbi/culprit/internal/growth"
	"github.com/rrchelbi/culprit/internal/origin"
	"github.com/rrchelbi/culprit/internal/proc"
	"github.com/rrchelbi/culprit/internal/scan"
)

type Entry struct {
	scan.Match
	Origin origin.Origin `json:"origin"`
}

type Report struct {
	Target  scan.Target     `json:"target"`
	Entries []Entry         `json:"matches"`
	Denied  int             `json:"denied"`
	Growth  *growth.Result  `json:"growth,omitempty"`
	Advice  []advise.Advice `json:"advice"`
	// Reclaim frees a deleted file's space without stopping its holders.
	Reclaim *advise.Advice `json:"reclaim,omitempty"`
}

type Deleted struct {
	Files     []Report `json:"files"`
	DiskUsage int64    `json:"disk_usage"`
	Denied    int      `json:"denied"`
}

type Options struct {
	WritersOnly bool
	// Sample is how long to watch the file grow; 0 skips it.
	Sample time.Duration
}

const sampleInterval = 250 * time.Millisecond

type DirectoryError struct{ Path string }

func (e DirectoryError) Error() string {
	return e.Path + " is a directory; directory mode is not supported yet"
}

// Build fails only when the file cannot be examined at all. Processes that
// exit during the investigation are left out.
func Build(ctx context.Context, path string, opts Options) (Report, error) {
	if fi, err := os.Stat(path); err != nil {
		return Report{}, err
	} else if fi.IsDir() {
		return Report{}, DirectoryError{path}
	}

	res, err := scan.Scan(path, scan.Options{WritersOnly: opts.WritersOnly})
	if err != nil {
		return Report{}, err
	}
	r, writers := assemble(res)
	if opts.Sample > 0 {
		g, err := growth.Measure(ctx, res.Target.Path, opts.Sample, sampleInterval, writers)
		if err != nil {
			return Report{}, fmt.Errorf("measure growth: %w", err)
		}
		r.Growth = &g
	}
	return r, nil
}

// BuildDeleted reports every deleted file still held open, or with under set,
// those that used to be under that directory. All files are sampled at once.
func BuildDeleted(ctx context.Context, under string, opts Options) (Deleted, error) {
	res, err := scan.Deleted(scan.Options{WritersOnly: opts.WritersOnly})
	if err != nil {
		return Deleted{}, err
	}
	if under != "" {
		if under, err = filepath.Abs(under); err != nil {
			return Deleted{}, err
		}
	}

	d := Deleted{Files: []Report{}, Denied: res.Denied}
	var samplePaths []string
	var sampleWriters [][]growth.Descriptor
	for _, f := range res.Files {
		if under != "" && !isUnder(f.Target.Path, under) {
			continue
		}
		r, writers := assemble(f)
		if len(r.Entries) == 0 {
			continue
		}
		holder, fd := reclaimVia(r.Entries)
		reclaim := advise.Reclaim(holder, fd)
		r.Reclaim = &reclaim
		r.Denied = 0
		d.Files = append(d.Files, r)
		d.DiskUsage += f.Target.DiskUsage
		samplePaths = append(samplePaths, proc.Path(holder.PID, "fd", strconv.Itoa(fd)))
		sampleWriters = append(sampleWriters, writers)
	}

	if opts.Sample > 0 {
		var wg sync.WaitGroup
		for i := range d.Files {
			wg.Go(func() {
				// A file whose holders all exit meanwhile cannot be sampled;
				// it is still reported, without growth.
				if g, err := growth.Measure(ctx, samplePaths[i], opts.Sample, sampleInterval, sampleWriters[i]); err == nil {
					d.Files[i].Growth = &g
				}
			})
		}
		wg.Wait()
	}
	return d, nil
}

func assemble(res scan.Result) (Report, []growth.Descriptor) {
	r := Report{Target: res.Target, Entries: []Entry{}, Denied: res.Denied}
	var descriptors []growth.Descriptor
	var writers []advise.Writer
	for _, m := range res.Matches {
		o, err := origin.Detect(m.Process.PID)
		if err != nil {
			continue
		}
		r.Entries = append(r.Entries, Entry{Match: m, Origin: o})
		writes := false
		for _, h := range m.Handles {
			if h.Mode.Writes() {
				descriptors = append(descriptors, growth.Descriptor{PID: m.Process.PID, FD: h.FD})
				writes = true
			}
		}
		if writes {
			writers = append(writers, advise.Writer{Process: m.Process, Origin: o})
		}
	}
	r.Advice = advise.For(writers)
	return r, descriptors
}

// reclaimVia prefers a writer's descriptor, which is also the one to sample.
func reclaimVia(entries []Entry) (scan.Process, int) {
	for _, e := range entries {
		for _, h := range e.Handles {
			if h.Mode.Writes() {
				return e.Process, h.FD
			}
		}
	}
	return entries[0].Process, entries[0].Handles[0].FD
}

func isUnder(path, dir string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, "../")
}
