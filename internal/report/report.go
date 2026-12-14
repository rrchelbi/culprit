// Package report runs the whole investigation of a file: who has it open,
// what started them, how fast it grows and how to stop the writers.
package report

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/rrchelbi/culprit/internal/advise"
	"github.com/rrchelbi/culprit/internal/growth"
	"github.com/rrchelbi/culprit/internal/origin"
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

	if opts.Sample > 0 {
		g, err := growth.Measure(ctx, res.Target.Path, opts.Sample, sampleInterval, descriptors)
		if err != nil {
			return Report{}, fmt.Errorf("measure growth: %w", err)
		}
		r.Growth = &g
	}
	return r, nil
}
