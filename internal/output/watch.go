package output

import (
	"fmt"
	"io"
	"path/filepath"
	"strings"
	"text/tabwriter"

	"github.com/rrchelbi/culprit/internal/report"
	"github.com/rrchelbi/culprit/internal/watch"
)

const clock = "15:04:05"

// WatchedLine announces a writer the moment a watch first sees it.
func WatchedLine(w io.Writer, wr watch.Writer) error {
	p := wr.Process
	_, err := fmt.Fprintf(w, "%s  PID %d (%s, %s) %s: %s\n", wr.First.Format(clock), p.PID, p.User, wr.Origin,
		controlEscaper.Replace(strings.Join(wr.Files, ", ")), controlEscaper.Replace(p.Command()))
	return err
}

func TextWatch(w io.Writer, r report.Watch) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	over := fmt.Sprintf("%.1fs", r.Seconds)
	if r.Interrupted {
		over += " (interrupted)"
	}
	switch len(r.Writers) {
	case 0:
		fmt.Fprintf(tw, "Nothing wrote to %s in %s.\n", r.Path, over)
	case 1:
		fmt.Fprintf(tw, "1 process wrote to %s in %s.\n", r.Path, over)
	default:
		fmt.Fprintf(tw, "%d processes wrote to %s in %s.\n", len(r.Writers), r.Path, over)
	}
	if r.Unidentified > 0 {
		fmt.Fprintf(tw, "%d more exited before culprit could see who they were.\n", r.Unidentified)
	}
	if r.Overflowed {
		fmt.Fprintln(tw, "The kernel dropped events, so some writers may be missing.")
	}

	if len(r.Writers) > 0 {
		fmt.Fprintln(tw)
		fmt.Fprint(tw, "PID\tPPID\tUSER\tFIRST\tLAST\tSTATE\tORIGIN\t")
		if r.IsDir {
			fmt.Fprint(tw, "FILES\t")
		}
		fmt.Fprintln(tw, "COMMAND")
		for _, wr := range r.Writers {
			p := wr.Process
			state := "running"
			if wr.Exited {
				state = "exited"
			}
			fmt.Fprintf(tw, "%d\t%d\t%s\t%s\t%s\t%s\t%s\t", p.PID, p.PPID, p.User,
				wr.First.Format(clock), wr.Last.Format(clock), state, wr.Origin)
			if r.IsDir {
				fmt.Fprintf(tw, "%s\t", controlEscaper.Replace(relativeTo(r.Path, wr.Files)))
			}
			fmt.Fprintln(tw, controlEscaper.Replace(p.Command()))
		}
	}
	if len(r.Advice) > 0 {
		fmt.Fprintln(tw)
		fmt.Fprintln(tw, "To stop it (culprit has not run any of these):")
		for _, a := range r.Advice {
			writeAdvice(tw, a)
		}
	}
	return tw.Flush()
}

func relativeTo(dir string, files []string) string {
	rel := make([]string, len(files))
	for i, f := range files {
		if r, err := filepath.Rel(dir, f); err == nil {
			f = r
		}
		rel[i] = f
	}
	return strings.Join(rel, ", ")
}
