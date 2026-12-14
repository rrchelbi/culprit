// Package output renders reports as text or JSON.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/rrchelbi/whyfile/internal/advise"
	"github.com/rrchelbi/whyfile/internal/growth"
	"github.com/rrchelbi/whyfile/internal/origin"
	"github.com/rrchelbi/whyfile/internal/scan"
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

func JSON(w io.Writer, r Report) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func Text(w io.Writer, r Report) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	t := r.Target
	fmt.Fprintf(tw, "%s (device %d:%d, inode %d)\n", t.Path, major(t.Dev), minor(t.Dev), t.Ino)
	if len(r.Entries) == 0 {
		fmt.Fprintln(tw, "No process has it open.")
	} else {
		writeTable(tw, r)
	}
	if g := r.Growth; g != nil {
		fmt.Fprintln(tw)
		writeGrowth(tw, *g)
		if len(r.Entries) == 0 && g.BytesPerSecond > 0 {
			fmt.Fprintln(tw, "It grew while no process held it open, so its writer opens and closes it on each write.")
		}
	}
	if len(r.Advice) > 0 {
		writeAdvice(tw, r.Advice)
	}
	return tw.Flush()
}

func writeTable(w io.Writer, r Report) {
	fmt.Fprintln(w)
	if r.Growth != nil {
		fmt.Fprintln(w, "PID\tPPID\tUSER\tFD\tMODE\tWRITING\tORIGIN\tCOMMAND")
	} else {
		fmt.Fprintln(w, "PID\tPPID\tUSER\tFD\tMODE\tORIGIN\tCOMMAND")
	}
	for _, e := range r.Entries {
		p := e.Process
		for _, h := range e.Handles {
			mode := string(h.Mode)
			if h.Append {
				mode += " (append)"
			}
			fmt.Fprintf(w, "%d\t%d\t%s\t%d\t%s\t", p.PID, p.PPID, p.User, h.FD, mode)
			if r.Growth != nil {
				fmt.Fprintf(w, "%s\t", writing(*r.Growth, p.PID, h))
			}
			fmt.Fprintf(w, "%s\t%s\n", e.Origin, controlEscaper.Replace(p.Command()))
		}
	}
}

// A newline or tab inside a command line would break the table.
var controlEscaper = strings.NewReplacer("\n", `\n`, "\t", `\t`, "\r", `\r`)

func writing(g growth.Result, pid int, h scan.Handle) string {
	switch {
	case !h.Mode.Writes():
		return "-"
	case g.IsActive(pid, h.FD):
		return "yes"
	}
	return "idle"
}

func writeGrowth(w io.Writer, g growth.Result) {
	over := fmt.Sprintf("over %.1fs", g.Seconds)
	if g.BytesPerSecond > 0 {
		fmt.Fprintf(w, "Growth:\t+%s/s %s (%s → %s)", humanBytes(g.BytesPerSecond), over,
			humanBytes(float64(g.StartSize)), humanBytes(float64(g.EndSize)))
	} else {
		fmt.Fprintf(w, "Growth:\tnone %s (%s)", over, humanBytes(float64(g.EndSize)))
	}
	if g.Truncated {
		fmt.Fprint(w, ", truncated while sampled")
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "Disk:\t%s available", humanBytes(float64(g.AvailableBytes)))
	if g.SecondsToFull != nil {
		fmt.Fprintf(w, ", full in %s at this rate", approx(*g.SecondsToFull))
	}
	fmt.Fprintln(w)
}

func writeAdvice(w io.Writer, advice []advise.Advice) {
	fmt.Fprintln(w)
	fmt.Fprintln(w, "To stop it (whyfile has not run any of these):")
	for _, a := range advice {
		pids := make([]string, len(a.PIDs))
		for i, pid := range a.PIDs {
			pids[i] = strconv.Itoa(pid)
		}
		label := "PID"
		if len(pids) > 1 {
			label = "PIDs"
		}
		fmt.Fprintf(w, "\n  %s, %s %s\n", a.Origin, label, strings.Join(pids, " "))
		for _, c := range a.Commands {
			fmt.Fprintf(w, "    $ %s\n", c)
		}
		for _, n := range a.Notes {
			fmt.Fprintf(w, "    %s\n", controlEscaper.Replace(n))
		}
	}
}

func humanBytes(n float64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%.0f B", n)
	}
	exp := 0
	for n >= unit*unit && exp < 4 {
		n /= unit
		exp++
	}
	return fmt.Sprintf("%.1f %ciB", n/unit, "KMGTP"[exp])
}

func approx(seconds float64) string {
	switch {
	case seconds >= 48*3600:
		return fmt.Sprintf("about %.0f days", seconds/86400)
	case seconds >= 3600:
		d := time.Duration(seconds) * time.Second
		return fmt.Sprintf("about %dh %02dm", int(d.Hours()), int(d.Minutes())%60)
	case seconds >= 60:
		return fmt.Sprintf("about %d minutes", int(seconds/60))
	}
	return "under a minute"
}

// Same bit layout as glibc's gnu_dev_major and gnu_dev_minor.
func major(dev uint64) uint64 { return (dev>>8)&0xfff | (dev>>32)&^0xfff }
func minor(dev uint64) uint64 { return dev&0xff | (dev>>12)&^0xff }
