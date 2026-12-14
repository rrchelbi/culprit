// Package output renders scan results as text or JSON.
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"text/tabwriter"

	"github.com/rrchelbi/whyfile/internal/scan"
)

func JSON(w io.Writer, r scan.Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

func Text(w io.Writer, r scan.Result) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	t := r.Target
	fmt.Fprintf(tw, "%s (device %d:%d, inode %d)\n", t.Path, major(t.Dev), minor(t.Dev), t.Ino)
	if len(r.Matches) == 0 {
		fmt.Fprintln(tw, "No process has it open.")
		return tw.Flush()
	}
	fmt.Fprintln(tw)
	fmt.Fprintln(tw, "PID\tPPID\tUSER\tFD\tMODE\tCOMMAND")
	for _, m := range r.Matches {
		p := m.Process
		for _, h := range m.Handles {
			mode := string(h.Mode)
			if h.Append {
				mode += " (append)"
			}
			fmt.Fprintf(tw, "%d\t%d\t%s\t%d\t%s\t%s\n", p.PID, p.PPID, p.User, h.FD, mode, p.Command())
		}
	}
	return tw.Flush()
}

// Same bit layout as glibc's gnu_dev_major and gnu_dev_minor.
func major(dev uint64) uint64 { return (dev>>8)&0xfff | (dev>>32)&^0xfff }
func minor(dev uint64) uint64 { return dev&0xff | (dev>>12)&^0xff }
