package output

import (
	"strings"
	"testing"

	"github.com/rrchelbi/culprit/internal/report"
	"github.com/rrchelbi/culprit/internal/scan"
)

func TestHumanBytes(t *testing.T) {
	tests := map[float64]string{
		0:               "0 B",
		1023:            "1023 B",
		1024:            "1.0 KiB",
		1536:            "1.5 KiB",
		1 << 20:         "1.0 MiB",
		5.5 * (1 << 30): "5.5 GiB",
		1 << 50:         "1.0 PiB",
		1 << 60:         "1024.0 PiB",
	}
	for in, want := range tests {
		if got := humanBytes(in); got != want {
			t.Errorf("humanBytes(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestApprox(t *testing.T) {
	tests := map[float64]string{
		30:             "under a minute",
		600:            "about 10 minutes",
		9*3600 + 34*60: "about 9h 34m",
		5 * 86400:      "about 5 days",
		1e15:           "about 11574074074 days",
	}
	for in, want := range tests {
		if got := approx(in); got != want {
			t.Errorf("approx(%v) = %q, want %q", in, got, want)
		}
	}
}

func TestTextEscapesCommandLine(t *testing.T) {
	var buf strings.Builder
	r := report.Report{Entries: []report.Entry{{Match: scan.Match{
		Process: scan.Process{PID: 7, Cmdline: []string{"python3", "-c", "a\n\tb"}},
		Handles: []scan.Handle{{FD: 3, Mode: scan.ModeWrite}},
	}}}}
	if err := Text(&buf, r); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `python3 -c a\n\tb`) {
		t.Errorf("command not escaped:\n%s", buf.String())
	}
}
