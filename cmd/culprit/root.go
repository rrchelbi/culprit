package main

import (
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rrchelbi/culprit/internal/advise"
	"github.com/rrchelbi/culprit/internal/growth"
	"github.com/rrchelbi/culprit/internal/origin"
	"github.com/rrchelbi/culprit/internal/output"
	"github.com/rrchelbi/culprit/internal/scan"
	"github.com/spf13/cobra"
)

type ExitCode int

const (
	ExitOK ExitCode = iota
	ExitFailure
	ExitUsage
)

type UsageError struct{ err error }

var _ error = *new(UsageError)

func (e UsageError) Error() string { return e.err.Error() }
func (e UsageError) Unwrap() error { return e.err }

// ErrSilent is a failure whose details were already printed.
var ErrSilent = errors.New("silent failure")

func run(args []string, stdout, stderr io.Writer) ExitCode {
	rcmd := rootCmd()
	rcmd.SetArgs(args)
	rcmd.SetOut(stdout)
	rcmd.SetErr(stderr)

	err := rcmd.Execute()
	switch {
	case err == nil:
		return ExitOK
	case errors.Is(err, ErrSilent):
		return ExitFailure
	}
	fmt.Fprintf(stderr, "culprit: %v\n", err)
	if _, ok := errors.AsType[UsageError](err); ok {
		fmt.Fprintln(stderr, "Run 'culprit --help' for usage.")
		return ExitUsage
	}
	return ExitFailure

}

const sampleInterval = 250 * time.Millisecond

func rootCmd() *cobra.Command {
	var (
		opts   scan.Options
		asJSON bool
		sample time.Duration
	)
	cmd := &cobra.Command{
		Use:   "culprit <path>",
		Short: "Find which processes are writing to a file",
		Long: `culprit lists the processes that hold a file open, with their user,
command line and origin: a systemd service, a container, a cron job, an SSH
login or a manual run. Use -w to keep only those writing to it.

It then watches the file for a few seconds (--sample) to measure how fast it
grows, which writers are active, and when the disk will be full at that rate.

Finally it suggests how to stop each writer: systemctl for a service,
docker for a container, the crontab line for a cron job, kill otherwise.
It only prints these commands and never runs them.`,

		Args: exactlyOneArg,

		SilenceUsage:  true,
		SilenceErrors: true,

		RunE: func(cmd *cobra.Command, args []string) error {
			res, err := scan.Scan(args[0], opts)
			if err != nil {
				return err
			}
			report := output.Report{Target: res.Target, Entries: []output.Entry{}, Denied: res.Denied}
			var descriptors []growth.Descriptor
			var writers []advise.Writer
			for _, m := range res.Matches {
				o, err := origin.Detect(m.Process.PID)
				if err != nil {
					continue
				}
				report.Entries = append(report.Entries, output.Entry{Match: m, Origin: o})
				isWriter := false
				for _, h := range m.Handles {
					if h.Mode.Writes() {
						descriptors = append(descriptors, growth.Descriptor{PID: m.Process.PID, FD: h.FD})
						isWriter = true
					}
				}
				if isWriter {
					writers = append(writers, advise.Writer{Process: m.Process, Origin: o})
				}
			}
			report.Advice = advise.For(writers)
			if sample > 0 {
				g, err := growth.Measure(res.Target.Path, sample, sampleInterval, descriptors)
				if err != nil {
					return err
				}
				report.Growth = &g
			}
			out := cmd.OutOrStdout()
			if asJSON {
				err = output.JSON(out, report)
			} else {
				err = output.Text(out, report)
			}
			if err != nil {
				return err
			}
			if res.Denied > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(),
					"culprit: warning: could not read the open files of %d processes; run as root to see them all\n",
					res.Denied)
			}
			return nil
		},
	}

	cmd.Flags().BoolVarP(&opts.WritersOnly, "writers", "w", false, "only show descriptors open for writing")
	cmd.Flags().BoolVar(&asJSON, "json", false, "print the result as JSON")
	cmd.Flags().DurationVar(&sample, "sample", 3*time.Second, "how long to watch the file grow; 0 to skip")

	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return UsageError{err}
	})

	cmd.AddCommand(
		versionCmd(),
	)

	return cmd
}

func exactlyOneArg(cmd *cobra.Command, args []string) error {
	if err := cobra.ExactArgs(1)(cmd, args); err != nil {
		return UsageError{err}
	}
	return nil
}

func noArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		return UsageError{err}
	}
	return nil
}
