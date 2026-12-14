package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/rrchelbi/culprit/internal/output"
	"github.com/rrchelbi/culprit/internal/report"
	"github.com/rrchelbi/culprit/internal/version"
	"github.com/spf13/cobra"
)

type ExitCode int

// Like grep's, the exit status tells scripts whether anything was found.
const (
	ExitFound    ExitCode = 0
	ExitNotFound ExitCode = 1
	ExitError    ExitCode = 2
)

var errNothingOpen = errors.New("no process has the file open")

type UsageError struct{ err error }

func (e UsageError) Error() string { return e.err.Error() }
func (e UsageError) Unwrap() error { return e.err }

func run(ctx context.Context, args []string, stdout, stderr io.Writer) ExitCode {
	cmd := rootCmd()
	cmd.SetArgs(args)
	cmd.SetOut(stdout)
	cmd.SetErr(stderr)

	err := cmd.ExecuteContext(ctx)
	switch {
	case err == nil:
		return ExitFound
	case errors.Is(err, errNothingOpen):
		return ExitNotFound
	}
	fmt.Fprintf(stderr, "culprit: %v\n", err)
	if _, ok := errors.AsType[UsageError](err); ok {
		fmt.Fprintln(stderr, "Run 'culprit --help' for usage.")
	}
	return ExitError
}

var completionShells = []string{"bash", "zsh", "fish"}

// culprit takes a path and nothing else: subcommands such as "version" would
// shadow files of the same name, so everything else is a flag.
func rootCmd() *cobra.Command {
	var (
		opts       report.Options
		asJSON     bool
		completion string
	)
	cmd := &cobra.Command{
		Use:   "culprit [flags] <file>",
		Short: "Find which processes are writing to a file, and how to stop them",
		Long: `culprit lists the processes that hold a file open, with their user,
command line and origin: a systemd service, a container, a cron job, an SSH
login or a manual run. Use -w to keep only those writing to it.

It then watches the file for a few seconds (--sample) to measure how fast it
grows, which writers are active, and when the disk will be full at that rate.
Ctrl-C ends the sampling early and still prints the report.

Finally it suggests how to stop each writer: systemctl for a service,
docker for a container, the crontab line for a cron job, kill otherwise.
It only prints these commands and never runs them.

Run it as root to see every user's processes.

Exit status: 0 if a process has the file open (with -w, open for writing),
1 if none has, 2 on an error or wrong usage.`,
		Example: `  culprit /var/log/syslog
  culprit -w --sample 10s app.log
  culprit --json --sample 0 app.log | jq '.advice'
  sudo culprit /var/log/nginx/access.log`,

		Version: version.Get().String(),

		Args: func(cmd *cobra.Command, args []string) error {
			check := cobra.ExactArgs(1)
			if completion != "" {
				check = cobra.NoArgs
			}
			if err := check(cmd, args); err != nil {
				return UsageError{err}
			}
			return nil
		},

		SilenceUsage:  true,
		SilenceErrors: true,

		RunE: func(cmd *cobra.Command, args []string) error {
			if completion != "" {
				return writeCompletion(cmd, completion)
			}
			r, err := report.Build(cmd.Context(), args[0], opts)
			if err != nil {
				return err
			}
			if asJSON {
				err = output.JSON(cmd.OutOrStdout(), r)
			} else {
				err = output.Text(cmd.OutOrStdout(), r)
			}
			if err != nil {
				return err
			}
			if r.Denied > 0 {
				fmt.Fprintf(cmd.ErrOrStderr(),
					"culprit: warning: could not read the open files of %d processes; run as root to see them all\n",
					r.Denied)
			}
			if len(r.Entries) == 0 {
				return errNothingOpen
			}
			return nil
		},
	}

	cmd.SetVersionTemplate("{{.Version}}\n")
	cmd.CompletionOptions.DisableDefaultCmd = true

	flags := cmd.Flags()
	flags.BoolVarP(&opts.WritersOnly, "writers", "w", false, "only show descriptors open for writing")
	flags.BoolVar(&asJSON, "json", false, "print the result as JSON")
	flags.DurationVar(&opts.Sample, "sample", 3*time.Second, "how long to watch the file grow; 0 to skip")
	flags.StringVar(&completion, "completion", "", "print a completion script for `shell` (bash, zsh or fish)")
	flags.BoolP("version", "V", false, "print the version")
	_ = cmd.RegisterFlagCompletionFunc("completion", cobra.FixedCompletions(completionShells, cobra.ShellCompDirectiveNoFileComp))

	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return UsageError{err}
	})
	return cmd
}

func writeCompletion(cmd *cobra.Command, shell string) error {
	out := cmd.OutOrStdout()
	switch shell {
	case "bash":
		return cmd.GenBashCompletionV2(out, true)
	case "zsh":
		return cmd.GenZshCompletion(out)
	case "fish":
		return cmd.GenFishCompletion(out, true)
	}
	return UsageError{fmt.Errorf("--completion: unknown shell %q; use bash, zsh or fish", shell)}
}
