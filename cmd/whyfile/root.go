package main

import (
	"errors"
	"fmt"
	"io"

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
	fmt.Fprintf(stderr, "whyfile: %v\n", err)
	if _, ok := errors.AsType[UsageError](err); ok {
		fmt.Fprintln(stderr, "Run 'whyfile --help' for usage.")
		return ExitUsage
	}
	return ExitFailure

}

func rootCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "whyfile",
		Short: "whyfile",
		Long:  "why not whyfile",

		Args: noArgs,

		SilenceUsage:  true,
		SilenceErrors: true,

		RunE: func(cmd *cobra.Command, _ []string) error {
			return cmd.Help()
		},
	}

	cmd.SetFlagErrorFunc(func(_ *cobra.Command, err error) error {
		return UsageError{err}
	})

	cmd.AddCommand(
		versionCmd(),
	)

	return cmd
}

func noArgs(cmd *cobra.Command, args []string) error {
	if err := cobra.NoArgs(cmd, args); err != nil {
		return UsageError{err}
	}
	return nil
}
