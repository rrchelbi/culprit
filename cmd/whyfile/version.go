package main

import (
	"fmt"

	"github.com/rrchelbi/whyfile/internal/version"
	"github.com/spf13/cobra"
)


func versionCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print whyfile version",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, err := fmt.Fprintln(cmd.OutOrStdout(), version.Get())
			return err
		},
	}
}

