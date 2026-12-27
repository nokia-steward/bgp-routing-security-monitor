package cli

import (
	"errors"
	"fmt"
	"io"

	"github.com/spf13/cobra"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/config"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
)

// newConfigCmd is `raven config`, for working with the config file without
// starting the daemon.
func newConfigCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "Work with the RAVEN config file",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "check",
		Short: "Check a config file the way raven serve loads it, without starting the daemon",
		Long: `Check reads the config file (--config, or ./raven.yaml, /etc/raven/raven.yaml)
the way raven serve does and prints every problem raven serve would stop on:
each unknown key with its path and line, then the first invalid value.
RAVEN_* environment variables apply, as they do for raven serve.

It also prints the warnings raven serve logs at startup about the config:
a setting that is accepted but not implemented yet (outputs.kafka,
outputs.file, bmp.kafka), or a peer group that can never supply a setting. Warnings do not fail the
check: it exits 0 when raven serve would accept the config, warnings or
not, and 1 otherwise.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runConfigCheck(cmd.OutOrStdout())
		},
	})
	return cmd
}

// errNoConfigFile is returned when there is no config file to check:
// raven serve would run on defaults, which is rarely what was meant.
var errNoConfigFile = errors.New("no config file found: pass --config <file>, or put raven.yaml in . or /etc/raven")

func runConfigCheck(w io.Writer) error {
	r := config.Check()
	if r.File == "" {
		return errNoConfigFile
	}
	for _, k := range r.Unknown {
		fmt.Fprintf(w, "%s: unknown key\n", k.Location(r.File))
	}
	if r.Err != nil {
		fmt.Fprintf(w, "%s: %v\n", r.File, r.Err)
	}
	// What raven serve warns about at startup, from the same checks.
	var warnings []string
	if r.Config != nil {
		warnings = append(config.Warnings(r.Config), peergroup.Warnings(r.Config.PeerGroups)...)
	}
	for _, wn := range warnings {
		fmt.Fprintf(w, "%s: warning: %s\n", r.File, wn)
	}
	if r.OK() {
		if n := len(warnings); n > 0 {
			fmt.Fprintf(w, "%s: OK, %s\n", r.File, plural(n, "warning", "warnings"))
		} else {
			fmt.Fprintf(w, "%s: OK\n", r.File)
		}
		return nil
	}
	var parts []string
	if n := len(r.Unknown); n > 0 {
		parts = append(parts, plural(n, "unknown key", "unknown keys"))
	}
	if r.Err != nil {
		parts = append(parts, "an invalid value")
	}
	msg := parts[0]
	if len(parts) == 2 {
		msg += " and " + parts[1]
	}
	return fmt.Errorf("%s: %s; raven serve would not start", r.File, msg)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}
