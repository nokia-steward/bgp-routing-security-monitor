package cli

import (
	"fmt"
	"io"
	"net/url"
	"slices"

	"github.com/spf13/cobra"
)

// routerFlagText describes what --router takes.
const routerFlagText = "its address or CIDR, or a BMP sysName or sysName glob (* and ?), which matches once the router's Initiation has been seen"

// vrfNamesText describes the VRF names --vrf takes.
const vrfNamesText = "configured vrfs names, global (distinguisher 0) or unnamed (every RD no configured VRF names)"

// addScopeFlags adds --vrf and --rd, which scopeParams sends.
func addScopeFlags(cmd *cobra.Command) {
	cmd.Flags().String("vrf", "", "only these VRFs, comma-separated: "+vrfNamesText)
	cmd.Flags().String("rd", "", "only these route distinguishers, comma-separated: an RD as raven prints it "+
		"(65000:100, 192.0.2.1:7, 4200000000L:1) or a pattern with * and ? after the colon (65000:1*)")
}

// scopeParams adds the vrf and rd query parameters from --vrf and --rd to
// params (a new set if nil) and returns it. The daemon checks them: an
// unknown VRF name is refused with the known ones.
func scopeParams(cmd *cobra.Command, params url.Values) url.Values {
	if params == nil {
		params = url.Values{}
	}
	for _, name := range []string{"vrf", "rd"} {
		if f := cmd.Flags().Lookup(name); f != nil && f.Value.String() != "" {
			params.Set(name, f.Value.String())
		}
	}
	return params
}

// printByVRF prints raven status's routes per VRF: configured VRFs in name
// order, then global and unnamed. Nothing from a daemon that predates it.
func printByVRF(w io.Writer, byVRF map[string]uint64) {
	if len(byVRF) == 0 {
		return
	}
	var names []string
	for n := range byVRF {
		if n != "global" && n != "unnamed" {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	fmt.Fprintf(w, "By VRF (default view):\n")
	for _, n := range append(names, "global", "unnamed") {
		if c, ok := byVRF[n]; ok {
			fmt.Fprintf(w, "  %-20s %d\n", n, c)
		}
	}
}
