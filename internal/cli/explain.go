package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/explain"
)

func newExplainCmd(addr *string) *cobra.Command {
	var prefix, peer, router, rib, format string
	cmd := &cobra.Command{
		Use:   "explain",
		Short: "Explain why a route has its ROV state, ASPA state and posture",
		Long: `explain shows, for every route with the prefix (one section each; a prefix can
have many peers), why RAVEN gave it its annotations:

  rov    the covering VRPs, which matched and why not (another AS, or a
         maxLength shorter than the prefix), the deciding VRP and the state
  aspa   the AS_PATH as received and as verified, the procedure and where it
         came from, every hop with the customer's providers, the failing hop
         and the ramps that decided
  posture  the ROV x ASPA matrix row

with the RTR cache that supplied each deciding record, its serial and data
age, and hints (for example a default ASPA procedure on what may be a
provider session). Routes are validated again against the current RPKI data;
a stored annotation that differs (revalidation pending) is shown.`,
		Example: `  raven explain --prefix 145.102.136.0/22
  raven explain --prefix 2001:db8:6501::/48 --router upstream --rib adj-rib-in-post
  raven explain --prefix 192.0.2.0/24 --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if prefix == "" {
				return fmt.Errorf("--prefix is required")
			}
			if format != "table" && format != "json" {
				return fmt.Errorf("--format %q: want table or json", format)
			}
			params := url.Values{"prefix": {prefix}}
			for k, v := range map[string]string{"peer": peer, "router": router, "rib": rib} {
				if v != "" {
					params.Set(k, v)
				}
			}
			params = scopeParams(cmd, params)
			resp, err := apiGet(*addr, "/api/v1/routes/explain", params)
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				return refusedQuery(resp)
			}
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				return err
			}
			var r explain.Response
			if err := json.Unmarshal(body, &r); err != nil {
				return fmt.Errorf("decode explain answer: %w", err)
			}
			if format == "json" {
				if _, err := os.Stdout.Write(body); err != nil {
					return err
				}
			} else {
				renderExplain(os.Stdout, r)
			}
			if len(r.Routes) == 0 {
				if peer != "" {
					if hint := peerRIBHint(*addr, peer, rib); hint != "" {
						fmt.Fprintln(os.Stderr, hint)
					}
				}
				return fmt.Errorf("no route for %s", prefix)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&prefix, "prefix", "", "prefix to explain, matched exactly (required)")
	cmd.Flags().StringVar(&peer, "peer", "", "only routes from this BMP peer address")
	cmd.Flags().StringVar(&router, "router", "", "only routes from this monitored router: "+routerFlagText)
	cmd.Flags().StringVar(&rib, "rib", "", ribFlagHelp)
	addScopeFlags(cmd)
	cmd.Flags().StringVar(&format, "format", "table", "output format: table or json")
	return cmd
}

var originSourceText = map[string]string{
	"as_path":         "last AS of AS_PATH",
	"none_as_set":     "NONE: AS_PATH ends in an AS_SET",
	"local_as":        "the router's own AS: empty AS_PATH",
	"local_confed_id": "the router's confederation identifier: empty AS_PATH",
	"confed_id":       "the router's confederation identifier: AS_PATH ends in a confederation segment",
	"confed_member":   "the router's member AS: AS_PATH ends in a confederation segment",
	"substituted":     "a private AS from AS_PATH",
}

// renderExplain writes r as raven explain's table: one section per route.
func renderExplain(w io.Writer, r explain.Response) {
	for i, e := range r.Routes {
		if i > 0 {
			fmt.Fprintln(w)
		}
		renderRoute(w, e, r.EvaluatedAt)
	}
}

func asPath(p []uint32) string {
	if len(p) == 0 {
		return "(empty)"
	}
	s := make([]string, len(p))
	for i, a := range p {
		s[i] = fmt.Sprint(a)
	}
	return strings.Join(s, " ")
}

func renderRoute(w io.Writer, e explain.Explanation, at time.Time) {
	rt := e.Route
	router := rt.Router
	if rt.RouterName != "" {
		router = fmt.Sprintf("%s (%s)", rt.RouterName, rt.Router)
	}
	peer := fmt.Sprintf("%s (AS%d)", rt.PeerAddr, rt.PeerASN)
	if rt.PeerType == "loc-rib" {
		peer = fmt.Sprintf("- (AS%d)", rt.PeerASN)
	}
	// The instance: its VRF name, with the RD when it has one, or the raw
	// RD when no configured VRF names it. Nothing from a daemon that sends
	// neither (a global route before the vrf field).
	var vrf string
	switch {
	case rt.VRF != "" && rt.PeerDistinguisher != "":
		vrf = fmt.Sprintf("   vrf %s (rd %s)", rt.VRF, rt.PeerDistinguisher)
	case rt.VRF != "":
		vrf = "   vrf " + rt.VRF
	case rt.PeerDistinguisher != "":
		vrf = "   rd " + rt.PeerDistinguisher
	}
	fmt.Fprintf(w, "%s%s   peer %s   router %s   %s\n", rt.Prefix, vrf, peer, router, rt.RIB)
	line := fmt.Sprintf("  AS_PATH %s   origin AS%d   next hop %s", asPath(rt.ASPath), rt.OriginASN, rt.NextHop)
	if rt.Timestamp != "" {
		line += "   received " + rt.Timestamp
	}
	fmt.Fprintln(w, line)
	// Where the route's settings came from, when a peer group is involved:
	// a peer can take each setting from a different group.
	if st := e.Settings; len(st.PeerGroups) > 0 {
		role := st.NeighborRole.Value
		if role == "" {
			role = "none"
		}
		fmt.Fprintf(w, "  peer groups %s\n", strings.Join(st.PeerGroups, ", "))
		fmt.Fprintf(w, "    rov %s from %s   aspa %s from %s   neighbor-role %s from %s\n",
			st.ROV.Value, st.ROV.From, st.ASPA.Value, st.ASPA.From, role, st.NeighborRole.From)
		if st.PrivateOriginAS.Value != "" {
			fmt.Fprintf(w, "    private-origin-as AS%s from %s   private-origin-mode %s from %s\n",
				st.PrivateOriginAS.Value, st.PrivateOriginAS.From, st.PrivateOriginMode.Value, st.PrivateOriginMode.From)
		}
	}
	if e.Stored == nil {
		fmt.Fprintf(w, "  evaluated %s against current RPKI data; matches the stored annotation\n", at.Format(time.RFC3339Nano))
	} else {
		fmt.Fprintf(w, "  evaluated %s against current RPKI data; the stored annotation differs (revalidation pending):\n",
			at.Format(time.RFC3339Nano))
		fmt.Fprintf(w, "    stored ROV %s, ASPA %s, posture %s\n", e.Stored.ROV, e.Stored.ASPA, e.Stored.Posture)
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "  POSTURE  %-16s  %s\n", e.Posture.Posture, e.Posture.Rule)
	for _, s := range e.Posture.Substitutions {
		fmt.Fprintf(w, "           (%s %s counted as %s)\n", s.Check, s.State, s.CountedAs)
	}
	for i, c := range e.Checks {
		fmt.Fprintln(w)
		reason := c.Reason
		if c.ReasonCode != "" && !strings.HasPrefix(reason, c.ReasonCode) {
			reason = c.ReasonCode + ": " + reason
		}
		fmt.Fprintf(w, "  %d %-5s %-9s %s\n", i+1, c.Name, c.State, reason)
		switch {
		case c.ROV != nil:
			renderROV(w, c.ROV)
		case c.ASPA != nil:
			renderASPA(w, c.ASPA, e.Hints)
		}
		renderProvenance(w, c.Provenance)
	}
}

const pad = "          "

func renderROV(w io.Writer, d *explain.ROVDetail) {
	src := originSourceText[d.OriginSource]
	if src == "" {
		src = d.OriginSource
	}
	fmt.Fprintf(w, "%sorigin      AS%d, %s\n", pad, d.OriginASN, src)
	if d.ValidatedOriginASN != 0 {
		fmt.Fprintf(w, "%svalidated   as AS%d (private-origin-as / private-origin-mode; see the reason)\n", pad, d.ValidatedOriginASN)
	}
	switch d.CoveringCount {
	case 0:
		fmt.Fprintf(w, "%scovering    none\n", pad)
		return
	case 1:
		fmt.Fprintf(w, "%scovering    1 VRP\n", pad)
	default:
		fmt.Fprintf(w, "%scovering    %d VRPs\n", pad, d.CoveringCount)
	}
	tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
	for _, v := range d.Covering {
		deciding := ""
		if v.Deciding {
			deciding = "DECIDING"
		}
		fmt.Fprintf(tw, "%s  %s\tmax /%d\tAS%d\t%s\t%s\t%s\n", pad, v.Prefix, v.MaxLength, v.ASN, v.Match, deciding, strings.Join(v.Caches, ","))
	}
	tw.Flush()
	if n := d.CoveringCount - len(d.Covering); n > 0 {
		fmt.Fprintf(w, "%s  (%d more)\n", pad, n)
	}
}

func renderASPA(w io.Writer, d *explain.ASPADetail, hints []explain.Hint) {
	if d.Procedure != "" {
		from := d.ProcedureSource.Kind
		if from == "default" {
			from = "the default"
		}
		fmt.Fprintf(w, "%sprocedure   %s   from %s: %s\n", pad, d.Procedure, from, d.ProcedureSource.Detail)
		for _, h := range hints {
			if h.Code == "aspa_default_procedure" {
				fmt.Fprintf(w, "%shint        %s\n", pad, h.Text)
			}
		}
		fmt.Fprintf(w, "%sneighbor-AS check  %s\n", pad, d.NeighborCheck.Reason)
	}
	fmt.Fprintf(w, "%sreceived    %s\n", pad, asPath(d.ReceivedPath))
	if d.Procedure != "" {
		fmt.Fprintf(w, "%sverified    %s   N=%d\n", pad, asPath(d.VerifiedPath), d.N)
	}
	for _, n := range d.PathNotes {
		fmt.Fprintf(w, "%snote        %s\n", pad, n)
	}
	if len(d.Hops) > 0 {
		tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
		fmt.Fprintf(tw, "%shops\tramp\tcustomer\tprovider\tresult\tcustomer's providers\t\n", pad)
		for _, h := range d.Hops {
			mark := ""
			if f := d.FailingHop; f != nil && f.CustomerASN == h.CustomerASN && f.ProviderASN == h.ProviderASN && f.Ramp == h.Ramp {
				mark = "<- FAILING"
			} else if h.Authorization == "NoASPA" {
				mark = fmt.Sprintf("<- ASPA gap: AS%d", h.CustomerASN)
			}
			provs := make([]string, len(h.Providers))
			for i, p := range h.Providers {
				provs[i] = fmt.Sprintf("AS%d", p)
			}
			fmt.Fprintf(tw, "%s\t%s\tAS%d\tAS%d\t%s\t%s\t%s\n", pad, h.Ramp, h.CustomerASN, h.ProviderASN, h.Authorization, strings.Join(provs, " "), mark)
		}
		tw.Flush()
	}
	if d.Ramps != nil {
		fmt.Fprintf(w, "%sramps       %s\n", pad, d.Ramps.Test)
	}
	if len(d.Gaps) > 0 {
		g := make([]string, len(d.Gaps))
		for i, x := range d.Gaps {
			unit := "hops"
			if x.Hops == 1 {
				unit = "hop"
			}
			g[i] = fmt.Sprintf("AS%d (%d %s)", x.CustomerASN, x.Hops, unit)
		}
		fmt.Fprintf(w, "%sgaps        %s\n", pad, strings.Join(g, ", "))
	}
}

func renderProvenance(w io.Writer, p *explain.Provenance) {
	if p == nil {
		return
	}
	for _, c := range p.Caches {
		line := fmt.Sprintf("%sdata        %s  serial %d  RTR v%d", pad, c.CacheID, c.Serial, c.ProtocolVersion)
		if c.LastSerialChangeAt != nil {
			line += "  last serial change " + c.LastSerialChangeAt.Format(time.RFC3339Nano)
		}
		if c.DataAgeNs != nil {
			line += "  age " + time.Duration(*c.DataAgeNs).Round(time.Second).String()
		}
		line += "  (" + strings.Join(c.Supplied, ", ") + ")"
		fmt.Fprintln(w, line)
	}
	if len(p.Unattributed) > 0 {
		fmt.Fprintf(w, "%sdata        no RTR cache (snapshot or demo data): %s\n", pad, strings.Join(p.Unattributed, ", "))
	}
	if len(p.Caches) == 0 && len(p.Unattributed) == 0 {
		fmt.Fprintf(w, "%sdata        none consulted: no lookup was needed\n", pad)
	}
}
