package cli

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/api"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/impact"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
)

// impactListLimit is how many updates raven rtr impact lists when --limit
// is not given.
const impactListLimit = 20

func newRTRImpactCmd(addr *string) *cobra.Command {
	var cache, since, format string
	var session, serial, minRoutes, limit int
	cmd := &cobra.Command{
		Use:   "impact",
		Short: "Show which routes each RTR update changed, and how",
		Long: `impact shows, for the RTR updates raven serve applied, what each one changed
and which routes it moved:

  records      the VRPs announced and withdrawn and the ASPA records added,
               changed and removed at the update's cache, with the data's
               fingerprint and totals before and after
  masked       changes the union of caches did not see, because another
               cache still holds (or already held) the record: a
               cross-cache divergence, and no route moves because of it
  impact       the routes whose ROV state, ASPA state or posture changed:
               by transition and class (coverage_lost, newly_invalid,
               coverage_gained, invalid_cleared), the records that moved
               the most routes, by router and peer, and the top prefixes
               and origin ASNs

Each update is a cache's End of Data with a new serial, or a full sync (a
reconnect, a Cache Reset, a self-healing resync), reported against the state
before it. Unlike rtr monitor and rtr dump, impact reads from raven serve
(--address): impact needs the route table.

With --serial, or --limit 1, impact shows each update in detail; otherwise
it lists them, newest first. Top lists marked (approx.) came from bounded
counters that had to evict: their counts may be overestimates.`,
		Example: `  raven rtr impact
  raven rtr impact --cache rpki.example.net:3323 --since 24h --min-routes 1
  raven rtr impact --cache rpki.example.net:3323 --serial 1342
  raven rtr impact --limit 1 --format json`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if format != "table" && format != "json" {
				return fmt.Errorf("--format %q: want table or json", format)
			}
			params := url.Values{}
			if cache != "" {
				params.Set("cache", cache)
			}
			if since != "" {
				if _, err := api.ParseSince(since, time.Now()); err != nil {
					return fmt.Errorf("--since: %w", err)
				}
				params.Set("since", since)
			}
			for name, v := range map[string]int{"session": session, "serial": serial, "min_routes": minRoutes, "limit": limit} {
				if cmd.Flags().Changed(strings.ReplaceAll(name, "_", "-")) {
					if v < 0 {
						return fmt.Errorf("--%s must not be negative", strings.ReplaceAll(name, "_", "-"))
					}
					params.Set(name, strconv.Itoa(v))
				}
			}
			if v, _ := cmd.Flags().GetString("vrf"); v != "" {
				params.Set("vrf", v)
			}
			if !cmd.Flags().Changed("limit") {
				params.Set("limit", strconv.Itoa(impactListLimit))
			}
			resp, err := apiGet(*addr, "/api/v1/rtr/impact", params)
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
			var r impact.Response
			if err := json.Unmarshal(body, &r); err != nil {
				return fmt.Errorf("decode impact answer: %w", err)
			}
			if format == "json" {
				_, err := os.Stdout.Write(body)
				return err
			}
			detail := cmd.Flags().Changed("serial") || (cmd.Flags().Changed("limit") && limit == 1)
			renderImpact(os.Stdout, r, detail)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringVar(&cache, "cache", "", "only this cache (its cache_id: rtr.caches[].address)")
	f.IntVar(&session, "session", 0, "only this RTR session ID (after a reset, with --serial)")
	f.IntVar(&serial, "serial", 0, "only the update to this serial; shows it in detail")
	f.StringVar(&since, "since", "", "only updates since a duration ago (1h) or an RFC 3339 time")
	f.IntVar(&minRoutes, "min-routes", 0, "only updates that changed at least this many routes")
	f.IntVar(&limit, "limit", impactListLimit, "at most this many updates, newest first; 0 for all; 1 shows it in detail")
	f.StringVar(&format, "format", "table", "output format: table or json")
	f.String("vrf", "", "list only these VRFs' peers in by_peer, comma-separated: "+vrfNamesText)
	return cmd
}

const arrow = "→"

// renderImpact writes r as raven rtr impact's table: a list, or each
// update in detail.
func renderImpact(w io.Writer, r impact.Response, detail bool) {
	if len(r.Updates) == 0 {
		fmt.Fprintf(w, "no RTR update matches (raven serve keeps the last %d; it holds %d)\n", r.History.Capacity, r.History.Held)
		return
	}
	if !detail {
		renderImpactList(w, r.Updates)
		return
	}
	for i := range r.Updates {
		if i > 0 {
			fmt.Fprintln(w)
		}
		renderImpactDetail(w, &r.Updates[i])
	}
}

func renderImpactList(w io.Writer, recs []impact.Record) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "END OF DATA\tCACHE\tSESSION\tSERIAL\tSYNC\tVRP +/-\tASPA +/~/-\tMASKED\tROUTES\tTOP TRANSITION")
	for i := range recs {
		r := &recs[i]
		im := r.Impact
		top := "-"
		if len(im.Transitions) > 0 {
			t := im.Transitions[0]
			top = fmt.Sprintf("%s (%d)", transitionText(t), t.Routes)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t+%d/-%d\t+%d/~%d/-%d\t%d\t%d\t%s\n",
			r.EndOfDataAt.UTC().Format(time.DateTime+"Z"), r.CacheID, sessionText(r), serialText(r), syncText(r),
			r.Records.VRP.Announced, r.Records.VRP.Withdrawn,
			r.Records.ASPA.Added, r.Records.ASPA.Changed, r.Records.ASPA.Removed,
			maskedCount(r), im.RoutesChanged, top)
	}
	tw.Flush()
}

func renderImpactDetail(w io.Writer, r *impact.Record) {
	fmt.Fprintf(w, "RTR update %s\n", r.UpdateID)
	fmt.Fprintf(w, "  cache %s   session %s   serial %s   %s   RTR v%d\n",
		r.CacheID, sessionText(r), serialText(r), syncText(r), r.ProtocolVersion)
	fmt.Fprintf(w, "  End of Data %s   re-validated %s\n",
		r.EndOfDataAt.UTC().Format(time.DateTime+"Z"), r.RevalidatedAt.UTC().Format(time.DateTime+"Z"))
	switch r.AnomalyWindow {
	case impact.WindowExcludedFullSync:
		fmt.Fprintln(w, "  anomaly window: excluded (full sync: whole data set, not a change)")
	case impact.WindowNotApplicable:
		fmt.Fprintf(w, "  cause: %s (no data of its own; it revalidated every route)\n", r.Cause)
	default:
		fmt.Fprintln(w, "  anomaly window: included")
	}
	rec := r.Records
	if rec.DataFingerprintFrom != nil && *rec.DataFingerprintFrom == rec.DataFingerprintTo {
		fmt.Fprintf(w, "  data fingerprint %s: unchanged\n", rec.DataFingerprintTo)
	} else if rec.DataFingerprintTo != "" {
		from := "-"
		if rec.DataFingerprintFrom != nil {
			from = *rec.DataFingerprintFrom
		}
		fmt.Fprintf(w, "  data fingerprint %s %s %s\n", from, arrow, rec.DataFingerprintTo)
	}
	fmt.Fprintln(w)

	fmt.Fprintf(w, "  %-8s%9s%9s%9s   %s\n", "RECORDS", "ADDED", "CHANGED", "REMOVED", "TOTAL")
	fmt.Fprintf(w, "  %-8s%9d%9s%9d   %d %s %d\n", "VRP", rec.VRP.Announced, "-", rec.VRP.Withdrawn,
		rec.VRP.TotalBefore, arrow, rec.VRP.TotalAfter)
	fmt.Fprintf(w, "  %-8s%9d%9d%9d   %d %s %d\n", "ASPA", rec.ASPA.Added, rec.ASPA.Changed, rec.ASPA.Removed,
		rec.ASPA.TotalBefore, arrow, rec.ASPA.TotalAfter)
	vrpList(w, "VRPs withdrawn", rec.VRP.WithdrawnItems, rec.VRP.Withdrawn)
	vrpList(w, "VRPs announced", rec.VRP.AnnouncedItems, rec.VRP.Announced)
	if n := rec.ASPA.Added + rec.ASPA.Changed + rec.ASPA.Removed; n > 0 {
		fmt.Fprintf(w, "  ASPA records (%d%s):\n", n, firstText(len(rec.ASPA.Items), n))
		for _, it := range rec.ASPA.Items {
			var parts []string
			for _, p := range it.ProvidersAdded {
				parts = append(parts, fmt.Sprintf("+AS%d", p))
			}
			for _, p := range it.ProvidersRemoved {
				parts = append(parts, fmt.Sprintf("-AS%d", p))
			}
			fmt.Fprintf(w, "    AS%-11d %-8s %s (%d %s %d providers)\n", it.CustomerASN, it.Change,
				strings.Join(parts, " "), it.ProvidersBeforeCount, arrow, it.ProvidersAfterCount)
		}
	}
	fmt.Fprintln(w)

	m := r.Masked
	fmt.Fprintln(w, "  MASKED (changed at this cache, union unchanged: another cache still holds it)")
	switch {
	case len(m.Items) == 0 && m.CachesCompared == 0:
		fmt.Fprintln(w, "    none   (no other cache synced: nothing to compare)")
	case maskedCount(r) == 0:
		fmt.Fprintln(w, "    none")
	}
	for _, it := range m.Items {
		what := fmt.Sprintf("ASPA AS%d", it.CustomerASN)
		if it.VRP != nil {
			what = fmt.Sprintf("%s max /%d AS%d", it.VRP.Prefix, it.VRP.MaxLength, it.VRP.ASN)
		}
		verb := map[string]string{"vrp_withdrawn": "withdrawn here", "vrp_announced": "announced here", "aspa": "changed here"}[it.Kind]
		fmt.Fprintf(w, "    %-36s %s, still held by %s\n", what, verb, strings.Join(it.HeldBy, ", "))
	}
	if n := maskedCount(r); n > len(m.Items) {
		fmt.Fprintf(w, "    … %d more\n", n-len(m.Items))
	}
	fmt.Fprintln(w)

	im := r.Impact
	attr := "exact (this update had its pass to itself)"
	if len(im.SharedWith) > 0 {
		attr = "exact (its pass also took " + strings.Join(im.SharedWith, ", ") + ")"
		if im.Attribution == impact.AttributionShared {
			attr = "shared: some routes another update of the pass could have moved too (" + strings.Join(im.SharedWith, ", ") + ")"
		}
	}
	fmt.Fprintf(w, "  ROUTE IMPACT   attribution: %s\n", attr)
	routes := "routes"
	if im.RoutesChanged == 1 {
		routes = "route"
	}
	fmt.Fprintf(w, "  %d %s changed (%d in the default view); %s pass checked %d of %d candidates in %s\n",
		im.RoutesChanged, routes, im.DefaultViewRoutesChanged, im.Pass.Mode, im.Pass.Revalidated, im.Pass.Candidates,
		time.Duration(im.Pass.TookNs).Round(time.Microsecond))
	c := im.Classes
	fmt.Fprintf(w, "    coverage_lost %d   newly_invalid %d   coverage_gained %d   invalid_cleared %d\n",
		c.CoverageLost, c.NewlyInvalid, c.CoverageGained, c.InvalidCleared)
	if len(im.Transitions) == 0 {
		fmt.Fprintln(w, "    no route changed ROV state, ASPA state or posture")
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for _, t := range im.Transitions {
		fmt.Fprintf(tw, "    %s\t%d\n", transitionText(t), t.Routes)
	}
	tw.Flush()
	approx := ""
	if im.TopListsApproximate {
		approx = " (approx.)"
	}
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "  RECORDS THAT MOVED THE MOST ROUTES%s\tCHANGE\tROUTES\n", approx)
	for _, v := range im.TopVRPs {
		fmt.Fprintf(tw, "  %s max /%d AS%d\t%s\t%d\n", v.VRP.Prefix, v.VRP.MaxLength, v.VRP.ASN, v.Change, v.Routes)
	}
	tw.Flush()
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "  ROUTER\tVRF\tPEER\tPEER AS\tROUTES\tRIBS\tTRANSITIONS")
	for _, p := range im.ByPeer {
		name := p.RouterName
		if name == "" {
			name = p.Router
		}
		var ts []string
		for _, t := range p.Transitions {
			ts = append(ts, fmt.Sprintf("%s: %d", transitionText(t), t.Routes))
		}
		peer := p.Peer
		if p.PeerType == "loc-rib" {
			peer = "loc-rib"
		}
		fmt.Fprintf(tw, "  %s\t%s\t%s\tAS%d\t%d\t%s\t%s\n", name, scope.DisplayVRF(p.VRF, p.PeerDistinguisher), peer, p.PeerASN,
			p.RoutesChanged, ribsText(p.ByRIB), strings.Join(ts, "; "))
	}
	tw.Flush()
	if len(im.ByVRF) > 0 {
		var vs []string
		for _, v := range im.ByVRF {
			vs = append(vs, fmt.Sprintf("%s %d", v.VRF, v.Routes))
		}
		fmt.Fprintf(w, "  by VRF: %s\n", strings.Join(vs, ", "))
	}
	fmt.Fprintln(w)
	tw = tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintf(tw, "  TOP PREFIXES%s\tORIGIN\tROUTES\tTRANSITIONS\n", approx)
	for _, p := range im.TopPrefixes {
		var ts []string
		for _, l := range p.Transitions {
			ts = append(ts, strings.Replace(strings.Replace(l, ":", " ", 1), "->", arrow, 1))
		}
		fmt.Fprintf(tw, "  %s\tAS%d\t%d\t%s\n", p.Prefix, p.OriginASN, p.Routes, strings.Join(ts, "; "))
	}
	tw.Flush()
	var asns []string
	for _, a := range im.TopOriginASNs {
		asns = append(asns, fmt.Sprintf("AS%d (%d)", a.ASN, a.Routes))
	}
	fmt.Fprintf(w, "\n  TOP ORIGIN ASNS%s  %s\n", approx, strings.Join(asns, ", "))
	if im.ListsTruncated {
		fmt.Fprintln(w, "  (lists show the top entries only)")
	}
}

func vrpList(w io.Writer, label string, items []impact.VRP, total int) {
	if total == 0 {
		return
	}
	fmt.Fprintf(w, "  %s (%d%s):\n", label, total, firstText(len(items), total))
	width := 24
	for _, it := range items {
		width = max(width, len(it.Prefix)+1)
	}
	for _, it := range items {
		fmt.Fprintf(w, "    %-*s max /%-4d AS%d\n", width, it.Prefix, it.MaxLength, it.ASN)
	}
}

func firstText(shown, total int) string {
	if shown < total {
		return fmt.Sprintf(", first %d", shown)
	}
	return ""
}

func maskedCount(r *impact.Record) int {
	return r.Masked.VRPWithdrawnStillHeld + r.Masked.VRPAnnouncedAlreadyHeld + r.Masked.ASPAMasked
}

func transitionText(t impact.Transition) string {
	return t.Dimension + " " + t.From + arrow + t.To
}

func sessionText(r *impact.Record) string {
	if r.SessionChanged && r.PreviousSessionID != nil {
		return fmt.Sprintf("%d%s%d", *r.PreviousSessionID, arrow, r.SessionID)
	}
	return strconv.Itoa(int(r.SessionID))
}

func serialText(r *impact.Record) string {
	from := "-"
	if r.SerialFrom != nil {
		from = strconv.FormatUint(uint64(*r.SerialFrom), 10)
	}
	return from + arrow + strconv.FormatUint(uint64(r.SerialTo), 10)
}

func syncText(r *impact.Record) string {
	switch {
	case r.SyncType == nil:
		return r.Cause
	case r.FullSyncReason != nil && r.Cause != "" && r.Cause != "rtr_update":
		return *r.SyncType + " (" + *r.FullSyncReason + ", " + r.Cause + ")"
	case r.FullSyncReason != nil:
		return *r.SyncType + " (" + *r.FullSyncReason + ")"
	}
	return *r.SyncType
}

func ribsText(m map[string]int) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, fmt.Sprintf("%s:%d", k, m[k]))
	}
	return strings.Join(parts, ", ")
}
