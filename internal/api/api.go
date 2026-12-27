package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/bmp"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/metrics"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/peergroup"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/routetable"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/rtr/store"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/validation/rov"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/vrf"
)

// RouteResponse is a single route in API output.
type RouteResponse struct {
	Prefix string `json:"prefix"`
	// Router is the monitored router (its BMP session's source address);
	// RouterName its Initiation sysName, when known.
	Router     string `json:"router"`
	RouterName string `json:"router_name,omitempty"`
	// VRF is the peer instance's VRF: a configured vrfs name, global for
	// distinguisher 0, or "" when no configured VRF names its RD, which
	// PeerDistinguisher then still gives.
	VRF               string `json:"vrf"`
	PeerDistinguisher string `json:"peer_distinguisher,omitempty"` // the peer's VRF RD; omitted for global peers
	// PeerType is the BMP peer type: global, rd, local or loc-rib. A
	// loc-rib route is the router's selected best path; its peer is the
	// zero address and its peer_asn the router's own AS (RFC 9069).
	PeerType string `json:"peer_type"`
	PeerAddr string `json:"peer"`
	PeerASN  uint32 `json:"peer_asn"`
	// PeerGroups are the peer-groups entries the route's peer matched, in
	// config order; omitted when it matched none. raven explain says which
	// of them supplied each setting.
	PeerGroups []string `json:"peer_groups,omitempty"`
	PathID     uint32   `json:"path_id,omitempty"` // ADD-PATH path identifier
	// RIB is the route's RIB: adj-rib-in-pre, adj-rib-in-post, loc-rib,
	// adj-rib-out-pre or adj-rib-out-post.
	RIB       string   `json:"rib"`
	OriginASN uint32   `json:"origin_asn"`
	ASPath    []uint32 `json:"as_path"`
	NextHop   string   `json:"next_hop"`
	// Communities and LargeCommunities are the route's BGP communities, as
	// "65535:666" (RFC 1997) and "6695:1911:172" (RFC 8092).
	Communities      []string `json:"communities,omitempty"`
	LargeCommunities []string `json:"large_communities,omitempty"`
	ROV              string   `json:"rov"`
	ROVReason        string   `json:"rov_reason,omitempty"`
	// ROVReasonCode is why the route has its ROV state: valid, not_found,
	// invalid_length, invalid_origin, invalid_as0 or invalid_as_set.
	// Omitted for a route restored from a snapshot and not yet revalidated.
	ROVReasonCode string `json:"rov_reason_code,omitempty"`
	// ValidatedOrigin is the AS ROV validated the route as, when that is
	// not origin_asn: a private origin replaced per the peer groups'
	// private-origin-as and private-origin-mode (rov_reason says why).
	// Omitted otherwise.
	ValidatedOrigin uint32 `json:"validated_origin,omitempty"`
	// ROVVRPs are the VRPs covering the route, split as Routinator's
	// validity API splits them, and ROVDecidingVRP the one ROVReason names.
	// Both are looked up in the VRP store when the route is listed, not
	// stored with it.
	ROVVRPs        *ROVVRPsResponse `json:"rov_vrps,omitempty"`
	ROVDecidingVRP *VRPResponse     `json:"rov_deciding_vrp,omitempty"`
	ASPA           string           `json:"aspa"`
	// ASPAProcedure is upstream or downstream; ASPAProcedureSource says
	// where it came from: config-address or config-asn (aspa-peers),
	// peer-group, or default.
	ASPAProcedure       string `json:"aspa_procedure"`
	ASPAProcedureSource string `json:"aspa_procedure_source"`
	ASPAReason          string `json:"aspa_reason,omitempty"`
	// ASPAFailingHop is the hop that made ASPA Invalid, if one did.
	ASPAFailingHop *FailingHopResponse `json:"aspa_failing_hop,omitempty"`
	Posture        string              `json:"posture"`
	// Timestamp is when the route was received (types.Route.Timestamp),
	// RFC 3339 in UTC; "" if unknown.
	Timestamp string `json:"timestamp"`
	// Source, on watch events only, is what changed the route: "bmp" (an
	// announcement) or "rtr" (revalidation after an RTR update).
	Source string `json:"source,omitempty"`
}

// VRPResponse is one VRP in API output.
type VRPResponse struct {
	Prefix    string `json:"prefix"`
	ASN       uint32 `json:"asn"`
	MaxLength uint8  `json:"max_length"`
}

// ROVVRPsResponse lists the VRPs covering a route: Matched have its origin
// AS and allow its prefix length; UnmatchedAS name another AS (AS0
// included, and every VRP when the origin is NONE or not known);
// UnmatchedLength have its origin AS but a maxLength shorter than its
// prefix. Each list holds at most MaxVRPTrace entries; a list cut short
// has its full length in the matching _count field, which is omitted
// otherwise.
type ROVVRPsResponse struct {
	Matched              []VRPResponse `json:"matched"`
	UnmatchedAS          []VRPResponse `json:"unmatched_as"`
	UnmatchedLength      []VRPResponse `json:"unmatched_length"`
	MatchedCount         int           `json:"matched_count,omitempty"`
	UnmatchedASCount     int           `json:"unmatched_as_count,omitempty"`
	UnmatchedLengthCount int           `json:"unmatched_length_count,omitempty"`
}

// MaxVRPTrace is how many VRPs each rov_vrps list shows at most. A prefix
// under a large aggregate can be covered by hundreds of VRPs.
const MaxVRPTrace = 16

// vrpList is vrps in API output, cut to MaxVRPTrace, and their count if it
// was cut (0 if not). It is never nil, so an empty list is [] in JSON.
func vrpList(vrps []types.VRP) ([]VRPResponse, int) {
	n := 0
	if len(vrps) > MaxVRPTrace {
		n = len(vrps)
		vrps = vrps[:MaxVRPTrace]
	}
	out := make([]VRPResponse, len(vrps))
	for i, v := range vrps {
		out[i] = vrpResponse(v)
	}
	return out, n
}

func vrpResponse(v types.VRP) VRPResponse {
	return VRPResponse{Prefix: v.Prefix.String(), ASN: v.ASN, MaxLength: v.MaxLength}
}

// FailingHopResponse is the customer→provider hop that failed ASPA: the
// customer's ASPA record does not list the provider.
type FailingHopResponse struct {
	CustomerASN uint32 `json:"customer_asn"`
	ProviderASN uint32 `json:"provider_asn"`
}

// PeerResponse is a BMP peer in API output: one peer on one router, in one
// instance.
type PeerResponse struct {
	Router     string `json:"router"`
	RouterName string `json:"router_name,omitempty"`
	// VRF is as in RouteResponse.
	VRF               string `json:"vrf"`
	PeerDistinguisher string `json:"peer_distinguisher,omitempty"`
	// PeerType is the BMP peer type: global, rd, local or loc-rib. A
	// loc-rib peer is the router's Loc-RIB instance (RFC 9069), with the
	// zero address; TableName is its VRF/Table Name, "global" for the
	// default instance.
	PeerType  string `json:"peer_type"`
	TableName string `json:"table_name,omitempty"`
	Addr      string `json:"addr"`
	ASN       uint32 `json:"asn"`
	RouterID  string `json:"router_id"`
	// LocalRole and RemoteRole are omitted for a side that announced no
	// BGP Role (RFC 9234), and on iBGP sessions and Loc-RIB instances.
	LocalRole  string `json:"local_role,omitempty"`
	RemoteRole string `json:"remote_role,omitempty"`
	// RoleMismatch is set when the neighbor-role configured for the peer
	// is not the one its BGP Roles give.
	RoleMismatch *RoleMismatchResponse `json:"role_mismatch,omitempty"`
	State        string                `json:"state"`
	// RouteCount is the peer's routes in the default view: Adj-RIB-In
	// pre-policy for a BGP peer, comparable to what the router reports as
	// received, Loc-RIB for a Loc-RIB instance. RoutesByRIB breaks every
	// RIB down, inbound and outbound apart.
	RouteCount  uint64            `json:"route_count"`
	RoutesByRIB map[string]uint64 `json:"routes_by_rib,omitempty"`
	UpSince     string            `json:"up_since"`
	LastMsg     string            `json:"last_msg"`
	// MalformedInput says an UPDATE from the peer was malformed in a way
	// RFC 7606 answers with a session reset: RAVEN withdrew what it could
	// parse and expects the router's Peer Down. MalformedReason is the
	// raven_bmp_malformed_updates_total reason, MalformedSince when.
	MalformedInput  bool   `json:"malformed_input,omitempty"`
	MalformedReason string `json:"malformed_reason,omitempty"`
	MalformedSince  string `json:"malformed_since,omitempty"`
}

// RoleMismatchResponse is a peer's configured neighbor-role (Source says
// where it comes from: config-address, config-asn or peer-group, with
// PeerGroup the group) and the different one its BGP Roles give. ASPA
// verification uses the configured one.
type RoleMismatchResponse struct {
	Configured string `json:"configured"`
	Source     string `json:"source"`
	PeerGroup  string `json:"peer_group,omitempty"`
	Negotiated string `json:"negotiated"`
}

// StatusResponse is the system health API output.
type StatusResponse struct {
	Version    string                   `json:"version"`
	Uptime     string                   `json:"uptime"`
	BMP        []PeerResponse           `json:"bmp_peers"`
	RTR        RTRStatusResponse        `json:"rtr"`
	RouteTable RouteTableStatusResponse `json:"route_table"`
}

// RTRStatusResponse is RTR cache health.
type RTRStatusResponse struct {
	VRPCount  uint64 `json:"vrp_count"`
	Serial    uint32 `json:"serial"`
	SessionID uint16 `json:"session_id"`
}

// RouteTableStatusResponse is route table summary.
type RouteTableStatusResponse struct {
	// TotalRoutes and ByPosture count the default view's routes, the RIBs
	// DefaultView names (adj-rib-in-pre and loc-rib), as route queries
	// list them. ByRIB counts every RIB that has routes, inbound and
	// outbound apart.
	TotalRoutes uint64            `json:"total_routes"`
	DefaultView []string          `json:"default_view"`
	ByPosture   map[string]uint64 `json:"by_posture"`
	ByRIB       map[string]uint64 `json:"by_rib"`
	// ByVRF counts the default view's routes per VRF: every configured
	// name, global and unnamed (the RDs no configured VRF names), each
	// present, 0 included.
	ByVRF map[string]uint64 `json:"by_vrf"`
}

// WatchEvent is a streaming event for raven watch.
type WatchEvent struct {
	Type  string        `json:"type"` // "route"
	Route RouteResponse `json:"route"`
}

// Server is the HTTP/JSON API server.
type Server struct {
	table *routetable.Table
	// bmpPeers lists the BMP peers: the BMP listener in production.
	bmpPeers peerLister
	// routers names the monitored routers: the BMP listener in production.
	routers  routerDirectory
	vrpStore *store.VRPStore
	// rov explains listed routes' ROV (rov_vrps): the validation engine in
	// raven serve, so that it is off while ROV is; nil without a VRP store.
	rov ROVExplainer
	// profiles resolves each route's peer-group profile (SetPeerProfiler);
	// nil, none.
	profiles PeerProfiler
	// roles finds peers' role_mismatch (SetRoleChecker); nil leaves it out.
	roles RoleChecker
	// explainer serves /api/v1/routes/explain; nil answers 501.
	explainer RouteExplainer
	// impact serves /api/v1/rtr/impact; nil answers 501.
	impact ImpactSource
	// vrfs names peer instances' VRFs; nil when no VRFs are configured.
	vrfs      *vrf.Resolver
	log       *slog.Logger
	version   string
	startTime time.Time
	mux       *http.ServeMux
	timeouts  timeouts
	// marshalRoute encodes one route of an /api/v1/routes answer:
	// json.MarshalIndent, replaced by tests to fail mid-answer.
	marshalRoute func(v any, prefix, indent string) ([]byte, error)

	// Watch subscribers
	watchMu   sync.RWMutex
	watchSubs map[chan RouteResponse]*watcher
}

// watchBuffer is how many events a watcher's buffer holds. A revalidation
// pass after one RTR update notifies its changes back to back, so the buffer
// takes a burst well past events.rtr-bulk-threshold's default (100) from a
// watcher that is reading; beyond it events are dropped and counted.
const watchBuffer = 1024

// watcher is one watch subscriber: its filter, whether its buffer is
// overflowing (events being dropped), how many it has dropped in the
// current overflow episode (dropped, which the caught-up log reports and
// resets), and how many since its stream started (droppedTotal, which its
// heartbeats carry). NotifyRoute updates the counts under the read lock,
// hence the atomics.
type watcher struct {
	filter       routeFilter
	overflowing  atomic.Bool
	dropped      atomic.Uint64
	droppedTotal atomic.Uint64
}

// peerLister lists the BMP peers.
type peerLister interface {
	GetPeers() []bmp.Peer
}

// NewServer creates an API server.
func NewServer(table *routetable.Table, bmpListen *bmp.Listener, vrpStore *store.VRPStore, log *slog.Logger, version string) *Server {
	s := &Server{
		table:     table,
		vrpStore:  vrpStore,
		log:       log.With("subsystem", "api"),
		version:   version,
		startTime: time.Now(),
		watchSubs: make(map[chan RouteResponse]*watcher),
		mux:       http.NewServeMux(),
		timeouts:  defaultTimeouts,

		marshalRoute: json.MarshalIndent,
	}
	if bmpListen != nil {
		s.bmpPeers = bmpListen
		s.routers = bmpListen
	}
	if vrpStore != nil {
		s.rov = annotatorExplainer{rov.NewAnnotator(vrpStore)}
	}
	s.mux.HandleFunc("/api/v1/routes", s.handleRoutes)
	s.mux.HandleFunc("/api/v1/routes/explain", s.handleExplain)
	s.mux.HandleFunc("/api/v1/peers", s.handlePeers)
	s.mux.HandleFunc("/api/v1/status", s.handleStatus)
	s.mux.HandleFunc("/api/v1/watch", s.handleWatch)
	s.mux.HandleFunc("/api/v1/rtr/impact", s.handleImpact)
	s.mux.HandleFunc("/api/v1/rov", s.handleROV)
	return s
}

// NotifyRoute sends a route to all watch subscribers.
func (s *Server) NotifyRoute(route *types.Route) { s.NotifyRouteFrom(route, "") }

// NotifyRouteFrom sends a route to all watch subscribers, with the source of
// its change ("bmp" or "rtr", the event's source field). It never blocks: a
// subscriber whose buffer is full misses the event, which
// raven_watch_events_dropped_total counts; it is logged once when the
// subscriber starts dropping and once when it catches up.
func (s *Server) NotifyRouteFrom(route *types.Route, source string) {
	s.watchMu.RLock()
	defer s.watchMu.RUnlock()
	if len(s.watchSubs) == 0 {
		return // nobody is watching: don't build the response
	}
	var rr RouteResponse
	built := false
	for ch, w := range s.watchSubs {
		if !w.filter.match(route) {
			continue
		}
		if !built {
			rr, built = s.routeResponse(route, s.routerName(route.Router)), true
			rr.Source = source
		}
		select {
		case ch <- rr:
			if w.overflowing.Load() && w.overflowing.CompareAndSwap(true, false) {
				s.log.Info("watch subscriber caught up", "dropped", w.dropped.Swap(0))
			}
		default:
			metrics.WatchEventsDroppedTotal.Inc()
			w.dropped.Add(1)
			w.droppedTotal.Add(1)
			if w.overflowing.CompareAndSwap(false, true) {
				s.log.Warn("watch subscriber is not reading fast enough; dropping its events until it catches up",
					"buffer", cap(ch))
			}
		}
	}
}

func (s *Server) Mux() *http.ServeMux { return s.mux }

// Start binds addr and runs the API server. Blocks until ctx is cancelled.
func (s *Server) Start(ctx context.Context, addr string) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	return s.Serve(ctx, ln)
}

// Serve runs the API server on ln. Blocks until ctx is cancelled.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	srv := s.httpServer(ctx)

	go func() {
		<-ctx.Done()
		srv.Close()
	}()

	s.log.Info("API server started", "addr", ln.Addr().String())
	if err := srv.Serve(ln); err != http.ErrServerClosed {
		return err
	}
	return nil
}

// SetVRFResolver sets what names peer instances' VRFs, for the vrf filter
// and the vrf field. raven serve passes the one built from its vrfs config.
func (s *Server) SetVRFResolver(r *vrf.Resolver) { s.vrfs = r }

// filterEnv is what the route and peer filters need to match a scope.
func (s *Server) filterEnv() filterEnv {
	e := filterEnv{vrfs: s.vrfs}
	if s.routers != nil {
		e.routerName = s.routers.RouterName
	}
	return e
}

func (s *Server) handleRoutes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := parseRouteFilter(q, s.filterEnv())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	page, err := parseRoutePage(q)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	routes := f.routes(s.table)
	if page.paged() {
		var more bool
		routes, more = page.cut(routes)
		if more {
			w.Header().Set("Link", nextLink(r, routes[len(routes)-1].Key()))
		}
	}

	names := map[netip.Addr]string{} // looked up once per router
	w.Header().Set("Content-Type", "application/json")
	sw := s.newStreamWriter(w, r)
	out := newJSONArrayWriter(sw, s.marshalRoute)
	for _, route := range routes {
		name, ok := names[route.Router]
		if !ok {
			name = s.routerName(route.Router)
			names[route.Router] = name
		}
		if err := out.Add(s.routeResponse(route, name)); err != nil {
			s.failRoutes(w, sw, out.n, err)
			return
		}
	}
	if err := out.Close(); err != nil {
		s.failRoutes(w, sw, out.n, err)
	}
}

// failRoutes ends an /api/v1/routes answer that failed after listing n
// routes. Before its first byte has gone out the status can still say so;
// after it, the 200 is sent and a cleanly ended body would pass for a
// complete answer, so the handler aborts: net/http closes the connection
// without the final chunk and the client reads an unexpected EOF.
func (s *Server) failRoutes(w http.ResponseWriter, sw *streamWriter, n int, err error) {
	var me *marshalError
	switch {
	case errors.As(err, &me):
		s.log.Error("routes answer failed", "routes_written", n, "error", err)
	case errors.Is(err, os.ErrDeadlineExceeded):
		s.log.Info("dropping routes client: it stopped reading", "stall", sw.stall, "routes_written", n)
	default: // the client closed or reset the connection
		s.log.Debug("routes client went away", "routes_written", n, "error", err)
	}
	if sw.sent == 0 {
		http.Error(w, "listing routes: "+err.Error(), http.StatusInternalServerError)
		return
	}
	panic(http.ErrAbortHandler)
}

func (s *Server) handlePeers(w http.ResponseWriter, r *http.Request) {
	sc, err := parseScope(r.URL.Query(), s.vrfs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	writeJSON(w, s.peerResponses(sc))
}

// peerResponses lists the BMP peers in sc (parseScope), each with the number
// of its routes the route table holds now: counted per router, per
// instance, per address.
func (s *Server) peerResponses(sc scope.Scope) []PeerResponse {
	var peers []bmp.Peer
	if s.bmpPeers != nil {
		peers = s.bmpPeers.GetPeers()
	}
	counts := s.table.PeerRouteCounts()
	env := s.filterEnv()
	resp := make([]PeerResponse, 0, len(peers))
	for _, p := range peers {
		ref := types.NewPeerRef(p.Router, p.Distinguisher, p.Addr)
		x := env.peerSubject(ref, p.PeerType, p.ASN)
		if !sc.Matches(x) {
			continue
		}
		var malformedSince string
		if p.MalformedInput {
			malformedSince = p.MalformedAt.Format(time.RFC3339)
		}
		c := counts[ref]
		resp = append(resp, PeerResponse{
			Router:            p.Router.String(),
			RouterName:        x.RouterName,
			VRF:               x.VRF,
			PeerDistinguisher: FormatRD(p.Distinguisher),
			PeerType:          types.PeerTypeName(p.PeerType),
			TableName:         p.TableName,
			Addr:              p.Addr.String(),
			ASN:               p.ASN,
			RouterID:          p.RouterID.String(),
			LocalRole:         p.LocalRole.String(),
			RemoteRole:        p.RemoteRole.String(),
			RoleMismatch:      s.roleMismatch(ref, p),
			State:             p.State,
			RouteCount:        defaultViewCount(c),
			RoutesByRIB:       ribCounts(c),
			UpSince:           p.UpSince.Format(time.RFC3339),
			LastMsg:           p.LastMsg.Format(time.RFC3339),
			MalformedInput:    p.MalformedInput,
			MalformedReason:   p.MalformedReason,
			MalformedSince:    malformedSince,
		})
	}
	return resp
}

// RoleChecker compares a peer's configured neighbor-role with the one its
// BGP Roles give (validation.Engine.RoleMismatch).
type RoleChecker interface {
	RoleMismatch(ref types.PeerRef, peerASN uint32, negotiated types.BGPRole) (validation.RoleMismatch, bool)
}

// SetRoleChecker sets where peers' role_mismatch comes from. raven serve
// passes the validation engine; without it no peer has one.
func (s *Server) SetRoleChecker(c RoleChecker) { s.roles = c }

func (s *Server) roleMismatch(ref types.PeerRef, p bmp.Peer) *RoleMismatchResponse {
	if s.roles == nil {
		return nil
	}
	m, ok := s.roles.RoleMismatch(ref, p.ASN, p.NeighborRole())
	if !ok {
		return nil
	}
	return &RoleMismatchResponse{Configured: m.Configured, Source: m.Source.String(), PeerGroup: m.Group, Negotiated: m.Negotiated.String()}
}

// routerDirectory maps monitored routers to their BMP Initiation sysNames.
type routerDirectory interface {
	RouterName(router netip.Addr) string
}

// routerName returns a router's BMP Initiation sysName, or "" if unknown.
func (s *Server) routerName(router netip.Addr) string {
	if s.routers == nil {
		return ""
	}
	return s.routers.RouterName(router)
}

// defaultViewCount adds up the counts of the default view's RIBs.
func defaultViewCount(c types.RIBCounts) uint64 {
	var n uint64
	for _, r := range types.DefaultView.RIBs() {
		n += c[r]
	}
	return n
}

// ribCounts names the non-zero RIB counts.
func ribCounts(c types.RIBCounts) map[string]uint64 {
	out := map[string]uint64{}
	for _, r := range types.AllRIBTypes {
		if c[r] != 0 {
			out[r.String()] = c[r]
		}
	}
	return out
}

// FormatRD renders a Peer Distinguisher as a route distinguisher; see
// types.FormatRD.
func FormatRD(rd uint64) string { return types.FormatRD(rd) }

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	postureCounts := s.table.CountByPosture()
	byPosture := make(map[string]uint64)
	for k, v := range postureCounts {
		byPosture[string(k)] = v
	}

	resp := StatusResponse{
		Version: s.version,
		Uptime:  time.Since(s.startTime).Round(time.Second).String(),
		RTR: RTRStatusResponse{
			VRPCount:  s.vrpStore.Count(),
			Serial:    s.vrpStore.Serial(),
			SessionID: s.vrpStore.SessionID(),
		},
	}
	byRIB := s.table.CountByRIB()
	resp.RouteTable = RouteTableStatusResponse{
		TotalRoutes: defaultViewCount(byRIB),
		DefaultView: types.DefaultView.Names(),
		ByPosture:   byPosture,
		ByRIB:       ribCounts(byRIB),
		ByVRF:       s.vrfCounts(),
	}

	sc, err := parseScope(r.URL.Query(), s.vrfs)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	resp.BMP = s.peerResponses(sc)

	writeJSON(w, resp)
}

// handleWatch streams route events via Server-Sent Events (SSE).
//
// Each event must be written within streamStallTimeout. A watcher whose
// event cannot be, because it stopped reading, is dropped: unsubscribed and
// disconnected. While it is stalled, events beyond its buffer are dropped
// and counted in raven_watch_events_dropped_total as for any slow watcher;
// dropping the watcher itself counts nothing, and the events still in its
// buffer are discarded with it.
//
// With ?heartbeat=N (seconds, held to 5..300; missing or 0: none), the
// stream also carries an `event: heartbeat` frame every N seconds, events
// or not, with when it was sent and how many events this watcher has lost
// since its stream started. Heartbeats are written by this loop, never
// through the event buffer, so they are never dropped; they go through the
// same stall timeout as events, so they cannot keep a dead client's
// stream open. A client that does not ask gets the stream unchanged.
func (s *Server) handleWatch(w http.ResponseWriter, r *http.Request) {
	if _, ok := w.(http.Flusher); !ok {
		http.Error(w, "streaming not supported", http.StatusInternalServerError)
		return
	}

	f, err := parseRouteFilter(r.URL.Query(), s.filterEnv())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	every, err := heartbeatInterval(r.URL.Query().Get("heartbeat"), s.timeouts.heartbeatMin, s.timeouts.heartbeatMax)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	if every > 0 {
		// The interval heartbeats come at, after the clamp: a client
		// times the stream out from this, and its absence tells a client
		// that this server sends none.
		w.Header().Set(HeartbeatIntervalHeader, strconv.Itoa(int(every/time.Second)))
	}

	ch := make(chan RouteResponse, watchBuffer)
	s.watchMu.Lock()
	sub := &watcher{filter: f}
	s.watchSubs[ch] = sub
	s.watchMu.Unlock()
	metrics.WatchSubscribers.Inc()

	defer func() {
		s.watchMu.Lock()
		delete(s.watchSubs, ch)
		s.watchMu.Unlock()
		metrics.WatchSubscribers.Dec()
		if sub.overflowing.Load() {
			s.log.Info("watch subscriber left while dropping events", "dropped", sub.dropped.Load())
		}
	}()
	sw := s.newStreamWriter(w, r)
	// Send the headers now: until the first event the client would
	// otherwise not know the watch had started.
	if err := sw.Flush(); err != nil {
		s.watchWriteFailed(sw, err)
		return
	}

	ctx := r.Context()
	var heartbeats <-chan time.Time // nil, never ready, without heartbeats
	if every > 0 {
		t := time.NewTicker(every)
		defer t.Stop()
		heartbeats = t.C
	}
	var event []byte
	for {
		select {
		case rr := <-ch:
			data, _ := json.Marshal(rr)
			event = append(append(append(event[:0], "data: "...), data...), "\n\n"...)
		case now := <-heartbeats:
			data, _ := json.Marshal(watchHeartbeat{SentAt: now.UTC(), DroppedEvents: sub.droppedTotal.Load()})
			event = append(append(append(event[:0], "event: heartbeat\ndata: "...), data...), "\n\n"...)
		case <-ctx.Done():
			return
		}
		if _, err := sw.Write(event); err != nil {
			s.watchWriteFailed(sw, err)
			return
		}
		if err := sw.Flush(); err != nil {
			s.watchWriteFailed(sw, err)
			return
		}
	}
}

// HeartbeatIntervalHeader is the watch response header that gives, in
// seconds, the interval the stream's heartbeats come at. It is sent only
// when the watch asked for heartbeats.
const HeartbeatIntervalHeader = "Raven-Heartbeat-Interval"

// watchHeartbeat is the data of a watch stream's heartbeat frame. SentAt
// encodes as RFC 3339 with nanoseconds.
type watchHeartbeat struct {
	SentAt        time.Time `json:"sent_at"`
	DroppedEvents uint64    `json:"dropped_events"`
}

// heartbeatInterval is a watch's ?heartbeat= value, in seconds, as an
// interval: 0 (no heartbeats) when it is missing or 0, otherwise held to
// least..most. A value that is not a non-negative integer is an error; one
// too large for a uint64 is held to most.
func heartbeatInterval(v string, least, most time.Duration) (time.Duration, error) {
	if v == "" {
		return 0, nil
	}
	n, err := strconv.ParseUint(v, 10, 64)
	if errors.Is(err, strconv.ErrRange) {
		return most, nil
	}
	if err != nil {
		return 0, fmt.Errorf("invalid heartbeat %q: want a whole number of seconds", v)
	}
	if n == 0 {
		return 0, nil
	}
	if n > uint64(most/time.Second) {
		return most, nil
	}
	return max(time.Duration(n)*time.Second, least), nil
}

// watchWriteFailed logs why a watcher's stream ended on a failed write.
func (s *Server) watchWriteFailed(sw *streamWriter, err error) {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		s.log.Warn("dropping watch subscriber: it stopped reading", "stall", sw.stall)
		return
	}
	s.log.Debug("watch subscriber went away", "error", err)
}

// routeToResponse is r in API output; routerName is its router's sysName,
// "" if unknown.
func routeToResponse(r *types.Route, routerName string) RouteResponse {
	rr := RouteResponse{
		Prefix:            r.Prefix.String(),
		Router:            r.Router.String(),
		RouterName:        routerName,
		PeerDistinguisher: FormatRD(r.PeerDistinguisher),
		PeerType:          types.PeerTypeName(r.PeerType),
		PeerAddr:          r.PeerAddr.String(),
		PeerASN:           r.PeerASN,
		PathID:            r.PathID,
		RIB:               r.RIBType.String(),
		OriginASN:         r.OriginASN(),
		ASPath:            r.ASPath,
		NextHop:           r.NextHop.String(),
		ROV:               r.ROV.State.String(),
		ROVReason:         r.ROV.Reason,
		ROVReasonCode:     r.ROV.Code.String(),
		ValidatedOrigin:   r.ROV.ValidatedOrigin,
		ASPA:              r.ASPA.State.String(),

		ASPAProcedure:       r.ASPA.Procedure.String(),
		ASPAProcedureSource: r.ASPA.ProcedureSource.String(),
		ASPAReason:          r.ASPA.Reason,
		Posture:             string(types.PostureOf(r)), // pending if not validated yet
	}
	if !r.Timestamp.IsZero() {
		rr.Timestamp = r.Timestamp.UTC().Format(time.RFC3339)
	}
	if h := r.ASPA.FailingHop; h != nil {
		rr.ASPAFailingHop = &FailingHopResponse{CustomerASN: h.CustomerASN, ProviderASN: h.ProviderASN}
	}
	for _, c := range r.Communities {
		rr.Communities = append(rr.Communities, c.String())
	}
	for _, c := range r.LargeCommunities {
		rr.LargeCommunities = append(rr.LargeCommunities, c.String())
	}
	return rr
}

// routeResponse is routeToResponse with the route's VRP trace (rov_vrps,
// rov_deciding_vrp) looked up in the VRP store now.
func (s *Server) routeResponse(r *types.Route, routerName string) RouteResponse {
	rr := routeToResponse(r, routerName)
	rr.VRF = s.vrfs.Of(r)
	if s.profiles != nil {
		rr.PeerGroups = s.profiles.Profile(r).Groups
	}
	if s.rov != nil {
		if e, ok := s.rov.ExplainROV(r); ok {
			addVRPTrace(&rr, e)
		}
	}
	return rr
}

// ROVExplainer lists the VRPs covering a route for its VRP trace, or
// reports false when ROV was not run on it (validation.Engine.ExplainROV).
type ROVExplainer interface {
	ExplainROV(*types.Route) (rov.Explanation, bool)
}

// SetROVExplainer replaces the VRP trace's source, so that it follows the
// validation engine's ROV switch. raven serve passes its engine.
func (s *Server) SetROVExplainer(e ROVExplainer) { s.rov = e }

// PeerProfiler resolves a route's peer-group profile: the groups its peer
// matched and the settings they supply (validation.Engine.Profile).
type PeerProfiler interface {
	Profile(*types.Route) peergroup.Profile
}

// SetPeerProfiler sets where routes' peer_groups come from. raven serve
// passes its engine.
func (s *Server) SetPeerProfiler(p PeerProfiler) { s.profiles = p }

// annotatorExplainer explains every route against a VRP store: the VRP
// trace without a validation engine, ROV always on.
type annotatorExplainer struct{ a *rov.Annotator }

func (x annotatorExplainer) ExplainROV(r *types.Route) (rov.Explanation, bool) {
	return x.a.Explain(r), true
}

// addVRPTrace sets rr's rov_vrps and rov_deciding_vrp from e.
func addVRPTrace(rr *RouteResponse, e rov.Explanation) {
	var t ROVVRPsResponse
	t.Matched, t.MatchedCount = vrpList(e.Matched)
	t.UnmatchedAS, t.UnmatchedASCount = vrpList(e.UnmatchedAS)
	t.UnmatchedLength, t.UnmatchedLengthCount = vrpList(e.UnmatchedLength)
	rr.ROVVRPs = &t
	if e.HasDeciding {
		v := vrpResponse(e.Deciding)
		rr.ROVDecidingVRP = &v
	}
}

func writeJSON(w http.ResponseWriter, v interface{}) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.Encode(v) //nolint:errcheck
}

// jsonArrayWriter writes an indented JSON array one element at a time, so
// that the memory an answer takes does not grow with its length.
type jsonArrayWriter struct {
	bw      *bufio.Writer
	marshal func(v any, prefix, indent string) ([]byte, error)
	n       int // elements written
}

func newJSONArrayWriter(w io.Writer, marshal func(v any, prefix, indent string) ([]byte, error)) *jsonArrayWriter {
	// Larger than net/http's own 4 KiB buffer, so that each HTTP chunk
	// carries tens of routes rather than a few.
	return &jsonArrayWriter{bw: bufio.NewWriterSize(w, 32<<10), marshal: marshal}
}

// marshalError is an element that could not be encoded, as opposed to a
// write that failed.
type marshalError struct{ err error }

func (e *marshalError) Error() string { return "encode route: " + e.err.Error() }
func (e *marshalError) Unwrap() error { return e.err }

// Add writes v as the array's next element: a *marshalError if v cannot
// be encoded, the write's error once the answer cannot be written, as when
// the client has gone or stopped reading.
func (a *jsonArrayWriter) Add(v any) error {
	b, err := a.marshal(v, "  ", "  ")
	if err != nil {
		return &marshalError{err}
	}
	sep := ",\n  "
	if a.n == 0 {
		sep = "[\n  "
	}
	a.bw.WriteString(sep) //nolint:errcheck // bufio.Writer keeps the error for the Write below
	if _, err := a.bw.Write(b); err != nil {
		return err
	}
	a.n++
	return nil
}

// Close ends the array and flushes it.
func (a *jsonArrayWriter) Close() error {
	end := "\n]\n"
	if a.n == 0 {
		end = "[]\n"
	}
	a.bw.WriteString(end) //nolint:errcheck // bufio.Writer keeps the error for Flush
	return a.bw.Flush()
}

func httpError(w http.ResponseWriter, err error, code int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{"error": err.Error()}) //nolint:errcheck
}

// vrfCounts counts the default view's routes per VRF label (vrf.Label):
// every configured VRF, global and unnamed, each present. It reads the
// table's per-peer counts, not its routes.
func (s *Server) vrfCounts() map[string]uint64 {
	out := make(map[string]uint64)
	for _, l := range s.vrfs.Labels() {
		out[l] = 0
	}
	for p, c := range s.table.PeerRouteCounts() {
		out[vrf.Label(s.vrfs.OfPeer(p))] += defaultViewCount(c)
	}
	return out
}
