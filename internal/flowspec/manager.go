package flowspec

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"sync"
	"time"

	api "github.com/osrg/gobgp/v4/api"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
)

// Sentinel errors returned by Manager methods.
var (
	// ErrMaxRulesExceeded is returned when the active rule count is at capacity.
	ErrMaxRulesExceeded = errors.New("flowspec: max active rules exceeded")
	// ErrDuplicate is returned when a non-expired rule for the same key exists.
	ErrDuplicate = errors.New("flowspec: rule already active for this prefix")
	// ErrApprovalDenied is returned, with the reason, when the approval webhook
	// rejects injection or does not answer in time.
	ErrApprovalDenied = errors.New("flowspec: injection denied by approval webhook")
	// ErrNilClient is returned when a rule is to go live with no GoBGP client.
	ErrNilClient = errors.New("flowspec: no GoBGP client configured")
	// ErrNotFound is returned when a rule key is not in the registry.
	ErrNotFound = errors.New("flowspec: rule not found in registry")
	// ErrBusy is returned when a rule is toggled while it waits for approval,
	// or while another toggle of it is in progress.
	ErrBusy = errors.New("flowspec: rule is waiting for approval or already being toggled")
	// ErrExpired is returned when a rule expired before it could go live, be it
	// before its approval was asked for or while it waited for it.
	ErrExpired = errors.New("flowspec: rule has expired")
)

// gobgpTimeout bounds a GoBGP call that no longer follows its caller's context.
// Shutdown waits for it, so it is short.
const gobgpTimeout = 5 * time.Second

// ManagerConfig configures a Flowspec Manager.
type ManagerConfig struct {
	// GoBGPAddress is the GoBGP gRPC management endpoint. When empty, no GoBGP
	// client is created and no rule can go live (ErrNilClient).
	GoBGPAddress string
	// MaxRules is the maximum number of concurrently active rules (default 100; 0 = unlimited).
	MaxRules int
	// DefaultTTL is the lifetime of each injected rule (default 1h).
	DefaultTTL time.Duration
	// DefaultAction is the Flowspec action applied when none is specified (default "drop").
	DefaultAction FlowspecRuleAction
	// DryRun logs rules without injecting them into GoBGP.
	DryRun bool
	// ReaperInterval is how often the reaper scans for expired rules (default 30s).
	ReaperInterval time.Duration
	// ApprovalWebhook is an optional URL to POST for the approval of each new
	// rule, and again when a dry-run rule is toggled live; empty = no approval step.
	ApprovalWebhook string
	// ApprovalTimeout is the HTTP timeout for each approval webhook call (default 10s).
	ApprovalTimeout time.Duration
}

// Manager implements the Flowspec lifecycle: inject, track, reap expired rules.
// It is safe for concurrent use.
type Manager struct {
	cfg      ManagerConfig
	registry *Registry
	gobgp    api.GoBgpServiceClient // nil if GoBGPAddress was empty
	conn     *grpc.ClientConn       // nil if GoBGPAddress was empty
	logger   *slog.Logger
	mu       sync.Mutex // serialises the Len-check + registry.Add in Inject

	gobgpTimeout time.Duration // the constant above, shortened by tests
}

// NewManager constructs a Manager from cfg. If cfg.GoBGPAddress is non-empty
// it dials the GoBGP gRPC endpoint regardless of cfg.DryRun, so that toggling
// dry-run live later succeeds.
func NewManager(cfg ManagerConfig, logger *slog.Logger) (*Manager, error) {
	if cfg.DefaultTTL == 0 {
		cfg.DefaultTTL = time.Hour
	}
	if cfg.MaxRules == 0 {
		cfg.MaxRules = 100
	}
	if cfg.DefaultAction == "" {
		cfg.DefaultAction = FlowspecActionDrop
	}
	if cfg.ReaperInterval == 0 {
		cfg.ReaperInterval = 30 * time.Second
	}
	if cfg.ApprovalTimeout == 0 {
		cfg.ApprovalTimeout = 10 * time.Second
	}

	m := &Manager{
		cfg:      cfg,
		registry: NewRegistry(),
		logger:   logger,

		gobgpTimeout: gobgpTimeout,
	}

	if cfg.GoBGPAddress != "" {
		conn, err := grpc.NewClient(cfg.GoBGPAddress,
			grpc.WithTransportCredentials(insecure.NewCredentials()))
		if err != nil {
			return nil, fmt.Errorf("flowspec: dial GoBGP at %s: %w", cfg.GoBGPAddress, err)
		}
		m.conn = conn
		m.gobgp = api.NewGoBgpServiceClient(conn)
	}

	return m, nil
}

// Inject adds rule to the registry and injects it into GoBGP, once the
// approval webhook, if one is configured, has approved it.
// Returns ErrMaxRulesExceeded, ErrDuplicate, ErrApprovalDenied, ErrExpired,
// ErrNilClient, or nil.
// On GoBGP or approval errors the rule is removed from the registry before returning.
func (m *Manager) Inject(ctx context.Context, rule *FlowspecRule) error {
	// Reflect the manager's dry-run mode on the rule so the registry, API,
	// and CLI all see the true state. A per-rule rule.DryRun=true override
	// is preserved when cfg.DryRun is false.
	if m.cfg.DryRun {
		rule.DryRun = true
	}

	// An expired rule for the same key may still be in GoBGP. It is withdrawn
	// first: once replaced in the registry, it would never be.
	key := rule.CanonicalKey()
	m.reap(ctx, key)

	// Phase 1: atomic limit check + registry insertion. The rule is held
	// until phase 2 ends: toggled live before its approval is refused, it
	// would stay in GoBGP with no registry entry left to expire it.
	m.mu.Lock()
	if m.cfg.MaxRules > 0 && m.registry.Len() >= m.cfg.MaxRules {
		m.mu.Unlock()
		return ErrMaxRulesExceeded
	}
	if !m.registry.Add(rule) {
		m.mu.Unlock()
		return ErrDuplicate
	}
	m.mu.Unlock()

	// Phase 2: approval, then injection unless in dry-run (no lock held for
	// I/O). A dry-run rule is approved too, so that the whole automation can
	// be tested before a rule goes live.
	var err error
	if rule.DryRun {
		err = m.approve(ctx, rule)
	} else {
		err = m.goLive(ctx, rule)
	}
	if err != nil {
		m.registry.Remove(key)
		return err
	}
	m.registry.Settle(key, rule.DryRun)

	msg := "flowspec rule injected"
	if rule.DryRun {
		msg = "flowspec dry-run inject" // stays in the registry for Len/Active accounting
	}
	m.logRule(ctx, msg, rule)
	return nil
}

// Toggle moves the rule under key from dry-run to live, once the approval
// webhook, if one is configured, has approved that, or from live back to
// dry-run, which needs no approval. It returns the rule as it is afterwards.
// On an error the rule stays as it was.
//
// Returns ErrNotFound, ErrBusy, ErrApprovalDenied, ErrExpired, ErrNilClient,
// or a GoBGP error.
func (m *Manager) Toggle(ctx context.Context, key string) (*FlowspecRule, error) {
	rule, err := m.registry.Hold(key)
	if err != nil {
		return nil, err
	}
	wasDryRun := rule.DryRun
	rule.DryRun = !wasDryRun
	if rule.DryRun {
		err = m.withdrawDetached(ctx, key)
	} else {
		err = m.goLive(ctx, rule)
	}
	if err != nil {
		m.registry.Settle(key, wasDryRun)
		m.logger.WarnContext(ctx, "flowspec toggle failed", "key", key, "dry_run", wasDryRun, "error", err)
		return nil, err
	}
	m.registry.Settle(key, rule.DryRun)
	if !rule.DryRun {
		m.logRule(ctx, "flowspec rule injected live", rule)
	}
	return rule, nil
}

// goLive asks for the approval of rule, a rule to be injected, and gives it to
// GoBGP. The caller holds the rule in the registry.
func (m *Manager) goLive(ctx context.Context, rule *FlowspecRule) error {
	if m.gobgp == nil {
		return ErrNilClient
	}
	// The reaper may not have seen yet that the rule has expired.
	if rule.Expired() {
		return ErrExpired
	}
	if err := m.approve(ctx, rule); err != nil {
		return err
	}
	// An approval can take longer than what was left of the TTL.
	if rule.Expired() {
		return ErrExpired
	}

	path, err := BuildFlowspecPath(rule)
	if err != nil {
		return fmt.Errorf("flowspec: build path: %w", err)
	}
	// Nothing is injected for a caller that is already gone: at shutdown,
	// nothing would be left to withdraw the rule.
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("flowspec: AddPath: %w", err)
	}
	addCtx, cancel := m.detach(ctx)
	defer cancel()
	if _, err = m.gobgp.AddPath(addCtx, &api.AddPathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Path:      path,
	}); err != nil {
		// GoBGP may have the rule all the same (a timeout, a lost
		// connection), and the registry will not list it as live.
		key := rule.CanonicalKey()
		if werr := m.withdrawDetached(ctx, key); werr != nil {
			m.logger.WarnContext(ctx, "flowspec withdraw after a failed injection failed", "key", key, "error", werr)
		}
		return fmt.Errorf("flowspec: AddPath: %w", err)
	}
	return nil
}

// detach returns the context of a GoBGP call that changes a rule: not cancelled
// with ctx, but bounded by gobgpTimeout. A call cut short when an API client
// leaves may have changed GoBGP, and the registry would not know.
func (m *Manager) detach(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), m.gobgpTimeout)
}

// withdrawDetached is Withdraw with the context of detach.
func (m *Manager) withdrawDetached(ctx context.Context, key string) error {
	ctx, cancel := m.detach(ctx)
	defer cancel()
	return m.Withdraw(ctx, key)
}

func (m *Manager) logRule(ctx context.Context, msg string, rule *FlowspecRule) {
	m.logger.InfoContext(ctx, msg,
		"key", rule.CanonicalKey(),
		"prefix", rule.Prefix.String(),
		"action", string(rule.Action),
		"event_id", rule.EventID,
	)
}

// Withdraw issues a GoBGP DeletePath for the rule identified by key. It does
// not mutate the registry — callers are responsible for removing the entry
// (reaper) or flipping it to dry-run (Toggle) as appropriate. No-op when
// no rule is registered for key or no GoBGP client is configured.
func (m *Manager) Withdraw(ctx context.Context, key string) error {
	rule := m.registry.Get(key)
	if rule == nil || m.gobgp == nil {
		return nil
	}

	path, err := BuildFlowspecWithdraw(rule)
	if err != nil {
		return fmt.Errorf("flowspec: build withdraw path: %w", err)
	}

	if _, err = m.gobgp.DeletePath(ctx, &api.DeletePathRequest{
		TableType: api.TableType_TABLE_TYPE_GLOBAL,
		Path:      path,
	}); err != nil {
		return fmt.Errorf("flowspec: DeletePath: %w", err)
	}

	return nil
}

// Run starts the reaper loop and blocks until ctx is done.
func (m *Manager) Run(ctx context.Context) {
	ticker := time.NewTicker(m.cfg.ReaperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			m.runReaperTick(ctx)
		case <-ctx.Done():
			return
		}
	}
}

// runReaperTick performs one reaper scan: withdraws all expired rules.
// Extracted for testability.
func (m *Manager) runReaperTick(ctx context.Context) {
	count := 0
	for _, rule := range m.registry.Expired() {
		if m.reap(ctx, rule.CanonicalKey()) {
			count++
		}
	}
	if count > 0 {
		m.logger.DebugContext(ctx, "flowspec reaper withdrawn", "count", count)
	}
}

// reap withdraws the rule under key and removes it from the registry if it has
// expired, in dry-run too: a toggle that failed may have left it in GoBGP. A
// rule that waits for approval or is being toggled is left for the next scan.
// It reports whether it removed a rule.
func (m *Manager) reap(ctx context.Context, key string) bool {
	if !m.registry.HoldExpired(key) {
		return false
	}
	if err := m.Withdraw(ctx, key); err != nil {
		m.logger.WarnContext(ctx, "flowspec reaper withdraw failed",
			"key", key,
			"error", err,
		)
	}
	m.registry.Remove(key)
	return true
}

// ActiveRules returns a snapshot of all currently active (non-expired) rules.
func (m *Manager) ActiveRules() []*FlowspecRule {
	return m.registry.Active()
}

// GetRule returns the rule identified by key, or nil if not found.
func (m *Manager) GetRule(key string) *FlowspecRule {
	return m.registry.Get(key)
}

// approvalBody is the JSON payload sent to the approval webhook. RouterID and
// RIB are named as in the event webhook's payload.
type approvalBody struct {
	Key       string `json:"key"`
	Prefix    string `json:"prefix"`
	OriginASN uint32 `json:"origin_asn"`
	RouterID  string `json:"router_id"`
	PeerAddr  string `json:"peer_addr"`
	RIB       string `json:"rib"`
	Action    string `json:"action"`
	// DryRun is false when an approval puts the rule in GoBGP.
	DryRun  bool   `json:"dry_run"`
	EventID string `json:"event_id"`
}

// approve asks the approval webhook, if one is configured, to approve rule:
// for a dry run if rule.DryRun, for injection otherwise.
func (m *Manager) approve(ctx context.Context, rule *FlowspecRule) error {
	if m.cfg.ApprovalWebhook == "" {
		return nil
	}
	err := m.callApprovalWebhook(ctx, rule)
	if err == nil {
		return nil
	}
	// The reason goes to the log and to API clients. A *url.Error quotes the
	// webhook's URL, which may contain a token.
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		err = urlErr.Err
	}
	return fmt.Errorf("%w: %w", ErrApprovalDenied, err)
}

// addrString is addr as text, or "" if it is not set, for which String gives
// "invalid IP".
func addrString(addr netip.Addr) string {
	if !addr.IsValid() {
		return ""
	}
	return addr.String()
}

func (m *Manager) callApprovalWebhook(ctx context.Context, rule *FlowspecRule) error {
	body, err := json.Marshal(approvalBody{
		Key:       rule.CanonicalKey(),
		Prefix:    rule.Prefix.String(),
		OriginASN: rule.OriginASN,
		RouterID:  addrString(rule.Router),
		PeerAddr:  addrString(rule.PeerAddr),
		RIB:       rule.RIB.String(),
		Action:    string(rule.Action),
		DryRun:    rule.DryRun,
		EventID:   rule.EventID,
	})
	if err != nil {
		return err
	}

	timeoutCtx, cancel := context.WithTimeout(ctx, m.cfg.ApprovalTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(timeoutCtx, http.MethodPost, m.cfg.ApprovalWebhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() == nil && timeoutCtx.Err() != nil {
			return fmt.Errorf("no answer within %s", m.cfg.ApprovalTimeout)
		}
		return err
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("status %d", resp.StatusCode)
	}
	return nil
}
