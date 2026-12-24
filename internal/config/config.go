package config

import (
	"crypto/tls"
	"fmt"
	"net/netip"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/go-viper/mapstructure/v2"
	"github.com/spf13/viper"

	"github.com/nokia-steward/bgp-routing-security-monitor/internal/scope"
	"github.com/nokia-steward/bgp-routing-security-monitor/internal/types"
)

// Config is the top-level RAVEN configuration, mapping 1:1 to raven.yaml.
type Config struct {
	BMP         BMPConfig         `mapstructure:"bmp"`
	API         APIConfig         `mapstructure:"api"`
	RTR         RTRConfig         `mapstructure:"rtr"`
	Validation  ValidationConfig  `mapstructure:"validation"`
	Outputs     OutputsConfig     `mapstructure:"outputs"`
	Logging     LoggingConfig     `mapstructure:"logging"`
	Events      EventsConfig      `mapstructure:"events"`
	Persistence PersistenceConfig `mapstructure:"persistence"`
	External    ExternalConfig    `mapstructure:"external"`
	Debug       DebugConfig       `mapstructure:"debug"`
	// VRFs names VRFs by route distinguisher, in order: the first entry
	// whose RDs (and routers, if given) match names an instance. See
	// VRFConfig.
	VRFs []VRFConfig `mapstructure:"vrfs"`
	// PeerGroups set validation per BMP peer instance. A peer is matched
	// against every entry, in order, and each setting comes from the first
	// matching entry that sets it; settings no matching entry sets keep
	// their validation.* values. See PeerGroupConfig.
	PeerGroups []PeerGroupConfig `mapstructure:"peer-groups"`
}

// PeerGroupConfig is one peer-groups entry: the peer instances its Match
// accepts, and validation settings for their routes. A setting left unset
// (nil, or "") is taken from a later matching entry, or else from
// validation.*.
type PeerGroupConfig struct {
	Name string `mapstructure:"name"`
	// Match selects peer instances by router, VRF, RD, peer address and
	// peer ASN. An empty Match accepts every peer. It may not use
	// peer-groups.
	Match scope.Config `mapstructure:"match"`
	// ROV and ASPA turn each check on or off; nil leaves them unset.
	ROV  *bool `mapstructure:"rov"`
	ASPA *bool `mapstructure:"aspa"`
	// NeighborRole is the neighbor's relationship to the monitored router,
	// as in aspa-peers: it picks the ASPA procedure. Empty leaves it unset.
	NeighborRole string `mapstructure:"neighbor-role"`
	// PrivateOriginAS is the public AS a route whose origin is private is
	// announced as once the border routers remove private ASes: normally
	// the operator's own AS. ROV validates such routes as private-origin-mode
	// says. Zero leaves it unset.
	PrivateOriginAS uint32 `mapstructure:"private-origin-as"`
	// PrivateOriginMode is how the border routers remove private ASes,
	// which decides the AS a private-origin route is validated as:
	// nearest-public (they remove every private AS) or all-private (only
	// when the whole path is private). Empty leaves it unset; with nothing
	// setting it, nearest-public.
	PrivateOriginMode string `mapstructure:"private-origin-mode"`
}

// Private-origin modes (PeerGroupConfig.PrivateOriginMode).
const (
	PrivateOriginNearestPublic = "nearest-public"
	PrivateOriginAllPrivate    = "all-private"
)

// VRFConfig names a VRF: the BMP peer instances (and Loc-RIB instances)
// whose Peer Distinguisher matches one of RDs, on the routers given. The
// name global is reserved for distinguisher 0, and unnamed for every RD no
// entry names; neither can be defined.
type VRFConfig struct {
	Name string `mapstructure:"name"`
	// RDs are route distinguishers as types.FormatRD prints them (ASN:n,
	// IPv4:n, ASNL:n), or patterns with * and ? after the colon only.
	RDs []string `mapstructure:"rds"`
	// Routers, if given, limits the entry to these monitored routers: an
	// address or CIDR, or a BMP sysName glob, which applies once the
	// router's Initiation has been seen.
	Routers []string `mapstructure:"routers"`
}

// DebugConfig holds operator diagnostics. Everything here defaults to off.
type DebugConfig struct {
	Pprof PprofConfig `mapstructure:"pprof"`
}

// PprofConfig configures the runtime profiling endpoint.
type PprofConfig struct {
	// Listen is the address the pprof HTTP server binds to, e.g.
	// "localhost:6060". Empty (the default) disables it entirely. It is a
	// separate listener from the API and metrics servers so that it can be
	// kept on loopback while those are exposed.
	Listen string `mapstructure:"listen"`
}

// ExternalConfig configures correlation against third-party routing data
// sources. Every provider here defaults to disabled.
type ExternalConfig struct {
	RIPEstat RIPEstatConfig `mapstructure:"ripestat"`
}

// RIPEstatConfig configures the RIPEstat looking-glass provider used for
// on-demand global BGP visibility correlation.
type RIPEstatConfig struct {
	// Enabled must be true for the Event Engine's global-correlate action to
	// query RIPEstat. Defaults to false so existing deployments are
	// unaffected without an explicit opt-in.
	//
	// It does not gate `raven check global`: typing that command is itself
	// the opt-in, and it reads the settings below either way.
	Enabled bool `mapstructure:"enabled"`
	// BaseURL is the RIPEstat origin, without the data-call path.
	// Default: https://stat.ripe.net
	BaseURL string `mapstructure:"base-url"`
	// Timeout bounds a single looking-glass query. Default: 5s
	Timeout time.Duration `mapstructure:"timeout"`
	// CacheTTL is how long a per-prefix result stays usable, so a flapping
	// route does not re-query RIPEstat on every event. Default: 60s
	CacheTTL time.Duration `mapstructure:"cache-ttl"`
	// RateLimitPerMin is the per-instance lookup budget per minute, a
	// good-citizen safeguard against hammering RIPEstat. Default: 10
	RateLimitPerMin int `mapstructure:"rate-limit-per-min"`
}

// PersistenceConfig controls warm-start snapshot behaviour.
type PersistenceConfig struct {
	// Enabled must be true to write/read snapshots. Defaults to false
	// so existing deployments are unaffected.
	Enabled bool `mapstructure:"enabled"`
	// SnapshotDir is the directory for snapshot files.
	// Supports ~ expansion. Default: ~/.raven/snapshots
	SnapshotDir string `mapstructure:"snapshot_dir"`
	// StaleEvictionTimeout is how long to wait after startup before
	// evicting routes that were restored from a snapshot but never
	// confirmed by a live BMP message.
	StaleEvictionTimeout time.Duration `mapstructure:"stale_eviction_timeout"`
}

// EventsConfig configures the Phase 3 active-response event engine.
type EventsConfig struct {
	Rules []RuleConfig `mapstructure:"rules"`
	// RTRBulkThreshold is the RTR bulk guard: an RTR update that changes
	// the posture of more routes than this is reported as one
	// rtr_bulk_change event, and its per-route actions are not run. 0
	// (unset) is the default, 100; a negative value disables the guard.
	RTRBulkThreshold int `mapstructure:"rtr-bulk-threshold"`
}

// RuleConfig is the YAML representation of a single event rule.
type RuleConfig struct {
	Name    string        `mapstructure:"name"`
	Trigger TriggerConfig `mapstructure:"trigger"`
	// Cooldown is a Go duration string (e.g. "60s", "5m"). Empty means no cooldown.
	Cooldown string         `mapstructure:"cooldown"`
	Actions  []ActionConfig `mapstructure:"actions"`
}

// TriggerConfig is the YAML representation of a trigger.
// The Type field selects the trigger kind: posture, posture_change, prefix,
// asn, protected_asn, cache_unhealthy, rib, source, rtr_bulk_change,
// rtr_stale, rtr_data_regressed, rtr_update_impact, event, vrf, peer_group,
// router, peer, or compound.
type TriggerConfig struct {
	Type     string   `mapstructure:"type"`
	Postures []string `mapstructure:"postures"`
	// RIBs is used by the rib trigger: RIB names, adj-rib-in-pre (or
	// pre-policy), adj-rib-in-post (or post-policy), loc-rib, ...
	RIBs []string `mapstructure:"ribs"`
	// Prefix and Prefixes are used by the prefix trigger: one prefix, more
	// of them, or both; the trigger matches if any one does.
	Prefix   string   `mapstructure:"prefix"`
	Prefixes []string `mapstructure:"prefixes"`
	// Match is used by the prefix trigger: "longer" (the default) matches
	// a prefix and every more specific route, "exact" the prefix only.
	Match string   `mapstructure:"match"`
	ASNs  []uint32 `mapstructure:"asns"`
	// Events is used by the event trigger: announce, update, withdraw,
	// peer_down.
	Events []string `mapstructure:"events"`
	// The scope triggers' values, one dimension of a scope.Config each:
	// VRFs for vrf (configured names, global, unnamed), PeerGroups for
	// peer_group (configured peer-groups names), Routers for router
	// (address, CIDR or sysName glob), Peers for peer (address or CIDR).
	VRFs       []string `mapstructure:"vrfs"`
	PeerGroups []string `mapstructure:"peer_groups"`
	Routers    []string `mapstructure:"routers"`
	Peers      []string `mapstructure:"peers"`
	// ASNMatch controls how the asn trigger matches: "origin" (default) checks
	// only the last ASN in the AS path; "path" matches any ASN in the full path.
	ASNMatch string `mapstructure:"asn_match"`
	// Sources is used by the source trigger: "bmp", "rtr" or both.
	Sources []string `mapstructure:"sources"`
	// The rtr_update_impact trigger's thresholds: it fires when any set
	// one is reached. Unset, min_coverage_lost and min_newly_invalid are
	// 10 and the others 0 (off); full_syncs is true.
	MinCoverageLost  *int  `mapstructure:"min_coverage_lost"`
	MinNewlyInvalid  *int  `mapstructure:"min_newly_invalid"`
	MinRoutesChanged *int  `mapstructure:"min_routes_changed"`
	MinMasked        *int  `mapstructure:"min_masked"`
	FullSyncs        *bool `mapstructure:"full_syncs"`
	// Operator is used by compound triggers: "and", "or" or "not" (exactly
	// one sub-trigger).
	Operator string `mapstructure:"operator"`
	// Triggers holds sub-triggers for compound triggers.
	Triggers []TriggerConfig `mapstructure:"triggers"`
}

// ActionConfig is the YAML representation of an action.
// The Type field selects the action kind: log, webhook, or flowspec.
type ActionConfig struct {
	Type string `mapstructure:"type"`
	// Level is used by the log action: "info", "warn", or "error".
	Level string `mapstructure:"level"`
	// URL is used by the webhook action.
	URL string `mapstructure:"url"`
	// Secret enables HMAC-SHA256 signing for the webhook action.
	Secret string `mapstructure:"secret"`
	// Timeout is a Go duration string for the per-attempt HTTP timeout (webhook action).
	Timeout string `mapstructure:"timeout"`
	// MaxAttempts is the maximum number of delivery attempts (webhook action).
	MaxAttempts int `mapstructure:"max_attempts"`
	// Headers are additional HTTP headers to include in webhook requests.
	Headers map[string]string `mapstructure:"headers"`
	// DryRun is used by the flowspec action to suppress GoBGP injection.
	DryRun bool `mapstructure:"dry_run"`
	// GoBGPAddress is the GoBGP gRPC management endpoint for the flowspec action.
	GoBGPAddress string `mapstructure:"gobgp_address"`
	// MaxRules is the maximum number of concurrently active flowspec rules.
	MaxRules int `mapstructure:"max_rules"`
	// TTL is a Go duration string for the per-rule lifetime (flowspec action).
	TTL string `mapstructure:"ttl"`
	// RuleAction is the Flowspec traffic action: "drop" or "rate-limit".
	RuleAction string `mapstructure:"rule_action"`
	// ReaperInterval is a Go duration string for the flowspec rule reaper cadence.
	ReaperInterval string `mapstructure:"reaper_interval"`
	// ApprovalWebhook is an optional URL for flowspec injection approval.
	ApprovalWebhook string `mapstructure:"approval_webhook"`
	// ApprovalTimeout is a Go duration string for the approval webhook HTTP timeout.
	ApprovalTimeout string `mapstructure:"approval_timeout"`
	// CacheTTL is a Go duration string used by the global-correlate action
	// as its freshness requirement: a cached provider result younger than
	// this is reused instead of re-querying. Empty falls back to
	// external.ripestat.cache-ttl.
	CacheTTL string `mapstructure:"cache_ttl"`
}

// WebhookActionConfig collects the webhook-specific fields from ActionConfig.
// It is populated by buildAction in the events package.
type WebhookActionConfig struct {
	URL         string            `mapstructure:"url"`
	Secret      string            `mapstructure:"secret"`
	Timeout     string            `mapstructure:"timeout"`
	MaxAttempts int               `mapstructure:"max_attempts"`
	Headers     map[string]string `mapstructure:"headers"`
}

// FlowspecActionConfig collects the flowspec-specific fields from ActionConfig.
// It is populated by buildAction in the events package.
type FlowspecActionConfig struct {
	// GoBGPAddress is the GoBGP gRPC management endpoint. When empty, no GoBGP
	// client is created and live injection is unavailable.
	GoBGPAddress string `mapstructure:"gobgp_address"`
	// MaxRules is the maximum number of concurrently active rules (default 100; 0 = unlimited).
	MaxRules int `mapstructure:"max_rules"`
	// TTL is a Go duration string for the per-rule lifetime (default "1h").
	TTL string `mapstructure:"ttl"`
	// RuleAction is the Flowspec action: "drop" or "rate-limit" (default "drop").
	RuleAction string `mapstructure:"rule_action"`
	// DryRun logs rules without injecting them into GoBGP.
	DryRun bool `mapstructure:"dry_run"`
	// ReaperInterval is a Go duration string for how often expired rules are withdrawn (default "30s").
	ReaperInterval string `mapstructure:"reaper_interval"`
	// ApprovalWebhook is an optional URL to POST for injection approval.
	ApprovalWebhook string `mapstructure:"approval_webhook"`
	// ApprovalTimeout is a Go duration string for the approval webhook HTTP timeout (default "10s").
	ApprovalTimeout string `mapstructure:"approval_timeout"`
}

type BMPConfig struct {
	Listen string       `mapstructure:"listen"`
	TLS    *TLSConfig   `mapstructure:"tls"`   // nil = plain TCP (default)
	Kafka  *KafkaIngest `mapstructure:"kafka"` // Phase 4 — nil means embedded BMP receiver
	// AllowedRouters lists the addresses and prefixes BMP connections are
	// accepted from; empty allows any source. See ParseAllowedRouters.
	AllowedRouters []string `mapstructure:"allowed-routers"`
}

// APIConfig configures the HTTP API the CLI talks to.
type APIConfig struct {
	// Listen is the API's bind address. The default, 127.0.0.1:11020,
	// serves only this host; set it to expose the API.
	Listen string `mapstructure:"listen"`
}

// DefaultAPIListen is the API's bind address when api.listen is not set.
const DefaultAPIListen = "127.0.0.1:11020"

// ParseAllowedRouters parses bmp.allowed-routers entries: an IP address
// (a single host) or a prefix, IPv4 or IPv6. IPv4-mapped IPv6 entries are
// taken as IPv4, as BMP source addresses are; host bits in a prefix are
// ignored.
func ParseAllowedRouters(entries []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(entries))
	for i, e := range entries {
		var p netip.Prefix
		if a, err := netip.ParseAddr(e); err == nil {
			if a.Zone() != "" {
				return nil, fmt.Errorf("bmp.allowed-routers[%d]: %q: zones are not supported", i, e)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		} else if p, err = netip.ParsePrefix(e); err != nil {
			return nil, fmt.Errorf("bmp.allowed-routers[%d]: %q is not an IP address or prefix", i, e)
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				return nil, fmt.Errorf("bmp.allowed-routers[%d]: %q: an IPv4-mapped prefix must be /96 or longer", i, e)
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

type KafkaIngest struct {
	Brokers []string `mapstructure:"brokers"`
	Topic   string   `mapstructure:"topic"`
	Group   string   `mapstructure:"group"`
}

type RTRConfig struct {
	Caches         []RTRCacheConfig `mapstructure:"caches"`
	RTRVersion     string           `mapstructure:"rtr-version"`     // "auto", "0", "1", "2"
	ExpireInterval int              `mapstructure:"expire-interval"` // seconds, 0 = use cache default
	// VersionReprobeInterval is how often a client that a cache made
	// downgrade (Error Report code 4) checks whether the cache now supports
	// the configured version.
	VersionReprobeInterval time.Duration `mapstructure:"version-reprobe-interval"`
	// StaleThreshold is how long a cache's data may go without changing
	// before it is reported stale; 0 learns it per cache (see
	// telemetry.DataTracker).
	StaleThreshold time.Duration `mapstructure:"stale-threshold"`
	// Impact sizes RTR update impact (raven rtr impact,
	// /api/v1/rtr/impact).
	Impact RTRImpactConfig `mapstructure:"impact"`
}

// RTRImpactConfig sizes RTR update impact.
type RTRImpactConfig struct {
	// History is how many updates' records raven serve keeps in memory
	// (default 256).
	History int `mapstructure:"history"`
	// Items is how many records each item list of an update holds: VRPs
	// announced and withdrawn, ASPA changes, masked changes (default 50).
	// The counts are exact whatever it is.
	Items int `mapstructure:"items"`
	// Top is how many entries the top lists show: peers, prefixes, origin
	// ASNs, VRPs (default 10).
	Top int `mapstructure:"top"`
}

type RTRCacheConfig struct {
	Address    string     `mapstructure:"address"`
	Preference int        `mapstructure:"preference"`
	Transport  string     `mapstructure:"transport"` // "tcp", "tls", "ssh"
	TLS        *TLSConfig `mapstructure:"tls"`
}

type TLSConfig struct {
	CA   string `mapstructure:"ca"`
	Cert string `mapstructure:"cert"`
	Key  string `mapstructure:"key"`
	// MinVersion locks the minimum negotiated TLS version: "1.2" or "1.3".
	// Empty (or absent) defaults to "1.2" so existing deployments are unaffected.
	MinVersion string `mapstructure:"tls-min-version"`
}

// TLSMinVersion resolves the configured minimum TLS version to a crypto/tls
// constant. Anything other than "1.3" (including empty or a nil receiver)
// resolves to TLS 1.2, preserving the historical default.
func (t *TLSConfig) TLSMinVersion() uint16 {
	if t != nil && t.MinVersion == "1.3" {
		return tls.VersionTLS13
	}
	return tls.VersionTLS12
}

type ValidationConfig struct {
	ROV                  bool   `mapstructure:"rov"`
	ASPA                 bool   `mapstructure:"aspa"`
	ASPADefaultProcedure string `mapstructure:"aspa-default-procedure"` // "upstream", "downstream", "auto"
	ASPAASSetBehavior    string `mapstructure:"aspa-as-set-behavior"`   // "unverifiable", "best-effort"
	// ASPAPeers sets the ASPA procedure per BMP peer from the neighbor's role.
	ASPAPeers []ASPAPeer `mapstructure:"aspa-peers"`
}

// ASPAPeer maps one BMP peer, by address or by ASN, to its role.
type ASPAPeer struct {
	Address string `mapstructure:"address"` // BMP peer address
	ASN     uint32 `mapstructure:"asn"`     // peer ASN
	// NeighborRole is the neighbor's relationship to the monitored router:
	// "provider", "customer", "peer", "rs" or "rs-client".
	NeighborRole string `mapstructure:"neighbor-role"`
}

// ParsedAddress returns the entry's address, unmapped so that it compares
// equal to the IPv4 peer addresses BMP produces.
func (p ASPAPeer) ParsedAddress() (netip.Addr, error) {
	a, err := netip.ParseAddr(p.Address)
	return a.Unmap(), err
}

// validNeighborRoles are the accepted aspa-peers neighbor-role values.
var validNeighborRoles = map[string]bool{
	"provider": true, "customer": true, "peer": true, "rs": true, "rs-client": true,
}

type OutputsConfig struct {
	Prometheus *PrometheusOutput `mapstructure:"prometheus"`
	Kafka      *KafkaOutput      `mapstructure:"kafka"`
	File       *FileOutput       `mapstructure:"file"`
	OTel       OTelOutputConfig  `mapstructure:"otel"`
}

// OTelOutputConfig is the YAML representation of the OTel output.
// It maps 1:1 to internal/otel.OTelConfig.
type OTelOutputConfig struct {
	Enabled            bool              `mapstructure:"enabled"`
	Endpoint           string            `mapstructure:"endpoint"`
	Protocol           string            `mapstructure:"protocol"`
	Interval           time.Duration     `mapstructure:"interval"`
	Headers            map[string]string `mapstructure:"headers"`
	Insecure           bool              `mapstructure:"insecure"`
	ResourceAttributes map[string]string `mapstructure:"resource_attributes"`
}

type PrometheusOutput struct {
	Listen string `mapstructure:"listen"`
	Path   string `mapstructure:"path"`
}

type KafkaOutput struct {
	Brokers []string `mapstructure:"brokers"`
	Topic   string   `mapstructure:"topic"`
}

type FileOutput struct {
	Path     string `mapstructure:"path"`
	Rotation string `mapstructure:"rotation"`
}

type LoggingConfig struct {
	Level  string `mapstructure:"level"`
	Format string `mapstructure:"format"`
}

// EnvPrefix is the prefix of every environment variable that overrides a
// config key.
const EnvPrefix = "RAVEN"

// envKeyReplacer maps a config key to its environment variable suffix: both
// the nesting dot and the hyphen in a key become an underscore, so
// validation.aspa-default-procedure is RAVEN_VALIDATION_ASPA_DEFAULT_PROCEDURE.
var envKeyReplacer = strings.NewReplacer(".", "_", "-", "_")

// ConfigureEnv makes RAVEN_* environment variables override config keys.
//
// AutomaticEnv alone is not enough. Without the key replacer viper looks up
// bmp.listen as RAVEN_BMP.LISTEN, a name no shell can export. And
// viper.Unmarshal only fills keys viper already knows about, from the
// config file, a default or a binding, so a key with no default
// (rtr.expire-interval, bmp.tls.ca, ...) would ignore its env var. Binding
// every key of Config explicitly closes that gap.
//
// Keys inside lists (rtr.caches, events.rules) and maps (headers,
// resource_attributes) have no fixed name and cannot be set from the
// environment.
func ConfigureEnv() {
	viper.SetEnvPrefix(EnvPrefix)
	viper.SetEnvKeyReplacer(envKeyReplacer)
	viper.AutomaticEnv()
	for _, key := range envKeys(reflect.TypeOf(Config{}), "") {
		// BindEnv with only a key cannot fail.
		_ = viper.BindEnv(key)
	}
}

// envKeys returns the dotted config key of every scalar field reachable from
// struct type t, following nested and pointer-to structs. Lists of structs
// and maps are skipped; see ConfigureEnv.
func envKeys(t reflect.Type, prefix string) []string {
	var keys []string
	for i := 0; i < t.NumField(); i++ {
		f := t.Field(i)
		name := f.Tag.Get("mapstructure")
		if name == "" || name == "-" {
			continue
		}
		key := prefix + name

		ft := f.Type
		if ft.Kind() == reflect.Pointer {
			ft = ft.Elem()
		}
		switch {
		case ft.Kind() == reflect.Struct:
			keys = append(keys, envKeys(ft, key+".")...)
		case ft.Kind() == reflect.Map,
			ft.Kind() == reflect.Slice && ft.Elem().Kind() == reflect.Struct:
			// No fixed key to bind.
		default:
			keys = append(keys, key)
		}
	}
	return keys
}

// Load reads the viper-populated config into typed structs and applies
// defaults. A config that sets a key RAVEN does not read is an error, an
// *UnknownKeysError naming every such key, so that a typo cannot silently
// turn a setting or an event rule off.
func Load() (*Config, error) {
	setDefaults()

	keys, file, err := unknownKeysInFile()
	if err != nil {
		return nil, err
	}
	if len(keys) > 0 {
		return nil, &UnknownKeysError{File: file, Keys: keys}
	}

	cfg, err := decode(true)
	if err != nil {
		return nil, err
	}
	if err := validate(cfg); err != nil {
		return nil, fmt.Errorf("config validation failed: %w", err)
	}
	return cfg, nil
}

// CheckResult is what Check found wrong with a config.
type CheckResult struct {
	File    string       // the config file viper read, "" if none
	Unknown []UnknownKey // every unknown key, in file order
	// Err is the first other problem: a value that does not decode or
	// does not validate. Nil if there is none.
	Err error
	// Config is the decoded config when its values validate (Err nil), for
	// checks that warn without failing; nil otherwise.
	Config *Config
}

// OK reports whether the config would load.
func (r CheckResult) OK() bool { return len(r.Unknown) == 0 && r.Err == nil }

// Check reports every problem Load would stop on, without stopping at the
// unknown keys: it lists them all and still runs the value checks, so one
// run of `raven config check` shows everything to fix.
func Check() CheckResult {
	setDefaults()
	var r CheckResult
	keys, file, err := unknownKeysInFile()
	r.File, r.Unknown = file, keys
	if err != nil {
		r.Err = err
		return r
	}
	// With the unknown keys already listed, decode without ErrorUnused so
	// the value checks still run.
	cfg, err := decode(len(keys) == 0)
	if err != nil {
		r.Err = err
		return r
	}
	if err := validate(cfg); err != nil {
		r.Err = fmt.Errorf("config validation failed: %w", err)
		return r
	}
	r.Config = cfg
	return r
}

// decode unmarshals viper's settings into a Config. With errorUnused, a key
// no field reads is an error: the backstop for configs that were not read
// from a YAML file, which unknownKeysInFile cannot locate keys in.
func decode(errorUnused bool) (*Config, error) {
	keepDottedKeys()
	var cfg Config
	// Unknown means not in the schema at all. TriggerConfig carries every
	// trigger type's keys; validate rejects one on the wrong type
	// (CheckTriggerKeys). ActionConfig's keys are not checked per action
	// type.
	if err := viper.Unmarshal(&cfg, func(dc *mapstructure.DecoderConfig) {
		dc.ErrorUnused = errorUnused
		dc.DecodeHook = mapstructure.ComposeDecodeHookFunc(wholeUint32, dc.DecodeHook)
	}); err != nil {
		return nil, fmt.Errorf("failed to parse config: %w", err)
	}
	if err := explicitZeroPrivateOriginAS(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// wholeUint32 refuses a number that a uint32 field (an AS number) cannot
// hold, because the decoder would otherwise truncate it to another valid
// one: 1.34464 (asdot) to 1, 4295031796 to 64500.
func wholeUint32(_, to reflect.Type, data any) (any, error) {
	if to.Kind() != reflect.Uint32 {
		return data, nil
	}
	v := reflect.ValueOf(data)
	switch {
	case v.CanFloat() && v.Float() != float64(uint32(v.Float())),
		v.CanInt() && v.Int() != int64(uint32(v.Int())),
		v.CanUint() && v.Uint() != uint64(uint32(v.Uint())):
		return nil, fmt.Errorf("%v is not a whole number from 0 to 4294967295", data)
	}
	return data, nil
}

// explicitZeroPrivateOriginAS refuses private-origin-as: 0, which decodes
// the same as no private-origin-as and would otherwise be silently ignored.
func explicitZeroPrivateOriginAS() error {
	groups, _ := viper.Get("peer-groups").([]any)
	for i, g := range groups {
		m, ok := g.(map[string]any)
		if !ok {
			continue
		}
		v, ok := m["private-origin-as"]
		if !ok {
			continue
		}
		if rv := reflect.ValueOf(v); (rv.CanInt() && rv.Int() == 0) || (rv.CanUint() && rv.Uint() == 0) ||
			(rv.CanFloat() && rv.Float() == 0) || v == "0" {
			return fmt.Errorf("config validation failed: peer-groups[%d] (%v): private-origin-as 0 must be a public AS number: not private (RFC 6996), 0, 23456, 65535 or 4294967295", i, m["name"])
		}
	}
	return nil
}

// setDefaults registers the default of every key that has one.
func setDefaults() {
	viper.SetDefault("outputs.otel.enabled", false)
	viper.SetDefault("outputs.otel.endpoint", "localhost:4317")
	viper.SetDefault("outputs.otel.protocol", "grpc")
	viper.SetDefault("outputs.otel.interval", 30*time.Second)
	viper.SetDefault("outputs.otel.insecure", true)
	viper.SetDefault("outputs.otel.resource_attributes", map[string]string{
		"service.name":    "raven",
		"service.version": "v0.1.0",
	})
	viper.SetDefault("persistence.enabled", false)
	viper.SetDefault("persistence.snapshot_dir", "~/.raven/snapshots")
	viper.SetDefault("persistence.stale_eviction_timeout", 5*time.Minute)
	viper.SetDefault("bmp.listen", ":11019")
	viper.SetDefault("api.listen", DefaultAPIListen)
	viper.SetDefault("rtr.rtr-version", "auto")
	viper.SetDefault("events.rtr-bulk-threshold", 100)
	viper.SetDefault("rtr.version-reprobe-interval", time.Hour)
	viper.SetDefault("rtr.impact.history", 256)
	viper.SetDefault("rtr.impact.items", 50)
	viper.SetDefault("rtr.impact.top", 10)
	viper.SetDefault("validation.rov", true)
	viper.SetDefault("validation.aspa", true)
	viper.SetDefault("validation.aspa-default-procedure", "upstream")
	viper.SetDefault("validation.aspa-as-set-behavior", "unverifiable")
	viper.SetDefault("outputs.prometheus.listen", ":9595")
	viper.SetDefault("outputs.prometheus.path", "/metrics")
	viper.SetDefault("logging.level", "info")
	viper.SetDefault("logging.format", "json")
	viper.SetDefault("external.ripestat.enabled", false)
	viper.SetDefault("external.ripestat.base-url", "https://stat.ripe.net")
	viper.SetDefault("external.ripestat.timeout", 5*time.Second)
	viper.SetDefault("external.ripestat.cache-ttl", 60*time.Second)
	viper.SetDefault("external.ripestat.rate-limit-per-min", 10)
	viper.SetDefault("debug.pprof.listen", "")
}

// wholeKeyMap is a map viper takes for a plain value, since it only splits
// the keys of map[string]any at their dots.
type wholeKeyMap map[string]any

// keepDottedKeys keeps the names in the free-form maps whole, so that
// service.name stays one resource attribute.
func keepDottedKeys() {
	for _, key := range []string{"outputs.otel.headers", "outputs.otel.resource_attributes"} {
		m, _ := viper.Get(key).(map[string]any)
		for name := range m {
			if strings.Contains(name, ".") {
				viper.Set(key, wholeKeyMap(m))
				break
			}
		}
	}
}

func validate(cfg *Config) error {
	// RTR version must be valid
	switch cfg.RTR.RTRVersion {
	case "auto", "0", "1", "2", "":
		// ok
	default:
		return fmt.Errorf("invalid rtr-version %q: must be auto, 0, 1, or 2", cfg.RTR.RTRVersion)
	}

	if _, err := ParseAllowedRouters(cfg.BMP.AllowedRouters); err != nil {
		return err
	}

	if im := cfg.RTR.Impact; im.History < 1 || im.Items < 1 || im.Top < 1 {
		return fmt.Errorf("invalid rtr.impact: history (%d), items (%d) and top (%d) must each be at least 1",
			im.History, im.Items, im.Top)
	}

	// ASPA procedure must be valid
	switch cfg.Validation.ASPADefaultProcedure {
	case "upstream", "downstream", "auto", "":
		// ok
	default:
		return fmt.Errorf("invalid aspa-default-procedure %q", cfg.Validation.ASPADefaultProcedure)
	}

	if err := validateASPAPeers(cfg.Validation.ASPAPeers); err != nil {
		return err
	}

	if err := validateVRFs(cfg.VRFs); err != nil {
		return err
	}

	if err := validatePeerGroups(cfg.PeerGroups, cfg.VRFs); err != nil {
		return err
	}

	if err := validateEventRules(cfg.Events.Rules, cfg.VRFs, cfg.PeerGroups); err != nil {
		return err
	}

	// ASPA AS_SET behavior must be valid
	switch cfg.Validation.ASPAASSetBehavior {
	case "unverifiable", "best-effort", "":
		// ok
	default:
		return fmt.Errorf("invalid aspa-as-set-behavior %q", cfg.Validation.ASPAASSetBehavior)
	}

	// External provider settings are only validated when the provider is
	// enabled, so a stale or half-filled disabled section cannot break
	// startup.
	if cfg.External.RIPEstat.Enabled {
		rs := cfg.External.RIPEstat
		if u, err := url.Parse(rs.BaseURL); err != nil {
			return fmt.Errorf("invalid external.ripestat.base-url %q: %w", rs.BaseURL, err)
		} else if u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
			return fmt.Errorf("invalid external.ripestat.base-url %q: want an http(s) URL with a host", rs.BaseURL)
		}
		if rs.Timeout < 0 {
			return fmt.Errorf("external.ripestat.timeout must not be negative")
		}
		if rs.CacheTTL < 0 {
			return fmt.Errorf("external.ripestat.cache-ttl must not be negative")
		}
		if rs.RateLimitPerMin < 0 {
			return fmt.Errorf("external.ripestat.rate-limit-per-min must not be negative")
		}
	}

	return nil
}

// validatePeerGroups checks each peer-groups entry: a valid, unique name, a
// well-formed match that names only defined VRFs and no peer groups, a
// valid neighbor-role, a public private-origin-as and a known
// private-origin-mode.
func validatePeerGroups(groups []PeerGroupConfig, vrfs []VRFConfig) error {
	known := make(map[string]bool, len(vrfs))
	for _, v := range vrfs {
		known[v.Name] = true
	}
	seen := make(map[string]bool, len(groups))
	for i, g := range groups {
		if !peerGroupNameRE.MatchString(g.Name) {
			return fmt.Errorf("peer-groups[%d]: invalid name %q: use letters, digits, '.', '_' and '-'", i, g.Name)
		}
		if seen[g.Name] {
			return fmt.Errorf("peer-groups[%d]: duplicate name %q", i, g.Name)
		}
		seen[g.Name] = true
		if len(g.Match.PeerGroups) > 0 {
			return fmt.Errorf("peer-groups[%d] (%s): match may not use peer-groups", i, g.Name)
		}
		// An empty list would drop that condition and widen the group to
		// every peer: refuse it rather than guess.
		for _, kv := range []struct {
			key  string
			list []string
		}{{"routers", g.Match.Routers}, {"vrfs", g.Match.VRFs}, {"rds", g.Match.RDs}, {"peers", g.Match.Peers}, {"asns", g.Match.ASNs}} {
			if kv.list != nil && len(kv.list) == 0 {
				return fmt.Errorf("peer-groups[%d] (%s): match: %s is empty: give a value or remove the key", i, g.Name, kv.key)
			}
		}
		sc, err := scope.Parse(g.Match)
		if err != nil {
			return fmt.Errorf("peer-groups[%d] (%s): match: %w", i, g.Name, err)
		}
		if err := sc.CheckVRFs(func(v string) bool { return known[v] }); err != nil {
			return fmt.Errorf("peer-groups[%d] (%s): match: %w", i, g.Name, err)
		}
		if g.NeighborRole != "" && !validNeighborRoles[g.NeighborRole] {
			return fmt.Errorf("peer-groups[%d] (%s): invalid neighbor-role %q: must be provider, customer, peer, rs or rs-client", i, g.Name, g.NeighborRole)
		}
		if a := g.PrivateOriginAS; a != 0 && !types.IsPublicASN(a) {
			return fmt.Errorf("peer-groups[%d] (%s): private-origin-as %d must be a public AS number: not private (RFC 6996), 0, 23456, 65535 or 4294967295", i, g.Name, a)
		}
		switch g.PrivateOriginMode {
		case "", PrivateOriginNearestPublic, PrivateOriginAllPrivate:
		default:
			return fmt.Errorf("peer-groups[%d] (%s): invalid private-origin-mode %q: must be nearest-public or all-private", i, g.Name, g.PrivateOriginMode)
		}
	}
	return nil
}

// triggerKeys are the keys each trigger type reads, besides type. A key
// TriggerConfig has that its trigger's type does not read is a startup
// error: TriggerConfig holds the keys of every type, so a key on the wrong
// trigger (match: exact on a vrf trigger, vrfs on a prefix trigger) would
// otherwise decode and be ignored, and a must-fire rule would not say
// what it seems to. A test checks that every TriggerConfig key is here,
// and that the events package builds every type.
var triggerKeys = map[string][]string{
	"posture":            {"postures"},
	"posture_change":     {"postures"},
	"prefix":             {"prefix", "prefixes", "match"},
	"asn":                {"asns", "asn_match"},
	"protected_asn":      {"asns"},
	"cache_unhealthy":    nil,
	"source":             {"sources"},
	"rtr_bulk_change":    nil,
	"rtr_stale":          nil,
	"rtr_data_regressed": nil,
	"rtr_update_impact":  {"min_coverage_lost", "min_newly_invalid", "min_routes_changed", "min_masked", "full_syncs"},
	"rib":                {"ribs"},
	"event":              {"events"},
	"vrf":                {"vrfs"},
	"peer_group":         {"peer_groups"},
	"router":             {"routers"},
	"peer":               {"peers"},
	"compound":           {"operator", "triggers"},
}

// TriggerTypes returns every trigger type a rule may use, sorted.
func TriggerTypes() []string {
	out := make([]string, 0, len(triggerKeys))
	for t := range triggerKeys {
		out = append(out, t)
	}
	slices.Sort(out)
	return out
}

// CheckTriggerKeys checks tc, and its sub-triggers at any depth: a known
// type, and no key set that its type does not read. The error names the
// trigger type and the key, and the types that read it.
func CheckTriggerKeys(tc TriggerConfig) error {
	allowed, ok := triggerKeys[tc.Type]
	if !ok {
		return fmt.Errorf("unknown trigger type %q", tc.Type)
	}
	v := reflect.ValueOf(tc)
	t := v.Type()
	for i := 0; i < t.NumField(); i++ {
		key := fieldKey(t.Field(i))
		if key == "type" || v.Field(i).IsZero() || slices.Contains(allowed, key) {
			continue
		}
		var users []string
		for _, typ := range TriggerTypes() {
			if slices.Contains(triggerKeys[typ], key) {
				users = append(users, typ)
			}
		}
		return fmt.Errorf("key %q does not apply to trigger type %s (only to %s)", key, tc.Type, strings.Join(users, ", "))
	}
	for i, sub := range tc.Triggers {
		if err := CheckTriggerKeys(sub); err != nil {
			return fmt.Errorf("sub-trigger[%d]: %w", i, err)
		}
	}
	return nil
}

// validateEventRules checks each event rule's trigger: its keys
// (CheckTriggerKeys), and the names its vrf and peer_group triggers use, at
// any depth of compound triggers: each VRF must be configured (or global,
// or unnamed) and each peer group configured. A typo would otherwise leave
// a must-fire rule matching nothing. The values are checked when the
// event engine is built.
func validateEventRules(rules []RuleConfig, vrfs []VRFConfig, groups []PeerGroupConfig) error {
	knownVRF := make(map[string]bool, len(vrfs))
	for _, v := range vrfs {
		knownVRF[v.Name] = true
	}
	knownGroup := make(map[string]bool, len(groups))
	for _, g := range groups {
		knownGroup[g.Name] = true
	}
	var check func(tc TriggerConfig) error
	check = func(tc TriggerConfig) error {
		switch tc.Type {
		case "vrf":
			sc, err := scope.Parse(scope.Config{VRFs: tc.VRFs})
			if err != nil {
				return fmt.Errorf("vrf trigger: %w", err)
			}
			if err := sc.CheckVRFs(func(v string) bool { return knownVRF[v] }); err != nil {
				return fmt.Errorf("vrf trigger: %w", err)
			}
		case "peer_group":
			for _, g := range tc.PeerGroups {
				if !knownGroup[g] {
					return fmt.Errorf("peer_group trigger: unknown peer group %q", g)
				}
			}
		}
		for i, sub := range tc.Triggers {
			if err := check(sub); err != nil {
				return fmt.Errorf("sub-trigger[%d]: %w", i, err)
			}
		}
		return nil
	}
	for i, r := range rules {
		if err := CheckTriggerKeys(r.Trigger); err != nil {
			return fmt.Errorf("events.rules[%d] (%s): trigger: %w", i, r.Name, err)
		}
		if err := check(r.Trigger); err != nil {
			return fmt.Errorf("events.rules[%d] (%s): trigger: %w", i, r.Name, err)
		}
	}
	return nil
}

// peerGroupNameRE is the peer group name syntax, the same as a VRF name's.
var peerGroupNameRE = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// validateVRFs checks each vrfs entry: a valid, unreserved, unique name, at
// least one RD, and well-formed RDs, RD patterns and routers.
func validateVRFs(vrfs []VRFConfig) error {
	seen := make(map[string]bool, len(vrfs))
	for i, v := range vrfs {
		if err := scope.ValidVRFName(v.Name); err != nil {
			return fmt.Errorf("vrfs[%d]: %w", i, err)
		}
		if v.Name == scope.VRFGlobal || v.Name == scope.VRFUnnamed {
			return fmt.Errorf("vrfs[%d]: the VRF name %q is reserved: global is distinguisher 0, unnamed every RD no entry names", i, v.Name)
		}
		if seen[v.Name] {
			return fmt.Errorf("vrfs[%d]: duplicate VRF name %q", i, v.Name)
		}
		seen[v.Name] = true
		if len(v.RDs) == 0 {
			return fmt.Errorf("vrfs[%d] (%s): rds must list at least one RD", i, v.Name)
		}
		if _, err := scope.Parse(scope.Config{RDs: v.RDs, Routers: v.Routers}); err != nil {
			return fmt.Errorf("vrfs[%d] (%s): %w", i, v.Name, err)
		}
	}
	return nil
}

// validateASPAPeers checks each aspa-peers entry names exactly one of
// address/asn and a valid role, and that no address or ASN repeats.
func validateASPAPeers(peers []ASPAPeer) error {
	addrs := make(map[netip.Addr]bool, len(peers))
	asns := make(map[uint32]bool, len(peers))
	for i, p := range peers {
		hasAddr, hasASN := p.Address != "", p.ASN != 0
		if hasAddr == hasASN {
			return fmt.Errorf("validation.aspa-peers[%d]: set exactly one of address or asn", i)
		}
		if !validNeighborRoles[p.NeighborRole] {
			return fmt.Errorf("validation.aspa-peers[%d]: invalid neighbor-role %q: must be provider, customer, peer, rs or rs-client", i, p.NeighborRole)
		}
		if hasASN {
			if asns[p.ASN] {
				return fmt.Errorf("validation.aspa-peers[%d]: duplicate asn %d", i, p.ASN)
			}
			asns[p.ASN] = true
			continue
		}
		a, err := p.ParsedAddress()
		if err != nil {
			return fmt.Errorf("validation.aspa-peers[%d]: invalid address %q: %w", i, p.Address, err)
		}
		if addrs[a] {
			return fmt.Errorf("validation.aspa-peers[%d]: duplicate address %s", i, a)
		}
		addrs[a] = true
	}
	return nil
}
