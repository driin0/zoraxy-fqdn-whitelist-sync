package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
)

// DefaultIntervalSeconds is used when the config omits an interval. 30s is
// half the typical DDNS record TTL (60s), so a changed IP is picked up within
// one poll of becoming resolvable — the reconciler only calls the API on real
// deltas, so a short interval adds no churn when nothing changes.
const DefaultIntervalSeconds = 30

// DefaultGraceSeconds is how long the last known IPs are kept when resolution
// fails for a reason that leaves the answer unknown. One hour covers a
// prolonged outage without leaving an address authorised for a whole day.
const DefaultGraceSeconds = 3600

// DefaultProviderIntervalSeconds is how often published provider ranges are
// refetched. They change roughly twice a year, so 12 hours is already
// generous; Cloudflare's own cache-control on those endpoints is 24 hours.
const DefaultProviderIntervalSeconds = 43200

// MinProviderIntervalSeconds is a politeness floor towards the endpoint. The
// escape hatch for someone configuring or debugging is the Refresh button,
// which forces a refetch regardless of the schedule.
const MinProviderIntervalSeconds = 3600

// MaxSeconds bounds the intervals and the grace window: ten years, far below
// where a time.Duration overflows into a negative one, which would stop the
// loop with a panic at every start.
const MaxSeconds = 10 * 365 * 24 * 3600

type RuleConfig struct {
	RuleID string `json:"rule_id"`
	// Templates are ids of Config.Templates whose sources the rule also
	// wants. omitempty: absent and empty both mean "none".
	Templates []string    `json:"templates,omitempty"`
	FQDNs     []FQDNEntry `json:"fqdns"`
	// Providers are ids from KnownProviders. Unlike UnroutableCIDRs this does
	// carry omitempty: an absent list and an empty one both mean "none", so
	// nothing is lost by leaving the key out of a rule that has no providers.
	Providers []string `json:"providers,omitempty"`
	// Static are IPs and CIDRs the operator authorises directly, stored in
	// canonical form (see normaliseStatic). omitempty for the same reason as
	// Providers, which is also what keeps a v1.2.1 rule byte-identical.
	Static []StaticEntry `json:"static,omitempty"`
	// Incomplete is never stored: All() sets it on the rule it is about to
	// reconcile when it cannot know everything the rule wants (a config
	// written by a newer version). It freezes removals in step 3b, except for
	// owned entries that overlap unroutable_cidrs.
	Incomplete bool `json:"-"`
}

// CurrentSchema is the config schema this binary reads and writes. Every
// save writes it; a file without the key is a v1.2.1 config, schema 1.
// Schema 2 added rules[].static, schema 3 templates (top level and per rule),
// schema 4 made each FQDN an object (FQDNEntry), which no older binary reads.
// An older file loads unchanged and is rewritten on its first save, after a
// copy of it is put aside (backupOlderSchema).
const CurrentSchema = 4

// ReservedOwner is the marker owner that static entries use. Neither an
// FQDN nor a provider may carry it, or that source would claim every static
// entry under its grace or fallback path.
const ReservedOwner = "static"

// ErrConfigTooNew is what every ConfigStore mutator returns when the stored
// config was written by a newer version. This binary cannot tell what such a
// config wants, and a save would drop whatever it does not understand.
var ErrConfigTooNew = errors.New("the configuration was written by a newer version of this plugin: it is read-only here, and removals are suspended")

type Config struct {
	// Schema is absent (0) in configs written before it existed, which is
	// treated as 1. See CurrentSchema and TooNew.
	Schema          int `json:"schema"`
	IntervalSeconds int `json:"interval_seconds"`
	// DNSServers are queried in order; empty means the system resolver.
	DNSServers []string `json:"dns_servers,omitempty"`
	// DNSServer is the superseded single-valued form. It is only read, and
	// only when DNSServers is absent, so configs written before the list
	// existed keep working; LoadConfig migrates and clears it.
	DNSServer string `json:"dns_server,omitempty"`
	// GraceSeconds is the failure grace window. 0 means fail closed at once.
	GraceSeconds int `json:"dns_failure_grace_seconds"`
	// ProviderIntervalSeconds is how often provider range lists are refetched.
	ProviderIntervalSeconds int `json:"provider_interval_seconds"`
	// UnroutableCIDRs are ranges that must never be authorised. An FQDN that
	// resolves only into these is reported as offline. Note the absence of
	// omitempty: an explicitly empty list means "block nothing" and has to
	// survive a save/reload round-trip.
	UnroutableCIDRs []string `json:"unroutable_cidrs"`
	// Templates are named source sets that rules and other templates
	// reference by id. See templates.go.
	Templates []TemplateConfig `json:"templates,omitempty"`
	Rules     []RuleConfig     `json:"rules"`
}

// TooNew reports whether the config was written by a newer version. Such a
// config is loaded read-only, and every rule is reconciled as incomplete.
func (c *Config) TooNew() bool { return c.Schema > CurrentSchema }

// Why a rule is incomplete (frozen: additions go ahead, removals wait but for
// the never-authorise list). The rule view shows the reason, since what the
// operator must do differs: reinstall the newer version, fix a template
// reference, or fix a static.
const (
	IncompleteSchemaTooNew      = "schema_too_new"
	IncompleteUnknownTemplate   = "unknown_template"
	IncompleteUnparseableStatic = "unparseable_static"
)

// IncompleteReason says why a rule must be reconciled as incomplete, or ""
// when it need not be. It judges the effective rule (see Flatten), so a
// static inside a template freezes every rule that reaches it. The first
// reason that applies wins: a too-new config explains everything else this
// binary cannot read. Reconciler.All and the rule view both get here, so they
// cannot disagree.
func IncompleteReason(cfg *Config, rule RuleConfig) string {
	eff, _, problems := Flatten(cfg, rule)
	return incompleteReason(cfg, eff, problems)
}

// incompleteReason is IncompleteReason on a rule already flattened. A cycle
// or an over-deep chain is not a reason: the walk is complete either way.
func incompleteReason(cfg *Config, eff RuleConfig, problems FlattenProblems) string {
	switch {
	case cfg.TooNew():
		return IncompleteSchemaTooNew
	case len(problems.UnknownIDs) > 0:
		return IncompleteUnknownTemplate
	case hasUnparseableStatic(eff):
		return IncompleteUnparseableStatic
	}
	return ""
}

func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return createDefaultConfig(path)
	}
	if err != nil {
		return nil, err
	}
	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	// Normalised in memory only: LoadConfig never writes, so a config too new
	// for this binary keeps its bytes until a newer one saves it.
	if cfg.Schema <= 0 {
		cfg.Schema = 1
	}
	if cfg.IntervalSeconds <= 0 {
		cfg.IntervalSeconds = DefaultIntervalSeconds
	} else if cfg.IntervalSeconds < MinIntervalSeconds {
		cfg.IntervalSeconds = MinIntervalSeconds
	}
	if cfg.ProviderIntervalSeconds <= 0 {
		cfg.ProviderIntervalSeconds = DefaultProviderIntervalSeconds
	} else if cfg.ProviderIntervalSeconds < MinProviderIntervalSeconds {
		cfg.ProviderIntervalSeconds = MinProviderIntervalSeconds
	}
	cfg.IntervalSeconds = min(cfg.IntervalSeconds, MaxSeconds)
	cfg.ProviderIntervalSeconds = min(cfg.ProviderIntervalSeconds, MaxSeconds)
	// Migrate the superseded single-valued field, unless a list is present.
	if len(cfg.DNSServers) == 0 && cfg.DNSServer != "" {
		cfg.DNSServers = []string{cfg.DNSServer}
	}
	cfg.DNSServer = ""
	// A missing key means "default"; an explicit 0 means "no grace". Both
	// decode to 0, so distinguish them by re-reading the raw JSON.
	if !hasJSONKey(data, "dns_failure_grace_seconds") {
		cfg.GraceSeconds = DefaultGraceSeconds
	}
	if cfg.GraceSeconds < 0 {
		cfg.GraceSeconds = 0
	}
	cfg.GraceSeconds = min(cfg.GraceSeconds, MaxSeconds)
	// As with the grace window, a missing key means "default" and an explicit
	// empty list means "the operator switched this off".
	if !hasJSONKey(data, "unroutable_cidrs") {
		cfg.UnroutableCIDRs = append([]string(nil), DefaultUnroutableCIDRs...)
	}
	// Validate at load time so a hand-edited, malformed list refuses to start
	// the plugin instead of leaving Reconciler.Unroutable nil (which blocks
	// nothing) until the first successful compile in the reconcile loop.
	if _, err := NewUnroutableSet(cfg.UnroutableCIDRs); err != nil {
		return nil, fmt.Errorf("invalid unroutable_cidrs: %w", err)
	}
	if !cfg.TooNew() {
		if err := validateSources(&cfg); err != nil {
			return nil, err
		}
		canonicaliseStatics(&cfg)
		if err := mergeRepeatedRules(&cfg); err != nil {
			return nil, err
		}
	}
	return &cfg, nil
}

// mergeRepeatedRules joins the entries of a hand-edited config that name one
// access rule: each would remove, every cycle, what the others added. Zoraxy
// reads an empty rule id as its default rule, so it is written that way. The
// joined entry wants everything the separate ones did. In memory only, like
// the rest of the load.
func mergeRepeatedRules(cfg *Config) error {
	rules := cfg.Rules
	cfg.Rules = make([]RuleConfig, 0, len(rules))
	seen := map[string]bool{}
	for _, r := range rules {
		if r.RuleID == "" {
			r.RuleID = "default"
		}
		if !seen[r.RuleID] {
			seen[r.RuleID] = true
			cfg.Rules = append(cfg.Rules, r)
			continue
		}
		fmt.Printf("config: rule %q is listed more than once, its sources are joined\n", r.RuleID)
		src := SourceSet{Templates: r.Templates, FQDNs: r.FQDNs, Providers: r.Providers, Static: r.Static}
		if err := copySourcesBare(src, Target{Rule: r.RuleID}, &CopyReport{}, true)(cfg); err != nil {
			return fmt.Errorf("rule %q: %w", r.RuleID, err)
		}
	}
	return nil
}

// validateSources refuses the reserved owner as a provider id, on
// rules and templates alike, for the same reason unroutable_cidrs is validated
// at load. An FQDN the panel would refuse is not an error here: v1.2.1 loaded
// whatever was written by hand and resolved it (a single label, a trailing dot,
// an underscore), and one odd name must not stop the sync of every rule. What
// cannot be looked up is reported on its own source (see lookupable), the
// reserved owner included (see isReservedFQDN). An
// unknown provider id is not an error: the reconciler reports it like a failed
// fetch, so a config naming a provider a later version added still loads.
// LoadConfig skips this for a config too new to read, which a later version
// may have written with values this one rejects: that config loads read-only
// and frozen instead. unroutable_cidrs is still validated for it, since the
// frozen rules rely on that list to revoke.
// The template graph (unknown ids, cycles, depth) is deliberately not checked
// here: the reconciler reports those at runtime, and a hand edit that breaks
// it must not stop the plugin.
func validateSources(cfg *Config) error {
	for _, rule := range cfg.Rules {
		if err := validateProviderIDs(rule.Providers); err != nil {
			return fmt.Errorf("rule %q: %w", rule.RuleID, err)
		}
	}
	for _, tpl := range cfg.Templates {
		if err := validateProviderIDs(tpl.Providers); err != nil {
			return fmt.Errorf("template %q: %w", tpl.Name, err)
		}
	}
	return nil
}

// isReservedFQDN reports a hand-written FQDN that reads as the marker owner of
// the statics. It is reported and never looked up nor given an entry: taken as
// a source, it would claim every static entry of its rule.
func isReservedFQDN(fqdn string) bool {
	return strings.EqualFold(strings.TrimSpace(fqdn), ReservedOwner)
}

func validateProviderIDs(providers []string) error {
	for _, id := range providers {
		if strings.TrimSpace(id) == "" {
			return fmt.Errorf("provider id is empty")
		}
		if strings.EqualFold(strings.TrimSpace(id), ReservedOwner) {
			return fmt.Errorf("%q is reserved and cannot be a provider", id)
		}
	}
	return nil
}

// createDefaultConfig writes a starting config so a plugin installed as a bare
// binary can run. The rule list is empty on purpose: with nothing to sync the
// plugin idles harmlessly until it is configured from its UI, which is safer
// than guessing at rules on someone's proxy.
func createDefaultConfig(path string) (*Config, error) {
	cfg := &Config{
		Schema:                  CurrentSchema,
		IntervalSeconds:         DefaultIntervalSeconds,
		GraceSeconds:            DefaultGraceSeconds,
		ProviderIntervalSeconds: DefaultProviderIntervalSeconds,
		UnroutableCIDRs:         append([]string(nil), DefaultUnroutableCIDRs...),
		Rules:                   []RuleConfig{},
	}
	if err := saveConfig(cfg, path); err != nil {
		return nil, fmt.Errorf("creating default config %q: %w", path, err)
	}
	return cfg, nil
}

// hasJSONKey reports whether the top-level object contains key.
func hasJSONKey(data []byte, key string) bool {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return false
	}
	_, ok := raw[key]
	return ok
}

const MinIntervalSeconds = 15

var fqdnPattern = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$`)

func validateFQDN(fqdn string) error {
	f := strings.TrimSpace(fqdn)
	if f == "" {
		return fmt.Errorf("fqdn is empty")
	}
	if !fqdnPattern.MatchString(f) {
		return fmt.Errorf("invalid fqdn: %q", fqdn)
	}
	return nil
}

// lookupable refuses a name that cannot be a source, from a hand-edited config:
// empty, or with a space or a control character, which would also break the
// marker its entries carry. Anything else is left to the resolver.
func lookupable(fqdn string) error {
	if fqdn == "" || strings.ContainsFunc(fqdn, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) {
		return fmt.Errorf("invalid fqdn: %q", fqdn)
	}
	return nil
}

// validateDNSServer accepts an empty string (system resolver), a bare IP or
// hostname, or either with an explicit port.
func validateDNSServer(addr string) error {
	if addr == "" {
		return nil
	}
	host := addr
	if h, p, err := net.SplitHostPort(addr); err == nil {
		port, perr := strconv.Atoi(p)
		if perr != nil || port < 1 || port > 65535 {
			return fmt.Errorf("invalid dns server port: %q", p)
		}
		host = h
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if !fqdnPattern.MatchString(host) {
		return fmt.Errorf("invalid dns server: %q", addr)
	}
	return nil
}

// ParseDNSServers splits a comma-separated UI value into a server list,
// dropping blanks. A blank input means the system resolver.
func ParseDNSServers(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cloneConfig deep-copies c. It starts from a struct copy, so a scalar field
// added later is carried without touching this function; a slice field still
// needs its own line below. A field dropped here is dropped by the next
// unrelated save and revoked on the next cycle, which is why
// TestCloneConfigCopiesEveryField checks every field by reflection.
func cloneConfig(c *Config) *Config {
	out := *c
	out.DNSServers = append([]string(nil), c.DNSServers...)
	out.UnroutableCIDRs = append([]string(nil), c.UnroutableCIDRs...)
	out.Templates = nil
	for _, t := range c.Templates {
		nt := t
		nt.Templates = append([]string(nil), t.Templates...)
		nt.FQDNs = append([]FQDNEntry(nil), t.FQDNs...)
		nt.Providers = append([]string(nil), t.Providers...)
		nt.Static = append([]StaticEntry(nil), t.Static...)
		out.Templates = append(out.Templates, nt)
	}
	out.Rules = nil
	for _, r := range c.Rules {
		nr := r
		nr.Templates = append([]string(nil), r.Templates...)
		nr.FQDNs = make([]FQDNEntry, len(r.FQDNs))
		copy(nr.FQDNs, r.FQDNs)
		nr.Providers = make([]string, len(r.Providers))
		copy(nr.Providers, r.Providers)
		nr.Static = append([]StaticEntry(nil), r.Static...)
		out.Rules = append(out.Rules, nr)
	}
	return &out
}

// saveConfig writes the config atomically (temp file + rename) and durably
// (fsync before the rename). Mode 0600: the file is not a secret — the Zoraxy
// API key arrives at runtime and is never written — but it is the access
// policy in the clear.
//
// Durability is not fussiness here. If this file is lost, LoadConfig creates a
// fresh one with no rules, Reconciler.All then iterates over nothing, and the
// entries already in the whitelist are never removed, because removal only
// happens inside the rule that owns them. Losing the config leaves orphaned
// authorisations that nothing will clean up.
//
// A file of an older schema is copied aside first, and the save is refused when
// that fails: this version's file is one the older binary cannot read.
func saveConfig(c *Config, path string) error {
	stamped := *c
	stamped.Schema = CurrentSchema
	data, err := json.MarshalIndent(&stamped, "", "  ")
	if err != nil {
		return err
	}
	if err := backupOlderSchema(path); err != nil {
		return fmt.Errorf("backup of the config before changing its format failed, nothing was saved: %w", err)
	}
	return writeDurably(path, data)
}

// backupOlderSchema copies the config at path, byte for byte, to
// "<path>.schema-<n>.bak" when it was written under an older schema n (no
// "schema" key is schema 1). An earlier backup of that schema is replaced: the
// file about to be overwritten is the last config the older binary used. No
// file, or one that is not JSON, leaves nothing to back up.
func backupOlderSchema(path string) error {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var stored struct {
		Schema int `json:"schema"`
	}
	if json.Unmarshal(data, &stored) != nil {
		return nil
	}
	if stored.Schema <= 0 {
		stored.Schema = 1
	}
	if stored.Schema >= CurrentSchema {
		return nil
	}
	return writeDurably(fmt.Sprintf("%s.schema-%d.bak", path, stored.Schema), data)
}

// writeDurably replaces path with data: temp file, fsync, rename.
//
// The cleanup os.Remove calls discard their own errors deliberately: the write
// has already failed, and that failure is the one worth returning. Nothing
// accumulates if a remove does fail, because tmp is a fixed name opened
// O_TRUNC, so the next save overwrites whatever a failed one left behind.
func writeDurably(path string, data []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	syncDir(filepath.Dir(path))
	return nil
}

// syncDir flushes the directory entry so the rename itself survives a crash.
// Its error is deliberately ignored: on Windows a directory cannot be opened
// for sync at all, and there the rename's own semantics are what we get.
// Failing the save over it would turn a durability nicety into an outage.
func syncDir(dir string) {
	d, err := os.Open(dir)
	if err != nil {
		return
	}
	d.Sync()
	d.Close()
}

// ConfigStore is the thread-safe, persisted source of truth for the config.
type ConfigStore struct {
	mu   sync.RWMutex
	cfg  *Config
	path string
	// saves counts the successful updates of this process; with processNonce
	// it is the revision a preview is bound to (see Revision).
	saves uint64
	// jobWrites counts the jobs that wrote to Zoraxy, and jobRunning says one
	// is running: see beginJob.
	jobWrites  uint64
	jobRunning bool
	now        func() time.Time // time.Now; a preview measures grace windows with it
}

func NewConfigStore(cfg *Config, path string) *ConfigStore {
	return &ConfigStore{cfg: cfg, path: path, now: time.Now}
}

// Snapshot returns a deep copy safe to read without holding the lock.
func (s *ConfigStore) Snapshot() *Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneConfig(s.cfg)
}

// update is the only write path: it refuses a too-new config, hands apply a
// deep copy, saves it and only then swaps it in. An error from apply leaves
// both the file and the in-memory config untouched. The setters validate their
// input first; source and template edits are Ops, validated inside apply.
func (s *ConfigStore) update(apply func(next *Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.cfg.TooNew() {
		return ErrConfigTooNew
	}
	next := cloneConfig(s.cfg)
	if err := apply(next); err != nil {
		return err
	}
	if err := saveConfig(next, s.path); err != nil {
		return err
	}
	s.cfg = next
	s.saves++
	return nil
}

// applyOp runs op through update: the one way an Op reaches the stored config.
func (s *ConfigStore) applyOp(op Op) error {
	return s.update(op)
}

// validateInterval, cleanDNSServers, validateGraceSeconds, cleanUnroutableCIDRs
// and validateProviderInterval are the rules of the setters below, pure, so an
// import applies the very same ones. validateInterval refuses an interval
// below the minimum or above MaxSeconds.
func validateInterval(seconds int) error {
	if seconds < MinIntervalSeconds {
		return fmt.Errorf("interval must be >= %d seconds", MinIntervalSeconds)
	}
	return validateMaxSeconds("interval", seconds)
}

func validateMaxSeconds(what string, seconds int) error {
	if seconds > MaxSeconds {
		return fmt.Errorf("%s must be <= %d seconds", what, MaxSeconds)
	}
	return nil
}

func (s *ConfigStore) SetInterval(seconds int) error {
	if err := validateInterval(seconds); err != nil {
		return err
	}
	return s.update(func(next *Config) error {
		next.IntervalSeconds = seconds
		return nil
	})
}

// cleanDNSServers trims the list, drops blanks and validates every server.
func cleanDNSServers(servers []string) ([]string, error) {
	cleaned := make([]string, 0, len(servers))
	for _, srv := range servers {
		srv = strings.TrimSpace(srv)
		if srv == "" {
			continue
		}
		if err := validateDNSServer(srv); err != nil {
			return nil, err
		}
		cleaned = append(cleaned, srv)
	}
	return cleaned, nil
}

// SetDNSServers persists the ordered resolver list. The list is validated as a
// whole before anything is written, so an invalid entry cannot be half-applied.
func (s *ConfigStore) SetDNSServers(servers []string) error {
	cleaned, err := cleanDNSServers(servers)
	if err != nil {
		return err
	}
	return s.update(func(next *Config) error {
		next.DNSServers = cleaned
		return nil
	})
}

// validateGraceSeconds refuses a negative grace window, and one above MaxSeconds.
func validateGraceSeconds(seconds int) error {
	if seconds < 0 {
		return fmt.Errorf("grace window must be >= 0 seconds")
	}
	return validateMaxSeconds("grace window", seconds)
}

// SetGraceSeconds persists the failure grace window. 0 disables it.
func (s *ConfigStore) SetGraceSeconds(seconds int) error {
	if err := validateGraceSeconds(seconds); err != nil {
		return err
	}
	return s.update(func(next *Config) error {
		next.GraceSeconds = seconds
		return nil
	})
}

// AddFQDN and the other rule-source mutators below are the rule-target Ops
// applied through update; templates.go holds the Ops themselves.
func (s *ConfigStore) AddFQDN(ruleID, fqdn, note string) error {
	return s.applyOp(OpAddFQDN(Target{Rule: ruleID}, fqdn, note))
}

func (s *ConfigStore) RemoveFQDN(ruleID, fqdn string) error {
	return s.applyOp(OpRemoveFQDN(Target{Rule: ruleID}, fqdn))
}

// ParseCIDRList splits a comma-separated UI value into a CIDR list,
// dropping blanks.
func ParseCIDRList(raw string) []string {
	out := []string{}
	for _, part := range strings.Split(raw, ",") {
		if s := strings.TrimSpace(part); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cleanUnroutableCIDRs trims the list, drops blanks and compiles it.
func cleanUnroutableCIDRs(cidrs []string) ([]string, error) {
	cleaned := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if c = strings.TrimSpace(c); c != "" {
			cleaned = append(cleaned, c)
		}
	}
	if _, err := NewUnroutableSet(cleaned); err != nil {
		return nil, err
	}
	return cleaned, nil
}

// SetUnroutableCIDRs persists the never-authorise list. The list is compiled
// before anything is written, so a malformed entry is rejected as a whole
// instead of leaving a half-applied blocklist behind.
func (s *ConfigStore) SetUnroutableCIDRs(cidrs []string) error {
	cleaned, err := cleanUnroutableCIDRs(cidrs)
	if err != nil {
		return err
	}
	return s.update(func(next *Config) error {
		next.UnroutableCIDRs = cleaned
		return nil
	})
}

// validateProviderInterval refuses a provider interval below the minimum
// or above MaxSeconds.
func validateProviderInterval(seconds int) error {
	if seconds < MinProviderIntervalSeconds {
		return fmt.Errorf("provider interval must be >= %d seconds", MinProviderIntervalSeconds)
	}
	return validateMaxSeconds("provider interval", seconds)
}

func (s *ConfigStore) SetProviderInterval(seconds int) error {
	if err := validateProviderInterval(seconds); err != nil {
		return err
	}
	return s.update(func(next *Config) error {
		next.ProviderIntervalSeconds = seconds
		return nil
	})
}

// AddProvider validates against the registry rather than accepting free text.
// An unknown id would be harmless at runtime — it is reported like a failed
// fetch — but refusing it here means the operator learns immediately.
func (s *ConfigStore) AddProvider(ruleID, provider string) error {
	return s.applyOp(OpAddProvider(Target{Rule: ruleID}, provider))
}

func (s *ConfigStore) RemoveProvider(ruleID, provider string) error {
	return s.applyOp(OpRemoveProvider(Target{Rule: ruleID}, provider))
}
