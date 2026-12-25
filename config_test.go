package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(content), 0644); err != nil {
		t.Fatalf("write temp config: %v", err)
	}
	return p
}

func TestLoadConfigValid(t *testing.T) {
	p := writeTempConfig(t, `{
		"interval_seconds": 120,
		"rules": [
			{"rule_id": "default", "fqdns": ["a.example.com", "b.example.com"]},
			{"rule_id": "admin", "fqdns": ["c.example.com"]}
		]
	}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IntervalSeconds != 120 {
		t.Errorf("interval = %d, want 120", cfg.IntervalSeconds)
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("rules = %d, want 2", len(cfg.Rules))
	}
	if cfg.Rules[0].RuleID != "default" || len(cfg.Rules[0].FQDNs) != 2 {
		t.Errorf("rule[0] = %+v, unexpected", cfg.Rules[0])
	}
}

func TestLoadConfigDefaultsInterval(t *testing.T) {
	p := writeTempConfig(t, `{"interval_seconds": 0, "rules": []}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IntervalSeconds != DefaultIntervalSeconds {
		t.Errorf("interval = %d, want default %d", cfg.IntervalSeconds, DefaultIntervalSeconds)
	}
}

func loadStore(t *testing.T, content string) *ConfigStore {
	t.Helper()
	p := writeTempConfig(t, content)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return NewConfigStore(cfg, p)
}

func TestConfigStoreAddFQDNPersistsAndSnapshots(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":[]}]}`)
	if err := s.AddFQDN("default", "casa.example.com", ""); err != nil {
		t.Fatalf("add: %v", err)
	}
	snap := s.Snapshot()
	if len(snap.Rules) != 1 || len(snap.Rules[0].FQDNs) != 1 || snap.Rules[0].FQDNs[0].Name != "casa.example.com" {
		t.Fatalf("snapshot = %+v, unexpected", snap.Rules)
	}
	// persisted?
	reloaded, err := LoadConfig(s.path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(reloaded.Rules[0].FQDNs) != 1 || reloaded.Rules[0].FQDNs[0].Name != "casa.example.com" {
		t.Errorf("persisted = %+v, unexpected", reloaded.Rules)
	}
}

func TestConfigStoreAddCreatesRuleWhenAbsent(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[]}`)
	if err := s.AddFQDN("newrule", "a.example.com", ""); err != nil {
		t.Fatalf("add: %v", err)
	}
	snap := s.Snapshot()
	if len(snap.Rules) != 1 || snap.Rules[0].RuleID != "newrule" {
		t.Fatalf("rules = %+v, want one 'newrule'", snap.Rules)
	}
}

func TestConfigStoreAddRejectsDuplicateAndInvalid(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`)
	if err := s.AddFQDN("default", "a.example.com", ""); err == nil {
		t.Error("expected duplicate error")
	}
	if err := s.AddFQDN("default", "not a hostname", ""); err == nil {
		t.Error("expected invalid-fqdn error")
	}
	if err := s.AddFQDN("default", "", ""); err == nil {
		t.Error("expected empty-fqdn error")
	}
}

func TestConfigStoreRemoveLeavesEmptyRule(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`)
	if err := s.RemoveFQDN("default", "a.example.com"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	snap := s.Snapshot()
	if len(snap.Rules) != 1 || len(snap.Rules[0].FQDNs) != 0 {
		t.Fatalf("rule must remain with empty fqdns, got %+v", snap.Rules)
	}
	if err := s.RemoveFQDN("default", "missing.example.com"); err == nil {
		t.Error("expected not-found error")
	}
}

func TestConfigStoreSetIntervalFloor(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[]}`)
	if err := s.SetInterval(10); err == nil {
		t.Error("expected error for interval < 15")
	}
	if err := s.SetInterval(30); err != nil {
		t.Fatalf("valid interval: %v", err)
	}
	if s.Snapshot().IntervalSeconds != 30 {
		t.Errorf("interval = %d, want 30", s.Snapshot().IntervalSeconds)
	}
}

func TestConfigStoreSnapshotIsDeepCopy(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`)
	snap := s.Snapshot()
	snap.Rules[0].FQDNs[0].Name = "mutated"
	snap.Rules[0].RuleID = "mutated"
	again := s.Snapshot()
	if again.Rules[0].FQDNs[0].Name != "a.example.com" || again.Rules[0].RuleID != "default" {
		t.Errorf("store was mutated through snapshot: %+v", again.Rules)
	}
}

func TestLoadConfigReadsDNSServersList(t *testing.T) {
	p := writeTempConfig(t, `{"dns_servers":["1.1.1.1","8.8.8.8"],"rules":[]}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(cfg.DNSServers, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("dns_servers = %v, want [1.1.1.1 8.8.8.8]", cfg.DNSServers)
	}
}

// Configs written before the list existed still carry the single-valued field.
func TestLoadConfigMigratesLegacySingleDNSServer(t *testing.T) {
	p := writeTempConfig(t, `{"dns_server":"1.1.1.1","rules":[]}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(cfg.DNSServers, []string{"1.1.1.1"}) {
		t.Errorf("dns_servers = %v, want [1.1.1.1] migrated from dns_server", cfg.DNSServers)
	}
	if cfg.DNSServer != "" {
		t.Errorf("legacy dns_server = %q, want cleared after migration", cfg.DNSServer)
	}
}

func TestLoadConfigPrefersListOverLegacyField(t *testing.T) {
	p := writeTempConfig(t, `{"dns_server":"9.9.9.9","dns_servers":["1.1.1.1"],"rules":[]}`)
	cfg, _ := LoadConfig(p)
	if !reflect.DeepEqual(cfg.DNSServers, []string{"1.1.1.1"}) {
		t.Errorf("dns_servers = %v, want the explicit list to win", cfg.DNSServers)
	}
}

func TestLoadConfigDefaultsGraceToOneHour(t *testing.T) {
	p := writeTempConfig(t, `{"rules":[]}`)
	cfg, _ := LoadConfig(p)
	if cfg.GraceSeconds != DefaultGraceSeconds {
		t.Errorf("grace = %d, want %d", cfg.GraceSeconds, DefaultGraceSeconds)
	}
}

func TestLoadConfigKeepsExplicitZeroGrace(t *testing.T) {
	p := writeTempConfig(t, `{"dns_failure_grace_seconds":0,"rules":[]}`)
	cfg, _ := LoadConfig(p)
	if cfg.GraceSeconds != 0 {
		t.Errorf("grace = %d, want 0 preserved (explicit immediate fail-closed)", cfg.GraceSeconds)
	}
}

func TestSetDNSServersPersists(t *testing.T) {
	p := writeTempConfig(t, `{"rules":[]}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetDNSServers([]string{"1.1.1.1", "8.8.8.8"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	reloaded, _ := LoadConfig(p)
	if !reflect.DeepEqual(reloaded.DNSServers, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("persisted = %v, want [1.1.1.1 8.8.8.8]", reloaded.DNSServers)
	}
}

func TestSetDNSServersRejectsInvalidEntry(t *testing.T) {
	p := writeTempConfig(t, `{"rules":[]}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetDNSServers([]string{"1.1.1.1", "http://nope"}); err == nil {
		t.Error("expected an error for an invalid server in the list")
	}
	if len(store.Snapshot().DNSServers) != 0 {
		t.Error("an invalid list must not be partially applied")
	}
}

func TestSetGraceSecondsPersistsAndRejectsNegative(t *testing.T) {
	p := writeTempConfig(t, `{"rules":[]}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetGraceSeconds(120); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if got := store.Snapshot().GraceSeconds; got != 120 {
		t.Errorf("grace = %d, want 120", got)
	}
	if err := store.SetGraceSeconds(-1); err == nil {
		t.Error("expected an error for a negative grace window")
	}
}

func TestParseDNSServersSplitsAndTrims(t *testing.T) {
	got := ParseDNSServers(" 1.1.1.1 , 8.8.8.8 ,, ")
	if !reflect.DeepEqual(got, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("ParseDNSServers = %v, want [1.1.1.1 8.8.8.8]", got)
	}
	if got := ParseDNSServers("   "); len(got) != 0 {
		t.Errorf("ParseDNSServers(blank) = %v, want empty (system resolver)", got)
	}
}

func TestCloneConfigCopiesDNSServersIndependently(t *testing.T) {
	c := &Config{DNSServers: []string{"1.1.1.1"}, GraceSeconds: 60}
	clone := cloneConfig(c)
	clone.DNSServers[0] = "8.8.8.8"
	if c.DNSServers[0] != "1.1.1.1" {
		t.Error("cloneConfig shared the DNSServers backing array")
	}
	if clone.GraceSeconds != 60 {
		t.Errorf("cloned grace = %d, want 60", clone.GraceSeconds)
	}
}

func TestLoadConfigDefaultsUnroutableCIDRs(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(cfg.UnroutableCIDRs, DefaultUnroutableCIDRs) {
		t.Errorf("UnroutableCIDRs = %v, want the defaults", cfg.UnroutableCIDRs)
	}
}

// An operator who empties the list has switched the feature off on purpose;
// silently restoring the defaults would override that decision.
func TestLoadConfigHonoursExplicitEmptyUnroutableCIDRs(t *testing.T) {
	p := writeTempConfig(t, `{"unroutable_cidrs": [], "rules": []}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(cfg.UnroutableCIDRs) != 0 {
		t.Errorf("UnroutableCIDRs = %v, want an empty list", cfg.UnroutableCIDRs)
	}
}

func TestLoadConfigKeepsCustomUnroutableCIDRs(t *testing.T) {
	p := writeTempConfig(t, `{"unroutable_cidrs": ["198.18.0.0/15"], "rules": []}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !reflect.DeepEqual(cfg.UnroutableCIDRs, []string{"198.18.0.0/15"}) {
		t.Errorf("UnroutableCIDRs = %v, want [198.18.0.0/15]", cfg.UnroutableCIDRs)
	}
}

// A malformed unroutable_cidrs entry must refuse to start the plugin rather
// than silently starting with no blocklist at all (Unroutable would stay nil
// until the first successful compile, which is fail-open on a fail-closed
// path).
func TestLoadConfigRejectsMalformedUnroutableCIDR(t *testing.T) {
	p := writeTempConfig(t, `{"unroutable_cidrs": ["nonsense"], "rules": []}`)
	if _, err := LoadConfig(p); err == nil {
		t.Fatal("expected an error for a malformed unroutable_cidrs entry")
	}
}

func TestParseCIDRListSplitsAndTrims(t *testing.T) {
	got := ParseCIDRList(" 192.0.2.0/24 , 0.0.0.0/8 ,, ")
	if !reflect.DeepEqual(got, []string{"192.0.2.0/24", "0.0.0.0/8"}) {
		t.Errorf("ParseCIDRList = %v, want the two trimmed entries", got)
	}
}

func TestSetUnroutableCIDRsPersists(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetUnroutableCIDRs([]string{"198.18.0.0/15"}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	reloaded, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if !reflect.DeepEqual(reloaded.UnroutableCIDRs, []string{"198.18.0.0/15"}) {
		t.Errorf("persisted = %v, want [198.18.0.0/15]", reloaded.UnroutableCIDRs)
	}
}

func TestSetUnroutableCIDRsRejectsMalformedAndKeepsPrevious(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetUnroutableCIDRs([]string{"192.0.2.0/24", "nonsense"}); err == nil {
		t.Fatal("expected an error for a malformed entry")
	}
	if !reflect.DeepEqual(store.Snapshot().UnroutableCIDRs, DefaultUnroutableCIDRs) {
		t.Error("a rejected list must leave the previous one untouched")
	}
}

// The empty list must survive a save/reload round-trip. With omitempty it
// would vanish from the file and come back as the defaults on restart —
// silently re-enabling a feature the operator turned off.
func TestSetUnroutableCIDRsPersistsEmptyList(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)

	if err := store.SetUnroutableCIDRs([]string{}); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	reloaded, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(reloaded.UnroutableCIDRs) != 0 {
		t.Errorf("reloaded = %v, want the empty list to survive a restart", reloaded.UnroutableCIDRs)
	}
}

// A plugin installed from the plugin manager arrives as a bare binary with no
// config beside it. It has to write one and start, not exit.
func TestLoadConfigCreatesTheDefaultWhenTheFileIsMissing(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.IntervalSeconds != DefaultIntervalSeconds {
		t.Errorf("IntervalSeconds = %d, want %d", cfg.IntervalSeconds, DefaultIntervalSeconds)
	}
	if cfg.GraceSeconds != DefaultGraceSeconds {
		t.Errorf("GraceSeconds = %d, want %d", cfg.GraceSeconds, DefaultGraceSeconds)
	}
	if len(cfg.Rules) != 0 {
		t.Errorf("Rules = %v, want none — a fresh install idles until configured", cfg.Rules)
	}
	if !reflect.DeepEqual(cfg.UnroutableCIDRs, DefaultUnroutableCIDRs) {
		t.Errorf("UnroutableCIDRs = %v, want the defaults", cfg.UnroutableCIDRs)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("the config file was not written: %v", err)
	}

	// The file it writes must load back identically, or the defaults drift the
	// first time the UI saves.
	reloaded, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("reloading the written default failed: %v", err)
	}
	if !reflect.DeepEqual(cfg, reloaded) {
		t.Errorf("reloaded = %+v, want %+v", reloaded, cfg)
	}
}

// Creating a missing config must not turn into silently replacing a broken
// one: a corrupt file is an operator problem, not a reason to lose settings.
func TestLoadConfigStillRejectsAMalformedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte("{ not json"), 0o644); err != nil {
		t.Fatalf("setting up the fixture failed: %v", err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("want an error for malformed JSON, got nil — a corrupt config must never be silently replaced")
	}
}

// Loading an existing config must leave the file exactly as it found it. This
// is what makes upgrading in place safe: the operator replaces the binary,
// restarts, and the file describing who may reach their services is still the
// file they wrote. A load that rewrote it would reorder keys, drop anything a
// newer schema does not model, and put a truncated access policy on the table
// if the process died mid-write — all for a normalisation that only ever
// matters in memory.
//
// The fixture is chosen to provoke every path that changes the loaded struct:
// an interval under the floor, the superseded dns_server, and no grace,
// unroutable or provider keys at all. It is also the shape a config written by
// v1.1.2 has, which is the upgrade this guards.
func TestLoadingAConfigNeverRewritesTheFileOnDisk(t *testing.T) {
	const original = `{
  "interval_seconds": 5,
  "dns_server": "10.0.0.1",
  "rules": [
    {"rule_id": "default", "fqdns": ["a.example.com"]}
  ]
}`
	path := writeTempConfig(t, original)

	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("re-reading the config failed: %v", err)
	}
	if string(after) != original {
		t.Errorf("loading rewrote the file.\n--- before ---\n%s\n--- after ---\n%s", original, after)
	}

	// Without these, a LoadConfig that did nothing whatsoever would pass the
	// check above. The point is that it normalises and declines to persist it.
	if cfg.IntervalSeconds != MinIntervalSeconds {
		t.Errorf("IntervalSeconds = %d, want it clamped to %d", cfg.IntervalSeconds, MinIntervalSeconds)
	}
	if !reflect.DeepEqual(cfg.DNSServers, []string{"10.0.0.1"}) || cfg.DNSServer != "" {
		t.Errorf("legacy DNS server not migrated: DNSServers = %v, DNSServer = %q", cfg.DNSServers, cfg.DNSServer)
	}
	if cfg.GraceSeconds != DefaultGraceSeconds {
		t.Errorf("GraceSeconds = %d, want the default %d", cfg.GraceSeconds, DefaultGraceSeconds)
	}
	if cfg.ProviderIntervalSeconds != DefaultProviderIntervalSeconds {
		t.Errorf("ProviderIntervalSeconds = %d, want the default %d", cfg.ProviderIntervalSeconds, DefaultProviderIntervalSeconds)
	}
	if !reflect.DeepEqual(cfg.UnroutableCIDRs, DefaultUnroutableCIDRs) {
		t.Errorf("UnroutableCIDRs = %v, want the defaults", cfg.UnroutableCIDRs)
	}
	if len(cfg.Rules) != 1 || len(cfg.Rules[0].Providers) != 0 {
		t.Errorf("rules = %+v, want one rule that gained no providers", cfg.Rules)
	}
}

// The config is not a secret, but world-readable it is the access policy in
// the clear: which DDNS names are authorised, which internal resolvers are
// used. 0600 costs nothing and applies to files created before this change
// too, because the temp file carries its own mode through the rename.
func TestSaveConfigWritesOwnerOnlyPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	// Start from a world-readable file, as an install predating this change would.
	if err := os.WriteFile(p, []byte(`{"rules":[]}`), 0o644); err != nil {
		t.Fatalf("seeding the config: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := saveConfig(cfg, p); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("config mode is %v, want 0600", got)
	}
}

// createDefaultConfig must go through the same hardened path, or a fresh
// install is world-readable until its first edit.
func TestCreatedDefaultConfigIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX permission bits are not meaningful on Windows")
	}
	p := filepath.Join(t.TempDir(), "config.json")
	if _, err := LoadConfig(p); err != nil {
		t.Fatalf("load config: %v", err)
	}
	info, err := os.Stat(p)
	if err != nil {
		t.Fatalf("stat: %v", err)
	}
	if got := info.Mode().Perm(); got != 0o600 {
		t.Errorf("created config mode is %v, want 0600", got)
	}
}

// The temp file must not survive a successful save: a leftover .tmp is a
// second copy of the same policy sitting next to the hardened one.
func TestSaveConfigLeavesNoTempFile(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	if err := saveConfig(cfg, p); err != nil {
		t.Fatalf("saveConfig: %v", err)
	}
	if _, err := os.Stat(p + ".tmp"); !os.IsNotExist(err) {
		t.Errorf("the temp file survived the save (stat err = %v)", err)
	}
}

// A config written before providers existed must load with the same values (byte-for-byte integrity is asserted by TestLoadingAConfigNeverRewritesTheFileOnDisk)
// and simply gain the defaults. There is no migration here and there must
// never need to be one.
func TestLoadConfigDefaultsProviderInterval(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"interval_seconds":30,"rules":[{"rule_id":"default","fqdns":["a.example.net"]}]}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.ProviderIntervalSeconds != DefaultProviderIntervalSeconds {
		t.Errorf("provider interval = %d, want %d", cfg.ProviderIntervalSeconds, DefaultProviderIntervalSeconds)
	}
	if len(cfg.Rules) != 1 || len(cfg.Rules[0].Providers) != 0 {
		t.Errorf("an old rule must load with no providers, got %+v", cfg.Rules)
	}
}

func TestLoadConfigClampsProviderIntervalToTheFloor(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(p, []byte(`{"provider_interval_seconds":5,"rules":[]}`), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.ProviderIntervalSeconds != MinProviderIntervalSeconds {
		t.Errorf("provider interval = %d, want the floor %d", cfg.ProviderIntervalSeconds, MinProviderIntervalSeconds)
	}
}

func TestAddProviderPersistsAndRejectsUnknown(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	store := NewConfigStore(cfg, p)

	if err := store.AddProvider("default", "cloudflare"); err != nil {
		t.Fatalf("AddProvider: %v", err)
	}
	if err := store.AddProvider("default", "cloudflare"); err == nil {
		t.Error("adding the same provider twice must be rejected")
	}
	if err := store.AddProvider("default", "not-a-provider"); err == nil {
		t.Error("an unknown provider id must be rejected on the way in")
	}

	reloaded, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	if len(reloaded.Rules) != 1 || len(reloaded.Rules[0].Providers) != 1 ||
		reloaded.Rules[0].Providers[0] != "cloudflare" {
		t.Errorf("the provider did not survive the round trip: %+v", reloaded.Rules)
	}
}

func TestRemovingAProviderClearsItAndRemovingItAgainIsAnError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	store := NewConfigStore(cfg, p)
	if err := store.AddProvider("default", "cloudflare"); err != nil {
		t.Fatalf("AddProvider: %v", err)
	}
	if err := store.RemoveProvider("default", "cloudflare"); err != nil {
		t.Fatalf("RemoveProvider: %v", err)
	}
	if got := store.Snapshot().Rules[0].Providers; len(got) != 0 {
		t.Errorf("providers = %v, want empty", got)
	}
	if err := store.RemoveProvider("default", "cloudflare"); err == nil {
		t.Error("removing what is not there must be an error")
	}
}

func TestSetProviderIntervalRejectsBelowTheFloorAndPersistsAValidValue(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	store := NewConfigStore(cfg, p)
	if err := store.SetProviderInterval(MinProviderIntervalSeconds - 1); err == nil {
		t.Error("below the floor must be rejected")
	}
	if err := store.SetProviderInterval(86400); err != nil {
		t.Fatalf("SetProviderInterval: %v", err)
	}
	if got := store.Snapshot().ProviderIntervalSeconds; got != 86400 {
		t.Errorf("provider interval = %d, want 86400", got)
	}
}

// cloneConfig backs Snapshot, which the reconcile loop reads every cycle. A
// shallow copy of Providers would let the loop mutate the stored config.
func TestCloneConfigCopiesProvidersIndependently(t *testing.T) {
	c := &Config{Rules: []RuleConfig{{RuleID: "default", Providers: []string{"cloudflare"}}}}
	clone := cloneConfig(c)
	clone.Rules[0].Providers[0] = "tampered"
	if c.Rules[0].Providers[0] != "cloudflare" {
		t.Error("cloneConfig shares the Providers slice with the original")
	}
}

// requireNoZeroFields fails if any field of v (a struct), or of any element
// of a slice of structs inside it, is the zero value. It is what
// makes TestCloneConfigCopiesEveryField catch a field added later: the
// fixture has to be extended, and then the clone has to carry it.
func requireNoZeroFields(t *testing.T, path string, v reflect.Value) {
	t.Helper()
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		name := path + "." + v.Type().Field(i).Name
		if f.IsZero() {
			t.Errorf("fixture leaves %s at its zero value: populate it", name)
			continue
		}
		if f.Kind() == reflect.Slice && f.Type().Elem().Kind() == reflect.Struct {
			for j := 0; j < f.Len(); j++ {
				requireNoZeroFields(t, name+"[]", f.Index(j))
			}
		}
	}
}

// requireNoSharedSlices fails if any non-empty slice in a and b (same type)
// shares its backing array.
func requireNoSharedSlices(t testing.TB, path string, a, b reflect.Value) {
	t.Helper()
	switch a.Kind() {
	case reflect.Struct:
		for i := 0; i < a.NumField(); i++ {
			requireNoSharedSlices(t, path+"."+a.Type().Field(i).Name, a.Field(i), b.Field(i))
		}
	case reflect.Slice:
		if a.Len() > 0 && b.Len() > 0 && a.Index(0).Addr().Pointer() == b.Index(0).Addr().Pointer() {
			t.Errorf("%s shares its backing array with the original", path)
		}
		for j := 0; j < a.Len() && j < b.Len(); j++ {
			requireNoSharedSlices(t, path+"[]", a.Index(j), b.Index(j))
		}
	case reflect.Map, reflect.Pointer, reflect.Interface:
		// A clone can alias through these and the walk cannot follow them:
		// fail loudly instead of passing silently.
		t.Errorf("%s is a %s: requireNoSharedSlices cannot check it", path, a.Kind())
	}
}

func TestCloneConfigCopiesEveryField(t *testing.T) {
	fixture := &Config{
		Schema:                  CurrentSchema,
		IntervalSeconds:         45,
		DNSServers:              []string{"1.1.1.1", "9.9.9.9"},
		DNSServer:               "8.8.8.8",
		GraceSeconds:            600,
		ProviderIntervalSeconds: 7200,
		UnroutableCIDRs:         []string{"192.0.2.0/24"},
		Templates: []TemplateConfig{
			{ID: "t_aaaaaaaaaa", Name: "Lavoro", Templates: []string{"t_bbbbbbbbbb"}, FQDNs: []FQDNEntry{{Name: "ufficio.example.net", Note: "ufficio", IPv6Network: true}},
				Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "10.20.0.7/32", Note: "linea backup"}}},
			{ID: "t_bbbbbbbbbb", Name: "Lavoro Amm", Templates: []string{"t_cccccccccc"}, FQDNs: []FQDNEntry{{Name: "amm.example.net", Note: "amm", IPv6Network: true}},
				Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "10.21.0.0/24", Note: "amm"}}},
		},
		Rules: []RuleConfig{
			{RuleID: "default", Templates: []string{"t_aaaaaaaaaa"}, FQDNs: []FQDNEntry{{Name: "a.example.com", Note: "a", IPv6Network: true}}, Providers: []string{"cloudflare"},
				Static: []StaticEntry{{CIDR: "10.0.0.0/24", Note: "lan"}}, Incomplete: true},
			{RuleID: "admin", Templates: []string{"t_aaaaaaaaaa", "t_bbbbbbbbbb"}, FQDNs: []FQDNEntry{{Name: "b.example.com", Note: "b", IPv6Network: true}, {Name: "c.example.com", Note: "c", IPv6Network: true}}, Providers: []string{"cloudflare"},
				Static: []StaticEntry{{CIDR: "10.1.0.7/32", Note: "backup"}, {CIDR: "2001:db8::/48", Note: "v6"}}, Incomplete: true},
		},
	}
	requireNoZeroFields(t, "Config", reflect.ValueOf(*fixture))

	clone := cloneConfig(fixture)
	if !reflect.DeepEqual(clone, fixture) {
		t.Fatalf("clone = %+v\nwant    %+v", clone, fixture)
	}
	requireNoSharedSlices(t, "Config", reflect.ValueOf(*fixture), reflect.ValueOf(*clone))
}

func TestSaveWritesCurrentSchema(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":60,"rules":[]}`)
	if err := s.SetInterval(120); err != nil {
		t.Fatalf("set interval: %v", err)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["schema"] != float64(CurrentSchema) {
		t.Errorf("saved schema = %v, want %d", raw["schema"], CurrentSchema)
	}
}

// A v1.2.1 config has no "schema" key at all.
func TestLoadTreatsMissingSchemaAsOne(t *testing.T) {
	p := writeTempConfig(t, `{"interval_seconds":60,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Schema != 1 {
		t.Errorf("schema = %d, want 1", cfg.Schema)
	}
	if cfg.TooNew() {
		t.Error("TooNew() = true for a v1.2.1 config, want false")
	}
}

// tooNewConfig is a config one schema past this binary's, so it stays too new
// whenever CurrentSchema is raised.
func tooNewConfig() string {
	return fmt.Sprintf(`{"schema":%d,"interval_seconds":60,"rules":[{"rule_id":"default","fqdns":["a.example.com"],"providers":["cloudflare"],"static":[{"cidr":"10.0.0.5/24"}]}]}`, CurrentSchema+1)
}

func TestTooNewConfigLoadsWithoutRewritingTheFile(t *testing.T) {
	p := writeTempConfig(t, tooNewConfig())
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if !cfg.TooNew() {
		t.Error("TooNew() = false for a newer schema, want true")
	}
	after, _ := os.ReadFile(p)
	if string(after) != tooNewConfig() {
		t.Errorf("file rewritten on load:\n%s", after)
	}
}

func TestTooNewConfigRefusesEveryPanelWrite(t *testing.T) {
	s := loadStore(t, tooNewConfig())
	writes := map[string]func() error{
		"SetInterval":         func() error { return s.SetInterval(120) },
		"SetDNSServers":       func() error { return s.SetDNSServers([]string{"1.1.1.1"}) },
		"SetGraceSeconds":     func() error { return s.SetGraceSeconds(60) },
		"AddFQDN":             func() error { return s.AddFQDN("default", "b.example.com", "") },
		"RemoveFQDN":          func() error { return s.RemoveFQDN("default", "a.example.com") },
		"SetUnroutableCIDRs":  func() error { return s.SetUnroutableCIDRs([]string{"192.0.2.0/24"}) },
		"SetProviderInterval": func() error { return s.SetProviderInterval(7200) },
		"AddProvider":         func() error { return s.AddProvider("other", "cloudflare") },
		"RemoveProvider":      func() error { return s.RemoveProvider("default", "cloudflare") },
		"AddStatic":           func() error { _, err := s.AddStatic("default", "10.9.0.0/24", ""); return err },
		"RemoveStatic":        func() error { return s.RemoveStatic("default", "10.0.0.5/24") },
	}
	for name, write := range writes {
		if err := write(); !errors.Is(err, ErrConfigTooNew) {
			t.Errorf("%s: err = %v, want ErrConfigTooNew", name, err)
		}
	}
	after, _ := os.ReadFile(s.path)
	if string(after) != tooNewConfig() {
		t.Errorf("file changed by a refused write:\n%s", after)
	}
	if snap := s.Snapshot(); snap.IntervalSeconds != 60 || len(snap.Rules[0].FQDNs) != 1 {
		t.Errorf("in-memory config changed by a refused write: %+v", snap)
	}
}

func TestLoadRefusesStaticAsProvider(t *testing.T) {
	for _, p := range KnownProviders {
		if strings.EqualFold(p.ID, "static") {
			t.Fatalf("KnownProviders contains the reserved id %q", p.ID)
		}
	}
	for name, content := range map[string]string{
		"provider":       `{"rules":[{"rule_id":"default","fqdns":[],"providers":["static"]}]}`,
		"empty provider": `{"rules":[{"rule_id":"default","fqdns":[],"providers":[""]}]}`,
	} {
		if _, err := LoadConfig(writeTempConfig(t, content)); err == nil {
			t.Errorf("%s: load succeeded, want an error", name)
		}
	}
	// An unknown provider id stays tolerated: the reconciler reports it like a
	// failed fetch.
	if _, err := LoadConfig(writeTempConfig(t, `{"rules":[{"rule_id":"default","fqdns":[],"providers":["fastly"]}]}`)); err != nil {
		t.Errorf("unknown provider: load error %v, want it tolerated", err)
	}
}

// A newer version may write values this binary rejects; the config must still
// load, read-only and frozen, rather than stop the plugin.
func TestTooNewConfigSkipsSourceValidation(t *testing.T) {
	content := fmt.Sprintf(`{"schema":%d,"rules":[{"rule_id":"default","fqdns":["static","not a name"],"providers":["static",""]}]}`, CurrentSchema+1)
	p := writeTempConfig(t, content)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v, want a too-new config to load", err)
	}
	if !cfg.TooNew() {
		t.Error("TooNew() = false, want true")
	}
	if after, _ := os.ReadFile(p); string(after) != content {
		t.Errorf("file rewritten on load:\n%s", after)
	}
}

// unroutable_cidrs stays validated: the frozen rules rely on it to revoke.
func TestTooNewConfigStillValidatesUnroutable(t *testing.T) {
	if _, err := LoadConfig(writeTempConfig(t, fmt.Sprintf(`{"schema":%d,"unroutable_cidrs":["nonsense"],"rules":[]}`, CurrentSchema+1))); err == nil {
		t.Error("load succeeded with invalid unroutable_cidrs, want an error")
	}
}

// recordingTB captures Errorf so a helper's failure can be asserted.
type recordingTB struct {
	testing.TB
	failed bool
}

func (r *recordingTB) Helper()               {}
func (r *recordingTB) Errorf(string, ...any) { r.failed = true }

func TestRequireNoSharedSlicesRejectsKindsItCannotWalk(t *testing.T) {
	type withMap struct{ M map[string]int }
	type withPtr struct{ P *int }
	n := 1
	for name, v := range map[string]any{
		"map":     withMap{M: map[string]int{"a": 1}},
		"pointer": withPtr{P: &n},
	} {
		rec := &recordingTB{}
		requireNoSharedSlices(rec, "T", reflect.ValueOf(v), reflect.ValueOf(v))
		if !rec.failed {
			t.Errorf("%s field passed silently", name)
		}
	}
}

// Every write must go through ConfigStore.update, the one place that refuses a
// too-new config. A mutator that saves on its own would bypass that guard. All
// the package's non-test files are parsed, so a mutator in a new file is
// covered too, and the two exempt functions must still exist: a renamed update
// would otherwise leave this test checking an exemption for nothing.
func TestOnlyUpdateCallsSaveConfig(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			where := name
			if fn, ok := decl.(*ast.FuncDecl); ok {
				where = name + ": " + fn.Name.Name
				if isStoreUpdate(fn) || (fn.Recv == nil && fn.Name.Name == "createDefaultConfig") {
					found[fn.Name.Name] = true
					continue
				}
			}
			ast.Inspect(decl, func(n ast.Node) bool {
				if call, ok := n.(*ast.CallExpr); ok {
					if id, ok := call.Fun.(*ast.Ident); ok && id.Name == "saveConfig" {
						t.Errorf("%s calls saveConfig directly; route it through update", where)
					}
				}
				return true
			})
		}
	}
	for _, name := range []string{"update", "createDefaultConfig"} {
		if !found[name] {
			t.Errorf("%s not found: the exemption no longer matches the code", name)
		}
	}
}

// isStoreUpdate reports whether fn is the method (*ConfigStore).update.
func isStoreUpdate(fn *ast.FuncDecl) bool {
	if fn.Name.Name != "update" || fn.Recv == nil || len(fn.Recv.List) != 1 {
		return false
	}
	star, ok := fn.Recv.List[0].Type.(*ast.StarExpr)
	if !ok {
		return false
	}
	id, ok := star.X.(*ast.Ident)
	return ok && id.Name == "ConfigStore"
}

// v1.2.1 loaded a null and a name that is the statics' owner: neither stops
// the plugin, and the second never claims the rule's static entries.
func TestOddFQDNsAreReportedNotFatal(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":["a.example.com",null," Static ","static"]}]}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.18.0.9/32", Comment: "fqdn-sync:static"}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"a.example.com": {"198.18.0.1"}, "static": {"198.18.0.2"}, " Static ": {"198.18.0.3"}}}, time.Hour)
	r.Logf = nil
	res := r.All(cfg, false)[0]
	if !reflect.DeepEqual(res.Added, []string{"198.18.0.1/32"}) || !reflect.DeepEqual(res.Removed, []string{"198.18.0.9/32"}) {
		t.Errorf("added %v, removed %v: want the good name alone, and no static entry held for the odd one", res.Added, res.Removed)
	}
	if len(res.Errors) != 3 {
		t.Errorf("errors %q, want one per odd name", res.Errors)
	}
	s := NewConfigStore(cfg, writeTempConfig(t, `{}`))
	p, err := s.Preview(OpRemoveFQDN(Target{Rule: "r1"}, "static"), []ReconcileResult{res}, client.ListWhitelistIP)
	if err != nil || len(p.Rules) != 1 || len(p.Rules[0].Removed)+len(p.Rules[0].Unpredictable)+len(p.Rules[0].Unresolved) != 0 {
		t.Errorf("preview of its removal = %+v, %v", p, err)
	}
}

// Two entries for one access rule removed each other's addresses every cycle,
// and Zoraxy reads an empty id as its default rule.
func TestLoadJoinsRepeatedRules(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"schema":4,"unroutable_cidrs":[],"rules":[
		{"rule_id":"","fqdns":[{"name":"a.example.com","note":"first"}],"static":[{"cidr":"10.0.0.5"}]},
		{"rule_id":"r1","fqdns":[]},
		{"rule_id":"default","fqdns":[{"name":"a.example.com","note":"second"},{"name":"b.example.com"}],"providers":["cloudflare"],"templates":["t_gone000000"],
		 "static":[{"cidr":"10.0.0.5/32"},{"cidr":"10.0.0.x"},{"cidr":"0.0.0.0/1"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	want := []RuleConfig{{RuleID: "default", Templates: []string{"t_gone000000"},
		FQDNs:     []FQDNEntry{{Name: "a.example.com", Note: "first"}, {Name: "b.example.com"}},
		Providers: []string{"cloudflare"},
		Static:    []StaticEntry{{CIDR: "10.0.0.5/32"}, {CIDR: "10.0.0.x"}, {CIDR: "0.0.0.0/1"}}},
		{RuleID: "r1", FQDNs: []FQDNEntry{}}}
	if !reflect.DeepEqual(cfg.Rules, want) {
		t.Errorf("rules = %+v\nwant    %+v", cfg.Rules, want)
	}
}

// A time.Duration holds 9.2e9 seconds: past that an interval is negative, and
// the loop's ticker panics at every start.
func TestIntervalsAndGraceHaveAnUpperBound(t *testing.T) {
	const absurd = 9223372037
	for name, err := range map[string]error{"interval": validateInterval(absurd), "grace": validateGraceSeconds(absurd), "provider": validateProviderInterval(absurd)} {
		if err == nil {
			t.Errorf("%s: %d seconds accepted", name, absurd)
		}
	}
	if err := errors.Join(validateInterval(MaxSeconds), validateGraceSeconds(MaxSeconds), validateProviderInterval(MaxSeconds)); err != nil {
		t.Errorf("the bound itself is refused: %v", err)
	}
	cfg, err := LoadConfig(writeTempConfig(t, fmt.Sprintf(`{"interval_seconds":%d,"dns_failure_grace_seconds":%d,"provider_interval_seconds":%d,"rules":[]}`, absurd, absurd, absurd)))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != MaxSeconds || cfg.GraceSeconds != MaxSeconds || cfg.ProviderIntervalSeconds != MaxSeconds {
		t.Errorf("loaded %d, %d, %d; want each cut to %d", cfg.IntervalSeconds, cfg.GraceSeconds, cfg.ProviderIntervalSeconds, MaxSeconds)
	}
}
