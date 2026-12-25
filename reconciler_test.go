package main

import (
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeResolver struct {
	m    map[string][]string
	fail map[string]bool
}

func (f *fakeResolver) Resolve(fqdn string) ([]string, error) {
	if f.fail[fqdn] {
		return nil, fmt.Errorf("nxdomain")
	}
	return f.m[fqdn], nil
}

// fakeClient is used both by single-goroutine reconciler tests (which read
// its entries/added/removed fields directly, synchronously, with no
// concurrent writer) and by the reconcile-loop tests (which start the loop
// in its own goroutine and poll results from the test goroutine while it
// runs). The mutex only matters for the latter: it makes ListWhitelistIP /
// AddWhitelistIP / RemoveWhitelistIP safe to call concurrently with the
// addedCopy/removedCopy accessors below.
type fakeClient struct {
	mu      sync.Mutex
	entries map[string][]WhitelistEntry
	added   []string
	removed []string
	listErr error
	addErr  error           // injected: makes every AddWhitelistIP fail
	refused map[string]bool // injected: makes AddWhitelistIP fail for these keys
}

func (c *fakeClient) ListWhitelistIP(ruleID string) ([]WhitelistEntry, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.listErr != nil {
		return nil, c.listErr
	}
	return c.entries[ruleID], nil
}

func (c *fakeClient) AddWhitelistIP(ruleID, ip, comment string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.addErr != nil {
		return c.addErr
	}
	if c.refused[ip] {
		return fmt.Errorf("refused")
	}
	c.added = append(c.added, ip)
	for i := range c.entries[ruleID] {
		if c.entries[ruleID][i].IP == ip {
			c.entries[ruleID][i].Comment = comment // overwrite, like the real map
			return nil
		}
	}
	c.entries[ruleID] = append(c.entries[ruleID], WhitelistEntry{EntryType: 1, IP: ip, Comment: comment})
	return nil
}

func (c *fakeClient) RemoveWhitelistIP(ruleID, ip string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	kept := []WhitelistEntry{}
	for _, e := range c.entries[ruleID] {
		if e.IP != ip {
			kept = append(kept, e)
		}
	}
	c.entries[ruleID] = kept
	c.removed = append(c.removed, ip)
	return nil
}

// addedCopy and removedCopy return a snapshot of the added/removed IP lists
// taken under the lock. Tests that poll a fakeClient from a different
// goroutine than the one driving the reconciler (e.g. the reconcile-loop
// tests in loop_test.go) must use these instead of reading the added/removed
// fields directly, to avoid racing with the loop goroutine's writes.
func (c *fakeClient) addedCopy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.added))
	copy(out, c.added)
	return out
}

func (c *fakeClient) removedCopy() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := make([]string, len(c.removed))
	copy(out, c.removed)
	return out
}

// setListErr changes what ListWhitelistIP returns while the reconcile loop is
// already running, so a test can model Zoraxy's API coming up late.
func (c *fakeClient) setListErr(err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.listErr = err
}

func newFakeClient() *fakeClient {
	return &fakeClient{entries: map[string][]WhitelistEntry{}}
}

func TestReconcileAddsNewResolvedIP(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Added, []string{"203.0.113.7/32"}) {
		t.Errorf("added = %v, want [203.0.113.7/32]", res.Added)
	}
	if len(client.entries["default"]) != 1 || client.entries["default"][0].Comment != "fqdn-sync:a.example.com" {
		t.Errorf("entries = %+v, unexpected", client.entries["default"])
	}
}

func TestReconcileRemovesStaleManagedIP(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.9"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Added, []string{"203.0.113.9/32"}) {
		t.Errorf("added = %v, want [203.0.113.9/32]", res.Added)
	}
	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) {
		t.Errorf("removed = %v, want [203.0.113.7]", res.Removed)
	}
}

func TestReconcileNeverTouchesUnmanagedEntries(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "10.0.0.5", Comment: "static office server"},
		{EntryType: 1, IP: "192.168.1.0/24", Comment: ""},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Removed) != 0 {
		t.Errorf("removed = %v, want none (static entries must be untouched)", res.Removed)
	}
	if len(client.removed) != 0 {
		t.Errorf("client removed %v, want none", client.removed)
	}
}

func TestReconcileFailClosedRemovesIPWhenResolutionFails(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{fail: map[string]bool{"a.example.com": true}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) {
		t.Errorf("removed = %v, want [203.0.113.7] (fail-closed)", res.Removed)
	}
	if len(res.Errors) == 0 {
		t.Error("expected a resolution error to be recorded")
	}
}

func TestReconcileIsolatesFailingFQDN(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
		{EntryType: 1, IP: "198.51.100.2/32", Comment: "fqdn-sync:b.example.com"},
	}
	resolver := &fakeResolver{
		m:    map[string][]string{"b.example.com": {"198.51.100.2"}},
		fail: map[string]bool{"a.example.com": true},
	}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com", "b.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7/32"}) {
		t.Errorf("removed = %v, want only a's IP", res.Removed)
	}
	if len(res.Added) != 0 {
		t.Errorf("added = %v, want none (b already present)", res.Added)
	}
}

func TestReconcileNoOpWhenStable(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Added) != 0 || len(res.Removed) != 0 {
		t.Errorf("added=%v removed=%v, want no changes", res.Added, res.Removed)
	}
	if len(client.added) != 0 || len(client.removed) != 0 {
		t.Errorf("client add=%v remove=%v, want no API calls", client.added, client.removed)
	}
}

func TestReconcileDedupsSharedIP(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{
		"a.example.com": {"203.0.113.7"},
		"b.example.com": {"203.0.113.7"},
	}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com", "b.example.com")})

	if !reflect.DeepEqual(res.Added, []string{"203.0.113.7/32"}) {
		t.Errorf("added = %v, want single [203.0.113.7/32]", res.Added)
	}
	if len(client.entries["default"]) != 1 {
		t.Errorf("entries = %d, want 1 (deduped)", len(client.entries["default"]))
	}
}

func TestReconcileDoesNotClobberCollidingAdminIP(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "static office server"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Added) != 0 {
		t.Errorf("added = %v, want none (admin IP already present)", res.Added)
	}
	if len(res.Removed) != 0 {
		t.Errorf("removed = %v, want none", res.Removed)
	}
	if len(client.added) != 0 {
		t.Errorf("client added = %v, want none", client.added)
	}
	if len(client.removed) != 0 {
		t.Errorf("client removed = %v, want none", client.removed)
	}

	var found *WhitelistEntry
	for i := range client.entries["default"] {
		if client.entries["default"][i].IP == "203.0.113.7" {
			found = &client.entries["default"][i]
			break
		}
	}
	if found == nil {
		t.Fatal("admin entry for 203.0.113.7 was removed from the store")
	}
	if found.Comment != "static office server" {
		t.Errorf("admin entry comment = %q, want unchanged %q (must not be converted to plugin-owned)", found.Comment, "static office server")
	}
}

func TestReconcileAllHandlesMultipleRulesIndependently(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{
		"a.example.com": {"203.0.113.7"},
		"c.example.com": {"192.0.2.50"},
	}}
	cfg := &Config{
		IntervalSeconds: 300,
		Rules: []RuleConfig{
			{RuleID: "default", FQDNs: fq("a.example.com")},
			{RuleID: "admin", FQDNs: fq("c.example.com")},
		},
	}
	results := NewReconciler(client, resolver, 0).All(cfg, false)

	if len(results) != 2 {
		t.Fatalf("results = %d, want 2", len(results))
	}
	if len(client.entries["default"]) != 1 || client.entries["default"][0].IP != "203.0.113.7/32" {
		t.Errorf("default entries = %+v, unexpected", client.entries["default"])
	}
	if len(client.entries["admin"]) != 1 || client.entries["admin"][0].IP != "192.0.2.50/32" {
		t.Errorf("admin entries = %+v, unexpected", client.entries["admin"])
	}
}

func TestReconcileWritesIPv4AsCIDR(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}

	NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(client.added, []string{"203.0.113.7/32"}) {
		t.Errorf("added = %v, want [203.0.113.7/32] — a bare IPv4 relies on wildcard matching only", client.added)
	}
}

func TestReconcileWritesIPv6AsCIDR(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"2001:db8::1"}}}

	NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(client.added, []string{"2001:db8::1/128"}) {
		t.Errorf("added = %v, want [2001:db8::1/128] — Zoraxy never matches a bare IPv6", client.added)
	}
}

// A whitelist written by an older version holds bare IPs. The next cycle must
// converge it to CIDR, and must add the new entry before removing the old one
// so the address is never briefly unauthorised.
func TestReconcileMigratesBareManagedEntryToCIDR(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}

	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Added, []string{"203.0.113.7/32"}) {
		t.Errorf("Added = %v, want [203.0.113.7/32]", res.Added)
	}
	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) {
		t.Errorf("Removed = %v, want [203.0.113.7] (the bare form)", res.Removed)
	}
	if len(client.added) == 0 || len(client.removed) == 0 {
		t.Fatal("expected both an add and a remove")
	}
}

func TestReconcileLeavesExistingCIDREntryAlone(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}

	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Added) != 0 || len(res.Removed) != 0 {
		t.Errorf("Added = %v, Removed = %v, want no churn on an already-correct entry", res.Added, res.Removed)
	}
}

// Reproduces a whitelist seen in the wild: the plugin owns a bare IP while an
// admin has manually whitelisted the same address in CIDR form. The bare
// duplicate must go, the admin entry must survive untouched, and no third
// copy may appear.
func TestReconcileDropsBareDuplicateOfAdminCIDREntry(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4", Comment: "fqdn-sync:host.example.com"},
		{EntryType: 1, IP: "1.2.3.4/32", Comment: ""},
	}
	resolver := &fakeResolver{m: map[string][]string{
		"host.example.com": {"1.2.3.4"},
	}}

	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("host.example.com")})

	if len(res.Added) != 0 {
		t.Errorf("Added = %v, want none — the address is already authorised by the admin entry", res.Added)
	}
	if !reflect.DeepEqual(res.Removed, []string{"1.2.3.4"}) {
		t.Errorf("Removed = %v, want [1.2.3.4] (the bare duplicate)", res.Removed)
	}
	remaining := client.entries["default"]
	if len(remaining) != 1 || remaining[0].IP != "1.2.3.4/32" || remaining[0].Comment != "" {
		t.Errorf("remaining = %+v, want only the untouched admin entry", remaining)
	}
}

// failingResolver fails every lookup with the given error.
type failingResolver struct{ err error }

func (f *failingResolver) Resolve(string) ([]string, error) { return nil, f.err }

// swappableResolver lets a test change resolution behaviour between cycles.
type swappableResolver struct{ inner Resolver }

func (s *swappableResolver) Resolve(fqdn string) ([]string, error) { return s.inner.Resolve(fqdn) }

func graceReconciler(client ZoraxyClient, resolver Resolver, grace time.Duration, clock *time.Time) *Reconciler {
	r := NewReconciler(client, resolver, grace)
	r.now = func() time.Time { return *clock }
	return r
}

func TestGraceKeepsLastKnownIPsWhileWindowIsOpen(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule) // first failure starts the window
	clock = clock.Add(30 * time.Minute)
	res := r.Rule(rule) // still inside it

	if len(res.Removed) != 0 {
		t.Errorf("Removed = %v, want nothing removed inside the grace window", res.Removed)
	}
	if len(client.entries["default"]) != 1 {
		t.Errorf("entries = %+v, want the last known IP kept", client.entries["default"])
	}
	if len(res.Errors) == 0 {
		t.Error("expected the grace state to be reported, not hidden")
	}
}

func TestGraceExpiresAndFailsClosed(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule)
	clock = clock.Add(61 * time.Minute)
	res := r.Rule(rule)

	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7/32"}) {
		t.Errorf("Removed = %v, want the IP dropped once the window closed", res.Removed)
	}
}

func TestNameNotFoundRemovesImmediatelyDespiteGrace(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: notFoundErr()}, 24*time.Hour, &clock)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7/32"}) {
		t.Errorf("Removed = %v, want immediate removal — the record is gone, not unknown", res.Removed)
	}
}

func TestSuccessResetsTheGraceWindow(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	flaky := &swappableResolver{inner: &failingResolver{err: networkErr()}}
	r := graceReconciler(client, flaky, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule)                        // failure at T
	clock = clock.Add(50 * time.Minute) // still inside the window
	flaky.inner = &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}}}
	r.Rule(rule) // success: the window must reset
	flaky.inner = &failingResolver{err: networkErr()}
	clock = clock.Add(50 * time.Minute) // 100 min after the first failure
	res := r.Rule(rule)                 // only 50 min since the reset

	if len(res.Removed) != 0 {
		t.Errorf("Removed = %v, want nothing — the window restarted after the success", res.Removed)
	}
}

// mixedResolver resolves some names and fails others with a caller-chosen
// error, so a test can put one FQDN inside the grace window while another
// resolves normally.
type mixedResolver struct {
	m    map[string][]string
	errs map[string]error
}

func (m *mixedResolver) Resolve(fqdn string) ([]string, error) {
	if err, bad := m.errs[fqdn]; bad {
		return nil, err
	}
	return m.m[fqdn], nil
}

func errorMentioning(errs []string, fqdn string) string {
	for _, e := range errs {
		if strings.Contains(e, fqdn) {
			return e
		}
	}
	return ""
}

// An FQDN that owns no whitelist entry has no last known IPs to keep, so the
// grace path must not claim it kept any: the message would assert the opposite
// of what happened. Reviewer's scenario: a.example.com owns 1.2.3.4/32 and
// roams to 5.6.7.8, while b.example.com fails for an unknown reason inside a
// fresh window. 1.2.3.4/32 is removed (it is a's, and a moved), so b kept
// nothing.
func TestGraceMessageIsHonestWhenFQDNOwnsNoEntries(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	resolver := &mixedResolver{
		m:    map[string][]string{"a.example.com": {"5.6.7.8"}},
		errs: map[string]error{"b.example.com": networkErr()},
	}
	r := graceReconciler(client, resolver, time.Hour, &clock)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com", "b.example.com")})

	msg := errorMentioning(res.Errors, "b.example.com")
	if msg == "" {
		t.Fatalf("Errors = %v, want one mentioning b.example.com", res.Errors)
	}
	if strings.Contains(msg, "keeping last known IPs") {
		t.Errorf("error for b.example.com = %q, must not claim to keep IPs it did not keep (Removed = %v)", msg, res.Removed)
	}
}

// A failingSince entry that outlives its FQDN's presence in the config makes
// the grace window look long expired when the FQDN comes back, silently
// disabling the protection. Removing an FQDN from the config must forget its
// failure history.
func TestRemovingFQDNFromConfigForgetsItsFailureWindow(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)

	with := &Config{Rules: []RuleConfig{{RuleID: "default", FQDNs: fq("a.example.com")}}}
	without := &Config{Rules: []RuleConfig{{RuleID: "default", FQDNs: fq()}}}

	r.All(with, false)    // first failure opens the window at T0
	r.All(without, false) // operator removes the FQDN; its entry goes with it
	clock = clock.Add(2 * time.Hour)
	// The operator re-adds the FQDN and its last known IP is back in the
	// whitelist (restored by hand, or never dropped on another rule).
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	results := r.All(with, false) // re-added, DNS still down: a fresh window is due

	res := results[0]
	if len(res.Removed) != 0 {
		t.Errorf("Removed = %v, want nothing — the window must restart for a re-added FQDN", res.Removed)
	}
	msg := errorMentioning(res.Errors, "a.example.com")
	if !strings.Contains(msg, "keeping last known IPs") {
		t.Errorf("error = %q, want the grace state to be reported", msg)
	}
}

// The grace state must be a first-class part of the result, not just prose in
// Errors: the UI has to render "protected, still authorised" differently from
// "revoked", otherwise silent degradation is invisible to the operator.
func TestGraceIsReportedAsAStateWithTheKeptIPs(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule) // opens the window
	clock = clock.Add(30 * time.Minute)
	res := r.Rule(rule)

	if res.Grace["a.example.com"] == "" {
		t.Errorf("Grace = %v, want a remaining time for a.example.com", res.Grace)
	}
	if !reflect.DeepEqual(res.Resolved["a.example.com"], []string{"203.0.113.7/32"}) {
		t.Errorf("Resolved[a.example.com] = %v, want the kept IPs so the UI can show them", res.Resolved["a.example.com"])
	}
}

// A failure with no IPs kept is not a grace state as far as the UI is
// concerned: nothing is protected, so it must render as an error.
func TestGraceIsNotReportedWhenNothingWasKept(t *testing.T) {
	client := newFakeClient()
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Grace) != 0 {
		t.Errorf("Grace = %v, want empty — no IPs were kept", res.Grace)
	}
}

// A marker names the first source that wanted the address, and is relabelled
// only by a write that can fail, so an address can be wanted only by an FQDN
// while its entry still names the static that first claimed it. The FQDN's
// grace must protect it all the same: it is in the FQDN's last successful
// resolution, and the plugin owns the entry.
func TestGraceProtectsAnAddressWhoseEntryCarriesAnotherMarker(t *testing.T) {
	client := newFakeClient()
	clock := time.Unix(1_700_000_000, 0)
	flaky := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.7"}}}}
	r := graceReconciler(client, flaky, time.Hour, &clock)
	// The static comes first, so its marker is the one written; the FQDN,
	// added later, resolves to the same address.
	r.Rule(RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "10.20.0.7"}}})
	r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com"),
		Static: []StaticEntry{{CIDR: "10.20.0.7"}}})
	if got := client.entries["default"]; len(got) != 1 || got[0].Comment != MarkerPrefix+ReservedOwner {
		t.Fatalf("entries = %+v, want one entry carrying the static marker", got)
	}

	// Static removed, FQDN still resolves: the relabel to the FQDN fails, and
	// keeps failing, so the entry goes on naming the static.
	client.addErr = errors.New("zoraxy unavailable for writes")
	r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})
	flaky.inner = &failingResolver{err: networkErr()}
	clock = clock.Add(10 * time.Minute)
	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Removed) != 0 {
		t.Errorf("Removed = %v, want nothing — the FQDN is inside its grace window", res.Removed)
	}
	if res.Grace["a.example.com"] == "" {
		t.Errorf("Grace = %v, want the grace state reported for a.example.com", res.Grace)
	}
	if !reflect.DeepEqual(res.Resolved["a.example.com"], []string{"10.20.0.7/32"}) {
		t.Errorf("Resolved[a.example.com] = %v, want the kept address", res.Resolved["a.example.com"])
	}
	if len(client.entries["default"]) != 1 {
		t.Fatalf("entries = %+v, want the address still authorised", client.entries["default"])
	}
	if got := client.entries["default"][0].Comment; got != MarkerPrefix+ReservedOwner {
		t.Errorf("comment = %q, want it untouched — every relabel write failed", got)
	}
}

// With no resolution seen this run (a restart), the only memory left is the
// marker: an entry naming the FQDN is kept, one naming someone else is not.
func TestGraceAfterRestartFallsBackToTheMarker(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: MarkerPrefix + "a.example.com"},
		{EntryType: 1, IP: "10.20.0.7/32", Comment: MarkerPrefix + ReservedOwner},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"10.20.0.7/32"}) {
		t.Errorf("Removed = %v, want only the entry the FQDN's marker does not name", res.Removed)
	}
	if !reflect.DeepEqual(res.Resolved["a.example.com"], []string{"203.0.113.7/32"}) {
		t.Errorf("Resolved[a.example.com] = %v, want the marker-owned address kept", res.Resolved["a.example.com"])
	}
}

// Grace keeps what the FQDN last resolved to, not everything it ever held: an
// address it moved away from must not come back into protection on a failure.
func TestGraceDoesNotKeepAnAddressTheFQDNMovedAwayFrom(t *testing.T) {
	client := newFakeClient()
	clock := time.Unix(1_700_000_000, 0)
	flaky := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.7"}}}}
	r := graceReconciler(client, flaky, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}
	r.Rule(rule)

	flaky.inner = &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.99"}}}
	r.Rule(rule)
	// The old address is still on the whitelist, as it would be if its
	// removal had failed: the marker names the FQDN, the resolution does not.
	client.entries["default"] = append(client.entries["default"],
		WhitelistEntry{EntryType: 1, IP: "10.20.0.7/32", Comment: MarkerPrefix + "a.example.com"})

	flaky.inner = &failingResolver{err: networkErr()}
	res := r.Rule(rule)

	if !reflect.DeepEqual(res.Resolved["a.example.com"], []string{"10.20.0.99/32"}) {
		t.Errorf("Resolved[a.example.com] = %v, want only the last resolved address", res.Resolved["a.example.com"])
	}
	if !reflect.DeepEqual(res.Removed, []string{"10.20.0.7/32"}) {
		t.Errorf("Removed = %v, want the address the FQDN moved away from", res.Removed)
	}
}

// Like failingSince, the last resolution is forgotten with the FQDN: a
// re-added FQDN must not inherit what it resolved to in a previous life.
func TestLastResolvedIsForgottenWithTheFQDN(t *testing.T) {
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.7"}}}, time.Hour)
	r.All(&Config{Rules: []RuleConfig{{RuleID: "default", FQDNs: fq("a.example.com")}}}, false)
	if _, ok := r.lastResolved["a.example.com"]; !ok {
		t.Fatal("lastResolved has no entry after a successful resolution")
	}

	r.All(&Config{Rules: []RuleConfig{{RuleID: "default", FQDNs: fq()}}}, false)

	if _, ok := r.lastResolved["a.example.com"]; ok {
		t.Error("lastResolved still holds a.example.com after it left the config")
	}
}

// An authoritative NXDOMAIN says the name is gone: nothing it resolved to
// before may survive to be protected by a later ambiguous failure.
func TestNXDOMAINClearsLastResolved(t *testing.T) {
	client := newFakeClient()
	clock := time.Unix(1_700_000_000, 0)
	flaky := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.7"}}}}
	r := graceReconciler(client, flaky, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}
	r.Rule(rule)
	if _, ok := r.lastResolved["a.example.com"]; !ok {
		t.Fatal("lastResolved has no entry after a successful resolution")
	}

	flaky.inner = &failingResolver{err: notFoundErr()}
	r.Rule(rule)

	if _, ok := r.lastResolved["a.example.com"]; ok {
		t.Error("lastResolved still holds a.example.com after an authoritative NXDOMAIN")
	}
}

func TestZeroGraceFailsClosedImmediately(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, &failingResolver{err: networkErr()}, 0, &clock)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"203.0.113.7/32"}) {
		t.Errorf("Removed = %v, want today's immediate fail-closed behaviour", res.Removed)
	}
}

func TestRuleDoesNotWhitelistAnUnroutableAddress(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"down.example.com": {"192.0.2.1"},
	}}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("down.example.com")})

	if len(client.added) != 0 {
		t.Errorf("added = %v, want nothing — 192.0.2.1 must never be authorised", client.added)
	}
	if !reflect.DeepEqual(res.Offline["down.example.com"], []string{"192.0.2.1"}) {
		t.Errorf("Offline = %v, want the sentinel address reported", res.Offline)
	}
	if len(res.Resolved["down.example.com"]) != 0 {
		t.Errorf("Resolved = %v, want no routable IPs", res.Resolved["down.example.com"])
	}
}

// The whole point of the sentinel: the device's previous address must lose
// its authorisation as soon as the DDNS says it is unreachable.
func TestRuleRevokesThePreviousAddressWhenTheDeviceGoesOffline(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{
		"default": {{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "down.example.com"}},
	}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"down.example.com": {"192.0.2.1"},
	}}, time.Hour)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("down.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) {
		t.Errorf("Removed = %v, want the stale address revoked at once", res.Removed)
	}
	if len(res.Grace) != 0 {
		t.Errorf("Grace = %v, want none — the name resolved, this is not a DNS failure", res.Grace)
	}
	// The old address being gone is not enough to prove the sentinel itself
	// was never authorised: without this the test would stay green even if
	// the filter were deleted entirely, since the revocation above follows
	// merely from the old IP no longer being desired. Guard against that.
	if len(client.added) != 0 {
		t.Errorf("added = %v, want nothing — the sentinel must never replace the revoked address", client.added)
	}
}

func TestRuleKeepsRoutableAddressesWhenOnlySomeAreSentinels(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"mixed.example.com": {"192.0.2.1", "1.2.3.4"},
	}}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("mixed.example.com")})

	if !reflect.DeepEqual(client.added, []string{"1.2.3.4/32"}) {
		t.Errorf("added = %v, want only the routable address", client.added)
	}
	if !reflect.DeepEqual(res.Resolved["mixed.example.com"], []string{"1.2.3.4"}) {
		t.Errorf("Resolved = %v, want only the routable address", res.Resolved["mixed.example.com"])
	}
}

// With no set configured the reconciler must behave exactly as before, which
// is what lets the existing suite keep using 192.0.2.x and 203.0.113.x.
func TestRuleWithoutAnUnroutableSetAuthorisesEverything(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"a.example.com": {"192.0.2.1"},
	}}, 0)

	r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(client.added, []string{"192.0.2.1/32"}) {
		t.Errorf("added = %v, want the address authorised when no set is configured", client.added)
	}
}

// A device that comes back must not be judged against the outage clock of a
// previous DNS failure.
func TestOfflineClearsTheFailureClock(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	resolver := &fakeResolver{m: map[string][]string{"down.example.com": {"192.0.2.1"}}}
	r := NewReconciler(client, resolver, time.Hour)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	r.failingSince[familyClock("down.example.com", familyIPv4)] = r.now().Add(-30 * time.Minute)

	r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("down.example.com")})

	if _, still := r.failingSince[familyClock("down.example.com", familyIPv4)]; still {
		t.Error("a successful resolution must clear the failure clock, sentinel or not")
	}
}

// The grace path must not re-authorise a blocklisted address just because it
// was already sitting in the whitelist when an unknown resolve failure opened
// the window. This happens either because an operator adds a range to
// unroutable_cidrs while the FQDN is already failing (the very reason the
// list is configurable), or because a build that had already written a
// sentinel entry gets upgraded. Uses fakeResolver's generic failure (not
// IsNameNotFound), so this goes through the grace branch, not the immediate
// NXDOMAIN one.
func TestGraceRevokesOwnedAddressOnBlocklist(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "192.0.2.77/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{fail: map[string]bool{"a.example.com": true}}
	r := NewReconciler(client, resolver, time.Hour)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"192.0.2.77/32"}) {
		t.Errorf("Removed = %v, want the blocklisted address revoked despite the grace window being open", res.Removed)
	}
	if len(client.entries["default"]) != 0 {
		t.Errorf("entries = %+v, want the blocklisted address gone from the whitelist", client.entries["default"])
	}
	// Filtering left nothing to keep, so this must be reported exactly like
	// the existing "FQDN owns no entries" case: no Grace entry, no claim of
	// keeping IPs. Reintroducing that dishonesty here would be as bad as the
	// bug this test guards against.
	if len(res.Grace) != 0 {
		t.Errorf("Grace = %v, want none — nothing was actually kept", res.Grace)
	}
	if len(res.Resolved["a.example.com"]) != 0 {
		t.Errorf("Resolved[a.example.com] = %v, want none kept", res.Resolved["a.example.com"])
	}
	msg := errorMentioning(res.Errors, "a.example.com")
	if strings.Contains(msg, "keeping last known IPs") {
		t.Errorf("error = %q, must not claim to keep an address that was revoked", msg)
	}
}

// Same guarantee as above, for an IPv6 owned entry. IPv6 is the family that
// motivates writing CIDR form at all (see toCIDR): a bare IPv6 address matches
// nothing in Zoraxy's whitelist matcher, so ownedAddressIsUnroutable strips
// the /128 mask before checking the blocklist. A version of that function
// that special-cased IPv6 out (e.g. an early return for any canonical entry
// containing ":") would leave a blocklisted IPv6 address authorised across
// the whole grace window.
func TestGraceRevokesOwnedIPv6AddressOnBlocklist(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "2001:db8::5/128", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{fail: map[string]bool{"a.example.com": true}}
	r := NewReconciler(client, resolver, time.Hour)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if !reflect.DeepEqual(res.Removed, []string{"2001:db8::5/128"}) {
		t.Errorf("Removed = %v, want the blocklisted IPv6 address revoked despite the grace window being open", res.Removed)
	}
	if len(client.entries["default"]) != 0 {
		t.Errorf("entries = %+v, want the blocklisted address gone from the whitelist", client.entries["default"])
	}
	if len(res.Grace) != 0 {
		t.Errorf("Grace = %v, want none — nothing was actually kept", res.Grace)
	}
	if len(res.Resolved["a.example.com"]) != 0 {
		t.Errorf("Resolved[a.example.com] = %v, want none kept", res.Resolved["a.example.com"])
	}
	msg := errorMentioning(res.Errors, "a.example.com")
	if strings.Contains(msg, "keeping last known IPs") {
		t.Errorf("error = %q, must not claim to keep an address that was revoked", msg)
	}
}

type fakeFetcher struct {
	prefixes []string
	err      error
	calls    int
}

func (f *fakeFetcher) Fetch(p Provider) ([]string, error) {
	f.calls++
	if f.err != nil {
		return nil, f.err
	}
	return append([]string(nil), f.prefixes...), nil
}

func newProviderReconciler(client ZoraxyClient, fetcher ProviderFetcher) *Reconciler {
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
	r.Fetcher = fetcher
	r.ProviderPeriod = 12 * time.Hour
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	return r
}

func TestProviderPassAddsFetchedPrefixes(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13", "2400:cb00::/32"}}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 2 {
		t.Fatalf("added %v, want both prefixes", res.Added)
	}
	entries, _ := client.ListWhitelistIP("default")
	for _, e := range entries {
		if e.Comment != MarkerPrefix+"cloudflare" {
			t.Errorf("entry %q is tagged %q, want %q", e.IP, e.Comment, MarkerPrefix+"cloudflare")
		}
	}
	if len(res.Providers) != 1 || res.Providers[0].Error != "" {
		t.Errorf("provider status = %+v, want one healthy entry", res.Providers)
	}
}

// Not time to refetch: the cache answers and the network is not touched. This
// asserts on the call counter rather than inferring it from timing.
func TestProviderPassUsesTheCacheBeforeTheIntervalElapses(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Fatalf("first cycle made %d calls, want 1", fetcher.calls)
	}
	r.Rule(rule)
	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Errorf("made %d calls, want 1 — the interval had not elapsed", fetcher.calls)
	}
}

// A failure must never revoke. The prefixes already fetched stay authorised
// and the status says stale.
func TestProviderFailureKeepsTheCachedPrefixes(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule)
	fetcher.err = fmt.Errorf("connection refused")
	r.now = func() time.Time { return time.Now().Add(24 * time.Hour) } // force a refetch
	res := r.Rule(rule)

	if len(res.Removed) != 0 {
		t.Errorf("removed %v — a failed fetch must never revoke", res.Removed)
	}
	entries, _ := client.ListWhitelistIP("default")
	if len(entries) != 1 {
		t.Errorf("whitelist holds %d entries, want the cached prefix kept", len(entries))
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" || len(res.Providers[0].Prefixes) == 0 {
		t.Errorf("status = %+v, want stale: an error reported and prefixes still held", res.Providers)
	}
}

// The failure that happens before anything was ever fetched, with entries
// already in the whitelist from a previous run: those entries are the
// fallback, which is why the plugin needs no persistent cache of its own.
func TestProviderFailureWithEmptyCacheKeepsOwnedEntries(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"},
	}
	fetcher := &fakeFetcher{err: fmt.Errorf("connection refused")}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Removed) != 0 {
		t.Errorf("removed %v, want nothing removed", res.Removed)
	}
	if len(res.Providers) != 1 || len(res.Providers[0].Prefixes) != 1 {
		t.Errorf("status = %+v, want the owned entry reported as still held", res.Providers)
	}
}

// The one state where a provider authorises nothing: nothing cached, nothing
// owned. It must be reported as an error, not as an empty success.
func TestProviderFailureWithNothingToFallBackOnReportsAnError(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{err: fmt.Errorf("connection refused")}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 0 {
		t.Errorf("added %v, want nothing", res.Added)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" || len(res.Providers[0].Prefixes) != 0 {
		t.Errorf("status = %+v, want an error with no prefixes", res.Providers)
	}
}

// A failing provider must be retried sooner than the normal interval, or a
// transient failure leaves it stale for half a day.
func TestProviderRetriesSoonerAfterAFailure(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{err: fmt.Errorf("connection refused")}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	base := time.Now()
	r.now = func() time.Time { return base }
	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Fatalf("calls = %d, want 1", fetcher.calls)
	}
	r.now = func() time.Time { return base.Add(providerRetryInterval - time.Second) }
	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Errorf("calls = %d, want no retry before the retry interval", fetcher.calls)
	}
	r.now = func() time.Time { return base.Add(providerRetryInterval + time.Second) }
	r.Rule(rule)
	if fetcher.calls != 2 {
		t.Errorf("calls = %d, want a retry once the retry interval passed", fetcher.calls)
	}
}

// A prefix that overlaps the never-authorise list fails the whole fetch. It
// is not dropped with the rest applied: a list that has already shown an
// anomaly is not a list to take the rest of.
func TestProviderFetchOverlappingAnUnroutableRangeIsRejectedWhole(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13", "192.0.2.0/25"}}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 0 {
		t.Errorf("added %v, want the whole answer refused", res.Added)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Errorf("status = %+v, want the fetch reported as failed", res.Providers)
	}
}

func TestUnknownProviderBehavesLikeAFailedFetch(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "mystery"},
	}
	fetcher := &fakeFetcher{prefixes: []string{"1.2.3.0/24"}}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"mystery"}})

	if fetcher.calls != 0 {
		t.Errorf("an unknown provider must not be fetched, calls = %d", fetcher.calls)
	}
	if len(res.Removed) != 0 {
		t.Errorf("removed %v — an unknown provider must not revoke anything", res.Removed)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Errorf("status = %+v, want an error", res.Providers)
	}
}

// The one legitimate revocation: the operator took the provider off the rule.
func TestRemovingAProviderFromTheRuleRemovesItsEntries(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"},
	}
	r := newProviderReconciler(client, &fakeFetcher{})

	res := r.Rule(RuleConfig{RuleID: "default"})

	if len(res.Removed) != 1 || res.Removed[0] != "104.16.0.0/13" {
		t.Errorf("removed %v, want the deconfigured provider's prefix", res.Removed)
	}
}

// FQDNs and providers share a rule without disturbing each other, and neither
// touches an entry an administrator added by hand.
func TestFQDNsAndProvidersCoexistAndAdminEntriesSurvive(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "10.0.0.0/8", Comment: "added by hand"},
	}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
	// 203.0.113.0/24 is in the default never-authorise list; use a routable one.
	r.Resolver = &fakeResolver{m: map[string][]string{"a.example.net": {"198.18.0.9"}}}

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.net"), Providers: []string{"cloudflare"}})

	if len(res.Added) != 2 {
		t.Fatalf("added %v, want one FQDN address and one provider prefix", res.Added)
	}
	entries, _ := client.ListWhitelistIP("default")
	found := false
	for _, e := range entries {
		if e.IP == "10.0.0.0/8" && e.Comment == "added by hand" {
			found = true
		}
	}
	if !found {
		t.Error("the administrator's entry was modified or removed")
	}
}

// State is keyed by provider, not by rule, so the same provider on two rules
// is fetched once.
func TestTheSameProviderOnTwoRulesFetchesOnce(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)

	cfg := &Config{Rules: []RuleConfig{
		{RuleID: "default", Providers: []string{"cloudflare"}},
		{RuleID: "other", Providers: []string{"cloudflare"}},
	}}
	r.All(cfg, false)

	if fetcher.calls != 1 {
		t.Errorf("calls = %d, want 1 for the same provider on two rules", fetcher.calls)
	}
}

// A forced refresh overrides the schedule, but not more often than the floor.
func TestForcedRefreshOverridesTheScheduleOnceAMinute(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	cfg := &Config{Rules: []RuleConfig{{RuleID: "default", Providers: []string{"cloudflare"}}}}

	base := time.Now()
	r.now = func() time.Time { return base }
	r.All(cfg, false)
	if fetcher.calls != 1 {
		t.Fatalf("calls = %d, want the first cycle to fetch", fetcher.calls)
	}
	r.All(cfg, true)
	if fetcher.calls != 2 {
		t.Errorf("calls = %d, want a forced refresh to refetch", fetcher.calls)
	}
	r.All(cfg, true)
	if fetcher.calls != 2 {
		t.Errorf("calls = %d, want the force floor to swallow the second force", fetcher.calls)
	}
	r.now = func() time.Time { return base.Add(providerForceFloor + time.Second) }
	r.All(cfg, true)
	if fetcher.calls != 3 {
		t.Errorf("calls = %d, want a force honoured again past the floor", fetcher.calls)
	}
}

// Mirrors the failingSince cleanup: state for a provider nobody configures any
// more must not linger and later be mistaken for a fresh fetch.
func TestProviderStateIsForgottenWhenDeconfigured(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)

	withProvider := &Config{Rules: []RuleConfig{{RuleID: "default", Providers: []string{"cloudflare"}}}}
	r.All(withProvider, false)
	r.All(&Config{Rules: []RuleConfig{{RuleID: "default"}}}, false)
	r.All(withProvider, false)

	if fetcher.calls != 2 {
		t.Errorf("calls = %d, want the re-added provider to fetch afresh", fetcher.calls)
	}
}

// Fix round 1, F1: forceThisCycle used to stay true for every rule in the
// cycle, so a provider shared by two rules was fetched twice under a forced
// refresh instead of once. A failing provider on N rules would have been
// retried N times inside the same cycle for the same reason.
func TestForcedRefreshFetchesASharedProviderOnceNotOncePerRule(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	cfg := &Config{Rules: []RuleConfig{
		{RuleID: "default", Providers: []string{"cloudflare"}},
		{RuleID: "other", Providers: []string{"cloudflare"}},
	}}

	r.All(cfg, true)

	if fetcher.calls != 1 {
		t.Errorf("calls = %d, want exactly 1 for one provider shared by two rules under force", fetcher.calls)
	}
}

// Fix round 1, F2: main.go once constructed the Reconciler before assigning a
// Fetcher, so a hand-edited "providers" key must fail like an ordinary fetch
// rather than dereference a nil interface and kill the reconcile-loop
// goroutine.
func TestNilFetcherBehavesLikeAFailedFetchInsteadOfPanicking(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"},
	}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	// r.Fetcher intentionally left nil.

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Removed) != 0 {
		t.Errorf("removed %v, want nothing removed", res.Removed)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" || len(res.Providers[0].Prefixes) != 1 {
		t.Errorf("status = %+v, want an error with the owned entry still reported as held", res.Providers)
	}
}

// Fix round 1, F3: before runReconcileLoop wired ProviderPeriod from config each cycle,
// the field's zero value must not mean "due again immediately" — that would
// turn every tick into a fetch instead of honouring any interval at all.
func TestZeroProviderPeriodDoesNotForceARefetchEveryCycle(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
	r.Fetcher = fetcher
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	// r.ProviderPeriod intentionally left at its zero value.
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Fatalf("first cycle made %d calls, want 1", fetcher.calls)
	}
	r.Rule(rule)
	if fetcher.calls != 1 {
		t.Errorf("calls = %d, want 1 — a zero ProviderPeriod must not force a refetch on every cycle", fetcher.calls)
	}
}

// Fix round 1, F4: ownedAddressIsUnroutable used to test only a provider
// prefix's bare network address for membership in the blocklist, which is
// the wrong question for anything wider than a single host. A /13 already
// whitelisted from Cloudflare, and a /16 the operator later adds to
// unroutable_cidrs that falls entirely inside it, must be caught by overlap
// even though the /13's own network address sits outside the /16 — the exact
// case Contains missed and the README's "never authorises an unroutable
// address" promise depends on.
//
// This covers the empty-cache branch only: the fetcher errors, so nothing is
// cached and the fallback to the owned entries is what runs. The warm-cache
// branch — the one taken on 2,878 of the day's 2,880 ticks — is covered by
// TestACachedProviderPrefixOverlappingANewlyBlockedRangeIsRevokedWithoutARefetch.
func TestOwnedProviderPrefixOverlappingANewlyBlockedRangeIsRevokedWithAnEmptyCache(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"},
	}
	fetcher := &fakeFetcher{err: fmt.Errorf("connection refused")}
	r := newProviderReconciler(client, fetcher)
	blocklist := append(append([]string{}, DefaultUnroutableCIDRs...), "104.20.0.0/16")
	r.Unroutable, _ = NewUnroutableSet(blocklist)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Removed) != 1 || res.Removed[0] != "104.16.0.0/13" {
		t.Errorf("removed %v, want the /13 revoked: it overlaps the newly blocked /16", res.Removed)
	}
	if len(res.Providers) != 1 || len(res.Providers[0].Prefixes) != 0 {
		t.Errorf("status = %+v, want nothing reported as held", res.Providers)
	}
}

// Fix round 2, F1: the warm cache reached `desired` without ever being tested
// against unroutable_cidrs again, and the cache is what answers on 1,439 of the
// day's 1,440 ticks. Adding a range from the panel therefore changed nothing
// for up to twelve hours, and the refetch that eventually rejected the list
// left the cache in place, so the prefix stayed authorised indefinitely.
func TestACachedProviderPrefixOverlappingANewlyBlockedRangeIsRevokedWithoutARefetch(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule) // fetch succeeds: cache warm, next attempt twelve hours away
	// What the operator does from the panel, mid-interval.
	r.Unroutable, _ = NewUnroutableSet(append(append([]string{}, DefaultUnroutableCIDRs...), "104.20.0.0/16"))

	res := r.Rule(rule)

	if fetcher.calls != 1 {
		t.Fatalf("calls = %d, want 1 — this cycle must not be due for a refetch", fetcher.calls)
	}
	if len(res.Removed) != 1 || res.Removed[0] != "104.16.0.0/13" {
		t.Errorf("removed %v, want the cached /13 revoked: it overlaps the newly blocked /16", res.Removed)
	}
	if entries, _ := client.ListWhitelistIP("default"); len(entries) != 0 {
		t.Errorf("whitelist holds %v, want the blocked prefix gone", entries)
	}
	if len(res.Providers) != 1 || len(res.Providers[0].Prefixes) != 0 || res.Providers[0].Error == "" {
		t.Errorf("status = %+v, want nothing held and the reason reported", res.Providers)
	}
}

// The rejected cache is refused whole, but the fallback that follows filters
// the owned entries one at a time, so blocking one range does not revoke the
// ranges the operator never objected to.
func TestBlockingOneProviderPrefixLeavesTheProvidersOtherPrefixesAuthorised(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13", "2400:cb00::/32"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule)
	r.Unroutable, _ = NewUnroutableSet(append(append([]string{}, DefaultUnroutableCIDRs...), "104.20.0.0/16"))

	res := r.Rule(rule)

	if len(res.Removed) != 1 || res.Removed[0] != "104.16.0.0/13" {
		t.Fatalf("removed %v, want only the overlapping prefix", res.Removed)
	}
	entries, _ := client.ListWhitelistIP("default")
	if len(entries) != 1 || entries[0].IP != "2400:cb00::/32" {
		t.Errorf("whitelist holds %v, want the prefix nobody blocked still authorised", entries)
	}
}

// The cache is kept rather than cleared when it fails the test, because it is
// upstream data and not an authorisation, and it is tested again before every
// use. Taking the range back out of unroutable_cidrs therefore restores the
// prefixes on the next tick instead of at the next scheduled fetch, which can
// be twelve hours away.
func TestARejectedCacheAuthorisesAgainOnceTheBlockedRangeIsRemoved(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	r.Rule(rule)
	r.Unroutable, _ = NewUnroutableSet(append(append([]string{}, DefaultUnroutableCIDRs...), "104.20.0.0/16"))
	r.Rule(rule)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)

	res := r.Rule(rule)

	if fetcher.calls != 1 {
		t.Fatalf("calls = %d, want no refetch: the recovery must come from the cache", fetcher.calls)
	}
	if len(res.Added) != 1 || res.Added[0] != "104.16.0.0/13" {
		t.Errorf("added %v, want the prefix authorised again", res.Added)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error != "" {
		t.Errorf("status = %+v, want the provider reported healthy again", res.Providers)
	}
}

// Fix round 2, F2: the reconciler applied only the unroutable filter to what
// the seam returned, so the breadth floor and the ceiling were guarantees of
// one implementation rather than of the plugin. With the blocklist empty,
// 0.0.0.0/0 passed every check the reconciler made and authorised the whole
// Internet with the panel green.
func TestAFetchedPrefixBroaderThanTheFloorIsTreatedAsAFailedFetch(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"0.0.0.0/0", "::/0"}}
	r := newProviderReconciler(client, fetcher)
	r.Unroutable, _ = NewUnroutableSet(nil) // the filter that would otherwise mask it

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 0 {
		t.Errorf("added %v, want the whole answer refused", res.Added)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" || len(res.Providers[0].Prefixes) != 0 {
		t.Errorf("status = %+v, want the fetch reported as failed with nothing held", res.Providers)
	}
}

// The ceiling is a bound on a cost Zoraxy pays on every request that reaches the whitelist scan, so it
// belongs to the reconciler that writes the entries, not only to the fetcher
// that happened to read them.
func TestMoreFetchedPrefixesThanTheCeilingIsTreatedAsAFailedFetch(t *testing.T) {
	client := newFakeClient()
	prefixes := make([]string, 0, providerMaxPrefixes+1)
	for i := 0; i <= providerMaxPrefixes; i++ {
		prefixes = append(prefixes, fmt.Sprintf("198.18.%d.%d/32", i/256, i%256))
	}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: prefixes})

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 0 {
		t.Errorf("added %d entries, want the whole answer refused", len(res.Added))
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Errorf("status = %+v, want the fetch reported as failed", res.Providers)
	}
}

// Anything that is not a CIDR has to be refused here rather than downstream:
// UnroutableSet.Overlaps answers false for input it cannot parse, so a
// non-CIDR would cross the never-authorise filter untested and be written to
// the whitelist verbatim.
func TestAFetchedEntryThatIsNotACIDRIsTreatedAsAFailedFetch(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13", "totally-not-a-cidr"}}
	r := newProviderReconciler(client, fetcher)

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Added) != 0 {
		t.Errorf("added %v, want the whole answer refused", res.Added)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Errorf("status = %+v, want the fetch reported as failed", res.Providers)
	}
}

// Fix round 3, B1: the panel's fetch-failure branch was the only one that
// could hold prefixes and an error at once, so the revocation introduced by
// the per-cycle re-test landed there and told the operator the list could not
// be refreshed and the ranges were kept — when the list is fresh and a range
// was just revoked. The two states have to be distinguishable at the seam, not
// guessed at from the wording of an error string.
func TestARevokedCacheIsReportedAsBlockedAndAFailedFetchIsNot(t *testing.T) {
	client := newFakeClient()
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13", "2400:cb00::/32"}}
	r := newProviderReconciler(client, fetcher)
	rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}

	if res := r.Rule(rule); res.Providers[0].Blocked {
		t.Errorf("status = %+v, want blocked false on a healthy fetch", res.Providers[0])
	}

	r.Unroutable, _ = NewUnroutableSet(append(append([]string{}, DefaultUnroutableCIDRs...), "104.20.0.0/16"))
	res := r.Rule(rule)
	if !res.Providers[0].Blocked {
		t.Errorf("status = %+v, want blocked true once a range was revoked for overlapping the list", res.Providers[0])
	}

	// A plain fetch failure keeps the same cache and must not claim a
	// revocation: same error field, opposite meaning.
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	fetcher.err = fmt.Errorf("connection refused")
	r.now = func() time.Time { return time.Now().Add(24 * time.Hour) }
	if res := r.Rule(rule); res.Providers[0].Blocked {
		t.Errorf("status = %+v, want blocked false when the fetch merely failed", res.Providers[0])
	}
}

// Fix round 3, B2: HTTPProviderFetcher refuses an empty answer of its own
// accord, but that is the asymmetry F2 was about — any other implementation
// returning nothing would have had lastSuccess stamped and the error cleared,
// which is a green row over a provider authorising nothing.
func TestAFetcherReturningNothingIsTreatedAsAFailedFetchNotAnEmptySuccess(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"},
	}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{}})

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Fatalf("status = %+v, want an empty answer reported as a failed fetch", res.Providers)
	}
	if res.Providers[0].LastSuccess != "" {
		t.Errorf("last success = %q, want no success stamped for an empty answer", res.Providers[0].LastSuccess)
	}
	if len(res.Removed) != 0 {
		t.Errorf("removed %v — a failed fetch must never revoke", res.Removed)
	}
}

// A legacy-form entry must not be removed when the canonical replacement could
// not be added. The two steps are separate loops: 3a adds and skips on error,
// 3b removes anything stored in a form that is no longer wanted. Nothing tied
// them together, so a failed add followed by a successful remove left the
// address authorised by neither — on a whitelist, that locks somebody out, and
// it is exactly the outcome this plugin exists to prevent.
func TestALegacyEntryIsKeptWhenItsReplacementCannotBeAdded(t *testing.T) {
	client := &fakeClient{
		entries: map[string][]WhitelistEntry{
			"default": {{EntryType: 1, IP: "1.2.3.4", Comment: MarkerPrefix + "a.example.com"}},
		},
		addErr: errors.New("zoraxy is unhappy"),
	}
	r := NewReconciler(client, &stubResolver{ips: []string{"1.2.3.4"}}, 0)
	set, err := NewUnroutableSet(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Unroutable = set

	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})

	if len(res.Removed) != 0 {
		t.Errorf("removed %v while the replacement add was failing", res.Removed)
	}
	left := client.entries["default"]
	if len(left) != 1 || left[0].IP != "1.2.3.4" {
		t.Fatalf("the address lost its authorisation entirely: %+v (errors: %v)", left, res.Errors)
	}
	if len(res.Errors) == 0 {
		t.Error("the failed add should still be reported")
	}
}

// Convergence, which is what bounds this plugin's exposure to anything that
// loses a write underneath it.
//
// Reconcile is not "apply my changes" — it reads the whitelist every cycle and
// makes it match `desired`. So an entry that disappears for any reason, or a
// removal that gets undone, is corrected on the next tick without anyone
// noticing. Upstream has a race that can silently discard a concurrent write
// (notes/2026-08-16-zoraxy-whitelist-add-race.md in the workspace repo); this
// is why the consequence for entries this plugin owns is bounded to one
// interval rather than being permanent.
//
// These two guard a property that is emergent rather than written down in a
// function: it falls out of re-reading state every cycle. An optimisation like
// "skip the cycle if the config has not changed" would remove it silently,
// which is exactly what these tests exist to prevent.

func TestAnEntryLostUnderneathUsIsRestoredNextCycle(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	r := NewReconciler(client, &stubResolver{ips: []string{"1.2.3.4"}}, 0)
	set, err := NewUnroutableSet(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Unroutable = set
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule)
	if len(client.entries["default"]) != 1 {
		t.Fatalf("first cycle should have authorised the address, got %+v", client.entries["default"])
	}

	// The entry vanishes with no error ever reported — a discarded write, or an
	// operator deleting it by hand.
	client.entries["default"] = []WhitelistEntry{}

	res := r.Rule(rule)
	if len(client.entries["default"]) != 1 {
		t.Fatalf("not restored on the next cycle: %+v (added %v)", client.entries["default"], res.Added)
	}
}

func TestARemovalUndoneUnderneathUsIsRepeatedNextCycle(t *testing.T) {
	stale := WhitelistEntry{EntryType: 1, IP: "9.9.9.9/32", Comment: MarkerPrefix + "gone.example.com"}
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {stale}}}
	r := NewReconciler(client, &stubResolver{ips: []string{"1.2.3.4"}}, 0)
	set, err := NewUnroutableSet(nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Unroutable = set
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	r.Rule(rule)
	// The removal is undone: the revoked entry is back, as a concurrent write
	// upstream would leave it.
	client.entries["default"] = append(client.entries["default"], stale)

	res := r.Rule(rule)
	for _, e := range client.entries["default"] {
		if e.IP == stale.IP {
			t.Fatalf("the revoked entry survived a second cycle: %+v (removed %v)",
				client.entries["default"], res.Removed)
		}
	}
}

func TestTooNewConfigFreezesRemovals(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: MarkerPrefix + "a.example.com"},
		{EntryType: 1, IP: "203.0.113.8/32", Comment: MarkerPrefix + "gone.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.9"}}}
	cfg := &Config{Schema: CurrentSchema + 1, Rules: []RuleConfig{{RuleID: "default", FQDNs: fq("a.example.com")}}}

	res := NewReconciler(client, resolver, 0).All(cfg, false)

	if len(res) != 1 {
		t.Fatalf("results = %d, want 1", len(res))
	}
	if len(res[0].Removed) != 0 || len(client.removed) != 0 {
		t.Errorf("removed = %v, want nothing while the config is too new", client.removed)
	}
	if !reflect.DeepEqual(res[0].Added, []string{"203.0.113.9/32"}) {
		t.Errorf("added = %v, want [203.0.113.9/32] — additions still happen", res[0].Added)
	}
}

// The freeze must not switch off the never-authorise list.
func TestTooNewConfigStillRevokesUnroutable(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "192.0.2.1/32", Comment: MarkerPrefix + "down.example.com"},
		// Routable, so only the freeze keeps it (203.0.113.0/24 is blocked).
		{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"},
	}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"down.example.com": {"192.0.2.1"}}}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	cfg := &Config{Schema: CurrentSchema + 1, Rules: []RuleConfig{{RuleID: "default", FQDNs: fq("down.example.com")}}}

	res := r.All(cfg, false)

	if !reflect.DeepEqual(res[0].Removed, []string{"192.0.2.1/32"}) {
		t.Errorf("removed = %v, want only the unroutable entry [192.0.2.1/32]", res[0].Removed)
	}
}

func TestIncompleteRuleFreezesRemovalsInRule(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.8/32", Comment: MarkerPrefix + "gone.example.com"},
	}
	res := NewReconciler(client, &fakeResolver{}, 0).Rule(RuleConfig{RuleID: "default", Incomplete: true})
	if len(res.Removed) != 0 {
		t.Errorf("removed = %v, want nothing on an incomplete rule", res.Removed)
	}
}

// --- Desired and Restored -------------------------------------------------

func TestResultPublishesDesiredWithOwners(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		// Owned by an FQDN that now fails inside its grace window: kept.
		{EntryType: 1, IP: "5.6.7.8/32", Comment: MarkerPrefix + "flaky.example.com"},
	}
	resolver := &mixedResolver{
		m:    map[string][]string{"a.example.com": {"1.2.3.4", "192.0.2.1"}},
		errs: map[string]error{"flaky.example.com": errors.New("timeout")},
	}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
	r.Resolver = resolver
	r.Grace = time.Hour
	r.now = func() time.Time { return clock }

	res := r.Rule(RuleConfig{
		RuleID:    "default",
		FQDNs:     fq("a.example.com", "flaky.example.com"),
		Providers: []string{"cloudflare"},
	})

	want := map[string]string{
		"1.2.3.4/32":    "a.example.com",
		"5.6.7.8/32":    "flaky.example.com",
		"104.16.0.0/13": "cloudflare",
	}
	if !reflect.DeepEqual(res.Desired, want) {
		t.Errorf("desired = %v, want %v (unroutable 192.0.2.1 excluded)", res.Desired, want)
	}
}

// restoreRig is one FQDN resolving to one address on a rule, with a clock the
// test moves.
func restoreRig(clock *time.Time, ips ...string) (*fakeClient, *Reconciler, RuleConfig) {
	client := newFakeClient()
	r := graceReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": ips}}, 0, clock)
	return client, r, RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}
}

func TestRestoredReportsAManagedEntryDeletedOutsideThePlugin(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	r.Rule(rule)

	client.entries["default"] = []WhitelistEntry{}
	clock = clock.Add(30 * time.Second)
	res := r.Rule(rule)

	want := []RestoredEvent{{CIDR: "1.2.3.4/32", Owner: "a.example.com", At: clock.Format(time.RFC3339)}}
	if !reflect.DeepEqual(res.Restored, want) {
		t.Fatalf("restored = %+v, want %+v", res.Restored, want)
	}

	// The event outlives the cycle that saw it, and each result owns its copy.
	clock = clock.Add(30 * time.Second)
	next := r.Rule(rule)
	if !reflect.DeepEqual(next.Restored, want) {
		t.Errorf("restored on the following cycle = %+v, want %+v", next.Restored, want)
	}
	next.Restored[0].CIDR = "mutated"
	if res.Restored[0].CIDR != "1.2.3.4/32" {
		t.Errorf("published results share their Restored backing array")
	}
}

func TestFirstCycleReportsNothingRestored(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	_, r, rule := restoreRig(&clock, "1.2.3.4")
	res := r.Rule(rule)
	if len(res.Restored) != 0 {
		t.Errorf("restored = %+v on the first cycle, want nothing", res.Restored)
	}
	if res.Restored == nil {
		t.Errorf("restored is nil, want an empty slice")
	}
}

func TestNewlyDesiredAddressIsNotRestored(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	_, r, rule := restoreRig(&clock, "1.2.3.4")
	r.Rule(rule)

	r.Resolver = &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4", "5.6.7.8"}}}
	res := r.Rule(rule)
	if !reflect.DeepEqual(res.Added, []string{"5.6.7.8/32"}) {
		t.Fatalf("added = %v, want [5.6.7.8/32]", res.Added)
	}
	if len(res.Restored) != 0 {
		t.Errorf("restored = %+v, want nothing for a newly desired address", res.Restored)
	}
}

func TestFailedReAddIsNotReportedAsRestored(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	r.Rule(rule)

	client.entries["default"] = []WhitelistEntry{}
	client.addErr = errors.New("zoraxy down")
	res := r.Rule(rule)
	if len(res.Restored) != 0 {
		t.Fatalf("restored = %+v, want nothing while the re-add fails", res.Restored)
	}

	// Once the add lands, the deletion it repairs is still the outside one.
	client.addErr = nil
	clock = clock.Add(time.Minute)
	res = r.Rule(rule)
	if len(res.Restored) != 1 || res.Restored[0].At != clock.Format(time.RFC3339) {
		t.Errorf("restored = %+v, want one event at the successful re-add", res.Restored)
	}
}

func TestFailedAddOfANewAddressIsNotLaterReportedAsRestored(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	client.addErr = errors.New("zoraxy down")
	r.Rule(rule)
	client.addErr = nil
	res := r.Rule(rule)
	if len(res.Added) != 1 || len(res.Restored) != 0 {
		t.Errorf("added = %v restored = %+v, want one add and nothing restored", res.Added, res.Restored)
	}
}

func TestAnEntryKeptByTheFreezeCountsAsPresent(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "a.example.com"},
	}
	resolver := &swappableResolver{inner: &fakeResolver{m: map[string][]string{}}}
	r := graceReconciler(client, resolver, 0, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	// Not desired this cycle, but the freeze keeps it.
	frozen := rule
	frozen.Incomplete = true
	r.Rule(frozen)
	r.Rule(frozen) // second cycle: the entry was present at the end of the first
	if len(client.entries["default"]) != 1 {
		t.Fatalf("the freeze did not keep the entry: %+v", client.entries["default"])
	}

	client.entries["default"] = []WhitelistEntry{}
	resolver.inner = &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}}
	res := r.Rule(rule)
	if len(res.Restored) != 1 || res.Restored[0].CIDR != "1.2.3.4/32" {
		t.Errorf("restored = %+v, want the entry the freeze had kept", res.Restored)
	}
}

func TestRestoredEventsExpireAfter24Hours(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	r.Rule(rule)
	client.entries["default"] = []WhitelistEntry{}
	r.Rule(rule)

	clock = clock.Add(24*time.Hour - time.Minute)
	if res := r.Rule(rule); len(res.Restored) != 1 {
		t.Fatalf("restored = %+v before 24 h, want the event", res.Restored)
	}
	clock = clock.Add(2 * time.Minute)
	if res := r.Rule(rule); len(res.Restored) != 0 {
		t.Errorf("restored = %+v after 24 h, want nothing", res.Restored)
	}
}

func TestRestoredLogIsCappedPerRule(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	r.Rule(rule)
	for i := 0; i < 60; i++ {
		client.entries["default"] = []WhitelistEntry{}
		clock = clock.Add(time.Minute)
		r.Rule(rule)
	}
	res := r.Rule(rule)
	if len(res.Restored) != 50 {
		t.Fatalf("restored = %d events, want 50", len(res.Restored))
	}
	newest := clock.Format(time.RFC3339)
	oldestKept := clock.Add(-49 * time.Minute).Format(time.RFC3339)
	if res.Restored[49].At != newest || res.Restored[0].At != oldestKept {
		t.Errorf("kept %s..%s, want %s..%s", res.Restored[0].At, res.Restored[49].At, oldestKept, newest)
	}
}

func TestRestoredTrackingIsDroppedForRulesNoLongerConfigured(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{rule}}
	r.All(cfg, false)
	client.entries["default"] = []WhitelistEntry{}
	r.All(cfg, false)

	r.All(&Config{Schema: CurrentSchema}, false)
	if len(r.ownedAtEnd) != 0 || len(r.networksAtEnd) != 0 || len(r.restored) != 0 {
		t.Errorf("tracking kept for a removed rule: owned %v restored %v", r.ownedAtEnd, r.restored)
	}
	// Re-added: a fresh start, nothing to compare with.
	client.entries["default"] = []WhitelistEntry{}
	if res := r.All(cfg, false); len(res[0].Restored) != 0 {
		t.Errorf("restored = %+v for a re-added rule, want nothing", res[0].Restored)
	}
}

// A legacy bare entry rewritten to CIDR is still on the whitelist when its
// replacement lands, so the add is a migration, not a restore — even when the
// first attempt failed and the canonical form was carried as present.
func TestALegacyRewriteIsNotReportedAsRestored(t *testing.T) {
	clock := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	client, r, rule := restoreRig(&clock, "1.2.3.4")
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4", Comment: MarkerPrefix + "a.example.com"},
	}
	client.addErr = errors.New("zoraxy down")
	r.Rule(rule)
	client.addErr = nil
	res := r.Rule(rule)
	if !reflect.DeepEqual(res.Added, []string{"1.2.3.4/32"}) || len(res.Restored) != 0 {
		t.Errorf("added = %v restored = %+v, want the rewrite and nothing restored", res.Added, res.Restored)
	}
}

func TestListFailureIsFlaggedOnTheResult(t *testing.T) {
	client := newFakeClient()
	client.listErr = errors.New("boom")
	res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})
	if !res.ListFailed {
		t.Fatal("ListFailed must be set when the whitelist could not be read")
	}
	if len(res.Desired) != 0 {
		t.Fatalf("Desired = %v, want empty", res.Desired)
	}
	ok := NewReconciler(newFakeClient(), &fakeResolver{m: map[string][]string{}}, 0).Rule(RuleConfig{RuleID: "default"})
	if ok.ListFailed {
		t.Fatal("ListFailed must stay false when the listing worked")
	}
}

// A provider may publish a valid prefix in a spelling the plugin does not
// write: upper case, uncompressed zeros, host bits set. checkPrefix accepts all
// three. Kept as published, the prefix went into desired under one key while
// the entry it produced was read back under its canonical key, so every second
// cycle added it and the next removed it — a provider range on the whitelist
// one cycle and off it the next.
func TestProviderNonCanonicalPrefixIsStableAcrossCycles(t *testing.T) {
	for published, canonical := range map[string]string{
		"2A06:98C0::/29":     "2a06:98c0::/29",
		"2606:4700:0:0::/32": "2606:4700::/32",
		"104.16.0.5/13":      "104.16.0.0/13",
	} {
		client := newFakeClient()
		r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{published, canonical}})
		rule := RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}}
		for cycle := 0; cycle < 3; cycle++ {
			r.now = func() time.Time { return time.Unix(1700000000, 0).Add(time.Duration(cycle) * 13 * time.Hour) }
			res := r.Rule(rule)
			wantAdded := []string(nil)
			if cycle == 0 {
				wantAdded = []string{canonical}
			}
			if !reflect.DeepEqual(res.Added, wantAdded) || len(res.Removed) != 0 || len(res.Errors) != 0 {
				t.Fatalf("%s cycle %d: added=%v removed=%v errors=%v", published, cycle, res.Added, res.Removed, res.Errors)
			}
			if got := res.Providers[0].Prefixes; !reflect.DeepEqual(got, []string{canonical}) {
				t.Fatalf("%s cycle %d: provider prefixes = %v, want deduplicated canonical", published, cycle, got)
			}
		}
	}
}

// An entry a provider owns, stored in a non-canonical spelling (written by
// hand, or by an older build), is rewritten like any legacy form: the canonical
// entry is added first, the old one removed only once the add has landed.
func TestProviderNonCanonicalStoredEntryIsMigratedAddBeforeRemove(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "2A06:98C0::/29", Comment: MarkerPrefix + "cloudflare"}}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"2a06:98c0::/29"}})
	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})
	if !reflect.DeepEqual(res.Added, []string{"2a06:98c0::/29"}) || !reflect.DeepEqual(res.Removed, []string{"2A06:98C0::/29"}) {
		t.Fatalf("added=%v removed=%v", res.Added, res.Removed)
	}
	if !reflect.DeepEqual(client.added, []string{"2a06:98c0::/29"}) || len(client.removed) != 1 {
		t.Fatalf("calls: added=%v removed=%v", client.added, client.removed)
	}

	// The add fails: the old spelling must stay, or the range is authorised by
	// neither form.
	client = newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "2A06:98C0::/29", Comment: MarkerPrefix + "cloudflare"}}
	client.addErr = fmt.Errorf("boom")
	r = newProviderReconciler(client, &fakeFetcher{prefixes: []string{"2a06:98c0::/29"}})
	res = r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})
	if len(res.Removed) != 0 || len(client.removed) != 0 {
		t.Fatalf("legacy spelling removed although its replacement failed: %v", res.Removed)
	}
}

// The breadth floor is judged on what the prefix means, not how it is spelt:
// an IPv4-mapped /101 is an IPv4 /5.
func TestProviderFloorAppliesToTheCanonicalForm(t *testing.T) {
	client := newFakeClient()
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"::ffff:8.0.0.0/101"}})
	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})
	if len(res.Added) != 0 || res.Providers[0].Error == "" {
		t.Fatalf("added=%v error=%q", res.Added, res.Providers[0].Error)
	}
}

// Every key of Desired is in the form step 3a writes and 3b compares: a key in
// any other spelling is added and removed in alternate cycles.
func TestDesiredKeysAreCanonical(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "2001:DB8::7", Comment: MarkerPrefix + "b.example.com"},
		{EntryType: 1, IP: "2A06:98C0::/29", Comment: MarkerPrefix + "fastly"}, // unknown: kept from what it owns
	}
	resolver := &fakeResolver{
		m:    map[string][]string{"a.example.com": {"2001:DB8::1", "::ffff:192.0.2.1", "198.51.100.7"}},
		fail: map[string]bool{"b.example.com": true},
	}
	r := NewReconciler(client, resolver, time.Hour)
	r.Fetcher = &fakeFetcher{prefixes: []string{"104.16.0.5/13", "2606:4700:0:0::/32"}}
	r.ProviderPeriod = 12 * time.Hour
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com", "b.example.com"), Providers: []string{"cloudflare", "fastly"}})
	for k := range res.Desired {
		if canonicalEntry(k) != k {
			t.Errorf("desired key %q is not canonical (%q)", k, canonicalEntry(k))
		}
	}
}

// A bare IPv6 address added by hand authorises nothing — Zoraxy has no
// exact-match path and neither matcher accepts it — so it must not stop the
// plugin adding the /128 that does. v1.2.1 behaved this way; counting the bare
// entry as already authorised denied access while the panel said it was there.
func TestReconcileAddsBesideABareIPv6AdminEntry(t *testing.T) {
	for admin, answer := range map[string]string{
		"2a01:e0a:1:2:3:4:5:6":                    "2a01:e0a:1:2:3:4:5:6",
		"2A01:E0A:1:2:3:4:5:6":                    "2a01:e0a:1:2:3:4:5:6",
		"2a01:0e0a:0001:0002:0003:0004:0005:0006": "2a01:e0a:1:2:3:4:5:6",
		"::ffff:8.8.4.4":                          "8.8.4.4",
	} {
		client := newFakeClient()
		client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: admin, Comment: "home"}}
		resolver := &fakeResolver{m: map[string][]string{"a.example.com": {answer}}}
		res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")})
		want := canonicalEntry(answer)
		if !reflect.DeepEqual(res.Added, []string{want}) {
			t.Errorf("admin %q: added = %v, want [%s]", admin, res.Added, want)
		}
		if len(res.Removed) != 0 {
			t.Errorf("admin %q: removed %v — a manual entry is never ours", admin, res.Removed)
		}
	}
	// The control: a dotted-quad IPv4 is matched by MatchIpWildcard, so it does
	// authorise, and the plugin leaves it alone.
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "8.8.4.4", Comment: "home"}}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"8.8.4.4"}}}
	if res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}); len(res.Added) != 0 {
		t.Errorf("added %v beside a bare IPv4 Zoraxy does match", res.Added)
	}
}

// --- Static pass ----------------------------------------------------------

func staticRule(cidrs ...string) RuleConfig {
	rule := RuleConfig{RuleID: "default"}
	for _, c := range cidrs {
		rule.Static = append(rule.Static, StaticEntry{CIDR: c})
	}
	return rule
}

func commentOf(c *fakeClient, ruleID, ip string) string {
	for _, e := range c.entries[ruleID] {
		if e.IP == ip {
			return e.Comment
		}
	}
	return ""
}

func TestStaticIsAddedWithTheStaticMarker(t *testing.T) {
	client := newFakeClient()
	rule := staticRule("10.20.0.7/32")
	rule.Static[0].Note = "router casa Mario"
	res := NewReconciler(client, &fakeResolver{}, 0).Rule(rule)
	if !reflect.DeepEqual(res.Added, []string{"10.20.0.7/32"}) {
		t.Fatalf("added = %v, want [10.20.0.7/32]", res.Added)
	}
	if got := commentOf(client, "default", "10.20.0.7/32"); got != "fqdn-sync:static" {
		t.Errorf("comment = %q, want fqdn-sync:static — the note never reaches Zoraxy", got)
	}
	if res.Desired["10.20.0.7/32"] != ReservedOwner {
		t.Errorf("desired owner = %q, want %q", res.Desired["10.20.0.7/32"], ReservedOwner)
	}
	want := []StaticStatus{{CIDR: "10.20.0.7/32", Note: "router casa Mario"}}
	if !reflect.DeepEqual(res.Statics, want) {
		t.Errorf("statics = %+v, want %+v", res.Statics, want)
	}
}

func TestRemovingAStaticRevokesItsEntry(t *testing.T) {
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{}, 0)
	r.Rule(staticRule("10.20.0.7/32"))
	res := r.Rule(staticRule())
	if !reflect.DeepEqual(res.Removed, []string{"10.20.0.7/32"}) {
		t.Errorf("removed = %v, want [10.20.0.7/32]", res.Removed)
	}
	if len(res.Statics) != 0 || res.Statics == nil {
		t.Errorf("statics = %#v, want an empty, non-nil list", res.Statics)
	}
}

// A hand-edited spelling reaches Rule only if load did not canonicalise it;
// the pass canonicalises again, so it is written once and then left alone.
func TestStaticPassIsStableForEverySpelling(t *testing.T) {
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{}, 0)
	rule := staticRule("10.0.0.5/24", "2001:DB8::/32", " ::ffff:192.0.2.9 ")
	res := r.Rule(rule)
	want := []string{"10.0.0.0/24", "192.0.2.9/32", "2001:db8::/32"}
	if !reflect.DeepEqual(res.Added, want) {
		t.Fatalf("first cycle added = %v, want %v", res.Added, want)
	}
	for i := 2; i <= 3; i++ {
		res = r.Rule(rule)
		if len(res.Added) != 0 || len(res.Removed) != 0 {
			t.Errorf("cycle %d: added=%v removed=%v, want no churn", i, res.Added, res.Removed)
		}
	}
	if res.Statics[1].CIDR != "2001:db8::/32" {
		t.Errorf("reported CIDR = %q, want the canonical form", res.Statics[1].CIDR)
	}
}

func TestStaticDefersToAManualEntryZoraxyMatches(t *testing.T) {
	for _, manual := range []string{"10.20.0.7/32", "10.20.0.7"} {
		client := newFakeClient()
		client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: manual, Comment: "home"}}
		r := NewReconciler(client, &fakeResolver{}, 0)
		if res := r.Rule(staticRule("10.20.0.7")); len(res.Added) != 0 {
			t.Errorf("manual %q: added %v, want nothing", manual, res.Added)
		}
		if res := r.Rule(staticRule()); len(res.Removed) != 0 {
			t.Errorf("manual %q: removing the static removed %v, want nothing", manual, res.Removed)
		}
		if len(client.entries["default"]) != 1 {
			t.Errorf("manual %q: whitelist = %+v, want the manual entry alone", manual, client.entries["default"])
		}
	}
}

func TestStaticBesideABareIPv6ManualEntryIsAdded(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "2001:db8::7", Comment: "home"}}
	res := NewReconciler(client, &fakeResolver{}, 0).Rule(staticRule("2001:db8::7"))
	if !reflect.DeepEqual(res.Added, []string{"2001:db8::7/128"}) {
		t.Errorf("added = %v, want [2001:db8::7/128]", res.Added)
	}
}

func TestStaticOverlappingUnroutableIsRevokedAndReported(t *testing.T) {
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{}, 0)
	rule := staticRule("10.20.0.0/24")
	if res := r.Rule(rule); !reflect.DeepEqual(res.Added, []string{"10.20.0.0/24"}) {
		t.Fatalf("added = %v", res.Added)
	}

	r.Unroutable, _ = NewUnroutableSet([]string{"10.20.0.128/25"})
	res := r.Rule(rule)
	if !reflect.DeepEqual(res.Removed, []string{"10.20.0.0/24"}) {
		t.Errorf("removed = %v, want [10.20.0.0/24]", res.Removed)
	}
	if len(res.Statics) != 1 || !res.Statics[0].Blocked || res.Statics[0].Error == "" {
		t.Errorf("statics = %+v, want one blocked with an error", res.Statics)
	}
	if _, ok := res.Desired["10.20.0.0/24"]; ok {
		t.Error("a blocked static is in the desired set")
	}

	r.Unroutable, _ = NewUnroutableSet([]string{})
	res = r.Rule(rule)
	if !reflect.DeepEqual(res.Added, []string{"10.20.0.0/24"}) {
		t.Errorf("added = %v, want it back once the range is unblocked", res.Added)
	}
	if res.Statics[0].Blocked || res.Statics[0].Error != "" {
		t.Errorf("status = %+v, want clear", res.Statics[0])
	}
}

// Load does not check the width floor, so a hand-edited 0.0.0.0/0 reaches the
// pass, which must refuse it like the API does.
func TestStaticBelowTheWidthFloorIsBlocked(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "0.0.0.0/0", Comment: MarkerPrefix + ReservedOwner},
	}
	res := NewReconciler(client, &fakeResolver{}, 0).Rule(staticRule("0.0.0.0/0", "8.0.0.0/5", "::/16"))
	if len(res.Added) != 0 {
		t.Errorf("added = %v, want nothing", res.Added)
	}
	if !reflect.DeepEqual(res.Removed, []string{"0.0.0.0/0"}) {
		t.Errorf("removed = %v, want [0.0.0.0/0]", res.Removed)
	}
	if len(res.Statics) != 3 {
		t.Fatalf("statics = %+v, want 3", res.Statics)
	}
	for _, st := range res.Statics {
		if !st.Blocked || !strings.Contains(st.Error, "wider than") {
			t.Errorf("status = %+v, want blocked naming the floor", st)
		}
	}
}

func TestUnparseableStaticFreezesTheRule(t *testing.T) {
	entries := func() []WhitelistEntry {
		return []WhitelistEntry{
			{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"},
			{EntryType: 1, IP: "192.0.2.1/32", Comment: MarkerPrefix + "down.example.com"},
		}
	}
	check := func(name string, res ReconcileResult) {
		t.Helper()
		if !reflect.DeepEqual(res.Removed, []string{"192.0.2.1/32"}) {
			t.Errorf("%s: removed = %v, want only the unroutable [192.0.2.1/32]", name, res.Removed)
		}
		if !reflect.DeepEqual(res.Added, []string{"10.20.0.7/32"}) {
			t.Errorf("%s: added = %v, want [10.20.0.7/32] — additions go ahead", name, res.Added)
		}
		if len(res.Statics) != 2 || res.Statics[0].CIDR != "10.0.0.x" || res.Statics[0].Error == "" || res.Statics[0].Blocked {
			t.Errorf("%s: statics = %+v, want 10.0.0.x reported with an error", name, res.Statics)
		}
	}

	// Through Rule directly: the pass itself freezes the cycle.
	client := newFakeClient()
	client.entries["default"] = entries()
	r := NewReconciler(client, &fakeResolver{}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	check("Rule", r.Rule(staticRule("10.0.0.x", "10.20.0.7")))

	// Through All: the rule is marked incomplete before Rule runs.
	client = newFakeClient()
	client.entries["default"] = entries()
	r = NewReconciler(client, &fakeResolver{}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	res := r.All(&Config{Schema: CurrentSchema, Rules: []RuleConfig{staticRule("10.0.0.x", "10.20.0.7")}}, false)
	check("All", res[0])
}

func TestUnparseableStaticMarksTheRuleIncompleteInAll(t *testing.T) {
	for _, tc := range []struct {
		static     string
		incomplete bool
	}{{"10.0.0.x", true}, {"fe80::1%eth0", true}, {" 10.0.0.1 ", false}, {"0.0.0.0/0", false}} {
		rule := staticRule(tc.static)
		if got := hasUnparseableStatic(rule); got != tc.incomplete {
			t.Errorf("%q: unparseable = %v, want %v", tc.static, got, tc.incomplete)
		}
	}
}

// First provenance wins: the FQDN pass runs first, so its marker is the one
// written. When the FQDN moves away the static keeps the same entry — nothing
// is removed and re-added — and the marker is relabelled to the static, the
// source that now wants it.
func TestStaticSharedWithAnFQDNIsRelabelledWhenTheFQDNMoves(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"10.20.0.7"}}}
	r := NewReconciler(client, resolver, 0)
	rule := staticRule("10.20.0.7")
	rule.FQDNs = fq("a.example.com")
	res := r.Rule(rule)
	if !reflect.DeepEqual(res.Added, []string{"10.20.0.7/32"}) || len(client.entries["default"]) != 1 {
		t.Fatalf("added = %v, whitelist = %+v, want one entry", res.Added, client.entries["default"])
	}
	if res.Desired["10.20.0.7/32"] != "a.example.com" {
		t.Errorf("owner = %q, want a.example.com", res.Desired["10.20.0.7/32"])
	}
	resolver.m["a.example.com"] = []string{"198.51.100.1"}
	res = r.Rule(rule)
	if len(res.Removed) != 0 {
		t.Errorf("removed = %v, want nothing — the static still wants it", res.Removed)
	}
	if !reflect.DeepEqual(res.Added, []string{"198.51.100.1/32"}) {
		t.Errorf("added = %v, want only the FQDN's new address", res.Added)
	}
	if got := commentOf(client, "default", "10.20.0.7/32"); got != MarkerPrefix+ReservedOwner {
		t.Errorf("comment = %q, want it relabelled to %q", got, MarkerPrefix+ReservedOwner)
	}
	if !reflect.DeepEqual(res.Relabelled, []string{"10.20.0.7/32"}) {
		t.Errorf("relabelled = %v, want the shared address", res.Relabelled)
	}
	res = r.Rule(rule)
	if len(res.Added) != 0 || len(res.Removed) != 0 || len(res.Relabelled) != 0 {
		t.Errorf("third cycle: added = %v removed = %v relabelled = %v, want zero churn", res.Added, res.Removed, res.Relabelled)
	}
}

func TestDesiredKeysStayCanonicalWithStatics(t *testing.T) {
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"2001:DB8::1"}}}
	r := NewReconciler(client, resolver, 0)
	rule := staticRule("10.0.0.5/24", "2001:DB8::/32", "::ffff:192.0.2.9", "2001:db8:0:0::1")
	rule.FQDNs = fq("a.example.com")
	res := r.Rule(rule)
	if len(res.Desired) != 4 || res.Desired["10.0.0.0/24"] != ReservedOwner {
		t.Fatalf("desired = %v, want 4 entries with the statics owned by %q", res.Desired, ReservedOwner)
	}
	for k := range res.Desired {
		if canonicalEntry(k) != k {
			t.Errorf("desired key %q is not canonical (%q)", k, canonicalEntry(k))
		}
	}
}

// An all-offline answer is recorded as nothing resolved: a DNS failure on the
// next cycle must not revive an entry the FQDN's marker still names.
func TestAnOfflineAnswerThenAFailureKeepsNothing(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	client := newFakeClient()
	stale := WhitelistEntry{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "a.example.com"}
	client.entries["default"] = []WhitelistEntry{stale}
	resolver := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"a.example.com": {"192.0.2.1"}}}}
	r := graceReconciler(client, resolver, time.Hour, &clock)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}

	if res := r.Rule(rule); len(res.Offline["a.example.com"]) != 1 {
		t.Fatalf("offline = %v, want the sentinel reported", res.Offline)
	}
	// The entry is back (a removal undone, or an operator re-adding it).
	client.entries["default"] = append(client.entries["default"], stale)
	resolver.inner = &failingResolver{err: networkErr()}
	clock = clock.Add(time.Minute)
	res := r.Rule(rule)

	if !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) {
		t.Errorf("removed = %v, want [1.2.3.4/32] — the last answer was offline", res.Removed)
	}
	if len(res.Grace) != 0 {
		t.Errorf("grace = %v, want none: nothing was kept", res.Grace)
	}
}

// --- Templates ------------------------------------------------------------

func TestUnknownTemplateFreezesTheRule(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"},
		{EntryType: 1, IP: "192.0.2.1/32", Comment: MarkerPrefix + "down.example.com"},
	}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.5"}}}, 0)
	r.Unroutable, _ = NewUnroutableSet(DefaultUnroutableCIDRs)
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{
		{RuleID: "default", Templates: []string{"t_missing"}, FQDNs: fq("a.example.com")},
	}}

	res := r.All(cfg, false)[0]

	if !reflect.DeepEqual(res.Added, []string{"1.2.3.5/32"}) {
		t.Errorf("added = %v, want [1.2.3.5/32] — additions go ahead", res.Added)
	}
	if !reflect.DeepEqual(res.Removed, []string{"192.0.2.1/32"}) {
		t.Errorf("removed = %v, want only the unroutable [192.0.2.1/32]", res.Removed)
	}
	if res.IncompleteReason != IncompleteUnknownTemplate {
		t.Errorf("incomplete reason = %q, want %q", res.IncompleteReason, IncompleteUnknownTemplate)
	}
	if errorMentioning(res.Errors, "t_missing") == "" {
		t.Errorf("errors = %v, want the unknown template named", res.Errors)
	}
}

// The static lives in a template both rules reach: both freeze.
func TestUnparseableStaticInATemplateFreezesEveryRuleReachingIt(t *testing.T) {
	client := newFakeClient()
	for _, id := range []string{"r1", "r2"} {
		client.entries[id] = []WhitelistEntry{{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"}}
	}
	cfg := &Config{Schema: CurrentSchema,
		Templates: []TemplateConfig{
			{ID: "t_outer", Name: "Outer", Templates: []string{"t_bad"}},
			{ID: "t_bad", Name: "Bad", Static: []StaticEntry{{CIDR: "10.0.0.x"}}},
		},
		Rules: []RuleConfig{
			{RuleID: "r1", Templates: []string{"t_bad"}},
			{RuleID: "r2", Templates: []string{"t_outer"}},
		}}

	for _, res := range NewReconciler(client, &fakeResolver{}, 0).All(cfg, false) {
		if len(res.Removed) != 0 {
			t.Errorf("%s: removed = %v, want nothing while a reached static is unparseable", res.RuleID, res.Removed)
		}
		if res.IncompleteReason != IncompleteUnparseableStatic {
			t.Errorf("%s: incomplete reason = %q, want %q", res.RuleID, res.IncompleteReason, IncompleteUnparseableStatic)
		}
	}
}

// A cycle and an over-deep chain are flattened fully: reported, never frozen.
func TestTemplateCycleAndDepthAreReportedWithoutFreezing(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"}}
	cfg := &Config{Schema: CurrentSchema,
		Templates: []TemplateConfig{
			{ID: "t_1", Name: "Lavoro", Templates: []string{"t_2"}},
			{ID: "t_2", Name: "Lavoro Amm", Templates: []string{"t_1", "t_3"}},
			{ID: "t_3", Name: "Three", Templates: []string{"t_4"}},
			{ID: "t_4", Name: "Four", Templates: []string{"t_5"}},
			{ID: "t_5", Name: "Five", FQDNs: fq("a.example.com")},
		},
		Rules: []RuleConfig{{RuleID: "default", Templates: []string{"t_1"}}}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.5"}}}, 0)

	res := r.All(cfg, false)[0]

	if !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) {
		t.Errorf("removed = %v, want [1.2.3.4/32] — neither problem freezes", res.Removed)
	}
	if !reflect.DeepEqual(res.Added, []string{"1.2.3.5/32"}) {
		t.Errorf("added = %v, want the deepest template's address", res.Added)
	}
	if res.IncompleteReason != "" {
		t.Errorf("incomplete reason = %q, want none", res.IncompleteReason)
	}
	if errorMentioning(res.Errors, "Lavoro → Lavoro Amm → Lavoro") == "" {
		t.Errorf("errors = %v, want the cycle named", res.Errors)
	}
	if errorMentioning(res.Errors, "deeper than 4") == "" {
		t.Errorf("errors = %v, want the depth reported", res.Errors)
	}
}

// templateRule is a rule whose only source is one template.
func templateCfg(tpl TemplateConfig) *Config {
	return &Config{Schema: CurrentSchema, Templates: []TemplateConfig{tpl},
		Rules: []RuleConfig{{RuleID: "default", Templates: []string{tpl.ID}}}}
}

// The failure clock and the last resolution of an FQDN reached only through a
// template survive from cycle to cycle, so grace runs out on time.
func TestTemplateOnlyFQDNKeepsItsFailureClock(t *testing.T) {
	cfg := templateCfg(TemplateConfig{ID: "t_a", Name: "A", FQDNs: fq("a.example.com")})

	t.Run("grace expires", func(t *testing.T) {
		clock := time.Unix(1_700_000_000, 0)
		client := newFakeClient()
		client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "a.example.com"}}
		r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)

		for _, step := range []time.Duration{0, 20 * time.Minute, 20 * time.Minute, 15 * time.Minute} {
			clock = clock.Add(step)
			if res := r.All(cfg, false)[0]; len(res.Removed) != 0 {
				t.Fatalf("removed %v inside the window", res.Removed)
			}
		}
		clock = clock.Add(6 * time.Minute) // 61 minutes after the first failure
		if res := r.All(cfg, false)[0]; !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) {
			t.Errorf("removed = %v, want [1.2.3.4/32] once the window closed", res.Removed)
		}
	})

	t.Run("last resolution kept", func(t *testing.T) {
		clock := time.Unix(1_700_000_000, 0)
		client := newFakeClient()
		// The marker names another owner: only lastResolved ties it to a.
		client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "static"}}
		resolver := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}}}
		r := graceReconciler(client, resolver, time.Hour, &clock)

		r.All(cfg, false)
		resolver.inner = &failingResolver{err: networkErr()}
		for i := 0; i < 3; i++ {
			clock = clock.Add(10 * time.Minute)
			if res := r.All(cfg, false)[0]; len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
				t.Fatalf("cycle %d: removed %v, grace %v — want the last resolution kept", i, res.Removed, res.Grace)
			}
		}
	})
}

func TestTemplateOnlyProviderIsFetchedOnSchedule(t *testing.T) {
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	r := newProviderReconciler(newFakeClient(), fetcher)
	cfg := templateCfg(TemplateConfig{ID: "t_cdn", Name: "CDN", Providers: []string{"cloudflare"}})

	for i := 0; i < 4; i++ {
		r.All(cfg, false)
	}
	if fetcher.calls != 1 {
		t.Errorf("fetched %d times in four cycles, want 1 — the schedule was forgotten", fetcher.calls)
	}
}

func TestDetachingATemplateRevokesItsEntries(t *testing.T) {
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}}, 0)
	cfg := templateCfg(TemplateConfig{ID: "t_a", Name: "A", FQDNs: fq("a.example.com"),
		Static: []StaticEntry{{CIDR: "10.20.0.7/32"}}})

	if res := r.All(cfg, false)[0]; !reflect.DeepEqual(res.Added, []string{"1.2.3.4/32", "10.20.0.7/32"}) {
		t.Fatalf("added = %v, want both of the template's entries", res.Added)
	}
	cfg.Rules[0].Templates = nil
	res := r.All(cfg, false)[0]
	if !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32", "10.20.0.7/32"}) {
		t.Errorf("removed = %v, want both of the detached template's entries", res.Removed)
	}
}

// The marker records the source, not the path: moving every kind of source
// from the rule into a template it attaches changes nothing in Zoraxy.
func TestMovingASourceIntoATemplateWritesNothing(t *testing.T) {
	client := newFakeClient()
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
	r.Resolver = &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}}
	sources := TemplateConfig{
		FQDNs:     fq("a.example.com"),
		Providers: []string{"cloudflare"},
		Static:    []StaticEntry{{CIDR: "10.20.0.7/32", Note: "router"}},
	}
	own := &Config{Schema: CurrentSchema, Rules: []RuleConfig{{RuleID: "default",
		FQDNs: sources.FQDNs, Providers: sources.Providers, Static: sources.Static}}}
	if res := r.All(own, false)[0]; len(res.Added) != 3 {
		t.Fatalf("added = %v, want three entries", res.Added)
	}
	before := append([]WhitelistEntry(nil), client.entries["default"]...)

	moved := sources
	moved.ID, moved.Name = "t_all", "All"
	res := r.All(templateCfg(moved), false)[0]

	if len(res.Added) != 0 || len(res.Removed) != 0 || len(res.Errors) != 0 {
		t.Errorf("added %v, removed %v, errors %v — want nothing written", res.Added, res.Removed, res.Errors)
	}
	if !reflect.DeepEqual(client.entries["default"], before) {
		t.Errorf("entries = %+v, want them untouched (%+v)", client.entries["default"], before)
	}
}

func TestUnknownProviderInATemplateTakesTheExistingPath(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "mystery"}}
	fetcher := &fakeFetcher{prefixes: []string{"1.2.3.0/24"}}
	r := newProviderReconciler(client, fetcher)

	res := r.All(templateCfg(TemplateConfig{ID: "t_m", Name: "M", Providers: []string{"mystery"}}), false)[0]

	if fetcher.calls != 0 || len(res.Removed) != 0 {
		t.Errorf("calls %d, removed %v — want the owned prefix kept, nothing fetched", fetcher.calls, res.Removed)
	}
	if len(res.Providers) != 1 || res.Providers[0].Error == "" {
		t.Errorf("providers = %+v, want the unknown provider reported", res.Providers)
	}
	if res.IncompleteReason != "" {
		t.Errorf("incomplete reason = %q, want none — an unknown provider does not freeze", res.IncompleteReason)
	}
}

// An FQDN both on the rule and in a template it attaches is configured while
// either holds it: removing it from one keeps its failure clock running from
// the first failure, removing it from both forgets the clock, so a re-add
// opens a fresh window.
func TestAnFQDNOnTheRuleAndInATemplateKeepsItsClockUntilBothDropIt(t *testing.T) {
	clock := time.Unix(1_700_000_000, 0)
	client := newFakeClient()
	owned := WhitelistEntry{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "a.example.com"}
	client.entries["default"] = []WhitelistEntry{owned}
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
	cfg := func(onRule, inTemplate bool) *Config {
		c := &Config{Schema: CurrentSchema,
			Templates: []TemplateConfig{{ID: "t_a", Name: "A"}},
			Rules:     []RuleConfig{{RuleID: "default", Templates: []string{"t_a"}}}}
		if onRule {
			c.Rules[0].FQDNs = fq("a.example.com")
		}
		if inTemplate {
			c.Templates[0].FQDNs = fq("a.example.com")
		}
		return c
	}

	if res := r.All(cfg(true, true), false)[0]; len(res.Removed) != 0 {
		t.Fatalf("first failure: removed %v, want the entry kept in grace", res.Removed)
	}
	clock = clock.Add(40 * time.Minute)
	if res := r.All(cfg(false, true), false)[0]; len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
		t.Fatalf("dropped from the rule only: removed %v, grace %v — want still in grace", res.Removed, res.Grace)
	}
	clock = clock.Add(21 * time.Minute) // 61 minutes after the first failure
	if res := r.All(cfg(false, true), false)[0]; !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) {
		t.Fatalf("removed = %v, want [1.2.3.4/32] — the clock must run from the first failure", res.Removed)
	}

	clock = clock.Add(time.Minute)
	r.All(cfg(false, false), false) // dropped from both: the clock is forgotten
	clock = clock.Add(time.Minute)
	client.entries["default"] = []WhitelistEntry{owned}
	res := r.All(cfg(true, false), false)[0]
	if len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
		t.Errorf("re-added: removed %v, grace %v — want a fresh window", res.Removed, res.Grace)
	}
}

// An unknown template freezes only the rule that references it.
func TestAnUnknownTemplateFreezesOnlyItsRule(t *testing.T) {
	client := newFakeClient()
	for _, id := range []string{"frozen", "normal"} {
		client.entries[id] = []WhitelistEntry{{EntryType: 1, IP: "1.2.3.4/32", Comment: MarkerPrefix + "gone.example.com"}}
	}
	cfg := &Config{Schema: CurrentSchema,
		Templates: []TemplateConfig{{ID: "t_a", Name: "A", FQDNs: fq("a.example.com")}},
		Rules: []RuleConfig{
			{RuleID: "frozen", Templates: []string{"t_a", "t_missing"}},
			{RuleID: "normal", Templates: []string{"t_a"}},
		}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.5"}}}, 0)

	results := r.All(cfg, false)

	if res := results[0]; len(res.Removed) != 0 || res.IncompleteReason != IncompleteUnknownTemplate {
		t.Errorf("frozen: removed %v, reason %q — want nothing removed, %q", res.Removed, res.IncompleteReason, IncompleteUnknownTemplate)
	}
	if res := results[1]; !reflect.DeepEqual(res.Removed, []string{"1.2.3.4/32"}) || res.IncompleteReason != "" {
		t.Errorf("normal: removed %v, reason %q — want [1.2.3.4/32] removed, no freeze", res.Removed, res.IncompleteReason)
	}
	for _, res := range results {
		if !reflect.DeepEqual(res.Added, []string{"1.2.3.5/32"}) {
			t.Errorf("%s: added = %v, want [1.2.3.5/32]", res.RuleID, res.Added)
		}
	}
}

// Every error of a result says what it is about, so that nobody has to read
// it out of its words: the source that owns it (with the lookup error alone,
// for an FQDN), the templates of a cycle, or that it is a note and no fault.
// Errors keeps the same texts, in the same order.
func TestErrorsNameTheirOwner(t *testing.T) {
	client := newFakeClient()
	client.addErr = errors.New("502 bad gateway")
	r := newProviderReconciler(client, &fakeFetcher{err: errors.New("timeout")})
	r.Resolver = &fakeResolver{
		m:    map[string][]string{"ok.example.com": {"8.8.8.8"}},
		fail: map[string]bool{"gone.example.com": true},
	}
	cfg := &Config{Schema: CurrentSchema,
		Rules: []RuleConfig{{RuleID: "default", FQDNs: fq("ok.example.com", "gone.example.com"), Providers: []string{"cloudflare"},
			Static: []StaticEntry{{CIDR: "192.0.2.0/24"}}, Templates: []string{"a", "d1"}}},
		Templates: []TemplateConfig{
			{ID: "a", Name: "A → x", Templates: []string{"b"}}, {ID: "b", Name: "B", Templates: []string{"a"}},
			{ID: "d1", Name: "D1", Templates: []string{"d2"}}, {ID: "d2", Name: "D2", Templates: []string{"d3"}},
			{ID: "d3", Name: "D3", Templates: []string{"d4"}}, {ID: "d4", Name: "D4", Templates: []string{"d5"}},
			{ID: "d5", Name: "D5"},
		}}
	res := r.All(cfg, false)[0]

	var texts []string
	byKind := map[string]ErrorDetail{}
	for _, d := range res.ErrorDetails {
		texts = append(texts, d.Text)
		key := d.Kind
		if d.Note {
			key = "note"
		} else if len(d.Cycle) > 0 {
			key = "cycle"
		}
		byKind[key] = d
	}
	if !reflect.DeepEqual(texts, res.Errors) {
		t.Fatalf("details say %q, errors %q", texts, res.Errors)
	}
	if d := byKind["fqdn"]; d.Owner != "gone.example.com" || d.Reason != "nxdomain" {
		t.Errorf("fqdn error = %+v", d)
	}
	if d := byKind["provider"]; d.Owner != "cloudflare" {
		t.Errorf("provider error = %+v", d)
	}
	if d := byKind["static"]; d.Owner != "192.0.2.0/24" {
		t.Errorf("static error = %+v", d)
	}
	if d := byKind["cycle"]; !reflect.DeepEqual(d.Cycle, []string{"A → x", "B", "A → x"}) {
		t.Errorf("cycle = %+v", d)
	}
	if d := byKind["note"]; !strings.Contains(d.Text, "nested deeper") {
		t.Errorf("depth note = %+v", d)
	}
	if d := byKind[""]; !strings.HasPrefix(d.Text, "add 8.8.8.8/32: ") || d.Owner != "" {
		t.Errorf("a refused add = %+v, want no owner", d)
	}
}

// Within grace the reason is the lookup error alone: the row says the rest.
func TestAnErrorInGraceKeepsItsReason(t *testing.T) {
	clock := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	client := newFakeClient()
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}, fail: map[string]bool{}}
	r := graceReconciler(client, resolver, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: fq("a.example.com")}
	r.Rule(rule)
	resolver.fail["a.example.com"] = true
	res := r.Rule(rule)
	want := []ErrorDetail{{Text: res.Errors[0], Kind: "fqdn", Owner: "a.example.com", Reason: "nxdomain"}}
	if !reflect.DeepEqual(res.ErrorDetails, want) {
		t.Errorf("details = %+v, want %+v", res.ErrorDetails, want)
	}
}
