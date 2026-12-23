package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// TestReconcileLoopRebuildsResolverOnDNSServerChange proves DNS servers edited
// in the UI take effect on the next cycle without restarting the plugin —
// the loop must build its resolver from the current config, not capture one
// at startup.
func TestReconcileLoopRebuildsResolverOnDNSServerChange(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"dns_servers":["1.1.1.1"],"rules":[]}`), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	store := NewConfigStore(cfg, p)

	built := make(chan string, 8)
	newResolver := func(servers []string) Resolver {
		built <- strings.Join(servers, ",")
		return &fakeResolver{m: map[string][]string{}}
	}

	trigger := make(chan struct{}, 1)
	go runReconcileLoop(newFakeClient(), newResolver, nil, store, &StatusStore{}, trigger, &atomic.Bool{}, nil)

	if got := recvWithin(t, built); got != "1.1.1.1" {
		t.Errorf("first cycle used %q, want 1.1.1.1", got)
	}

	if err := store.SetDNSServers([]string{"9.9.9.9", "8.8.8.8"}); err != nil {
		t.Fatalf("SetDNSServers: %v", err)
	}
	trigger <- struct{}{}

	if got := recvWithin(t, built); got != "9.9.9.9,8.8.8.8" {
		t.Errorf("cycle after the change used %q, want 9.9.9.9,8.8.8.8", got)
	}
}

// The grace window is useless if the failure clock restarts every cycle.
//
// This test uses a 1-second grace window (not the default 3600s) and forces
// a second cycle strictly after that window has expired, then asserts on
// expiry — the only observable that distinguishes the two designs:
//   - one Reconciler kept for the whole run: the window opened on cycle 1
//     and, having expired, cycle 2 fails closed and removes the IP.
//   - a Reconciler rebuilt every cycle (the regression this test guards
//     against): failingSince is discarded each time, so cycle 2 sees a fresh
//     failure, restarts the window, and never removes the IP.
//
// Using the default 3600s grace with a couple of wall-clock seconds of
// observation cannot tell these apart (this used to be exactly what let the
// regression slip through); shrinking the grace to 1s and waiting past it
// makes cycle 2's behaviour the discriminator.
func TestReconcileLoopPreservesGraceStateAcrossCycles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"dns_failure_grace_seconds":1,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`), 0644); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	store := NewConfigStore(cfg, p)

	// A routable address, not one of the documentation/TEST-NET ranges: this
	// config has no unroutable_cidrs key, so LoadConfig fills in
	// DefaultUnroutableCIDRs, which — as of the fix making the grace path
	// honour the blocklist too — would otherwise revoke a 203.0.113.0/24
	// fixture immediately and defeat what this test is actually exercising.
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4/32", Comment: "fqdn-sync:a.example.com"},
	}
	trigger := make(chan struct{}, 1)
	status := &StatusStore{}
	go runReconcileLoop(client, func([]string) Resolver { return &failingResolver{err: networkErr()} }, nil, store, status, trigger, &atomic.Bool{}, nil)

	// Cycle 1 is the loop's synchronous first run: it starts the 1s grace
	// window and must remove nothing yet.
	var firstRun time.Time
	waitDeadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(waitDeadline) {
		if lastRun, _ := status.Snapshot(); !lastRun.IsZero() {
			firstRun = lastRun
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if firstRun.IsZero() {
		t.Fatal("the loop never completed its first cycle")
	}
	if removed := client.removedCopy(); len(removed) > 0 {
		t.Fatalf("removed %v on the first cycle, want nothing (the grace window just opened)", removed)
	}

	// Wait until strictly more than the 1-second window has elapsed since
	// the first cycle, then force a second cycle.
	for time.Since(firstRun) <= 1*time.Second {
		time.Sleep(10 * time.Millisecond)
	}
	trigger <- struct{}{}

	// Poll for the removal instead of sleeping a fixed amount, so a slow
	// machine does not flake the test.
	pollDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(pollDeadline) {
		if removed := client.removedCopy(); len(removed) > 0 {
			if !reflect.DeepEqual(removed, []string{"1.2.3.4/32"}) {
				t.Fatalf("removed = %v, want [1.2.3.4/32]", removed)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("1.2.3.4/32 was never removed after the grace window expired")
}

// The loop is where the config meets the reconciler; without this wiring the
// blocklist would be configurable but never applied.
func TestReconcileLoopAppliesTheConfiguredUnroutableCIDRs(t *testing.T) {
	client := &fakeClient{entries: map[string][]WhitelistEntry{"default": {}}}
	cfg := &Config{
		IntervalSeconds: 15,
		UnroutableCIDRs: DefaultUnroutableCIDRs,
		Rules: []RuleConfig{{RuleID: "default", FQDNs: fq(
			"down.example.com", "up.example.com",
		)}},
	}
	store := NewConfigStore(cfg, filepath.Join(t.TempDir(), "config.json"))
	newResolver := func([]string) Resolver {
		return &fakeResolver{m: map[string][]string{
			"down.example.com": {"192.0.2.1"},
			"up.example.com":   {"1.2.3.4"},
		}}
	}

	go runReconcileLoop(client, newResolver, nil, store, &StatusStore{}, make(chan struct{}, 1), &atomic.Bool{}, nil)

	// Wait for the routable address to land. Without this the assertion below
	// would also hold if the loop never ran at all, and the test would pass
	// while proving nothing.
	deadline := time.Now().Add(2 * time.Second)
	for !reflect.DeepEqual(client.addedCopy(), []string{"1.2.3.4/32"}) {
		if time.Now().After(deadline) {
			t.Fatalf("added = %v, want exactly [1.2.3.4/32] — the sentinel must be filtered out", client.addedCopy())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Zoraxy launches its plugins during its own startup, before its API port is
// listening. An immediate first reconcile fails with "connection refused" and
// leaves that error in the UI until the next tick — a whole interval later,
// which is five minutes on a slow poll. The loop must wait for the API rather
// than publish a failure it knows will clear itself.
func TestReconcileLoopWaitsForTheZoraxyAPIBeforeTheFirstCycle(t *testing.T) {
	client := newFakeClient()
	client.setListErr(fmt.Errorf("dial tcp 127.0.0.1:8000: connect: connection refused"))

	cfg := &Config{
		// Long interval: if the loop published a failed first cycle, no later
		// tick would rescue it within this test.
		IntervalSeconds: 3600,
		Rules:           []RuleConfig{{RuleID: "default", FQDNs: fq("a.example.com")}},
	}
	store := NewConfigStore(cfg, filepath.Join(t.TempDir(), "config.json"))
	status := &StatusStore{}
	newResolver := func([]string) Resolver {
		return &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4"}}}
	}

	go runReconcileLoop(client, newResolver, nil, store, status, make(chan struct{}, 1), &atomic.Bool{}, nil)

	// Zoraxy finishes starting up shortly after the plugin does.
	time.Sleep(300 * time.Millisecond)
	client.setListErr(nil)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		lastRun, results := status.Snapshot()
		if lastRun.IsZero() {
			time.Sleep(10 * time.Millisecond)
			continue
		}
		if len(results) != 1 {
			t.Fatalf("results = %v, want one rule", results)
		}
		if len(results[0].Errors) != 0 {
			t.Fatalf("the first published cycle carried %v, want no errors — it should have waited for the API", results[0].Errors)
		}
		if !reflect.DeepEqual(results[0].Added, []string{"1.2.3.4/32"}) {
			t.Fatalf("Added = %v, want the address synced on the first cycle", results[0].Added)
		}
		return
	}
	t.Fatal("the loop never published a cycle")
}

// The wait must be bounded. If Zoraxy really never answers, the loop has to
// start anyway and report the failure through the normal path — blocking here
// forever would leave the UI empty with nothing to explain why.
func TestWaitForZoraxyAPIGivesUpAfterTheTimeout(t *testing.T) {
	client := newFakeClient()
	client.setListErr(fmt.Errorf("dial tcp 127.0.0.1:8000: connect: connection refused"))

	start := time.Now()
	waitForZoraxyAPI(client, 200*time.Millisecond)
	elapsed := time.Since(start)

	if elapsed < 200*time.Millisecond {
		t.Errorf("returned after %v, want it to have waited out the timeout", elapsed)
	}
	if elapsed > 3*time.Second {
		t.Errorf("returned after %v, want it to give up near the 200ms timeout", elapsed)
	}
}

func recvWithin(t *testing.T, ch <-chan string) string {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for a reconcile cycle to build a resolver")
		return ""
	}
}

// The loop must wire the fetcher and the provider period into the Reconciler
// and publish the result, or a configured provider would sit silently unused.
func TestReconcileLoopPublishesProviderStatus(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"provider_interval_seconds":3600,"rules":[{"rule_id":"default","providers":["cloudflare"]}]}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	store := NewConfigStore(cfg, p)
	status := &StatusStore{}
	fetcher := &fakeFetcher{prefixes: []string{"104.16.0.0/13"}}
	trigger := make(chan struct{}, 1)
	var force atomic.Bool

	go runReconcileLoop(newFakeClient(), NewResolver, fetcher, store, status, trigger, &force, nil)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if _, results := status.Snapshot(); len(results) == 1 && len(results[0].Providers) == 1 {
			if results[0].Providers[0].Error != "" {
				t.Fatalf("provider reported an error: %s", results[0].Providers[0].Error)
			}
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the loop never published a provider status")
}

// Pressing Refresh sets the flag; the loop must consume it, hand it to All,
// and clear it, so one press forces exactly one cycle.
func TestReconcileLoopConsumesTheForceFlag(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"rules":[]}`), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load config: %v", err)
	}
	store := NewConfigStore(cfg, p)
	trigger := make(chan struct{}, 1)
	var force atomic.Bool
	force.Store(true)

	go runReconcileLoop(newFakeClient(), NewResolver, &fakeFetcher{}, store, &StatusStore{}, trigger, &force, nil)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !force.Load() {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("the loop never cleared the force flag")
}

// gateClient holds the first listing of rule "slow", so a job on that rule is
// in flight while the test acts.
type gateClient struct {
	*fakeClient
	once             sync.Once
	entered, release chan struct{}
}

func (g *gateClient) ListWhitelistIP(id string) ([]WhitelistEntry, error) {
	if id == "slow" {
		g.once.Do(func() {
			close(g.entered)
			<-g.release
		})
	}
	return g.fakeClient.ListWhitelistIP(id)
}

// A release queued while another job runs, then the removal of the static: the
// cycle after the jobs must not see the config without the static before the
// release has handed the entry back, or it deletes the operator's entry.
func TestAReleaseQueuedDuringAnotherJobRunsBeforeTheCycle(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"interval_seconds":3600,"unroutable_cidrs":[],"rules":[
		{"rule_id":"r1","fqdns":[],"static":[{"cidr":"198.18.0.7/32"}]},
		{"rule_id":"slow","fqdns":[],"static":[{"cidr":"198.18.0.50/32"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(cfg, filepath.Join(t.TempDir(), "config.json"))
	client := &gateClient{fakeClient: newFakeClient(), entered: make(chan struct{}), release: make(chan struct{})}
	client.AddWhitelistIP("r1", "198.18.0.7/32", "fqdn-sync:static office printer")
	client.AddWhitelistIP("slow", "198.18.0.50/32", "by hand")
	jobs := NewJobQueue()
	jobs.Enqueue(Job{Kind: JobAdopt, RuleID: "slow", CIDRs: []string{"198.18.0.50/32"}, RemoveNamedOnly: true})

	got := make(chan *Config)
	go func() { got <- drainJobs(client, store, jobs) }()
	<-client.entered
	id := jobs.Enqueue(Job{Kind: JobRelease, RuleID: "r1", CIDRs: []string{"198.18.0.7/32"}})
	if err := store.RemoveStatic("r1", "198.18.0.7/32"); err != nil {
		t.Fatal(err)
	}
	close(client.release)

	next := <-got
	if len(next.Rules[0].Static) != 0 {
		t.Fatalf("the cycle's config still has the static: %+v", next.Rules[0])
	}
	if st, ok := jobs.Status(id); !ok || st.State != "done" {
		t.Errorf("the cycle would run before the queued release: %+v", st)
	}
}
