package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// jobCfg builds a config whose rule r1 has the given statics of its own.
func jobCfg(statics ...string) *Config {
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1"}}}
	for _, s := range statics {
		cfg.Rules[0].Static = append(cfg.Rules[0].Static, StaticEntry{CIDR: s})
	}
	return cfg
}

func adoptJob(cidrs ...string) Job {
	return Job{ID: "j1", Kind: JobAdopt, RuleID: "r1", CIDRs: cidrs}
}

func releaseJob(cidrs ...string) Job {
	return Job{ID: "j1", Kind: JobRelease, RuleID: "r1", CIDRs: cidrs}
}

func entryOf(c *fakeClient, ruleID, ip string) (WhitelistEntry, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.entries[ruleID] {
		if e.IP == ip {
			return e, true
		}
	}
	return WhitelistEntry{}, false
}

func wantOutcome(t *testing.T, got []JobOutcome, cidr, result string) JobOutcome {
	t.Helper()
	for _, o := range got {
		if o.CIDR == cidr {
			if o.Result != result {
				t.Errorf("%s: result %q (%s), want %q", cidr, o.Result, o.Detail, result)
			}
			return o
		}
	}
	t.Fatalf("no outcome for %s in %+v", cidr, got)
	return JobOutcome{}
}

func TestAdoptRewritesTheCommentInOneWrite(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: ""}}
	out := RunAdopt(c, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if len(c.added) != 1 || len(c.removed) != 0 {
		t.Errorf("writes: added %v removed %v, want exactly one add and no remove", c.added, c.removed)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "fqdn-sync:static" {
		t.Errorf("comment = %q, want fqdn-sync:static", e.Comment)
	}
}

func TestAdoptKeepsTheOriginalComment(t *testing.T) {
	c := newFakeClient()
	// Stored as Zoraxy's sanitiser left it: sent back as is, not decoded.
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "Mario &amp; Co"}}
	out := RunAdopt(c, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "fqdn-sync:static Mario &amp; Co" {
		t.Errorf("comment = %q", e.Comment)
	}
}

func TestAdoptMigratesALegacyFormAddBeforeRemove(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7", Comment: "office"}}
	out := RunAdopt(c, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if len(c.added) != 1 || c.added[0] != "203.0.114.7/32" || len(c.removed) != 1 || c.removed[0] != "203.0.114.7" {
		t.Fatalf("writes: added %v removed %v", c.added, c.removed)
	}
	if e, ok := entryOf(c, "r1", "203.0.114.7/32"); !ok || e.Comment != "fqdn-sync:static office" {
		t.Errorf("canonical entry = %+v, %v", e, ok)
	}
	if _, ok := entryOf(c, "r1", "203.0.114.7"); ok {
		t.Error("the legacy form is still listed")
	}

	// When the canonical form cannot be added, the original stays.
	c = newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7", Comment: "office"}}
	c.addErr = errString("refused")
	out = RunAdopt(c, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "failed")
	if len(c.removed) != 0 {
		t.Errorf("removed %v although the replacement was never added", c.removed)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

func TestAdoptSkipsAnEntryNoLongerManual(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.8/32", Comment: "fqdn-sync:a.example.com"}}
	out := RunAdopt(c, jobCfg("203.0.114.7/32", "203.0.114.8/32"), adoptJob("203.0.114.7/32", "203.0.114.8/32"))
	wantOutcome(t, out, "203.0.114.7/32", "skipped") // deleted in Zoraxy
	wantOutcome(t, out, "203.0.114.8/32", "skipped") // already marked
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote: added %v removed %v", c.added, c.removed)
	}
}

func TestAdoptSkipsAnAddressNoLongerAStatic(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "detached"},
		{EntryType: 1, IP: "203.0.114.9/32", Comment: "from a template"},
		{EntryType: 1, IP: "10.0.0.1/32", Comment: "unroutable"},
	}
	cfg := jobCfg()
	cfg.UnroutableCIDRs = []string{"10.0.0.0/8"}
	cfg.Rules[0].Static = []StaticEntry{{CIDR: "10.0.0.1/32"}}
	cfg.Rules[0].Templates = []string{"t_aaaaaaaaaa"}
	cfg.Templates = []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Office", Static: []StaticEntry{{CIDR: "203.0.114.9/32"}}}}
	out := RunAdopt(c, cfg, adoptJob("203.0.114.7/32", "203.0.114.9/32", "10.0.0.1/32"))
	wantOutcome(t, out, "203.0.114.7/32", "skipped")
	// A static reached only through a template is an effective static.
	wantOutcome(t, out, "203.0.114.9/32", "done")
	// A blocked static is revoked by the next cycle: adopting it would
	// remove an entry the operator had.
	wantOutcome(t, out, "10.0.0.1/32", "skipped")
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "detached" {
		t.Errorf("a non-static was rewritten: %q", e.Comment)
	}
	if e, _ := entryOf(c, "r1", "10.0.0.1/32"); e.Comment != "unroutable" {
		t.Errorf("a blocked static was rewritten: %q", e.Comment)
	}
}

func TestAdoptSkipsABareIPv6(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "2001:db8::7", Comment: "v6"}}
	out := RunAdopt(c, jobCfg("2001:db8::7/128"), adoptJob("2001:db8::7/128"))
	wantOutcome(t, out, "2001:db8::7/128", "skipped")
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote: added %v removed %v", c.added, c.removed)
	}
}

func TestReleaseRestoresTheOriginalComment(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:static Mario &amp; Co"}}
	out := RunRelease(c, jobCfg("203.0.114.7/32"), releaseJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if len(c.added) != 1 || len(c.removed) != 0 {
		t.Errorf("writes: added %v removed %v", c.added, c.removed)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "Mario &amp; Co" {
		t.Errorf("comment = %q", e.Comment)
	}
}

func TestReleaseOfAnEntryWithoutTextSaysWhereItCameFrom(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:static"}}
	out := RunRelease(c, jobCfg(), releaseJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "released from fqdn-sync" {
		t.Errorf("comment = %q", e.Comment)
	}
}

func TestReleaseSkipsNonStaticOwners(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:a.example.com"},
		{EntryType: 1, IP: "203.0.114.8/32", Comment: "manual"},
	}
	out := RunRelease(c, jobCfg(), releaseJob("203.0.114.7/32", "203.0.114.8/32", "203.0.114.9/32"))
	wantOutcome(t, out, "203.0.114.7/32", "skipped")
	wantOutcome(t, out, "203.0.114.8/32", "skipped")
	wantOutcome(t, out, "203.0.114.9/32", "skipped")
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote: added %v removed %v", c.added, c.removed)
	}
}

// blockingResolver holds the first resolution until release is closed, so a
// test can act while a cycle is in flight.
type blockingResolver struct {
	once    sync.Once
	entered chan struct{}
	release chan struct{}
}

func (b *blockingResolver) Resolve(string) ([]string, error) {
	first := false
	b.once.Do(func() { first = true })
	if first {
		close(b.entered)
		<-b.release
	}
	return []string{"198.51.100.1"}, nil
}

func TestJobsRunOnlyBetweenCycles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config.json")
	if err := os.WriteFile(p, []byte(`{"rules":[{"rule_id":"r1","fqdns":["a.example.com"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(cfg, p)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "manual"}}
	res := &blockingResolver{entered: make(chan struct{}), release: make(chan struct{})}
	jobs := NewJobQueue()
	trigger := make(chan struct{}, 1)
	go runReconcileLoop(client, func([]string) Resolver { return res }, nil, store, &StatusStore{}, trigger, &atomic.Bool{}, jobs)

	select {
	case <-res.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("the first cycle never resolved")
	}
	// The cycle in flight runs on a snapshot without the static.
	if _, err := store.AddStatic("r1", "203.0.114.7/32", ""); err != nil {
		t.Fatal(err)
	}
	id := jobs.Enqueue(Job{Kind: JobAdopt, RuleID: "r1", CIDRs: []string{"203.0.114.7/32"}})
	trigger <- struct{}{}
	time.Sleep(100 * time.Millisecond)
	if e, _ := entryOf(client, "r1", "203.0.114.7/32"); e.Comment != "manual" {
		t.Fatalf("the job wrote while a cycle was running: %q", e.Comment)
	}
	if st, _ := jobs.Status(id); st.State != "queued" {
		t.Fatalf("state = %q while a cycle runs, want queued", st.State)
	}
	close(res.release)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if st, ok := jobs.Status(id); ok && st.State == "done" {
			if len(st.Outcomes) != 1 || st.Outcomes[0].Result != "done" {
				t.Fatalf("outcomes = %+v, want adopted on the newer snapshot", st.Outcomes)
			}
			if e, _ := entryOf(client, "r1", "203.0.114.7/32"); e.Comment != "fqdn-sync:static manual" {
				t.Fatalf("comment = %q", e.Comment)
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("the job never ran")
}

func TestAdoptWithAttachSavesTheConfigFirst(t *testing.T) {
	const cfgJSON = `{"rules":[{"rule_id":"r1"}],"templates":[{"id":"t_aaaaaaaaaa","name":"Office","static":[{"cidr":"203.0.114.7/32"}]}]}`
	api, store := newAPIServer(t, cfgJSON, &fakeLister{})
	api.Jobs = NewJobQueue()

	// Stale: nothing saved, nothing queued, no cycle.
	rec, _ := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.114.7/32"}, "attach_template": {"t_aaaaaaaaaa"}, "revision": {"stale"}})
	wantRefused(t, rec, http.StatusConflict, api)
	if !strings.Contains(rec.Body.String(), staleMessage) {
		t.Errorf("409 body = %s", rec.Body)
	}
	if len(store.Snapshot().Rules[0].Templates) != 0 || api.Jobs.queued() != 0 {
		t.Fatal("a stale attach saved or queued something")
	}

	rec, body := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.114.7/32, 203.0.114.8/32"}, "attach_template": {"t_aaaaaaaaaa"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Templates; len(got) != 1 || got[0] != "t_aaaaaaaaaa" {
		t.Errorf("templates = %v, want the attach saved", got)
	}
	id, _ := body["job"].(string)
	st, ok := api.Jobs.Status(id)
	if !ok || st.State != "queued" || st.Kind != "adopt" {
		t.Fatalf("job %q: %+v, %v", id, st, ok)
	}
	var job Job
	api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil }, nil)
	if job.RuleID != "r1" || strings.Join(job.CIDRs, ",") != "203.0.114.7/32,203.0.114.8/32" {
		t.Errorf("queued job = %+v", job)
	}
}

// The attach the panel confirms with an adoption carries the absorb the
// operator ticked: one save, the attach and the removal together.
func TestAdoptWithAttachAbsorbs(t *testing.T) {
	const cfgJSON = `{"rules":[{"rule_id":"r1","fqdns":["a.example.com","b.example.com"]}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["a.example.com"],"static":[{"cidr":"203.0.114.7/32"}]}]}`
	api, store := newAPIServer(t, cfgJSON, &fakeLister{})
	api.Jobs = NewJobQueue()

	rec, _ := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.114.7/32"}, "attach_template": {"t_aaaaaaaaaa"},
		"absorb": {`{"fqdns":["b.example.com"]}`}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if len(store.Snapshot().Rules[0].Templates) != 0 || api.Jobs.queued() != 0 {
		t.Fatal("a refused absorb saved or queued something")
	}

	rec, body := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.114.7/32"}, "attach_template": {"t_aaaaaaaaaa"},
		"absorb": {`{"fqdns":["a.example.com"]}`}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	r := store.Snapshot().Rules[0]
	if len(r.Templates) != 1 || strings.Join(r.FQDNs, ",") != "b.example.com" {
		t.Errorf("rule = %+v, want Office attached and a.example.com absorbed", r)
	}
}

func TestReleaseRouteQueuesAJob(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	api.Jobs = NewJobQueue()
	rec, body := post(api.handleRelease, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.114.7/32"}})
	wantOK(t, rec, body, api)
	if st, ok := api.Jobs.Status(body["job"].(string)); !ok || st.Kind != "release" {
		t.Errorf("status = %+v, %v", st, ok)
	}
	rec, _ = post(api.handleRelease, url.Values{"rule_id": {"r1"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestJobStatusExpires(t *testing.T) {
	q := NewJobQueue()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	q.now = func() time.Time { return now }
	id := q.Enqueue(Job{Kind: JobAdopt, RuleID: "r1", CIDRs: []string{"203.0.114.7/32"}})
	q.drain(func(Job) []JobOutcome { return []JobOutcome{{CIDR: "203.0.114.7/32", Result: "done"}} }, nil)
	if st, ok := q.Status(id); !ok || st.State != "done" || len(st.Outcomes) != 1 {
		t.Fatalf("status = %+v, %v", st, ok)
	}
	now = now.Add(59 * time.Minute)
	if _, ok := q.Status(id); !ok {
		t.Fatal("expired before an hour")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := q.Status(id); ok {
		t.Fatal("still kept after an hour")
	}

	// At most 50: the oldest goes first.
	ids := []string{}
	for i := 0; i < 51; i++ {
		ids = append(ids, q.Enqueue(Job{Kind: JobRelease, RuleID: "r1"}))
	}
	if _, ok := q.Status(ids[0]); ok {
		t.Error("the 51st status did not evict the oldest")
	}
	if _, ok := q.Status(ids[50]); !ok {
		t.Error("the newest status is missing")
	}

	// The route answers 404 for an unknown or expired id.
	api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	api.Jobs = q
	rec := httptest.NewRecorder()
	api.handleJob(rec, httptest.NewRequest(http.MethodGet, "/x?id="+id, nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("expired id: code %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	api.handleJob(rec, httptest.NewRequest(http.MethodGet, "/x?id="+ids[50], nil))
	var st JobStatus
	if rec.Code != http.StatusOK || json.Unmarshal(rec.Body.Bytes(), &st) != nil || st.ID != ids[50] || st.State != "queued" {
		t.Errorf("known id: code %d body %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("a successful body carries an error: %s", rec.Body)
	}
}

// v121Owner is the owner v1.2.1 reads from a comment: the whole text after
// the marker (reconciler.go at v1.2.1, step 1), not the first token.
func v121Owner(comment string) (string, bool) {
	if !strings.HasPrefix(comment, MarkerPrefix) {
		return "", false
	}
	return strings.TrimPrefix(comment, MarkerPrefix), true
}

// v121Desired is v1.2.1's desired set for rule after a cycle that answered
// res: the CIDR of every address the rule's own FQDNs resolved to and every
// prefix of its own providers (reconciler.go at v1.2.1, steps 2 and 2b).
// Statics and templates do not exist there.
func v121Desired(rule RuleConfig, res ReconcileResult) map[string]bool {
	out := map[string]bool{}
	for _, f := range rule.FQDNs {
		for _, ip := range res.Resolved[f] {
			out[canonicalEntry(ip)] = true
		}
	}
	for _, ps := range res.Providers {
		for _, id := range rule.Providers {
			if ps.ID == id {
				for _, p := range ps.Prefixes {
					out[canonicalEntry(p)] = true
				}
			}
		}
	}
	return out
}

// v121Keeps models v1.2.1's step 3b: a marked entry survives iff its
// canonical form is in v1.2.1's desired set, whatever owner the marker names;
// an unmarked one is an administrator's and is never touched.
func v121Keeps(rule RuleConfig, res ReconcileResult, e WhitelistEntry) bool {
	if _, marked := v121Owner(e.Comment); !marked {
		return true
	}
	return v121Desired(rule, res)[canonicalEntry(e.IP)]
}

// assertV121RevokesNothingWanted checks, on every rule of cfg, that v1.2.1
// would keep every entry this version wants (its last Desired, or an
// adoptable static).
func assertV121RevokesNothingWanted(t *testing.T, c *fakeClient, cfg *Config, results []ReconcileResult) {
	t.Helper()
	for _, rule := range cfg.Rules {
		var res ReconcileResult
		for _, r := range results {
			if r.RuleID == rule.RuleID {
				res = r
			}
		}
		statics, _ := adoptableStatics(cfg, rule.RuleID)
		c.mu.Lock()
		entries := append([]WhitelistEntry(nil), c.entries[rule.RuleID]...)
		c.mu.Unlock()
		for _, e := range entries {
			canonical := canonicalEntry(e.IP)
			_, wanted := res.Desired[canonical]
			if (wanted || statics[canonical]) && !v121Keeps(rule, res, e) {
				t.Errorf("%s %s (%q): wanted here, and v1.2.1 would revoke it", rule.RuleID, e.IP, e.Comment)
			}
		}
	}
}

func rollbackCfg() *Config {
	return &Config{
		Templates: []TemplateConfig{{
			ID: "t_aaaaaaaaaa", Name: "Office",
			FQDNs:     []string{"tpl.example.com"},
			Providers: []string{"cloudflare"},
			Static:    []StaticEntry{{CIDR: "203.0.114.9/32"}},
		}},
		Rules: []RuleConfig{
			{RuleID: "r1", FQDNs: []string{"own.example.com"}, Static: []StaticEntry{{CIDR: "203.0.114.7/32"}, {CIDR: "203.0.114.8/32"}}, Templates: []string{"t_aaaaaaaaaa"}},
			{RuleID: "r2", Providers: []string{"cloudflare"}, Templates: []string{"t_aaaaaaaaaa"}},
		},
	}
}

func rollbackJob() Job { return Job{ID: "j1", Kind: JobPrepareRollback} }

// rollbackResults is what a cycle on rollbackCfg answered: own.example.com on
// 198.51.100.10, tpl.example.com on 198.51.100.20, cloudflare on 104.16.0.0/13.
func rollbackResults() []ReconcileResult {
	cf := []ProviderStatus{{ID: "cloudflare", Prefixes: []string{"104.16.0.0/13"}}}
	return []ReconcileResult{
		{
			RuleID:    "r1",
			Resolved:  map[string][]string{"own.example.com": {"198.51.100.10"}, "tpl.example.com": {"198.51.100.20"}},
			Providers: cf,
			Desired: map[string]string{
				"198.51.100.10/32": "own.example.com", "198.51.100.20/32": "tpl.example.com",
				"104.16.0.0/13": "cloudflare", "203.0.114.7/32": ReservedOwner,
				"203.0.114.8/32": ReservedOwner, "203.0.114.9/32": ReservedOwner,
			},
		},
		{
			RuleID:    "r2",
			Resolved:  map[string][]string{"tpl.example.com": {"198.51.100.20"}},
			Providers: cf,
			Desired: map[string]string{
				"198.51.100.20/32": "tpl.example.com", "104.16.0.0/13": "cloudflare", "203.0.114.9/32": ReservedOwner,
			},
		},
	}
}

func wantRuleOutcome(t *testing.T, got []JobOutcome, ruleID, cidr, result string) JobOutcome {
	t.Helper()
	for _, o := range got {
		if o.RuleID == ruleID && o.CIDR == cidr {
			if o.Result != result {
				t.Errorf("%s %s: result %q (%s), want %q", ruleID, cidr, o.Result, o.Detail, result)
			}
			return o
		}
	}
	t.Fatalf("no outcome for %s %s in %+v", ruleID, cidr, got)
	return JobOutcome{}
}

func TestPrepareRollbackReleasesWhatV121WouldRevoke(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:static"},
		// Adopted: owner "static" here, "static Mario &amp; Co" in v1.2.1.
		// Released either way, and its original comment comes back.
		{EntryType: 1, IP: "203.0.114.8/32", Comment: "fqdn-sync:static Mario &amp; Co"},
		{EntryType: 1, IP: "203.0.114.9/32", Comment: "fqdn-sync:static"},             // a template's static
		{EntryType: 1, IP: "198.51.100.20/32", Comment: "fqdn-sync:tpl.example.com"},  // a template's FQDN
		{EntryType: 1, IP: "104.16.0.0/13", Comment: "fqdn-sync:cloudflare"},          // a template's provider
		{EntryType: 1, IP: "198.51.100.30/32", Comment: "fqdn-sync:gone.example.com"}, // nobody's any more
		{EntryType: 1, IP: "192.0.2.1/32", Comment: "manual"},
	}
	c.entries["r2"] = []WhitelistEntry{
		{EntryType: 1, IP: "198.51.100.20/32", Comment: "fqdn-sync:tpl.example.com"},
	}
	out := RunPrepareRollback(c, rollbackCfg(), rollbackResults(), rollbackJob())

	wantRuleOutcome(t, out, "r1", "203.0.114.7/32", "done")
	wantRuleOutcome(t, out, "r1", "203.0.114.8/32", "done")
	wantRuleOutcome(t, out, "r1", "203.0.114.9/32", "done")
	wantRuleOutcome(t, out, "r1", "198.51.100.20/32", "done")
	wantRuleOutcome(t, out, "r1", "104.16.0.0/13", "done")
	// Nothing wants it: left marked for the next cycle (and v1.2.1) to revoke.
	gone := wantRuleOutcome(t, out, "r1", "198.51.100.30/32", "skipped")
	if gone.Detail != "not wanted by this version: left marked" {
		t.Errorf("detail = %q", gone.Detail)
	}
	wantRuleOutcome(t, out, "r2", "198.51.100.20/32", "done")
	if len(out) != 7 {
		t.Errorf("outcomes = %+v, want six released entries and one skipped", out)
	}
	if len(c.removed) != 0 {
		t.Errorf("removed %v: prepare rollback only rewrites comments", c.removed)
	}
	want := map[string]string{
		"203.0.114.7/32":   "released from fqdn-sync",
		"203.0.114.8/32":   "Mario &amp; Co",
		"203.0.114.9/32":   "released from fqdn-sync",
		"198.51.100.20/32": "released from fqdn-sync",
		"104.16.0.0/13":    "released from fqdn-sync",
		"198.51.100.30/32": "fqdn-sync:gone.example.com",
		"192.0.2.1/32":     "manual",
	}
	for ip, comment := range want {
		if e, _ := entryOf(c, "r1", ip); e.Comment != comment {
			t.Errorf("r1 %s: comment %q, want %q", ip, e.Comment, comment)
		}
	}
	if e, _ := entryOf(c, "r2", "198.51.100.20/32"); e.Comment != "released from fqdn-sync" {
		t.Errorf("r2: comment %q", e.Comment)
	}
	// What v1.2.1 would now do: keep everything wanted here, and revoke
	// only the entry nothing wants.
	assertV121RevokesNothingWanted(t, c, rollbackCfg(), rollbackResults())
	if e, _ := entryOf(c, "r1", "198.51.100.30/32"); v121Keeps(rollbackCfg().Rules[0], rollbackResults()[0], e) {
		t.Error("the model keeps the entry nothing wants: it no longer models v1.2.1")
	}
	b, _ := json.Marshal(out[0])
	if !strings.Contains(string(b), `"rule_id":"r`) {
		t.Errorf("an outcome does not name its rule in JSON: %s", b)
	}
}

func TestPrepareRollbackKeepsOwnFQDNAndProviderEntries(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.10/32", Comment: "fqdn-sync:own.example.com"}}
	c.entries["r2"] = []WhitelistEntry{{EntryType: 1, IP: "104.16.0.0/13", Comment: "fqdn-sync:cloudflare"}}
	out := RunPrepareRollback(c, rollbackCfg(), rollbackResults(), rollbackJob())
	if len(out) != 0 || len(c.added)+len(c.removed) != 0 {
		t.Fatalf("outcomes %+v, added %v removed %v: own sources must be left alone", out, c.added, c.removed)
	}
	if e, _ := entryOf(c, "r1", "198.51.100.10/32"); e.Comment != "fqdn-sync:own.example.com" {
		t.Errorf("own FQDN entry: %q", e.Comment)
	}
	if e, _ := entryOf(c, "r2", "104.16.0.0/13"); e.Comment != "fqdn-sync:cloudflare" {
		t.Errorf("own provider entry: %q", e.Comment)
	}
}

func TestPrepareRollbackReportsAFailedListingPerRule(t *testing.T) {
	c := newFakeClient()
	c.listErr = errString("down")
	out := RunPrepareRollback(c, rollbackCfg(), rollbackResults(), rollbackJob())
	wantRuleOutcome(t, out, "r1", "", "failed")
	wantRuleOutcome(t, out, "r2", "", "failed")
}

func TestAfterPrepareRollbackTheLoopRevokesNothingWanted(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		// Adopted earlier, original comment kept after the marker.
		{EntryType: 1, IP: "203.0.114.8/32", Comment: "fqdn-sync:static Mario"},
	}
	cfg := rollbackCfg()
	r := newProviderReconciler(c, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
	r.Resolver = &fakeResolver{m: map[string][]string{
		"own.example.com": {"203.0.114.10"},
		"tpl.example.com": {"203.0.114.20"},
	}}
	results := r.All(cfg, false)
	for _, res := range results {
		if len(res.Errors) != 0 {
			t.Fatalf("first cycle %s: %v", res.RuleID, res.Errors)
		}
	}
	// The static 203.0.114.7/32 is removed from the config before the job
	// runs (the queue drains before the cycle that would revoke it).
	cfg.Rules[0].Static = []StaticEntry{{CIDR: "203.0.114.8/32"}}

	out := RunPrepareRollback(c, cfg, results, rollbackJob())
	wantRuleOutcome(t, out, "r1", "203.0.114.7/32", "skipped")
	released := 0
	for _, o := range out {
		if o.CIDR != "203.0.114.7/32" && o.Result != "done" {
			t.Errorf("%s %s: %s (%s)", o.RuleID, o.CIDR, o.Result, o.Detail)
		}
		if o.Result == "done" {
			released++
		}
	}
	// On r1 the adopted static and the template's static, FQDN and
	// provider; on r2 the template's static and FQDN (its own provider
	// keeps cloudflare's range marked).
	if released != 6 {
		t.Fatalf("outcomes %+v, want six released", out)
	}

	added, removed := len(c.addedCopy()), len(c.removedCopy())
	r.All(cfg, false)
	if got := c.addedCopy()[added:]; len(got) != 0 {
		t.Errorf("the cycle added %v after prepare rollback", got)
	}
	// Only the entry nothing wants is revoked.
	if got := c.removedCopy()[removed:]; len(got) != 1 || got[0] != "203.0.114.7/32" {
		t.Errorf("the cycle removed %v, want only the unwanted 203.0.114.7/32", got)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.10/32"); e.Comment != "fqdn-sync:own.example.com" {
		t.Errorf("the rule's own FQDN entry lost its marker: %q", e.Comment)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.8/32"); e.Comment != "Mario" {
		t.Errorf("adopted entry: %q", e.Comment)
	}
}

func TestPrepareRollbackLeavesADetachedTemplatesEntryMarked(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.20/32", Comment: "fqdn-sync:tpl.example.com"}}
	cfg := rollbackCfg()
	cfg.Rules[0].Templates = nil // detached: tpl.example.com is no source of r1 any more
	// The cycle after the detach no longer wants it.
	res := []ReconcileResult{{RuleID: "r1", Resolved: map[string][]string{"own.example.com": {"198.51.100.10"}},
		Desired: map[string]string{"198.51.100.10/32": "own.example.com"}}}
	out := RunPrepareRollback(c, cfg, res, rollbackJob())
	o := wantRuleOutcome(t, out, "r1", "203.0.114.20/32", "skipped")
	if o.Detail != "not wanted by this version: left marked" {
		t.Errorf("detail = %q", o.Detail)
	}
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote: added %v removed %v", c.added, c.removed)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.20/32"); e.Comment != "fqdn-sync:tpl.example.com" {
		t.Errorf("comment = %q, want the marker kept", e.Comment)
	}
}

func TestPrepareRollbackWritesNothingOnAnIncompleteRule(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.20/32", Comment: "fqdn-sync:tpl.example.com"}}
	cfg := rollbackCfg()
	cfg.Rules[0].Templates = []string{"t_missing000"}
	out := RunPrepareRollback(c, cfg, rollbackResults(), rollbackJob())
	o := wantRuleOutcome(t, out, "r1", "", "failed")
	if !strings.Contains(o.Detail, "rule is incomplete ("+IncompleteUnknownTemplate+")") {
		t.Errorf("detail = %q", o.Detail)
	}
	for _, x := range out {
		if x.RuleID == "r1" && x.CIDR != "" {
			t.Errorf("an incomplete rule reported an entry: %+v", x)
		}
	}
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote: added %v removed %v", c.added, c.removed)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.20/32"); e.Comment != "fqdn-sync:tpl.example.com" {
		t.Errorf("comment = %q", e.Comment)
	}
}

func TestPrepareRollbackRouteQueuesAJob(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	api.Jobs = NewJobQueue()
	rec, body := post(api.handlePrepareRollback, url.Values{})
	wantOK(t, rec, body, api)
	if st, ok := api.Jobs.Status(body["job"].(string)); !ok || st.Kind != "prepare_rollback" || st.State != "queued" {
		t.Errorf("status = %+v, %v", st, ok)
	}
}

func TestRunJobRefusesATooNewConfig(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "manual"},
		{EntryType: 1, IP: "203.0.114.8/32", Comment: "fqdn-sync:static"},
	}
	cfg := jobCfg("203.0.114.7/32", "203.0.114.8/32")
	cfg.Schema = CurrentSchema + 1
	for _, job := range []Job{adoptJob("203.0.114.7/32"), releaseJob("203.0.114.8/32")} {
		out := RunJob(c, cfg, nil, job)
		o := wantOutcome(t, out, job.CIDRs[0], "skipped")
		if o.Detail != ErrConfigTooNew.Error() {
			t.Errorf("%s: detail %q", job.Kind, o.Detail)
		}
	}
	out := RunJob(c, cfg, rollbackResults(), rollbackJob())
	if len(out) != 1 || out[0].Result != "skipped" || out[0].Detail != ErrConfigTooNew.Error() {
		t.Errorf("prepare rollback: %+v", out)
	}
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote on a too-new config: added %v removed %v", c.added, c.removed)
	}
}

// droppingAdds accepts every add and stores nothing: the add "succeeds" but
// the re-list does not show it.
type droppingAdds struct{ *fakeClient }

func (droppingAdds) AddWhitelistIP(string, string, string) error { return nil }

func TestAdoptKeepsTheOldFormWhenTheCanonicalOneDoesNotAppear(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7", Comment: "office"}}
	out := RunAdopt(droppingAdds{c}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "failed")
	if len(c.removed) != 0 {
		t.Errorf("removed %v although the canonical form never appeared", c.removed)
	}
	if e, ok := entryOf(c, "r1", "203.0.114.7"); !ok || e.Comment != "office" {
		t.Errorf("the original entry = %+v, %v", e, ok)
	}
}

// sharedCycle runs two cycles of cfg: the first with the resolver answering
// first, the second after it answers then. It returns the second's results.
func sharedCycles(t *testing.T, c *fakeClient, cfg *Config, first, then map[string][]string) []ReconcileResult {
	t.Helper()
	r := newProviderReconciler(c, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
	r.Resolver = &fakeResolver{m: first}
	r.All(cfg, false)
	r.Resolver = &fakeResolver{m: then}
	results := r.All(cfg, false)
	for _, res := range results {
		if len(res.Errors) != 0 {
			t.Fatalf("cycle %s: %v", res.RuleID, res.Errors)
		}
	}
	return results
}

// A static on the address the rule's own FQDN resolved to first carries the
// FQDN's marker (the FQDN pass runs first). Once the FQDN moves, the marker is
// relabelled to the static, and v1.2.1 does not want the address and revokes
// it, whatever the owner: prepare rollback must release it.
func TestPrepareRollbackReleasesAStaticMarkedByAnOwnFQDNThatMoved(t *testing.T) {
	c := newFakeClient()
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: []string{"own.example.com"},
		Static: []StaticEntry{{CIDR: "203.0.114.50/32"}}}}}
	results := sharedCycles(t, c, cfg,
		map[string][]string{"own.example.com": {"203.0.114.50"}},
		map[string][]string{"own.example.com": {"203.0.114.51"}})
	if e, _ := entryOf(c, "r1", "203.0.114.50/32"); e.Comment != "fqdn-sync:static" {
		t.Fatalf("setup: .50 is marked %q, want it relabelled to the static", e.Comment)
	}

	out := RunPrepareRollback(c, cfg, results, rollbackJob())
	wantRuleOutcome(t, out, "r1", "203.0.114.50/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.51/32"); e.Comment != "fqdn-sync:own.example.com" {
		t.Errorf("the own FQDN's current address lost its marker: %q", e.Comment)
	}
	assertV121RevokesNothingWanted(t, c, cfg, results)
}

// A template's FQDN and the rule's own FQDN on one address: the entry carries
// the own FQDN's marker. Once the own FQDN moves, only the template's wants
// it, which v1.2.1 does not know, and the marker is relabelled to it: prepare
// rollback must release it.
func TestPrepareRollbackReleasesATemplateFQDNsAddressMarkedByAnOwnFQDN(t *testing.T) {
	c := newFakeClient()
	cfg := rollbackCfg()
	results := sharedCycles(t, c, cfg,
		map[string][]string{"own.example.com": {"203.0.114.60"}, "tpl.example.com": {"203.0.114.60"}},
		map[string][]string{"own.example.com": {"203.0.114.61"}, "tpl.example.com": {"203.0.114.60"}})
	if e, _ := entryOf(c, "r1", "203.0.114.60/32"); e.Comment != "fqdn-sync:tpl.example.com" {
		t.Fatalf("setup: .60 is marked %q, want it relabelled to the template's FQDN", e.Comment)
	}

	out := RunPrepareRollback(c, cfg, results, rollbackJob())
	wantRuleOutcome(t, out, "r1", "203.0.114.60/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.61/32"); e.Comment != "fqdn-sync:own.example.com" {
		t.Errorf("the own FQDN's current address lost its marker: %q", e.Comment)
	}
	assertV121RevokesNothingWanted(t, c, cfg, results)
}

// Still shared: v1.2.1 wants the address today, through the own FQDN, and
// would revoke it the day that FQDN moves, while the static still wants it.
// Released, so v1.2.1 sees an administrator's entry and leaves it alone.
func TestPrepareRollbackReleasesAnAddressAStaticSharesWithAnOwnFQDN(t *testing.T) {
	c := newFakeClient()
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: []string{"own.example.com"},
		Static: []StaticEntry{{CIDR: "203.0.114.50/32"}}}}}
	same := map[string][]string{"own.example.com": {"203.0.114.50"}}
	results := sharedCycles(t, c, cfg, same, same)

	out := RunPrepareRollback(c, cfg, results, rollbackJob())
	wantRuleOutcome(t, out, "r1", "203.0.114.50/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.50/32"); e.Comment != "released from fqdn-sync" {
		t.Errorf("comment = %q", e.Comment)
	}
	// The day the FQDN moves, v1.2.1 still keeps it: it is manual now.
	moved := ReconcileResult{RuleID: "r1", Resolved: map[string][]string{"own.example.com": {"203.0.114.51"}}}
	if e, _ := entryOf(c, "r1", "203.0.114.50/32"); !v121Keeps(cfg.Rules[0], moved, e) {
		t.Error("v1.2.1 would revoke the static once the FQDN moves")
	}
}

// Without a usable last cycle (none yet, or its listing failed) what v1.2.1
// wants cannot be told: every entry this version wants by configuration is
// released, the rule's own FQDN's included, rather than risk a lockout — and
// the outcome says why.
func TestPrepareRollbackWithoutALastCycleReleasesEverythingWanted(t *testing.T) {
	for name, results := range map[string][]ReconcileResult{
		"no result":   nil,
		"list failed": {{RuleID: "r1", ListFailed: true}, {RuleID: "r2", ListFailed: true}},
	} {
		t.Run(name, func(t *testing.T) {
			c := newFakeClient()
			c.entries["r1"] = []WhitelistEntry{
				{EntryType: 1, IP: "198.51.100.10/32", Comment: "fqdn-sync:own.example.com"},
				{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:own.example.com"}, // a static under an FQDN's marker
				{EntryType: 1, IP: "198.51.100.30/32", Comment: "fqdn-sync:gone.example.com"},
			}
			out := RunPrepareRollback(c, rollbackCfg(), results, rollbackJob())
			for _, ip := range []string{"198.51.100.10/32", "203.0.114.7/32"} {
				o := wantRuleOutcome(t, out, "r1", ip, "done")
				if !strings.Contains(o.Detail, "rather than risk a lockout") {
					t.Errorf("%s: detail %q does not say why", ip, o.Detail)
				}
			}
			o := wantRuleOutcome(t, out, "r1", "198.51.100.30/32", "skipped")
			if o.Detail != "not wanted by any source of this rule: left marked" {
				t.Errorf("detail = %q", o.Detail)
			}
		})
	}
}

// A preview taken before a queued adoption ran analysed a whitelist the job
// then changed: confirming it must answer ErrStaleRevision. A job that
// writes nothing leaves the revision alone.
func TestAJobThatWritesMovesTheRevision(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","static":[{"cidr":"203.0.114.7/32"},{"cidr":"203.0.114.8/32"}]}]}`)
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "office"}}

	rev := s.Revision()
	out := runQueuedJob(c, s, nil, adoptJob("203.0.114.8/32")) // nothing to adopt: no write
	wantOutcome(t, out, "203.0.114.8/32", "skipped")
	if s.Revision() != rev {
		t.Fatalf("a job that wrote nothing moved the revision")
	}

	preview := s.Revision()
	out = runQueuedJob(c, s, nil, adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.7/32"), preview)
	if !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("apply under the pre-adoption revision: err = %v, want ErrStaleRevision", err)
	}
	if err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.7/32"), s.Revision()); err != nil {
		t.Fatalf("apply under the current revision: %v", err)
	}
}

// A prepare-rollback queued before the first cycle has nothing to decide by
// address and would take the no-last-result fallback: it waits for a result,
// in order, while the jobs queued after it still run.
func TestPrepareRollbackWaitsForTheFirstResult(t *testing.T) {
	q := NewJobQueue()
	rollback := q.Enqueue(Job{Kind: JobPrepareRollback})
	adopt := q.Enqueue(Job{Kind: JobAdopt, RuleID: "r1", CIDRs: []string{"203.0.114.7/32"}})
	haveResult := false
	hold := func(j Job) bool { return j.Kind == JobPrepareRollback && !haveResult }
	var ran []JobKind
	run := func(j Job) []JobOutcome { ran = append(ran, j.Kind); return nil }

	q.drain(run, hold)
	if len(ran) != 1 || ran[0] != JobAdopt {
		t.Fatalf("first drain ran %v, want only the adopt job", ran)
	}
	if st, _ := q.Status(rollback); st.State != "queued" {
		t.Errorf("rollback state = %q, want queued", st.State)
	}
	if st, _ := q.Status(adopt); st.State != "done" {
		t.Errorf("adopt state = %q, want done", st.State)
	}
	if q.queued() != 1 {
		t.Errorf("queued = %d, want the held rollback", q.queued())
	}

	haveResult = true
	q.drain(run, hold)
	if len(ran) != 2 || ran[1] != JobPrepareRollback {
		t.Fatalf("second drain ran %v, want the rollback", ran)
	}
	if st, _ := q.Status(rollback); st.State != "done" {
		t.Errorf("rollback state = %q, want done", st.State)
	}
}

// relistFails answers the first listing and fails every one after it.
type relistFails struct {
	*fakeClient
	lists int
}

func (r *relistFails) ListWhitelistIP(ruleID string) ([]WhitelistEntry, error) {
	r.lists++
	if r.lists > 1 {
		return nil, errString("listing refused")
	}
	return r.fakeClient.ListWhitelistIP(ruleID)
}

// Two manual spellings of one address: the canonical key is adopted, and the
// other spelling is removed only once a re-read shows the key marked.
func TestAdoptRemovesADuplicateSpellingOnceTheCanonicalKeyIsMarked(t *testing.T) {
	two := func() *fakeClient {
		c := newFakeClient()
		c.entries["r1"] = []WhitelistEntry{
			{EntryType: 1, IP: "203.0.114.7", Comment: "bare"},
			{EntryType: 1, IP: "203.0.114.7/32", Comment: "canonical"},
		}
		return c
	}
	c := two()
	o := wantOutcome(t, RunAdopt(c, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32")), "203.0.114.7/32", OutcomeDone)
	if !strings.Contains(o.Detail, "removed duplicate spelling 203.0.114.7") {
		t.Errorf("detail = %q", o.Detail)
	}
	if e, ok := entryOf(c, "r1", "203.0.114.7/32"); !ok || e.Comment != "fqdn-sync:static canonical" {
		t.Errorf("canonical entry = %+v, %v", e, ok)
	}
	if _, ok := entryOf(c, "r1", "203.0.114.7"); ok || len(c.removed) != 1 {
		t.Errorf("bare spelling still listed, removed %v", c.removed)
	}

	// The re-read fails: both spellings stay.
	c = two()
	RunAdopt(&relistFails{fakeClient: c}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	if len(c.removed) != 0 {
		t.Errorf("removed %v although the re-read failed", c.removed)
	}
	if e, ok := entryOf(c, "r1", "203.0.114.7"); !ok || e.Comment != "bare" {
		t.Errorf("bare spelling = %+v, %v", e, ok)
	}

	// The re-read does not show the marker: nothing removed.
	c = two()
	RunAdopt(droppingAdds{c}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	if len(c.removed) != 0 {
		t.Errorf("removed %v although the canonical key was never marked", c.removed)
	}
}

// markOnAdd marks ip with another owner's marker as the adopt write lands, as
// a concurrent writer would between the job's first listing and its re-read.
type markOnAdd struct {
	*fakeClient
	ip string
}

func (m markOnAdd) AddWhitelistIP(ruleID, ip, comment string) error {
	if err := m.fakeClient.AddWhitelistIP(ruleID, ip, comment); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.entries[ruleID] {
		if m.entries[ruleID][i].IP == m.ip {
			m.entries[ruleID][i].Comment = "fqdn-sync:other.example.com"
		}
	}
	return nil
}

// ignoringRemoves accepts every remove and changes nothing.
type ignoringRemoves struct{ *fakeClient }

func (ignoringRemoves) RemoveWhitelistIP(string, string) error { return nil }

// The spellings to remove are taken from the re-read, and the report from
// the listing after the writes.
func TestAdoptDuplicateSpellingsFollowTheListings(t *testing.T) {
	two := func() *fakeClient {
		c := newFakeClient()
		c.entries["r1"] = []WhitelistEntry{
			{EntryType: 1, IP: "203.0.114.7", Comment: "bare"},
			{EntryType: 1, IP: "203.0.114.7/32", Comment: "canonical"},
		}
		return c
	}
	// Marked by someone else since the job's first listing: kept, and said.
	c := two()
	o := wantOutcome(t, RunAdopt(markOnAdd{c, "203.0.114.7"}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32")), "203.0.114.7/32", OutcomeDone)
	if len(c.removed) != 0 {
		t.Errorf("removed %v although the spelling is no longer manual", c.removed)
	}
	if !strings.Contains(o.Detail, "the duplicate spelling 203.0.114.7 was kept: it is no longer a manual entry") {
		t.Errorf("detail = %q", o.Detail)
	}

	// The remove is accepted and changes nothing: the outcome says so.
	c = two()
	o = wantOutcome(t, RunAdopt(ignoringRemoves{c}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32")), "203.0.114.7/32", OutcomeDone)
	if !strings.Contains(o.Detail, "the duplicate spelling 203.0.114.7 is still listed") || strings.Contains(o.Detail, "removed duplicate") {
		t.Errorf("detail = %q", o.Detail)
	}
}

// listFailsAfter answers the first ok listings and fails every one after it.
type listFailsAfter struct {
	*fakeClient
	ok, lists int
}

func (l *listFailsAfter) ListWhitelistIP(ruleID string) ([]WhitelistEntry, error) {
	l.lists++
	if l.lists > l.ok {
		return nil, errString("listing refused")
	}
	return l.fakeClient.ListWhitelistIP(ruleID)
}

// The listing after the writes fails: the outcome is failed, and it still
// names the duplicate spelling whose remove was sent, so a deletion is never
// left out of the report.
func TestAdoptReportsASentDuplicateRemovalWhenTheFinalListingFails(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7", Comment: "bare"},
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "canonical"},
	}
	// Listings: the job's first, the re-read before the remove, the final one.
	out := RunAdopt(&listFailsAfter{fakeClient: c, ok: 2}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	o := wantOutcome(t, out, "203.0.114.7/32", OutcomeFailed)
	if len(c.removed) != 1 {
		t.Fatalf("removed %v, want the bare spelling", c.removed)
	}
	if !strings.Contains(o.Detail, "re-listing the rule failed") || !strings.Contains(o.Detail, "removing duplicate spelling 203.0.114.7 was sent") {
		t.Errorf("detail = %q", o.Detail)
	}
}

// The canonical key is not listed and two other spellings are: the job keeps
// the spelling the operator chose (Job.Keep), whatever order Zoraxy lists
// them in, and removes the other. With nothing chosen it keeps the first.
func TestAdoptKeepsTheChosenSpelling(t *testing.T) {
	const canonical = "2001:db8::7/128"
	upper := WhitelistEntry{EntryType: 1, IP: "2001:DB8::7/128", Comment: "upper"}
	long := WhitelistEntry{EntryType: 1, IP: "2001:db8:0::7/128", Comment: "long"}
	for _, order := range [][]WhitelistEntry{{upper, long}, {long, upper}} {
		for _, chosen := range []WhitelistEntry{upper, long} {
			c := newFakeClient()
			c.entries["r1"] = append([]WhitelistEntry(nil), order...)
			job := adoptJob(canonical)
			job.Keep = []string{chosen.IP}
			o := wantOutcome(t, RunAdopt(c, jobCfg(canonical), job), canonical, OutcomeDone)
			if e, ok := entryOf(c, "r1", canonical); !ok || e.Comment != "fqdn-sync:static "+chosen.Comment {
				t.Errorf("order %s,%s chosen %s: canonical entry = %+v, %v (%s)", order[0].IP, order[1].IP, chosen.IP, e, ok, o.Detail)
			}
			if len(c.entries["r1"]) != 1 {
				t.Errorf("order %s,%s chosen %s: left %+v", order[0].IP, order[1].IP, chosen.IP, c.entries["r1"])
			}
		}
		c := newFakeClient()
		c.entries["r1"] = append([]WhitelistEntry(nil), order...)
		wantOutcome(t, RunAdopt(c, jobCfg(canonical), adoptJob(canonical)), canonical, OutcomeDone)
		if e, _ := entryOf(c, "r1", canonical); e.Comment != "fqdn-sync:static "+order[0].Comment {
			t.Errorf("nothing chosen, order %s first: canonical entry comment %q", order[0].IP, e.Comment)
		}
	}
}

// Plain Adopt names the stored spelling clicked in keep; the job carries it
// exactly, spaces included, split on commas only.
func TestAdoptCarriesTheClickedSpelling(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1","static":[{"cidr":"2001:db8::7/128"}]}]}`, &fakeLister{})
	api.Jobs = NewJobQueue()
	rec, body := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"2001:db8::7/128"}, "keep": {"2001:DB8::7/128, 2001:db8:0::7/128"}})
	wantOK(t, rec, body, api)
	var job Job
	api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil }, nil)
	if strings.Join(job.Keep, "|") != "2001:DB8::7/128| 2001:db8:0::7/128" {
		t.Errorf("keep = %q", job.Keep)
	}
}

// A whitespace-padded stored spelling is not a form Zoraxy or the view reads
// as the address (canonical "", not adoptable), so the dialog never names it:
// the job must never delete it either, whether the adoption is plain Adopt
// or adopt-as-static (which queues the same job with the chosen entry).
func TestAdoptNeverRemovesAPaddedSpelling(t *testing.T) {
	for _, keep := range [][]string{{"10.40.0.7/32"}, nil} {
		c := newFakeClient()
		c.entries["r1"] = []WhitelistEntry{
			{EntryType: 1, IP: " 10.40.0.7", Comment: "padded"},
			{EntryType: 1, IP: "10.40.0.7/32", Comment: "canonical"},
		}
		job := adoptJob("10.40.0.7/32")
		job.Keep = keep
		o := wantOutcome(t, RunAdopt(c, jobCfg("10.40.0.7/32"), job), "10.40.0.7/32", OutcomeDone)
		if strings.Contains(o.Detail, "duplicate") || len(c.removed) != 0 {
			t.Errorf("keep %v: detail %q, removed %v", keep, o.Detail, c.removed)
		}
		if e, ok := entryOf(c, "r1", " 10.40.0.7"); !ok || e.Comment != "padded" {
			t.Errorf("keep %v: padded entry = %+v, %v", keep, e, ok)
		}
	}
}

// An adopted entry whose static was removed is relabelled to the template's
// FQDN that still wants the address, keeping the operator's comment after the
// marker. v1.2.1 does not know templates and would revoke it, so prepare
// rollback releases it, and the original comment comes back.
func TestPrepareRollbackRestoresTheCommentOfARelabelledAdoptedEntry(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.70/32", Comment: "fqdn-sync:static Mario &amp; Co"}}
	cfg := &Config{
		Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Office", FQDNs: []string{"tpl.example.com"}}},
		Rules:     []RuleConfig{{RuleID: "r1", Templates: []string{"t_aaaaaaaaaa"}}},
	}
	dns := map[string][]string{"tpl.example.com": {"203.0.114.70"}}
	results := sharedCycles(t, c, cfg, dns, dns)
	if e, _ := entryOf(c, "r1", "203.0.114.70/32"); e.Comment != "fqdn-sync:tpl.example.com Mario &amp; Co" {
		t.Fatalf("setup: .70 is marked %q, want it relabelled to the template's FQDN with its text", e.Comment)
	}
	out := RunPrepareRollback(c, cfg, results, rollbackJob())
	wantRuleOutcome(t, out, "r1", "203.0.114.70/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.70/32"); e.Comment != "Mario &amp; Co" {
		t.Errorf("comment after rollback = %q, want the original", e.Comment)
	}
}

// static -> FQDN -> static: the text travels with both relabels, and Release
// of the static gives the original comment back.
func TestReleaseRestoresTheCommentOfARelabelledEntry(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:a.example.com Mario &amp; Co"}}
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: []string{"a.example.com"}, Static: []StaticEntry{{CIDR: "203.0.114.7/32"}}}}}
	r := NewReconciler(c, &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.114.9"}}}, 0)
	if res := r.Rule(cfg.Rules[0]); len(res.Relabelled) != 1 {
		t.Fatalf("setup: relabelled %v errors %v", res.Relabelled, res.Errors)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "fqdn-sync:static Mario &amp; Co" {
		t.Fatalf("setup: comment %q", e.Comment)
	}
	out := RunRelease(c, cfg, releaseJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "Mario &amp; Co" {
		t.Errorf("comment after release = %q, want the original", e.Comment)
	}
}

// Plain Adopt (api/adopt) removes only the duplicate spellings its dialog
// named (Job.Remove, with RemoveNamedOnly): a spelling listed when the job
// runs but not named, such as one added after the view loaded, is reported as
// still listed and never deleted. One-click Adopt names none.
func TestPlainAdoptRemovesOnlyTheNamedSpellings(t *testing.T) {
	const canonical = "2001:db8::7/128"
	three := func() *fakeClient {
		c := newFakeClient()
		c.entries["r1"] = []WhitelistEntry{
			{EntryType: 1, IP: canonical, Comment: "canonical"},
			{EntryType: 1, IP: "2001:DB8::7/128", Comment: "named"},
			{EntryType: 1, IP: "2001:db8:0::7/128", Comment: "late"},
		}
		return c
	}
	c := three()
	job := adoptJob(canonical)
	job.Remove, job.RemoveNamedOnly = []NamedSpelling{{IP: "2001:DB8::7/128", Comment: "named"}}, true
	o := wantOutcome(t, RunAdopt(c, jobCfg(canonical), job), canonical, OutcomeDone)
	if !reflect.DeepEqual(c.removedCopy(), []string{"2001:DB8::7/128"}) {
		t.Errorf("removed %v, want only the named spelling", c.removedCopy())
	}
	if e, ok := entryOf(c, "r1", "2001:db8:0::7/128"); !ok || e.Comment != "late" {
		t.Errorf("the unnamed spelling = %+v, %v; want it kept as it was", e, ok)
	}
	if !strings.Contains(o.Detail, "removed duplicate spelling 2001:DB8::7/128") ||
		!strings.Contains(o.Detail, "the duplicate spelling 2001:db8:0::7/128 is still listed: the adoption did not name it") {
		t.Errorf("detail = %q", o.Detail)
	}

	// One click: nothing named, nothing removed, both reported.
	c = three()
	job = adoptJob(canonical)
	job.RemoveNamedOnly = true
	o = wantOutcome(t, RunAdopt(c, jobCfg(canonical), job), canonical, OutcomeDone)
	if len(c.removedCopy()) != 0 || len(c.entries["r1"]) != 3 {
		t.Errorf("removed %v, left %+v; want nothing removed", c.removedCopy(), c.entries["r1"])
	}
	for _, ip := range []string{"2001:DB8::7/128", "2001:db8:0::7/128"} {
		if !strings.Contains(o.Detail, "the duplicate spelling "+ip+" is still listed: the adoption did not name it") {
			t.Errorf("detail = %q, want %s reported", o.Detail, ip)
		}
	}
	if e, _ := entryOf(c, "r1", canonical); e.Comment != "fqdn-sync:static canonical" {
		t.Errorf("canonical comment = %q", e.Comment)
	}

	// A name that is not a duplicate when the job runs removes nothing.
	c = three()
	job = adoptJob(canonical)
	job.Remove, job.RemoveNamedOnly = []NamedSpelling{{IP: "10.40.0.7/32"}, {IP: canonical, Comment: "canonical"}}, true
	RunAdopt(c, jobCfg(canonical), job)
	if len(c.removedCopy()) != 0 {
		t.Errorf("removed %v for names that are no duplicate", c.removedCopy())
	}
}

// A spelling the dialog named is removed only with the comment the dialog
// showed (decoded, as the view shows it): one whose comment changed since is
// kept and said to be.
func TestPlainAdoptKeepsANamedSpellingWhoseCommentChanged(t *testing.T) {
	const canonical = "2001:db8::7/128"
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: canonical, Comment: "canonical"},
		{EntryType: 1, IP: "2001:DB8::7/128", Comment: "Mario &amp; Co"},
		{EntryType: 1, IP: "2001:db8:0::7/128", Comment: "edited since"},
	}
	job := adoptJob(canonical)
	job.Remove = []NamedSpelling{{IP: "2001:DB8::7/128", Comment: "Mario & Co"}, {IP: "2001:db8:0::7/128", Comment: "as shown"}}
	job.RemoveNamedOnly = true
	o := wantOutcome(t, RunAdopt(c, jobCfg(canonical), job), canonical, OutcomeDone)
	if !reflect.DeepEqual(c.removedCopy(), []string{"2001:DB8::7/128"}) {
		t.Errorf("removed %v, want only the spelling whose comment is as shown", c.removedCopy())
	}
	if !strings.Contains(o.Detail, "the duplicate spelling 2001:db8:0::7/128 is still listed: its comment changed since the dialog") {
		t.Errorf("detail = %q", o.Detail)
	}
}

// api/adopt carries remove, a JSON list of {ip, comment} (exact stored forms
// and the comments shown), and always binds the job to it: no remove is
// "remove none"; a malformed one is refused before anything is queued.
func TestAdoptRouteCarriesTheNamedSpellings(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1","static":[{"cidr":"2001:db8::7/128"}]}]}`, &fakeLister{})
	api.Jobs = NewJobQueue()
	for _, c := range []struct {
		remove string
		want   []NamedSpelling
	}{
		{`[{"ip":"2001:DB8::7/128","comment":"a, b"},{"ip":" 2001:db8:0::7/128","comment":""}]`,
			[]NamedSpelling{{IP: "2001:DB8::7/128", Comment: "a, b"}, {IP: " 2001:db8:0::7/128"}}},
		{"", nil}, {"[]", nil},
	} {
		form := url.Values{"rule_id": {"r1"}, "cidrs": {"2001:db8::7/128"}}
		if c.remove != "" {
			form.Set("remove", c.remove)
		}
		rec, body := post(api.handleAdopt, form)
		wantOK(t, rec, body, api)
		var job Job
		api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil }, nil)
		if !job.RemoveNamedOnly || len(job.Remove) != len(c.want) || (len(c.want) > 0 && !reflect.DeepEqual(job.Remove, c.want)) {
			t.Errorf("remove %q: job RemoveNamedOnly %v Remove %+v", c.remove, job.RemoveNamedOnly, job.Remove)
		}
	}
	for _, bad := range []string{"2001:DB8::7/128", `[{"ip":""}]`, `{"ip":"x"}`} {
		rec, body := post(api.handleAdopt, url.Values{"rule_id": {"r1"}, "cidrs": {"2001:db8::7/128"}, "remove": {bad}})
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, "remove") {
			t.Errorf("remove %q: error %q", bad, s)
		}
	}
}
