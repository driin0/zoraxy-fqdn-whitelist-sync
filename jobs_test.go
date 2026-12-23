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
	api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil })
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
	if len(r.Templates) != 1 || strings.Join(fqdnNames(r.FQDNs), ",") != "b.example.com" {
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
	q.drain(func(Job) []JobOutcome { return []JobOutcome{{CIDR: "203.0.114.7/32", Result: "done"}} })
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

func TestRunJobRefusesATooNewConfig(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.114.7/32", Comment: "manual"},
		{EntryType: 1, IP: "203.0.114.8/32", Comment: "fqdn-sync:static"},
	}
	cfg := jobCfg("203.0.114.7/32", "203.0.114.8/32")
	cfg.Schema = CurrentSchema + 1
	for _, job := range []Job{adoptJob("203.0.114.7/32"), releaseJob("203.0.114.8/32")} {
		out := RunJob(c, cfg, job)
		o := wantOutcome(t, out, job.CIDRs[0], "skipped")
		if o.Detail != ErrConfigTooNew.Error() {
			t.Errorf("%s: detail %q", job.Kind, o.Detail)
		}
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

// A preview taken before a queued adoption ran analysed a whitelist the job
// then changed: confirming it must answer ErrStaleRevision. A job that
// writes nothing leaves the revision alone.
func TestAJobThatWritesMovesTheRevision(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","static":[{"cidr":"203.0.114.7/32"},{"cidr":"203.0.114.8/32"}]}]}`)
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "office"}}

	rev := s.Revision()
	out := runQueuedJob(c, s, adoptJob("203.0.114.8/32")) // nothing to adopt: no write
	wantOutcome(t, out, "203.0.114.8/32", "skipped")
	if s.Revision() != rev {
		t.Fatalf("a job that wrote nothing moved the revision")
	}

	preview := s.Revision()
	out = runQueuedJob(c, s, adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.7/32"), preview)
	if !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("apply under the pre-adoption revision: err = %v, want ErrStaleRevision", err)
	}
	if err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.7/32"), s.Revision()); err != nil {
		t.Fatalf("apply under the current revision: %v", err)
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
	api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil })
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

// static -> FQDN -> static: the text travels with both relabels, and Release
// of the static gives the original comment back.
func TestReleaseRestoresTheCommentOfARelabelledEntry(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "fqdn-sync:a.example.com Mario &amp; Co"}}
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: fq("a.example.com"), Static: []StaticEntry{{CIDR: "203.0.114.7/32"}}}}}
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
		api.Jobs.drain(func(j Job) []JobOutcome { job = j; return nil })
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

// duringAdd runs hook inside the n-th add: a confirmation that lands while a
// job is running.
type duringAdd struct {
	*fakeClient
	n    int
	hook func()
}

func (d *duringAdd) AddWhitelistIP(ruleID, ip, comment string) error {
	if d.n--; d.n == 0 {
		d.hook()
	}
	return d.fakeClient.AddWhitelistIP(ruleID, ip, comment)
}

// The job has marked one entry and is writing the next: the preview that said
// "nothing leaves the whitelist" no longer holds, and neither does one taken
// now, before the entries it lists change under it.
func TestNoPreviewIsConfirmedWhileAJobRuns(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","static":[{"cidr":"203.0.114.7/32"},{"cidr":"203.0.114.8/32"}]}]}`)
	c := &duringAdd{fakeClient: newFakeClient(), n: 2}
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7/32", Comment: "office"}, {EntryType: 1, IP: "203.0.114.8/32", Comment: "home"}}
	before := s.Revision()
	c.hook = func() {
		for name, revision := range map[string]string{"before": before, "during": s.Revision()} {
			if err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.8/32"), revision); !errors.Is(err, ErrStaleRevision) {
				t.Errorf("a preview taken %s the job was confirmed while it ran: %v", name, err)
			}
		}
	}
	wantOutcome(t, runQueuedJob(c, s, adoptJob("203.0.114.7/32", "203.0.114.8/32")), "203.0.114.8/32", "done")
	if err := s.Apply(OpRemoveStatic(Target{Rule: "r1"}, "203.0.114.8/32"), s.Revision()); err != nil {
		t.Errorf("a preview taken after the job: %v", err)
	}
}

// landsThenFails writes the entry and answers with an error, like a timeout
// after Zoraxy has saved it.
type landsThenFails struct{ *fakeClient }

func (l landsThenFails) AddWhitelistIP(ruleID, ip, comment string) error {
	_ = l.fakeClient.AddWhitelistIP(ruleID, ip, comment)
	return errors.New("context deadline exceeded")
}

func TestAdoptWhoseAddLandedIsFinished(t *testing.T) {
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "203.0.114.7", Comment: "office"}}
	out := RunJob(landsThenFails{c}, jobCfg("203.0.114.7/32"), adoptJob("203.0.114.7/32"))
	wantOutcome(t, out, "203.0.114.7/32", "done")
	if _, still := entryOf(c, "r1", "203.0.114.7"); still {
		t.Errorf("the old spelling is still listed: it would authorise the address by itself. Outcome: %+v", out)
	}
	if e, _ := entryOf(c, "r1", "203.0.114.7/32"); e.Comment != "fqdn-sync:static office" {
		t.Errorf("adopted entry = %+v", e)
	}
}
