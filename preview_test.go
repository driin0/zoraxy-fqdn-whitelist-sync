package main

import (
	"errors"
	"os"
	"reflect"
	"regexp"
	"sort"
	"testing"
	"time"
)

// previewConfig has two nested templates (Lavoro → Lavoro Amm) and three
// rules: r1 attaches Lavoro Amm, r2 only Lavoro, r3 neither.
const previewConfig = `{"unroutable_cidrs":["192.0.2.0/24"],
 "templates":[
  {"id":"t_lavoro","name":"Lavoro","templates":["t_amm"],"fqdns":["a.example.com"]},
  {"id":"t_amm","name":"Lavoro Amm"}
 ],
 "rules":[
  {"rule_id":"r1","templates":["t_amm"],"fqdns":[]},
  {"rule_id":"r2","templates":["t_lavoro"],"fqdns":[]},
  {"rule_id":"r3","fqdns":["c.example.com"]}
 ]}`

func lastResults() []ReconcileResult {
	return []ReconcileResult{
		{RuleID: "r2", Resolved: map[string][]string{"a.example.com": {"198.51.100.1"}}},
		{RuleID: "r3", Resolved: map[string][]string{"c.example.com": {"198.51.100.3", "2001:db8::3"}}},
	}
}

func ruleDiff(t *testing.T, p Preview, ruleID string) RuleDiff {
	t.Helper()
	for _, d := range p.Rules {
		if d.RuleID == ruleID {
			return d
		}
	}
	t.Fatalf("rule %s not in the preview: %+v", ruleID, p.Rules)
	return RuleDiff{}
}

func ruleIDs(p Preview) []string {
	ids := []string{}
	for _, d := range p.Rules {
		ids = append(ids, d.RuleID)
	}
	return ids
}

func TestRevisionChangesOnEverySave(t *testing.T) {
	s := loadStore(t, noUnroutable)
	r0 := s.Revision()
	if !regexp.MustCompile(`^[0-9a-f]{16}-0$`).MatchString(r0) {
		t.Fatalf("revision = %q, want <nonce>-0", r0)
	}
	if err := s.SetInterval(60); err != nil {
		t.Fatal(err)
	}
	r1 := s.Revision()
	if err := s.AddFQDN("r1", "a.example.com", ""); err != nil {
		t.Fatal(err)
	}
	r2 := s.Revision()
	if r1 == r0 || r2 == r1 || r2 == r0 {
		t.Errorf("revisions %q, %q, %q: want a new one on every save", r0, r1, r2)
	}
	if err := s.AddFQDN("r1", "a.example.com", ""); err == nil {
		t.Fatal("duplicate accepted")
	}
	if s.Revision() != r2 {
		t.Errorf("a refused change moved the revision to %q", s.Revision())
	}
	if other := loadStore(t, noUnroutable).Revision(); other[:16] != r0[:16] {
		t.Errorf("nonce %q differs from %q within one process", other, r0)
	}
}

func TestApplyRefusesAStaleRevision(t *testing.T) {
	s := loadStore(t, noUnroutable)
	rev := s.Revision()
	if err := s.Apply(OpAddFQDN(Target{Rule: "r1"}, "a.example.com", ""), rev); err != nil {
		t.Fatalf("apply at the current revision: %v", err)
	}
	fileBefore, _ := os.ReadFile(s.path)
	cfgBefore := s.Snapshot()
	revBefore := s.Revision()

	err := s.Apply(OpAddFQDN(Target{Rule: "r1"}, "b.example.com", ""), rev)

	if !errors.Is(err, ErrStaleRevision) {
		t.Fatalf("err = %v, want ErrStaleRevision", err)
	}
	if fileAfter, _ := os.ReadFile(s.path); string(fileAfter) != string(fileBefore) {
		t.Error("a stale apply changed the file")
	}
	if !reflect.DeepEqual(s.Snapshot(), cfgBefore) {
		t.Error("a stale apply changed the config")
	}
	if s.Revision() != revBefore {
		t.Error("a stale apply moved the revision")
	}
}

func TestApplyWithoutRevisionStillWorks(t *testing.T) {
	s := loadStore(t, noUnroutable)
	if err := s.SetInterval(60); err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(OpAddFQDN(Target{Rule: "r1"}, "a.example.com", ""), ""); err != nil {
		t.Fatalf("apply without a revision: %v", err)
	}
	if got := s.Snapshot().Rules[0].FQDNs; !reflect.DeepEqual(got, fq("a.example.com")) {
		t.Errorf("fqdns = %v, want the change saved", got)
	}
}

// Editing Lavoro Amm reaches r1 directly and r2 only through Lavoro.
func TestPreviewOfATemplateEditListsEveryRuleUsingIt(t *testing.T) {
	s := loadStore(t, previewConfig)
	client := newFakeClient()
	op, _ := OpAddStatic(Target{Template: "t_amm"}, "10.20.0.9", "printer")

	p, err := s.Preview(op, lastResults(), client.ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	if got := ruleIDs(p); !reflect.DeepEqual(got, []string{"r1", "r2"}) {
		t.Errorf("rules = %v, want [r1 r2]", got)
	}
	for _, id := range []string{"r1", "r2"} {
		d := ruleDiff(t, p, id)
		if !reflect.DeepEqual(d.Added, []string{"10.20.0.9/32"}) || len(d.Removed) != 0 {
			t.Errorf("%s: added %v, removed %v — want [10.20.0.9/32] added", id, d.Added, d.Removed)
		}
		if d.EntriesAfter != 1 {
			t.Errorf("%s: entries after = %d, want 1", id, d.EntriesAfter)
		}
	}
	if p.Revision != s.Revision() || p.NoWhitelistChange {
		t.Errorf("revision %q (store %q), no change %v", p.Revision, s.Revision(), p.NoWhitelistChange)
	}
}

func TestPreviewUsesLastResolution(t *testing.T) {
	s := loadStore(t, previewConfig)
	client := newFakeClient()
	// r1 already holds c's IPv4 address as the plugin's own entry.
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.3/32", Comment: MarkerPrefix + "c.example.com"}}

	p, err := s.Preview(func(next *Config) error {
		if err := OpAddFQDN(Target{Rule: "r1"}, "c.example.com", "")(next); err != nil {
			return err
		}
		return OpAddFQDN(Target{Rule: "r1"}, "never.example.com", "")(next)
	}, lastResults(), client.ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	d := ruleDiff(t, p, "r1")
	if !reflect.DeepEqual(d.Added, []string{"2001:db8::3/128"}) {
		t.Errorf("added = %v, want only the address r1 lacks, in canonical form", d.Added)
	}
	if !reflect.DeepEqual(d.Unresolved, []string{"never.example.com"}) {
		t.Errorf("unresolved = %v, want [never.example.com]", d.Unresolved)
	}
	if d.EntriesAfter != 2 {
		t.Errorf("entries after = %d, want 2", d.EntriesAfter)
	}
}

// Attaching a template whose static and FQDN address are both already manual
// entries on r1: neither is added; only the static is offered for adoption.
func TestPreviewOffersAdoptionOnlyForStatics(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_w","name":"Whitelist","fqdns":["c.example.com"],
	   "static":[{"cidr":"10.20.0.7/32"},{"cidr":"2001:db8::5/128"},{"cidr":"10.20.0.8/32"}]}],
	 "rules":[{"rule_id":"r1","fqdns":[]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "10.20.0.7", Comment: "Mario &amp; Co"},
		{EntryType: 1, IP: "198.51.100.3/32", Comment: "c by hand"},
		{EntryType: 1, IP: "2001:db8::5", Comment: "bare v6, matches nothing"},
	}

	p, err := s.Preview(OpAttachTemplate(Target{Rule: "r1"}, "t_w"), lastResults(), client.ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	d := ruleDiff(t, p, "r1")
	if want := []string{"10.20.0.8/32", "2001:db8::3/128", "2001:db8::5/128"}; !reflect.DeepEqual(d.Added, want) {
		t.Errorf("added = %v, want %v", d.Added, want)
	}
	want := []Adoptable{{CIDR: "10.20.0.7/32", Stored: "10.20.0.7", Comment: "Mario & Co"}}
	if !reflect.DeepEqual(d.Adoptable, want) {
		t.Errorf("adoptable = %+v, want %+v", d.Adoptable, want)
	}
	if d.EntriesAfter != 6 {
		t.Errorf("entries after = %d, want 6", d.EntriesAfter)
	}
}

// Moving a static from r1 into the template it attaches changes no rule's
// effective sources; renaming a template changes none either.
func TestPreviewOfMovingASourceSaysNoWhitelistChange(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_w","name":"Whitelist"}],
	 "rules":[{"rule_id":"r1","templates":["t_w"],"fqdns":[],"static":[{"cidr":"10.20.0.7/32"}]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "10.20.0.7/32", Comment: MarkerPrefix + "static"}}
	add, _ := OpAddStatic(Target{Template: "t_w"}, "10.20.0.7/32", "")
	move := func(next *Config) error {
		if err := OpRemoveStatic(Target{Rule: "r1"}, "10.20.0.7/32")(next); err != nil {
			return err
		}
		return add(next)
	}

	for name, op := range map[string]Op{"move": move, "rename": OpRenameTemplate("t_w", "Renamed")} {
		p, err := s.Preview(op, nil, client.ListWhitelistIP)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !p.NoWhitelistChange || len(p.Rules) != 0 {
			t.Errorf("%s: no change %v, rules %+v — want no whitelist change", name, p.NoWhitelistChange, p.Rules)
		}
	}
}

func TestPreviewRemovesOwnedEntriesUnlessFrozen(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_w","name":"Whitelist","static":[{"cidr":"10.20.0.7/32"}]}],
	 "rules":[{"rule_id":"r1","templates":["t_w"],"fqdns":[]},
	          {"rule_id":"r2","templates":["t_w","t_missing"],"fqdns":[]}]}`)
	client := newFakeClient()
	for _, id := range []string{"r1", "r2"} {
		client.entries[id] = []WhitelistEntry{
			{EntryType: 1, IP: "10.20.0.7/32", Comment: MarkerPrefix + "static"},
			{EntryType: 1, IP: "203.0.113.9/32", Comment: "manual"},
		}
	}

	p, err := s.Preview(OpRemoveStatic(Target{Template: "t_w"}, "10.20.0.7/32"), nil, client.ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	if d := ruleDiff(t, p, "r1"); !reflect.DeepEqual(d.Removed, []string{"10.20.0.7/32"}) || d.EntriesAfter != 1 || d.RemovalsSuspended {
		t.Errorf("r1: removed %v, entries after %d, suspended %v — want the static removed, 1 left", d.Removed, d.EntriesAfter, d.RemovalsSuspended)
	}
	if d := ruleDiff(t, p, "r2"); len(d.Removed) != 0 || d.EntriesAfter != 2 || !d.RemovalsSuspended {
		t.Errorf("r2: removed %v, entries after %d, suspended %v — want removals suspended", d.Removed, d.EntriesAfter, d.RemovalsSuspended)
	}
	if p.NoWhitelistChange {
		t.Error("no whitelist change, want r1's removal counted")
	}
}

// The lister counts its reads; the client behind it must see no write, and
// neither the file, the stored config nor the revision may move.
func TestPreviewNeverWrites(t *testing.T) {
	s := loadStore(t, previewConfig)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "old.example.com"}}
	fileBefore, _ := os.ReadFile(s.path)
	cfgBefore := s.Snapshot()
	revBefore := s.Revision()
	reads := 0
	list := func(ruleID string) ([]WhitelistEntry, error) {
		reads++
		return client.ListWhitelistIP(ruleID)
	}
	op, _ := OpAddStatic(Target{Template: "t_amm"}, "10.20.0.9", "")

	if _, err := s.Preview(op, lastResults(), list); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Preview(OpAddFQDN(Target{Rule: "r1"}, "not valid", ""), lastResults(), list); err == nil {
		t.Error("an op error was not returned")
	}

	if fileAfter, _ := os.ReadFile(s.path); string(fileAfter) != string(fileBefore) {
		t.Error("a preview changed the file")
	}
	if !reflect.DeepEqual(s.Snapshot(), cfgBefore) || s.Revision() != revBefore {
		t.Error("a preview changed the stored config or its revision")
	}
	if reads == 0 {
		t.Error("the lister was never read")
	}
	if len(client.added) != 0 || len(client.removed) != 0 {
		t.Errorf("zoraxy written: added %v, removed %v", client.added, client.removed)
	}
}

// The prediction is what the next cycle does: preview, apply, reconcile, and
// the cycle adds and removes exactly what the preview said.
func TestPreviewMatchesTheNextCycle(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":["192.0.2.0/24"],
	 "templates":[{"id":"t_w","name":"Whitelist","fqdns":["a.example.com"],"static":[{"cidr":"10.20.0.7/32"}]}],
	 "rules":[{"rule_id":"r1","templates":["t_w"],"fqdns":["b.example.com"]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "10.20.0.8", Comment: "by hand"}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{
		"a.example.com": {"198.51.100.1", "192.0.2.1"},
		"b.example.com": {"198.51.100.2"},
	}}, 0)
	r.Unroutable, _ = NewUnroutableSet(s.Snapshot().UnroutableCIDRs)
	results := r.All(s.Snapshot(), false)
	addManual, _ := OpAddStatic(Target{Template: "t_w"}, "10.20.0.8", "")
	addOffice, _ := OpAddStatic(Target{Template: "t_w"}, "10.20.0.0/24", "office")
	op := func(next *Config) error {
		if err := OpRemoveFQDN(Target{Template: "t_w"}, "a.example.com")(next); err != nil {
			return err
		}
		if err := OpRemoveStatic(Target{Template: "t_w"}, "10.20.0.7/32")(next); err != nil {
			return err
		}
		if err := addManual(next); err != nil {
			return err
		}
		return addOffice(next)
	}

	d := previewThenCycle(t, s, client, r, results, op, "r1")

	if len(d.Added) != 1 || len(d.Removed) != 2 {
		t.Errorf("preview added %v, removed %v — want one addition and two removals", d.Added, d.Removed)
	}
	if !reflect.DeepEqual(d.Adoptable, []Adoptable{{CIDR: "10.20.0.8/32", Stored: "10.20.0.8", Comment: "by hand"}}) {
		t.Errorf("adoptable = %+v, want the manual 10.20.0.8", d.Adoptable)
	}
}

// previewThenCycle previews op, applies it at the preview's revision, runs
// one cycle, and fails unless the cycle added exactly what the preview said
// for ruleID, removed its Removed and PendingRemovals, and left the entry
// count it predicted.
func previewThenCycle(t *testing.T, s *ConfigStore, client *fakeClient, r *Reconciler, results []ReconcileResult, op Op, ruleID string) RuleDiff {
	t.Helper()
	s.now = r.now
	p, err := s.Preview(op, results, client.ListWhitelistIP)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(op, p.Revision); err != nil {
		t.Fatal(err)
	}
	// As the loop does before each cycle.
	r.Unroutable, _ = NewUnroutableSet(s.Snapshot().UnroutableCIDRs)
	r.Grace = time.Duration(s.Snapshot().GraceSeconds) * time.Second
	var res ReconcileResult
	for _, x := range r.All(s.Snapshot(), false) {
		if x.RuleID == ruleID {
			res = x
		}
	}
	d := ruleDiff(t, p, ruleID)
	removed := append(append([]string{}, d.Removed...), d.PendingRemovals...)
	sort.Strings(removed)
	if !reflect.DeepEqual(d.Added, nonNil(res.Added)) || !reflect.DeepEqual(removed, nonNil(res.Removed)) {
		t.Errorf("preview added %v removed %v pending %v, cycle added %v removed %v", d.Added, d.Removed, d.PendingRemovals, res.Added, res.Removed)
	}
	if d.EntriesAfter != len(client.entries[ruleID]) {
		t.Errorf("entries after = %d, cycle left %d", d.EntriesAfter, len(client.entries[ruleID]))
	}
	// Pending removals happen whatever the change, so they do not count.
	if p.NoWhitelistChange != (len(res.Added) == 0 && len(res.Removed) == len(d.PendingRemovals)) {
		t.Errorf("no whitelist change = %v, cycle added %v removed %v", p.NoWhitelistChange, res.Added, res.Removed)
	}
	return d
}

// Lifting a freeze releases every owned entry it was holding, though none of
// them was desired before the change either.
func TestPreviewOfLiftingAFreezeListsWhatItReleases(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "rules":[{"rule_id":"r1","templates":["t_gone"],"fqdns":["b.example.com"]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "x.example.com"}}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"b.example.com": {"198.51.100.2"}}}, 0)
	results := r.All(s.Snapshot(), false)

	d := previewThenCycle(t, s, client, r, results, OpDetachTemplate(Target{Rule: "r1"}, "t_gone"), "r1")

	if !reflect.DeepEqual(d.Removed, []string{"198.51.100.9/32"}) || d.RemovalsSuspended {
		t.Errorf("removed %v, suspended %v — want the held entry released", d.Removed, d.RemovalsSuspended)
	}
}

// With no last results (before the first cycle after a restart) a source is
// predicted from the entries its marker names, as the reconciler keeps them.
func TestPreviewWithoutResultsFallsBackOnMarkers(t *testing.T) {
	cases := map[string]struct{ tpl, ip, owner string }{
		"fqdn":     {`"fqdns":["x.example.com"]`, "198.51.100.9/32", "x.example.com"},
		"provider": {`"providers":["cloudflare"]`, "104.16.0.0/13", "cloudflare"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			s := loadStore(t, `{"unroutable_cidrs":[],
			 "templates":[{"id":"t_w","name":"W",`+tc.tpl+`}],
			 "rules":[{"rule_id":"r1","templates":["t_w"],"fqdns":[]}]}`)
			client := newFakeClient()
			client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: tc.ip, Comment: MarkerPrefix + tc.owner}}
			r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"104.16.0.0/13"}})
			r.Resolver = &fakeResolver{m: map[string][]string{"x.example.com": {"198.51.100.9"}}}

			d := previewThenCycle(t, s, client, r, nil, OpDetachTemplate(Target{Rule: "r1"}, "t_w"), "r1")

			if !reflect.DeepEqual(d.Removed, []string{tc.ip}) {
				t.Errorf("removed = %v, want [%s]", d.Removed, tc.ip)
			}
		})
	}
}

// A provider with no last result and nothing owned cannot be predicted: the
// preview says so instead of implying it changes nothing.
func TestPreviewFlagsAnUnpredictableProvider(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":["new.example.com"]}]}`)

	p, err := s.Preview(OpAddProvider(Target{Rule: "r1"}, "cloudflare"), nil, newFakeClient().ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	d := ruleDiff(t, p, "r1")
	if !reflect.DeepEqual(d.Unpredictable, []string{"provider:cloudflare"}) {
		t.Errorf("unpredictable = %v, want [provider:cloudflare]", d.Unpredictable)
	}
	if !reflect.DeepEqual(d.Unresolved, []string{"new.example.com"}) {
		t.Errorf("unresolved = %v, want [new.example.com]", d.Unresolved)
	}
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// The rule's own result answers for its failing FQDN: nothing resolved and
// nothing kept means nothing desired, so lifting the freeze releases the
// entry — the markers must not be consulted.
func TestPreviewOfLiftingAFreezeOverAFailingFQDN(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"dns_failure_grace_seconds":0,
	 "rules":[{"rule_id":"r1","templates":["t_gone"],"fqdns":["x.example.com"]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "x.example.com"}}
	r := NewReconciler(client, &fakeResolver{fail: map[string]bool{"x.example.com": true}}, 0)
	results := r.All(s.Snapshot(), false)

	d := previewThenCycle(t, s, client, r, results, OpDetachTemplate(Target{Rule: "r1"}, "t_gone"), "r1")

	if !reflect.DeepEqual(d.Removed, []string{"198.51.100.9/32"}) || len(d.Unpredictable) != 0 {
		t.Errorf("removed %v, unpredictable %v — want the entry released, nothing unpredictable", d.Removed, d.Unpredictable)
	}
}

// A stale entry is removed by the next cycle whatever the change: it is
// pending, not caused by the change, and the entry count leaves it out.
func TestPreviewListsPendingRemovals(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":[]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "gone.example.com"}}
	r := NewReconciler(client, &fakeResolver{}, 0) // c resolves to nothing

	p, err := s.Preview(OpAddFQDN(Target{Rule: "r1"}, "c.example.com", ""), nil, client.ListWhitelistIP)
	if err != nil {
		t.Fatal(err)
	}
	d := ruleDiff(t, p, "r1")
	if !reflect.DeepEqual(d.PendingRemovals, []string{"198.51.100.9/32"}) || len(d.Removed) != 0 || d.EntriesAfter != 0 {
		t.Errorf("pending %v, removed %v, entries after %d — want the stale entry pending, 0 left", d.PendingRemovals, d.Removed, d.EntriesAfter)
	}
	if err := s.Apply(OpAddFQDN(Target{Rule: "r1"}, "c.example.com", ""), p.Revision); err != nil {
		t.Fatal(err)
	}
	res := r.All(s.Snapshot(), false)[0]
	if !reflect.DeepEqual(res.Removed, d.PendingRemovals) || len(client.entries["r1"]) != d.EntriesAfter {
		t.Errorf("cycle removed %v, left %d — preview said pending %v, %d left", res.Removed, len(client.entries["r1"]), d.PendingRemovals, d.EntriesAfter)
	}
}

// An address kept only by an FQDN's grace window is named as such.
func TestPreviewNamesWhatGraceHolds(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":["x.example.com"]}]}`)
	clock := time.Unix(1_700_000_000, 0)
	client := newFakeClient()
	resolver := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"x.example.com": {"198.51.100.9"}}}}
	r := graceReconciler(client, resolver, time.Hour, &clock)
	r.All(s.Snapshot(), false)
	resolver.inner = &failingResolver{err: networkErr()}
	clock = clock.Add(time.Minute)
	results := r.All(s.Snapshot(), false)
	add, _ := OpAddStatic(Target{Rule: "r1"}, "10.20.0.7", "")

	d := previewThenCycle(t, s, client, r, results, add, "r1")

	if !reflect.DeepEqual(d.HeldByGrace, []string{"198.51.100.9/32"}) {
		t.Errorf("held by grace = %v, want [198.51.100.9/32]", d.HeldByGrace)
	}
}

// With no result for the rule, an FQDN known only from its entries' markers
// is predicted from them and flagged: its live answer is unknown.
func TestPreviewFlagsAnFQDNKnownOnlyFromMarkers(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":["x.example.com"]}]}`)
	client := newFakeClient()
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "x.example.com"}}
	add, _ := OpAddStatic(Target{Rule: "r1"}, "10.20.0.7", "")

	p, err := s.Preview(add, nil, client.ListWhitelistIP)

	if err != nil {
		t.Fatal(err)
	}
	if d := ruleDiff(t, p, "r1"); !reflect.DeepEqual(d.Unpredictable, []string{"fqdn:x.example.com"}) || len(d.Unresolved) != 0 {
		t.Errorf("unpredictable %v, unresolved %v — want [fqdn:x.example.com], none unresolved", d.Unpredictable, d.Unresolved)
	}
}

// Another rule's provider answer built from its own owned entries (fetch
// failing, no cache) says nothing about r1: r1's cycle rebuilds it from r1's
// entries, and a stale entry there goes.
func TestPreviewIgnoresAnotherRulesProviderFallback(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "rules":[{"rule_id":"r1","fqdns":[]},{"rule_id":"r2","fqdns":[],"providers":["cloudflare"]}]}`)
	client := newFakeClient()
	client.entries["r2"] = []WhitelistEntry{{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "cloudflare"}}
	r := newProviderReconciler(client, &fakeFetcher{err: errors.New("fetch down")})
	results := r.All(s.Snapshot(), false)
	if got := results[1].Providers[0].Prefixes; !reflect.DeepEqual(got, []string{"104.16.0.0/13"}) {
		t.Fatalf("r2 prefixes = %v, want its owned fallback", got)
	}
	// Left by a removal that failed on the last cycle.
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "104.16.0.0/13", Comment: MarkerPrefix + "gone.example.com"}}

	d := previewThenCycle(t, s, client, r, results, OpAddProvider(Target{Rule: "r1"}, "cloudflare"), "r1")

	if !reflect.DeepEqual(d.PendingRemovals, []string{"104.16.0.0/13"}) || !reflect.DeepEqual(d.Unpredictable, []string{"provider:cloudflare"}) {
		t.Errorf("pending %v, unpredictable %v — want the stale entry pending, the provider flagged", d.PendingRemovals, d.Unpredictable)
	}
}

// Another rule's grace answer is that rule's own entries: for r1 the cycle
// keeps only what r1's markers name, so a stale entry there goes.
func TestPreviewIgnoresAnotherRulesGraceAnswer(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "rules":[{"rule_id":"r1","fqdns":[]},{"rule_id":"r2","fqdns":["x.example.com"]}]}`)
	clock := time.Unix(1_700_000_000, 0)
	client := newFakeClient()
	client.entries["r2"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "x.example.com"}}
	// A restart: no last resolution, so grace keeps r2's x-marked entries.
	r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
	results := r.All(s.Snapshot(), false)
	if results[1].Grace["x.example.com"] == "" {
		t.Fatalf("r2 grace = %v, want x in grace", results[1].Grace)
	}
	client.entries["r1"] = []WhitelistEntry{{EntryType: 1, IP: "198.51.100.9/32", Comment: MarkerPrefix + "gone.example.com"}}
	clock = clock.Add(time.Minute)

	d := previewThenCycle(t, s, client, r, results, OpAddFQDN(Target{Rule: "r1"}, "x.example.com", ""), "r1")

	if !reflect.DeepEqual(d.PendingRemovals, []string{"198.51.100.9/32"}) || !reflect.DeepEqual(d.Unpredictable, []string{"fqdn:x.example.com"}) {
		t.Errorf("pending %v, unpredictable %v — want the stale entry pending, x flagged", d.PendingRemovals, d.Unpredictable)
	}
}

// An adoption the attach preview offers names the spelling the job keeps
// (the canonical key when it is listed as manual, otherwise the first stored
// form by byte order) and the other manual spellings it would remove, with
// their comments decoded: the attach dialog lists them and sends them back,
// and the job removes no other. Whatever order Zoraxy lists them in.
func TestPreviewAdoptionNamesTheKeptSpellingAndTheDuplicates(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_w","name":"Whitelist","static":[{"cidr":"10.20.0.7/32"},{"cidr":"2001:db8::5/128"}]}],
	 "rules":[{"rule_id":"r1","fqdns":[]}]}`)
	entries := []WhitelistEntry{
		{EntryType: 1, IP: "10.20.0.7", Comment: "bare"},
		{EntryType: 1, IP: "10.20.0.7/32", Comment: "Mario &amp; Co"},
		{EntryType: 1, IP: "2001:db8:0::5/128", Comment: "long"},
		{EntryType: 1, IP: "2001:DB8::5/128", Comment: "upper"},
		{EntryType: 1, IP: "2001:db8::5", Comment: "bare v6, matches nothing"},
	}
	want := []Adoptable{
		{CIDR: "10.20.0.7/32", Stored: "10.20.0.7/32", Comment: "Mario & Co", Duplicates: []NamedSpelling{{IP: "10.20.0.7", Comment: "bare"}}},
		{CIDR: "2001:db8::5/128", Stored: "2001:DB8::5/128", Comment: "upper", Duplicates: []NamedSpelling{{IP: "2001:db8:0::5/128", Comment: "long"}}},
	}
	for _, reversed := range []bool{false, true} {
		list := append([]WhitelistEntry(nil), entries...)
		if reversed {
			for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
				list[i], list[j] = list[j], list[i]
			}
		}
		client := newFakeClient()
		client.entries["r1"] = list
		p, err := s.Preview(OpAttachTemplate(Target{Rule: "r1"}, "t_w"), lastResults(), client.ListWhitelistIP)
		if err != nil {
			t.Fatal(err)
		}
		if d := ruleDiff(t, p, "r1"); !reflect.DeepEqual(d.Adoptable, want) {
			t.Errorf("reversed %v: adoptable = %+v\nwant %+v", reversed, d.Adoptable, want)
		}
	}
}

// importSettings is an import that brings only global settings.
func importSettings(set func(*ExportSettings)) Op {
	return func(next *Config) error {
		f := &ExportSettings{IntervalSeconds: 300, DNSServers: next.DNSServers, GraceSeconds: next.GraceSeconds,
			UnroutableCIDRs: next.UnroutableCIDRs, ProviderIntervalSeconds: 43200}
		set(f)
		return OpImportSettings(f, &ImportReport{})(next)
	}
}

// A device whose DDNS answers an address of the never-authorise list is
// offline: a shorter list authorises that address on the next cycle, and the
// preview says so.
func TestPreviewOfAShorterNeverAuthoriseList(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":["192.0.2.0/24","100.64.0.0/10"],"rules":[{"rule_id":"r1","fqdns":["nas.example.com","cam.example.com"]}]}`)
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"nas.example.com": {"100.64.7.7", "198.18.0.1"}, "cam.example.com": {"192.0.2.1"}}}, 0)
	r.Unroutable, _ = NewUnroutableSet(s.Snapshot().UnroutableCIDRs)
	results := r.All(s.Snapshot(), false)
	d := previewThenCycle(t, s, client, r, results, importSettings(func(f *ExportSettings) { f.UnroutableCIDRs = []string{"192.0.2.0/24"} }), "r1")
	if !reflect.DeepEqual(d.Added, []string{"100.64.7.7/32"}) {
		t.Errorf("added %v, want the address the list no longer covers", d.Added)
	}
	// Dropping a range nothing falls in changes nothing.
	results = r.All(s.Snapshot(), false)
	p, err := s.Preview(importSettings(func(f *ExportSettings) { f.UnroutableCIDRs = []string{"192.0.2.0/25"} }), results, client.ListWhitelistIP)
	if err != nil || !p.NoWhitelistChange {
		t.Errorf("no whitelist change = %v, %v", p.NoWhitelistChange, err)
	}
}

// A shorter grace window, already over for a failing FQDN, revokes its
// addresses on the next cycle; a longer one, or one not over, does not.
func TestPreviewOfAnotherGraceWindow(t *testing.T) {
	for _, tc := range []struct {
		grace   int
		removed []string
	}{{3600, []string{"198.18.0.9/32"}}, {3 * 3600, []string{}}, {48 * 3600, []string{}}, {0, []string{"198.18.0.9/32"}}} {
		s := loadStore(t, `{"unroutable_cidrs":[],"dns_failure_grace_seconds":86400,"rules":[{"rule_id":"r1","fqdns":["nas.example.com"]}]}`)
		clock := time.Unix(1_700_000_000, 0)
		client := newFakeClient()
		resolver := &swappableResolver{inner: &fakeResolver{m: map[string][]string{"nas.example.com": {"198.18.0.9"}}}}
		r := graceReconciler(client, resolver, 24*time.Hour, &clock)
		r.All(s.Snapshot(), false)
		resolver.inner = &failingResolver{err: networkErr()}
		r.All(s.Snapshot(), false)
		clock = clock.Add(2 * time.Hour)
		results := r.All(s.Snapshot(), false)
		d := previewThenCycle(t, s, client, r, results, importSettings(func(f *ExportSettings) { f.GraceSeconds = tc.grace }), "r1")
		if !reflect.DeepEqual(d.Removed, tc.removed) {
			t.Errorf("grace %d: removed %v, want %v", tc.grace, d.Removed, tc.removed)
		}
	}
}

// Other DNS servers may answer anything: the preview must not promise that
// nothing changes, unless no rule has an FQDN.
func TestPreviewOfOtherDNSServers(t *testing.T) {
	for fqdns, want := range map[string]bool{`["a.example.com"]`: true, `[]`: false} {
		s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":`+fqdns+`}]}`)
		p, err := s.Preview(importSettings(func(f *ExportSettings) { f.DNSServers = []string{"198.18.0.53"} }), nil, newFakeClient().ListWhitelistIP)
		if err != nil {
			t.Fatal(err)
		}
		if p.ResolversChange != want || p.NoWhitelistChange == want {
			t.Errorf("fqdns %s: resolvers change = %v, no whitelist change = %v", fqdns, p.ResolversChange, p.NoWhitelistChange)
		}
	}
}

// One prefix of a provider's list in the never-authorise list: the cycle
// revokes that one and keeps the others, and brings them all back when the
// range leaves the list.
func TestPreviewOfAProviderWithABlockedPrefix(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":["192.0.2.0/24"],"rules":[{"rule_id":"r1","fqdns":[],"providers":["cloudflare"]}]}`)
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{}, 0)
	r.Fetcher = &fakeFetcher{prefixes: []string{"104.16.0.0/13", "2400:cb00::/32"}}
	r.Logf = nil
	r.Unroutable, _ = NewUnroutableSet(s.Snapshot().UnroutableCIDRs)
	results := r.All(s.Snapshot(), false)
	list := func(cidrs ...string) Op {
		return importSettings(func(f *ExportSettings) { f.UnroutableCIDRs = cidrs })
	}
	d := previewThenCycle(t, s, client, r, results, list("104.17.0.0/16"), "r1")
	if !reflect.DeepEqual(d.Removed, []string{"104.16.0.0/13"}) {
		t.Errorf("removed %v, want the blocked prefix alone", d.Removed)
	}
	results = r.All(s.Snapshot(), false)
	d = previewThenCycle(t, s, client, r, results, list(), "r1")
	if !reflect.DeepEqual(d.Added, []string{"104.16.0.0/13"}) {
		t.Errorf("added %v, want the prefix back", d.Added)
	}
}
