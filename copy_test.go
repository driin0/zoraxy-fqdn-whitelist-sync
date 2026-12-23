package main

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestCopySourcesIsAUnion(t *testing.T) {
	cfg := &Config{
		UnroutableCIDRs: []string{"10.255.0.0/16"},
		Templates:       []TemplateConfig{{ID: "t_x", Name: "X"}},
		Rules: []RuleConfig{
			{RuleID: "A", FQDNs: []string{"a.example.net"}, Providers: []string{"cloudflare"},
				Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}, Templates: []string{"t_x"}},
			{RuleID: "B", FQDNs: []string{"a.example.net"},
				Static: []StaticEntry{{CIDR: "203.0.113.7", Note: "vpn"}}},
		},
	}
	canonicaliseStatics(cfg)
	src, err := ownSources(cfg, Target{Rule: "A"})
	if err != nil {
		t.Fatal(err)
	}
	var report CopyReport
	mustApply(t, cfg, OpCopySources(src, Target{Rule: "B"}, &report))

	b := cfg.Rules[1]
	if !reflect.DeepEqual(b.FQDNs, []string{"a.example.net"}) || !reflect.DeepEqual(b.Providers, []string{"cloudflare"}) ||
		!reflect.DeepEqual(b.Templates, []string{"t_x"}) {
		t.Errorf("B = %+v, want each source once", b)
	}
	if !reflect.DeepEqual(b.Static, []StaticEntry{{CIDR: "203.0.113.7/32", Note: "vpn"}}) {
		t.Errorf("B statics = %+v, want one entry with the target's note", b.Static)
	}
	if want := []NoteConflict{{CIDR: "203.0.113.7/32", Kept: "vpn", Discarded: "office"}}; !reflect.DeepEqual(report.NoteConflicts, want) {
		t.Errorf("conflicts = %+v, want %+v", report.NoteConflicts, want)
	}
	if want := (SourceSet{Providers: []string{"cloudflare"}, Templates: []string{"t_x"}}); !reflect.DeepEqual(report.Added, want) {
		t.Errorf("added = %+v, want %+v", report.Added, want)
	}
	if want := (SourceSet{FQDNs: []string{"a.example.net"}, Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}}); !reflect.DeepEqual(report.AlreadyPresent, want) {
		t.Errorf("already present = %+v, want %+v", report.AlreadyPresent, want)
	}

	// A second run starts from a fresh report.
	mustApply(t, cfg, OpCopySources(src, Target{Rule: "B"}, &report))
	if len(report.Added.Providers)+len(report.Added.Templates) != 0 || len(report.AlreadyPresent.Providers) != 1 {
		t.Errorf("second run report = %+v, want nothing added", report)
	}
}

func TestCopySourcesCreatesTheTargetRuleAndSkipsBadStatics(t *testing.T) {
	cfg := &Config{UnroutableCIDRs: []string{"198.51.100.0/24"}}
	src := SourceSet{Static: []StaticEntry{
		{CIDR: "*.example.net", Note: "x"},
		{CIDR: "198.51.100.9", Note: "unroutable"},
		{CIDR: "203.0.113.9", Note: "good"},
	}}
	var report CopyReport
	mustApply(t, cfg, OpCopySources(src, Target{Rule: "new"}, &report))
	if len(cfg.Rules) != 1 || !reflect.DeepEqual(cfg.Rules[0].Static, []StaticEntry{{CIDR: "203.0.113.9/32", Note: "good"}}) {
		t.Fatalf("rules = %+v", cfg.Rules)
	}
	if len(report.Skipped) != 2 || report.Skipped[0].Entry != "*.example.net" ||
		!strings.Contains(report.Skipped[1].Reason, "unroutable_cidrs") {
		t.Errorf("skipped = %+v", report.Skipped)
	}
}

func TestCopySourcesIntoATemplateRefusesACycle(t *testing.T) {
	cfg := &Config{}
	a := createTemplate(t, cfg, "Set A")
	mustApply(t, cfg, OpAttachTemplate(Target{Rule: "R"}, a))
	src, err := ownSources(cfg, Target{Rule: "R"})
	if err != nil {
		t.Fatal(err)
	}
	store := NewConfigStore(cfg, filepath.Join(t.TempDir(), "config.json"))
	before := store.Snapshot()
	err = store.Apply(OpCopySources(src, Target{Template: a}, &CopyReport{}), "")
	if err == nil || !strings.Contains(err.Error(), "cycle: Set A → Set A") {
		t.Fatalf("err = %v, want a cycle naming Set A → Set A", err)
	}
	if after := store.Snapshot(); !reflect.DeepEqual(before, after) || store.saves != 0 {
		t.Errorf("a refused copy changed the stored config (saves=%d): %+v", store.saves, after.Templates)
	}
}

func TestOwnSourcesMissingRuleAndTemplate(t *testing.T) {
	cfg := &Config{}
	src, err := ownSources(cfg, Target{Rule: "ghost"})
	if err != nil || len(src.FQDNs)+len(src.Providers)+len(src.Templates)+len(src.Static) != 0 {
		t.Errorf("missing rule: %+v, %v, want an empty set", src, err)
	}
	if len(cfg.Rules) != 0 {
		t.Error("ownSources created a rule")
	}
	if _, err := ownSources(cfg, Target{Template: "t_nope000000"}); err == nil {
		t.Error("missing template: want an error")
	}
}

func TestCopyReportEncodesEmptyListsAsArrays(t *testing.T) {
	b, err := json.Marshal(CopyReport{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "null") {
		t.Errorf("encoded %s, want no null", b)
	}
	for _, key := range []string{`"added"`, `"already_present"`, `"note_conflicts":[]`, `"skipped":[]`, `"shortened_notes":[]`, `"static":[]`} {
		if !strings.Contains(string(b), key) {
			t.Errorf("encoded %s, missing %s", b, key)
		}
	}
}

func TestOwnSourcesIsADeepCopy(t *testing.T) {
	cfg := &Config{Rules: []RuleConfig{{RuleID: "A", FQDNs: []string{"a.example.net"}, Providers: []string{"cloudflare"},
		Templates: []string{"t_x"}, Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "n"}}}}}
	src, err := ownSources(cfg, Target{Rule: "A"})
	if err != nil {
		t.Fatal(err)
	}
	src.FQDNs[0], src.Providers[0], src.Templates[0], src.Static[0].Note = "x", "x", "x", "x"
	r := cfg.Rules[0]
	if r.FQDNs[0] != "a.example.net" || r.Providers[0] != "cloudflare" || r.Templates[0] != "t_x" || r.Static[0].Note != "n" {
		t.Errorf("config changed through the copy: %+v", r)
	}
}

func manualEntry(ip, comment string) WhitelistEntry {
	return WhitelistEntry{EntryType: 0, IP: ip, Comment: comment}
}

func TestManualEntriesSkippedWithReasons(t *testing.T) {
	u, err := NewUnroutableSet(DefaultUnroutableCIDRs)
	if err != nil {
		t.Fatal(err)
	}
	statics, skipped, _ := manualAsStatics([]WhitelistEntry{
		manualEntry("192.168.1.*", ""),
		manualEntry("2001:db8::5", ""),
		manualEntry("10.0.0.0/4", ""),
		manualEntry("192.0.2.0/24", ""),
		manualEntry("203.0.113.0/24", "fqdn-sync:x managed"),
	}, u)
	if len(statics) != 0 {
		t.Errorf("statics = %+v, want none", statics)
	}
	// In sort order (address, then length; unparseable last), not listing order.
	want := []Skipped{
		{Entry: "10.0.0.0/4", Reason: "wider than /8"},
		{Entry: "192.0.2.0/24", Reason: "in the never-authorise list"},
		{Entry: "2001:db8::5", Reason: "bare IPv6 authorises nobody on the source rule: add it by hand if intended"},
		{Entry: "192.168.1.*", Reason: "not an address or CIDR"},
	}
	if !reflect.DeepEqual(skipped, want) {
		t.Errorf("skipped = %+v, want %+v", skipped, want)
	}
	_, skipped, _ = manualAsStatics([]WhitelistEntry{manualEntry("2001:db8::/16", "")}, nil)
	if len(skipped) != 1 || skipped[0].Reason != "wider than /32" {
		t.Errorf("wide IPv6 skipped = %+v", skipped)
	}
}

func TestManualCommentBecomesASafeNote(t *testing.T) {
	note, cut := noteFromComment("Mario &amp; Co")
	if note != "Mario & Co" || cut {
		t.Errorf("note = %q, cut = %v", note, cut)
	}
	note, cut = noteFromComment("  a\tb\nc  ")
	if note != "a b c" || cut {
		t.Errorf("control characters: %q, cut = %v", note, cut)
	}
	long := strings.Repeat("è", 300)
	note, cut = noteFromComment(long)
	if !cut || utf8.RuneCountInString(note) != MaxStaticNoteChars || !strings.HasSuffix(note, "…") {
		t.Errorf("long note: %d runes, cut = %v", utf8.RuneCountInString(note), cut)
	}
	exact := strings.Repeat("x", MaxStaticNoteChars)
	if note, cut = noteFromComment(exact); note != exact || cut {
		t.Errorf("a note of exactly the limit must stay whole")
	}
	u, _ := NewUnroutableSet(nil)
	statics, _, shortened := manualAsStatics([]WhitelistEntry{
		manualEntry("198.51.100.4", "Mario &amp; Co"),
		manualEntry("198.51.100.5", long),
	}, u)
	if len(statics) != 2 || statics[0].Note != "Mario & Co" {
		t.Fatalf("statics = %+v", statics)
	}
	if !reflect.DeepEqual(shortened, []string{"198.51.100.5/32"}) {
		t.Errorf("shortened = %v", shortened)
	}
	if _, err := validateNote(statics[1].Note); err != nil {
		t.Errorf("the cut note must pass validateNote: %v", err)
	}
}

// The edges of the conversion, one table: an empty comment, a bare IPv4-mapped
// IPv6 (skipped as bare IPv6) and a mapped CIDR (stored as the IPv4 it is),
// a note one rune over the limit, a numeric character reference that decodes
// to a control character, and a comment escaped twice (one unescape only).
func TestManualAsStaticsEdgeCases(t *testing.T) {
	u, _ := NewUnroutableSet(nil)
	over := strings.Repeat("x", MaxStaticNoteChars+1)
	cut := strings.Repeat("x", MaxStaticNoteChars-1) + "…"
	for _, c := range []struct {
		name        string
		ip, comment string
		want        []StaticEntry
		skipped     []Skipped
		shortened   []string
	}{
		{name: "empty comment", ip: "198.51.100.4", comment: "",
			want: []StaticEntry{{CIDR: "198.51.100.4/32", Note: ""}}},
		{name: "bare IPv4-mapped IPv6", ip: "::ffff:198.51.100.4", comment: "m",
			skipped: []Skipped{{Entry: "::ffff:198.51.100.4", Reason: bareIPv6CopyReason}}},
		{name: "IPv4-mapped CIDR", ip: "::ffff:198.51.100.0/120", comment: "m",
			want: []StaticEntry{{CIDR: "198.51.100.0/24", Note: "m"}}},
		{name: "one rune over the limit", ip: "198.51.100.4", comment: over,
			want: []StaticEntry{{CIDR: "198.51.100.4/32", Note: cut}}, shortened: []string{"198.51.100.4/32"}},
		{name: "newline as a character reference", ip: "198.51.100.4", comment: "a&#10;b",
			want: []StaticEntry{{CIDR: "198.51.100.4/32", Note: "a b"}}},
		{name: "only a character reference", ip: "198.51.100.4", comment: "&#10;",
			want: []StaticEntry{{CIDR: "198.51.100.4/32", Note: ""}}},
		{name: "escaped twice", ip: "198.51.100.4", comment: "Mario &amp;amp; Co",
			want: []StaticEntry{{CIDR: "198.51.100.4/32", Note: "Mario &amp; Co"}}},
	} {
		statics, skipped, shortened := manualAsStatics([]WhitelistEntry{manualEntry(c.ip, c.comment)}, u)
		if !reflect.DeepEqual(statics, c.want) {
			t.Errorf("%s: statics = %+v, want %+v", c.name, statics, c.want)
		}
		if !reflect.DeepEqual(skipped, c.skipped) {
			t.Errorf("%s: skipped = %+v, want %+v", c.name, skipped, c.skipped)
		}
		if !reflect.DeepEqual(shortened, c.shortened) {
			t.Errorf("%s: shortened = %v, want %v", c.name, shortened, c.shortened)
		}
	}
}

func TestManualDuplicatesCollapse(t *testing.T) {
	u, _ := NewUnroutableSet(nil)
	// Listed /32 first: the note that wins is the first in sort order (the
	// same prefix, then the shorter raw text "198.51.100.4"), not the first
	// Zoraxy happens to list.
	statics, skipped, _ := manualAsStatics([]WhitelistEntry{
		manualEntry("198.51.100.4/32", "vpn"),
		manualEntry("198.51.100.4", "office"),
	}, u)
	if len(skipped) != 0 || !reflect.DeepEqual(statics, []StaticEntry{{CIDR: "198.51.100.4/32", Note: "office"}}) {
		t.Errorf("statics = %+v, skipped = %+v", statics, skipped)
	}
}

// Zoraxy lists a rule's whitelist from a map, so the order changes between
// calls. The conversion, and the fingerprint the confirmation is bound to,
// must not: with one address stored in two spellings with different comments,
// a preview and its confirmation would otherwise keep different notes and the
// confirmation would be refused as stale about half the time.
func TestManualAsStaticsIgnoresListingOrder(t *testing.T) {
	u, _ := NewUnroutableSet(nil)
	long := strings.Repeat("n", MaxStaticNoteChars+5)
	a := []WhitelistEntry{
		manualEntry("198.51.100.4", "office"),
		manualEntry(" 198.51.100.4/32 ", "vpn"),
		manualEntry(" not-an-address ", ""),
		manualEntry("192.168.1.*", ""),
		manualEntry("198.51.100.8/30", long),
		manualEntry("2001:db8::/48", "v6"),
	}
	b := []WhitelistEntry{a[4], a[1], a[3], a[5], a[2], a[0]}
	sa, ka, ca := manualAsStatics(a, u)
	sb, kb, cb := manualAsStatics(b, u)
	if !reflect.DeepEqual(sa, sb) {
		t.Errorf("statics differ:\n%+v\n%+v", sa, sb)
	}
	if !reflect.DeepEqual(ka, kb) {
		t.Errorf("skipped differ:\n%+v\n%+v", ka, kb)
	}
	if !reflect.DeepEqual(ca, cb) {
		t.Errorf("shortened differ: %v vs %v", ca, cb)
	}
	if entriesFingerprint(sa, ka) != entriesFingerprint(sb, kb) {
		t.Error("the fingerprint depends on the listing order")
	}
	wantSkipped := []Skipped{
		{Entry: "192.168.1.*", Reason: "not an address or CIDR"},
		{Entry: "not-an-address", Reason: "not an address or CIDR"},
	}
	if !reflect.DeepEqual(kb, wantSkipped) {
		t.Errorf("skipped = %+v, want %+v", kb, wantSkipped)
	}
	if len(sb) == 0 || sb[0] != (StaticEntry{CIDR: "198.51.100.4/32", Note: "office"}) {
		t.Errorf("statics = %+v, want the bare spelling's note to win", sb)
	}
}

func TestFingerprintIgnoresListingOrder(t *testing.T) {
	u, _ := NewUnroutableSet([]string{"10.255.0.0/16"})
	a := []WhitelistEntry{manualEntry("198.51.100.4", "x"), manualEntry("192.168.1.*", ""), manualEntry("198.51.100.8/30", "y")}
	b := []WhitelistEntry{a[2], a[1], a[0]}
	fp := func(e []WhitelistEntry) string {
		s, k, _ := manualAsStatics(e, u)
		return entriesFingerprint(s, k)
	}
	if fp(a) != fp(b) {
		t.Error("the fingerprint depends on the listing order")
	}
	c := []WhitelistEntry{manualEntry("198.51.100.4", "changed"), a[1], a[2]}
	if fp(a) == fp(c) {
		t.Error("a changed comment must change the fingerprint")
	}
	d := []WhitelistEntry{a[0], manualEntry("192.168.2.*", ""), a[2]}
	if fp(a) == fp(d) {
		t.Error("a changed skipped entry must change the fingerprint")
	}
}

func unpackCfg() *Config {
	cfg := &Config{
		UnroutableCIDRs: []string{},
		Templates: []TemplateConfig{
			{ID: "t_C", Name: "Child", FQDNs: []string{"c.example.net"}},
			{ID: "t_P", Name: "Parent", Templates: []string{"t_C"}, FQDNs: []string{"p.example.net"},
				Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}},
			{ID: "t_Q", Name: "Other", Templates: []string{"t_P"}},
		},
		Rules: []RuleConfig{
			{RuleID: "R", Templates: []string{"t_P", "t_C"}},
			{RuleID: "S", Templates: []string{"t_P"}},
		},
	}
	canonicaliseStatics(cfg)
	return cfg
}

func TestTemplateParentsRulesFirst(t *testing.T) {
	got := templateParents(unpackCfg(), "t_P")
	want := []Target{{Rule: "R"}, {Rule: "S"}, {Template: "t_Q"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parents = %+v, want %+v", got, want)
	}
}

func TestUnpackHereDeduplicatesAndKeepsTheTemplate(t *testing.T) {
	cfg := unpackCfg()
	var report CopyReport
	mustApply(t, cfg, OpUnpackHere("t_P", Target{Rule: "R"}, &report))

	r := cfg.Rules[0]
	if !reflect.DeepEqual(r.Templates, []string{"t_C"}) {
		t.Errorf("R templates = %v, want t_C once and no t_P", r.Templates)
	}
	if !reflect.DeepEqual(r.FQDNs, []string{"p.example.net"}) ||
		!reflect.DeepEqual(r.Static, []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}) {
		t.Errorf("R = %+v, want the template's fqdn and static", r)
	}
	if templateIndex(cfg, "t_P") < 0 || !reflect.DeepEqual(cfg.Rules[1].Templates, []string{"t_P"}) {
		t.Errorf("t_P must stay, and S must still reference it")
	}
	if !reflect.DeepEqual(report.AlreadyPresent.Templates, []string{"t_C"}) {
		t.Errorf("report = %+v, want t_C already present", report)
	}
}

func TestUnpackHereMovesNestedReferencesUp(t *testing.T) {
	cfg := unpackCfg()
	var report CopyReport
	mustApply(t, cfg, OpUnpackHere("t_P", Target{Rule: "S"}, &report))
	if !reflect.DeepEqual(cfg.Rules[1].Templates, []string{"t_C"}) {
		t.Errorf("S templates = %v, want t_C moved up", cfg.Rules[1].Templates)
	}
}

func TestUnpackEverywhereDeletesTheTemplate(t *testing.T) {
	cfg := unpackCfg()
	var report CopyReport
	mustApply(t, cfg, OpUnpackEverywhere("t_P", &report))

	if templateIndex(cfg, "t_P") >= 0 {
		t.Fatal("t_P still exists")
	}
	for _, r := range cfg.Rules {
		if containsString(r.Templates, "t_P") || !containsString(r.FQDNs, "p.example.net") || len(r.Static) != 1 {
			t.Errorf("rule %s = %+v, want the sources and no t_P", r.RuleID, r)
		}
	}
	q := cfg.Templates[templateIndex(cfg, "t_Q")]
	if len(q.Templates) != 1 || q.Templates[0] != "t_C" || !containsString(q.FQDNs, "p.example.net") {
		t.Errorf("t_Q = %+v, want the sources and t_C", q)
	}
	// Three parents, each adds the fqdn and static: nothing lost in the report.
	if len(report.Added.FQDNs) != 3 || len(report.Added.Static) != 3 || len(report.AlreadyPresent.Templates) != 1 {
		t.Errorf("report = %+v, want every parent's outcome merged", report)
	}
}

func TestUnpackEverywhereWithoutParentsJustDeletes(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{{ID: "t_x", Name: "X", FQDNs: []string{"a.example.net"}}}}
	var report CopyReport
	mustApply(t, cfg, OpUnpackEverywhere("t_x", &report))
	if len(cfg.Templates) != 0 {
		t.Errorf("templates = %+v, want none", cfg.Templates)
	}
}

func TestUnpackHereRefusesANonParent(t *testing.T) {
	cfg := unpackCfg()
	var report CopyReport
	before := unpackCfg()
	err := OpUnpackHere("t_Q", Target{Rule: "R"}, &report)(cfg)
	want := `template "Other" is not attached to rule "R"`
	if err == nil || err.Error() != want {
		t.Errorf("err = %v, want %q", err, want)
	}
	if !reflect.DeepEqual(cfg, before) {
		t.Errorf("a refused unpack changed the config:\n%+v\nwant\n%+v", cfg, before)
	}
	if !reflect.DeepEqual(report, CopyReport{}) {
		t.Errorf("a refused unpack reported %+v", report)
	}
}

func TestUnpackChangesNoWhitelist(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_P","name":"Parent","fqdns":["p.example.net"],"static":[{"cidr":"203.0.113.7/32"}]}],
	 "rules":[{"rule_id":"r1","templates":["t_P"],"fqdns":[]},{"rule_id":"r2","templates":["t_P"],"fqdns":[]}]}`)
	client := newFakeClient()
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{"p.example.net": {"198.51.100.2"}}}, 0)
	r.Unroutable, _ = NewUnroutableSet(s.Snapshot().UnroutableCIDRs)
	results := r.All(s.Snapshot(), false)
	if len(client.addedCopy()) == 0 {
		t.Fatal("first cycle added nothing: the fixture proves nothing")
	}
	if !containsString(client.addedCopy(), "203.0.113.7/32") && !containsString(client.addedCopy(), "203.0.113.7") {
		t.Fatalf("first cycle added %v, want the static 203.0.113.7", client.addedCopy())
	}
	before := len(client.addedCopy())

	var report CopyReport
	op := OpUnpackEverywhere("t_P", &report)
	p, err := s.Preview(op, results, client.ListWhitelistIP)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NoWhitelistChange || len(p.Rules) != 0 {
		t.Errorf("preview no change %v, rules %+v", p.NoWhitelistChange, p.Rules)
	}
	if err := s.Apply(op, p.Revision); err != nil {
		t.Fatal(err)
	}
	r.All(s.Snapshot(), false)
	if len(client.addedCopy()) != before || len(client.removedCopy()) != 0 {
		t.Errorf("second cycle added %v removed %v, want nothing", client.addedCopy()[before:], client.removedCopy())
	}
}

func unpackStaticFixture(t *testing.T, raw string) *ConfigStore {
	t.Helper()
	return loadStore(t, `{"unroutable_cidrs":["198.51.100.0/24"],
	 "templates":[{"id":"t_P","name":"Parent","static":[{"cidr":"`+raw+`","note":"kept"}]}],
	 "rules":[{"rule_id":"r1","templates":["t_P"],"fqdns":[]}]}`)
}

func assertUnpackKeeps(t *testing.T, raw string) {
	t.Helper()
	s := unpackStaticFixture(t, raw)
	cfg := s.Snapshot()
	effBefore, _, pb := Flatten(cfg, ruleOf(cfg, "r1"))
	reasonBefore := incompleteReason(cfg, effBefore, pb)

	var report CopyReport
	op := OpUnpackHere("t_P", Target{Rule: "r1"}, &report)
	p, err := s.Preview(op, nil, newFakeClient().ListWhitelistIP)
	if err != nil {
		t.Fatal(err)
	}
	if !p.NoWhitelistChange || len(p.Rules) != 0 {
		t.Errorf("preview no change %v rules %+v", p.NoWhitelistChange, p.Rules)
	}
	if err := s.Apply(op, p.Revision); err != nil {
		t.Fatal(err)
	}
	after := s.Snapshot()
	r := after.Rules[0]
	if len(r.Static) != 1 || r.Static[0].CIDR != raw || r.Static[0].Note != "kept" || len(r.Templates) != 0 {
		t.Errorf("rule = %+v, want the static %q verbatim and no template", r, raw)
	}
	effAfter, _, pa := Flatten(after, ruleOf(after, "r1"))
	if got := incompleteReason(after, effAfter, pa); got != reasonBefore {
		t.Errorf("incomplete reason %q -> %q, want unchanged", reasonBefore, got)
	}
	if len(report.Skipped) != 0 {
		t.Errorf("skipped = %+v, want none", report.Skipped)
	}
}

func TestUnpackKeepsAnUnparseableStatic(t *testing.T) { assertUnpackKeeps(t, "10.1.2.*") }

func TestUnpackKeepsAnUnroutableStatic(t *testing.T) { assertUnpackKeeps(t, "198.51.100.0/24") }

func TestUnpackHereIntoATemplateParent(t *testing.T) {
	cfg := unpackCfg()
	var report CopyReport
	mustApply(t, cfg, OpUnpackHere("t_P", Target{Template: "t_Q"}, &report))
	q := cfg.Templates[templateIndex(cfg, "t_Q")]
	if !reflect.DeepEqual(q.Templates, []string{"t_C"}) || !containsString(q.FQDNs, "p.example.net") || len(q.Static) != 1 {
		t.Errorf("t_Q = %+v, want t_P replaced by its sources and t_C", q)
	}
	if templateIndex(cfg, "t_P") < 0 {
		t.Error("t_P must stay")
	}
}

func TestUnpackEverywhereKeepsEachParentsNoteAndReportsConflicts(t *testing.T) {
	cfg := unpackCfg()
	cfg.Rules[0].Static = []StaticEntry{{CIDR: "203.0.113.7/32", Note: "r-note"}}
	cfg.Rules[1].Static = []StaticEntry{{CIDR: "203.0.113.7/32", Note: "s-note"}}
	var report CopyReport
	mustApply(t, cfg, OpUnpackEverywhere("t_P", &report))
	wantConflicts := []NoteConflict{
		{CIDR: "203.0.113.7/32", Kept: "r-note", Discarded: "office"},
		{CIDR: "203.0.113.7/32", Kept: "s-note", Discarded: "office"},
	}
	if !reflect.DeepEqual(report.NoteConflicts, wantConflicts) {
		t.Errorf("conflicts = %+v, want %+v", report.NoteConflicts, wantConflicts)
	}
	for _, r := range cfg.Rules {
		if len(r.Static) != 1 || r.Static[0].Note == "office" {
			t.Errorf("rule %s = %+v, want its own note kept", r.RuleID, r.Static)
		}
	}
}

func templateFromRuleCfg() *Config {
	cfg := &Config{
		UnroutableCIDRs: []string{},
		Templates:       []TemplateConfig{{ID: "t_x", Name: "Existing"}},
		Rules: []RuleConfig{{RuleID: "R", Templates: []string{"t_x"}, FQDNs: []string{"a.example.net"},
			Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}}},
	}
	canonicaliseStatics(cfg)
	return cfg
}

func TestTemplateFromRuleCopiesOwnSourcesAndManual(t *testing.T) {
	cfg := templateFromRuleCfg()
	before := cfg.Rules[0]
	var report CopyReport
	manual := []StaticEntry{{CIDR: "203.0.113.9/32", Note: "manual"}, {CIDR: "*.example.net", Note: "bad"}}
	op, id := OpTemplateFromRule("R", "  Saved  ", manual, &report)
	mustApply(t, cfg, op)

	if !reflect.DeepEqual(cfg.Rules[0], before) {
		t.Errorf("rule changed: %+v, want %+v", cfg.Rules[0], before)
	}
	i := templateIndex(cfg, id)
	if i < 0 {
		t.Fatalf("template %q not created", id)
	}
	tpl := cfg.Templates[i]
	if tpl.Name != "Saved" || !reflect.DeepEqual(tpl.FQDNs, []string{"a.example.net"}) ||
		!reflect.DeepEqual(tpl.Providers, []string{"cloudflare"}) || !reflect.DeepEqual(tpl.Templates, []string{"t_x"}) {
		t.Errorf("template = %+v", tpl)
	}
	wantStatic := []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}, {CIDR: "203.0.113.9/32", Note: "manual"}}
	if !reflect.DeepEqual(tpl.Static, wantStatic) {
		t.Errorf("statics = %+v, want %+v", tpl.Static, wantStatic)
	}
	if len(report.Skipped) != 1 || report.Skipped[0].Entry != "*.example.net" {
		t.Errorf("skipped = %+v, want the bad manual static", report.Skipped)
	}
}

func TestTemplateFromRuleRefusesADuplicateName(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_x","name":"Existing"}],
	 "rules":[{"rule_id":"R","fqdns":["a.example.net"]}]}`)
	rev := s.Revision()
	var report CopyReport
	op, _ := OpTemplateFromRule("R", "existing", nil, &report)
	err := s.Apply(op, rev)
	if err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("err = %v, want a duplicate-name refusal", err)
	}
	if s.Revision() != rev {
		t.Errorf("revision moved from %s to %s on a refused Op", rev, s.Revision())
	}
	if got := s.Snapshot(); len(got.Templates) != 1 {
		t.Errorf("templates = %+v, want only the existing one", got.Templates)
	}
}

func TestTemplateFromRuleRefusesAnEmptyRule(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"R","fqdns":[]}]}`)
	rev := s.Revision()
	for _, rule := range []string{"R", "unknown"} {
		var report CopyReport
		op, _ := OpTemplateFromRule(rule, "Empty", nil, &report)
		err := s.Apply(op, rev)
		if err == nil || err.Error() != fmt.Sprintf("rule %q has nothing to save", rule) {
			t.Errorf("rule %s: err = %v", rule, err)
		}
	}
	if s.Revision() != rev || len(s.Snapshot().Templates) != 0 {
		t.Errorf("a refused Op consumed a revision or saved a template")
	}
	// Manual statics alone are enough.
	var report CopyReport
	op, id := OpTemplateFromRule("R", "Manual only", []StaticEntry{{CIDR: "203.0.113.9/32", Note: "m"}, {CIDR: "*.example.net"}}, &report)
	if err := s.Apply(op, rev); err != nil {
		t.Fatalf("manual only: %v", err)
	}
	cfg := s.Snapshot()
	i := templateIndex(cfg, id)
	if i < 0 {
		t.Fatalf("template %q not saved", id)
	}
	tpl := cfg.Templates[i]
	if tpl.Name != "Manual only" || !reflect.DeepEqual(tpl.Static, []StaticEntry{{CIDR: "203.0.113.9/32", Note: "m"}}) ||
		len(tpl.FQDNs)+len(tpl.Providers)+len(tpl.Templates) != 0 {
		t.Errorf("template = %+v, want the one valid manual static and nothing else", tpl)
	}
	if !reflect.DeepEqual(report.Added.Static, []StaticEntry{{CIDR: "203.0.113.9/32", Note: "m"}}) ||
		len(report.Skipped) != 1 || report.Skipped[0].Entry != "*.example.net" {
		t.Errorf("report = %+v, want the static added and the bad one skipped", report)
	}
	if len(cfg.Rules[0].Static)+len(cfg.Rules[0].Templates) != 0 {
		t.Errorf("rule = %+v, want it untouched", cfg.Rules[0])
	}
}

// A rule made only of template references still has something to save: the
// template holds the references, and nothing else.
func TestTemplateFromRuleWithOnlyTemplatesHoldsTheReferences(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_a","name":"A","fqdns":["a.example.net"]},{"id":"t_b","name":"B","fqdns":["b.example.net"]}],
	 "rules":[{"rule_id":"R","templates":["t_a","t_b"],"fqdns":[]}]}`)
	var report CopyReport
	op, id := OpTemplateFromRule("R", "Only refs", nil, &report)
	if err := s.Apply(op, s.Revision()); err != nil {
		t.Fatalf("templates only: %v", err)
	}
	cfg := s.Snapshot()
	i := templateIndex(cfg, id)
	if i < 0 {
		t.Fatalf("template %q not saved", id)
	}
	tpl := cfg.Templates[i]
	if !reflect.DeepEqual(tpl.Templates, []string{"t_a", "t_b"}) || len(tpl.FQDNs)+len(tpl.Providers)+len(tpl.Static) != 0 {
		t.Errorf("template = %+v, want the two references and nothing else", tpl)
	}
	if !reflect.DeepEqual(report.Added.Templates, []string{"t_a", "t_b"}) || len(report.Skipped) != 0 {
		t.Errorf("report = %+v", report)
	}
	if !reflect.DeepEqual(cfg.Rules[0].Templates, []string{"t_a", "t_b"}) {
		t.Errorf("rule = %+v, want it unchanged", cfg.Rules[0])
	}
}

func TestTemplateFromRuleRefusesWhenEveryStaticIsSkipped(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":["10.0.0.0/8"],
	 "rules":[{"rule_id":"R","static":[{"cidr":"10.1.2.3/32","note":"inside"}]}]}`)
	rev := s.Revision()
	var report CopyReport
	op, id := OpTemplateFromRule("R", "Nothing left", []StaticEntry{{CIDR: "10.9.9.9/32"}}, &report)
	err := s.Apply(op, rev)
	want := `rule "R" has nothing to save: every static was skipped`
	if err == nil || err.Error() != want {
		t.Fatalf("err = %v, want %q", err, want)
	}
	if s.Revision() != rev {
		t.Errorf("revision moved from %s to %s on a refused Op", rev, s.Revision())
	}
	if templateIndex(s.Snapshot(), id) >= 0 || len(s.Snapshot().Templates) != 0 {
		t.Errorf("templates = %+v, want none", s.Snapshot().Templates)
	}
}

// A template that carries a reference to a template nobody has cannot be
// unpacked: the dangling reference would move up into the parent. The refusal
// names the template being unpacked and says what to do first.
func TestUnpackWithADanglingReferenceExplainsItself(t *testing.T) {
	build := func() *Config {
		return &Config{
			Templates: []TemplateConfig{{ID: "t_P", Name: "Office", Templates: []string{"t_gone"}, FQDNs: []string{"p.example.net"}}},
			Rules:     []RuleConfig{{RuleID: "R", Templates: []string{"t_P"}}},
		}
	}
	for name, op := range map[string]func(*CopyReport) Op{
		"here":       func(r *CopyReport) Op { return OpUnpackHere("t_P", Target{Rule: "R"}, r) },
		"everywhere": func(r *CopyReport) Op { return OpUnpackEverywhere("t_P", r) },
	} {
		cfg := build()
		var report CopyReport
		err := op(&report)(cfg)
		if err == nil {
			t.Fatalf("%s: unpacking a template with a dangling reference was accepted", name)
		}
		for _, want := range []string{`"Office"`, "unknown template", "detach"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: err = %q, want it to contain %q", name, err, want)
			}
		}
	}
}

func TestCopyReportListsADuplicateInTheSourceAsAlreadyPresent(t *testing.T) {
	// Documented on CopyReport: one line per source entry, so a value the
	// source lists twice is Added once and AlreadyPresent after.
	cfg := &Config{}
	var report CopyReport
	mustApply(t, cfg, OpCopySources(SourceSet{FQDNs: []string{"a.example.net", "a.example.net"}}, Target{Rule: "B"}, &report))
	if !reflect.DeepEqual(report.Added.FQDNs, []string{"a.example.net"}) ||
		!reflect.DeepEqual(report.AlreadyPresent.FQDNs, []string{"a.example.net"}) {
		t.Errorf("report = %+v", report)
	}
	if !reflect.DeepEqual(cfg.Rules[0].FQDNs, []string{"a.example.net"}) {
		t.Errorf("target = %+v, want the value once", cfg.Rules[0].FQDNs)
	}
}

func TestOwnSourcesRefusesAnEmptyTarget(t *testing.T) {
	cfg := &Config{Rules: []RuleConfig{{RuleID: "A", FQDNs: []string{"a.example.net"}}}}
	for _, tg := range []Target{{}, {Rule: "  "}} {
		_, err := ownSources(cfg, tg)
		if err == nil || !strings.Contains(err.Error(), "target is empty") {
			t.Errorf("ownSources(%+v) err = %v, want the empty-target refusal", tg, err)
		}
	}
}

func TestManualSkipsAnEntryOnce(t *testing.T) {
	_, skipped, _ := manualAsStatics([]WhitelistEntry{
		manualEntry("192.168.1.*", "first"),
		manualEntry(" 192.168.1.* ", "second"),
		manualEntry("not-an-ip", ""),
	}, nil)
	want := []Skipped{
		{Entry: "192.168.1.*", Reason: "not an address or CIDR"},
		{Entry: "not-an-ip", Reason: "not an address or CIDR"},
	}
	if !reflect.DeepEqual(skipped, want) {
		t.Errorf("skipped = %+v, want %+v", skipped, want)
	}
}

func TestManualPaddedBareIPv6IsSkippedAsBareIPv6(t *testing.T) {
	// zoraxyCanMatch is asked about the entry as stored, as the jobs do; a
	// padded bare IPv6 is still the bare-IPv6 skip, a padded IPv4 still converts.
	statics, skipped, _ := manualAsStatics([]WhitelistEntry{
		manualEntry(" 2001:db8::5", ""),
		manualEntry(" 203.0.113.9 ", ""),
	}, nil)
	if len(skipped) != 1 || skipped[0].Entry != "2001:db8::5" || skipped[0].Reason != bareIPv6CopyReason {
		t.Errorf("skipped = %+v", skipped)
	}
	if len(statics) != 1 || statics[0].CIDR != "203.0.113.9/32" {
		t.Errorf("statics = %+v", statics)
	}
}

func TestTemplateFromAnUnknownRuleHoldsOnlyTheManualStatics(t *testing.T) {
	// A rule the config does not know is a Zoraxy rule with no sources of its
	// own: the template is the manual statics alone (intended).
	cfg := &Config{}
	var report CopyReport
	op, id := OpTemplateFromRule("zoraxy-only", "Manual", []StaticEntry{{CIDR: "203.0.113.9/32", Note: "m"}}, &report)
	mustApply(t, cfg, op)
	tpl := cfg.Templates[templateIndex(cfg, id)]
	if !reflect.DeepEqual(tpl.Static, []StaticEntry{{CIDR: "203.0.113.9/32", Note: "m"}}) ||
		len(tpl.FQDNs)+len(tpl.Providers)+len(tpl.Templates) != 0 {
		t.Errorf("template = %+v", tpl)
	}
}
