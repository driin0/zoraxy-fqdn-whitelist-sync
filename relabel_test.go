package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func cidrSet(cidrs ...string) map[string]bool {
	out := map[string]bool{}
	for _, c := range cidrs {
		out[c] = true
	}
	return out
}

func TestRelabelTarget(t *testing.T) {
	const c = "203.0.113.7/32"
	cases := []struct {
		name   string
		owner  string
		w      Wants
		want   string
		wantOK bool
	}{
		{
			name:  "owner gone from the rule",
			owner: "old.example.com",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
			want: "home.example.com", wantOK: true,
		},
		{
			name:  "owner resolved without the address",
			owner: "a.example.com",
			w: Wants{
				First:   map[string]string{c: "b.example.com"},
				Sources: cidrSet("a.example.com", "b.example.com"),
				Known:   map[string]map[string]bool{"a.example.com": cidrSet("203.0.113.9/32"), "b.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
			want: "b.example.com", wantOK: true,
		},
		{
			name:  "owner failed to resolve: its state is unknown",
			owner: "a.example.com",
			w: Wants{
				First:   map[string]string{c: "b.example.com"},
				Sources: cidrSet("a.example.com", "b.example.com"),
				Known:   map[string]map[string]bool{"b.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
		},
		{
			name:  "owner still wants it beside another",
			owner: "a.example.com",
			w: Wants{
				First:   map[string]string{c: "b.example.com"},
				Sources: cidrSet("a.example.com", "b.example.com"),
				Known:   map[string]map[string]bool{"a.example.com": cidrSet(c), "b.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
		},
		{
			name:  "static removed and an FQDN wants it",
			owner: ReservedOwner,
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
			want: "home.example.com", wantOK: true,
		},
		{
			name:  "static not among the effective statics any more",
			owner: ReservedOwner,
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com", ReservedOwner),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet("198.51.100.0/24")},
			},
			want: "home.example.com", wantOK: true,
		},
		{
			name:  "FQDN gone and a static wants it",
			owner: "gone.example.com",
			w: Wants{
				First:   map[string]string{c: ReservedOwner},
				Sources: cidrSet(ReservedOwner),
				Known:   map[string]map[string]bool{ReservedOwner: cidrSet(c)},
			},
			want: ReservedOwner, wantOK: true,
		},
		{
			name:  "no other wanter: the entry is revoked as before",
			owner: "gone.example.com",
			w: Wants{
				First:   map[string]string{},
				Sources: cidrSet(),
				Known:   map[string]map[string]bool{ReservedOwner: cidrSet()},
			},
		},
		{
			name:  "empty owner counts as no longer wanted",
			owner: "",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
			want: "home.example.com", wantOK: true,
		},
		{
			name:  "owner is the first wanter",
			owner: "home.example.com",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
		},
		{
			name:  "provider whose current ranges do not cover it",
			owner: "cloudflare",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("cloudflare", "home.example.com"),
				Known:   map[string]map[string]bool{"cloudflare": cidrSet("104.16.0.0/13"), "home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
			want: "home.example.com", wantOK: true,
		},
		{
			name:  "provider without ranges: its state is unknown",
			owner: "cloudflare",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("cloudflare", "home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
			},
		},
		{
			name:  "frozen rule: a missing template may still want it",
			owner: "old.example.com",
			w: Wants{
				First:   map[string]string{c: "home.example.com"},
				Sources: cidrSet("home.example.com"),
				Known:   map[string]map[string]bool{"home.example.com": cidrSet(c), ReservedOwner: cidrSet()},
				Frozen:  true,
			},
		},
		{
			name:  "zero Wants (no cycle) relabels nothing",
			owner: "old.example.com",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := relabelTarget(tc.owner, c, tc.w)
			if got != tc.want || ok != tc.wantOK {
				t.Errorf("relabelTarget(%q) = (%q, %v), want (%q, %v)", tc.owner, got, ok, tc.want, tc.wantOK)
			}
		})
	}
}

func storedComment(t *testing.T, client *fakeClient, rule, ip string) string {
	t.Helper()
	for _, e := range client.entries[rule] {
		if e.IP == ip {
			return e.Comment
		}
	}
	t.Fatalf("no entry %q in %+v", ip, client.entries[rule])
	return ""
}

// The marker names a source that left the rule; another source wants the
// address. One cycle re-adds the same key with the new marker and removes
// nothing; the next one does nothing.
func TestReconcileRelabelsAMarkerWhoseSourceLeft(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	r := NewReconciler(client, resolver, 0)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}}

	res := r.Rule(rule)
	if !reflect.DeepEqual(client.addedCopy(), []string{"203.0.113.7/32"}) {
		t.Errorf("add calls = %v, want one re-add of the same key", client.addedCopy())
	}
	if len(client.removedCopy()) != 0 {
		t.Errorf("remove calls = %v, want none: a relabel never removes", client.removedCopy())
	}
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:home.example.com" {
		t.Errorf("comment = %q, want fqdn-sync:home.example.com", got)
	}
	if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) || len(res.Added) != 0 || len(res.Errors) != 0 {
		t.Errorf("Relabelled %v Added %v Errors %v, want one relabel and nothing else", res.Relabelled, res.Added, res.Errors)
	}

	res = r.Rule(rule)
	if len(client.addedCopy()) != 1 || len(client.removedCopy()) != 0 || len(res.Relabelled) != 0 {
		t.Errorf("second cycle wrote: adds %v removes %v relabelled %v, want nothing", client.addedCopy(), client.removedCopy(), res.Relabelled)
	}
}

// What adoption kept after a static's marker is the operator's original
// comment, byte for byte as Zoraxy stored it: a relabel rewrites only the
// owner token, so the text survives and a later release or rollback can give
// it back. The owner the plugin then reads is the new one, in the loop and in
// the entries view, and the next cycle writes nothing.
func TestReconcileRelabelKeepsTheTextAfterTheMarker(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:static Mario &amp; Co"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	r := NewReconciler(client, resolver, 0)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}}
	res := r.Rule(rule)
	got := storedComment(t, client, "default", "203.0.113.7/32")
	if got != "fqdn-sync:home.example.com Mario &amp; Co" {
		t.Errorf("comment = %q, want the new marker and the original text unchanged", got)
	}
	if len(res.Relabelled) != 1 || len(client.removedCopy()) != 0 {
		t.Errorf("Relabelled %v removes %v", res.Relabelled, client.removedCopy())
	}
	if owner, rest, ok := parseMarker(got); !ok || owner != "home.example.com" || rest != "Mario &amp; Co" {
		t.Errorf("parseMarker(%q) = (%q, %q, %v), want the new owner and the text", got, owner, rest, ok)
	}
	res = r.Rule(rule)
	if len(client.addedCopy()) != 1 || len(res.Relabelled) != 0 || len(res.Errors) != 0 {
		t.Errorf("second cycle: adds %v relabelled %v errors %v, want nothing", client.addedCopy(), res.Relabelled, res.Errors)
	}
	view := AnalyseRule("default", client.entries["default"], nil, &res, rule)
	e := entryByIP(t, view, "203.0.113.7/32")
	if !e.Managed || e.Owner != "home.example.com" || e.RelabelTo != "" {
		t.Errorf("entries view: managed %v owner %q relabel_to %q, want managed by home.example.com, nothing pending", e.Managed, e.Owner, e.RelabelTo)
	}
}

// The separator and the text are copied as stored, not re-spaced or trimmed.
func TestRelabelledComment(t *testing.T) {
	for _, tc := range []struct{ in, to, want string }{
		{"fqdn-sync:static", "a.example.com", "fqdn-sync:a.example.com"},
		{"fqdn-sync:", "static", "fqdn-sync:static"},
		{"fqdn-sync:static Mario &amp; Co", "a.example.com", "fqdn-sync:a.example.com Mario &amp; Co"},
		{"fqdn-sync:old.example.com  two  spaces ", "static", "fqdn-sync:static  two  spaces "},
	} {
		if got := relabelledComment(tc.in, tc.to); got != tc.want {
			t.Errorf("relabelledComment(%q, %q) = %q, want %q", tc.in, tc.to, got, tc.want)
		}
	}
}

func TestReconcileRelabelsToStaticWhenTheFQDNResolvesElsewhere(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.9"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{
		RuleID: "default", FQDNs: []string{"a.example.com"},
		Static: []StaticEntry{{CIDR: "203.0.113.7/32"}},
	})
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:static" {
		t.Errorf("comment = %q, want fqdn-sync:static", got)
	}
	if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) || !reflect.DeepEqual(res.Added, []string{"203.0.113.9/32"}) {
		t.Errorf("Relabelled %v Added %v", res.Relabelled, res.Added)
	}
	if len(client.removedCopy()) != 0 {
		t.Errorf("removes %v, want none", client.removedCopy())
	}
}

func TestReconcileKeepsTheMarkerOfAFailingFQDN(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &mixedResolver{
		m:    map[string][]string{"b.example.com": {"203.0.113.7"}},
		errs: map[string]error{"a.example.com": networkErr()},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, resolver, time.Hour, &clock)
	res := r.Rule(RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com", "b.example.com"}})
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:a.example.com" {
		t.Errorf("comment = %q, want the failing FQDN's marker kept", got)
	}
	if len(res.Relabelled) != 0 || len(client.addedCopy()) != 0 {
		t.Errorf("Relabelled %v adds %v, want none", res.Relabelled, client.addedCopy())
	}
	// Without grace the answer is still unknown: no relabel either.
	r = NewReconciler(client, resolver, 0)
	res = r.Rule(RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com", "b.example.com"}})
	if len(res.Relabelled) != 0 || len(client.addedCopy()) != 0 {
		t.Errorf("without grace: Relabelled %v adds %v, want none", res.Relabelled, client.addedCopy())
	}
}

func TestReconcileKeepsTheMarkerWhileItsSourceStillWantsIt(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"203.0.113.7"}, "b.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"b.example.com", "a.example.com"}})
	if len(res.Relabelled) != 0 || len(client.addedCopy()) != 0 {
		t.Errorf("Relabelled %v adds %v, want none: the named source still wants it", res.Relabelled, client.addedCopy())
	}
}

func TestReconcileDoesNotRelabelOnAFrozenRule(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}, Incomplete: true})
	if len(res.Relabelled) != 0 || len(client.addedCopy()) != 0 {
		t.Errorf("Relabelled %v adds %v, want none on an incomplete rule", res.Relabelled, client.addedCopy())
	}
}

func TestReconcileNeverRelabelsAManualEntry(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}})
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "old.example.com" {
		t.Errorf("comment = %q, want the manual comment untouched", got)
	}
	if len(res.Relabelled) != 0 || len(client.addedCopy()) != 0 {
		t.Errorf("Relabelled %v adds %v, want none", res.Relabelled, client.addedCopy())
	}
}

// A failed relabel is a cycle error, removes nothing, and is retried.
func TestReconcileRetriesAFailedRelabel(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	r := NewReconciler(client, resolver, 0)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}}

	client.addErr = errors.New("zoraxy said no")
	res := r.Rule(rule)
	found := false
	for _, e := range res.Errors {
		if strings.HasPrefix(e, "relabel 203.0.113.7/32: ") && strings.Contains(e, "zoraxy said no") {
			found = true
		}
	}
	if !found {
		t.Errorf("Errors = %v, want a relabel error", res.Errors)
	}
	if len(res.Relabelled) != 0 || len(client.removedCopy()) != 0 {
		t.Errorf("Relabelled %v removes %v, want none", res.Relabelled, client.removedCopy())
	}
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:old.example.com" {
		t.Errorf("comment = %q, want the old marker kept", got)
	}

	client.addErr = nil
	res = r.Rule(rule)
	if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) {
		t.Errorf("retry: Relabelled %v, want the relabel", res.Relabelled)
	}
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:home.example.com" {
		t.Errorf("retry: comment = %q", got)
	}
}

// The panel reads the reconciler's own predicate: an entry the loop would
// relabel carries relabel_to, one whose source still wants it does not.
func TestAnalyseRuleCarriesTheRelabelTarget(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com"},
		{EntryType: 1, IP: "203.0.113.8/32", Comment: "fqdn-sync:a.example.com"},
		{EntryType: 1, IP: "203.0.113.9/32", Comment: "home.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{
		"home.example.com": {"203.0.113.7", "203.0.113.8", "203.0.113.9"},
		"a.example.com":    {"203.0.113.8"},
	}}
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com", "a.example.com"}}
	// The write fails, so the listing still shows the old marker.
	client.addErr = errors.New("down")
	res := NewReconciler(client, resolver, 0).Rule(rule)
	view := AnalyseRule("default", client.entries["default"], nil, &res, rule)

	if got := entryByIP(t, view, "203.0.113.7/32").RelabelTo; got != "home.example.com" {
		t.Errorf("gone owner: RelabelTo = %q, want home.example.com", got)
	}
	if got := entryByIP(t, view, "203.0.113.8/32").RelabelTo; got != "" {
		t.Errorf("owner still wants it: RelabelTo = %q, want none", got)
	}
	if got := entryByIP(t, view, "203.0.113.9/32").RelabelTo; got != "" {
		t.Errorf("manual entry: RelabelTo = %q, want none", got)
	}
}

// A name that answers NXDOMAIN is known to want nothing: the plugin already
// fails closed on it, so a marker naming it moves to the next wanter.
func TestRelabelTargetNXDOMAINOwner(t *testing.T) {
	const c = "203.0.113.7/32"
	w := Wants{
		First:   map[string]string{c: "b.example.com"},
		Sources: cidrSet("a.example.com", "b.example.com"),
		Known:   map[string]map[string]bool{"a.example.com": cidrSet(), "b.example.com": cidrSet(c), ReservedOwner: cidrSet()},
	}
	if got, ok := relabelTarget("a.example.com", c, w); !ok || got != "b.example.com" {
		t.Errorf("relabelTarget = (%q, %v), want (b.example.com, true)", got, ok)
	}
}

func TestReconcileRelabelsAMarkerWhoseNameAnswersNXDOMAIN(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &mixedResolver{
		m:    map[string][]string{"b.example.com": {"203.0.113.7"}},
		errs: map[string]error{"a.example.com": notFoundErr()},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, resolver, time.Hour, &clock)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com", "b.example.com"}}

	res := r.Rule(rule)
	if !reflect.DeepEqual(client.addedCopy(), []string{"203.0.113.7/32"}) || len(client.removedCopy()) != 0 {
		t.Errorf("adds %v removes %v, want one re-add and no remove", client.addedCopy(), client.removedCopy())
	}
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:b.example.com" {
		t.Errorf("comment = %q, want fqdn-sync:b.example.com", got)
	}
	if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) {
		t.Errorf("Relabelled = %v", res.Relabelled)
	}
	res = r.Rule(rule)
	if len(client.addedCopy()) != 1 || len(client.removedCopy()) != 0 || len(res.Relabelled) != 0 {
		t.Errorf("second cycle: adds %v removes %v relabelled %v, want quiet", client.addedCopy(), client.removedCopy(), res.Relabelled)
	}
}

// The loop relabels only entries stored in canonical form (3a rewrites a
// legacy one itself), so the view does not promise a relabel on one.
func TestAnalyseRuleNoRelabelOnALegacyStoredForm(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}}
	client.addErr = errors.New("down")
	res := NewReconciler(client, resolver, 0).Rule(rule)
	view := AnalyseRule("default", client.entries["default"], nil, &res, rule)
	if got := entryByIP(t, view, "203.0.113.7").RelabelTo; got != "" {
		t.Errorf("legacy stored form: RelabelTo = %q, want none", got)
	}
}
