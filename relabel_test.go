package main

import (
	"errors"
	"fmt"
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

// A marker whose source left moves to a source whose state is known before
// one that only keeps the address through its grace window, whatever the rule
// order: the static wants it for certain, the failing FQDN may not any more.
func TestReconcileRelabelPrefersAKnownWanterOverAnFQDNInGrace(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &mixedResolver{
		m:    map[string][]string{"a.example.com": {"203.0.113.7"}, "old.example.com": {"203.0.113.7"}},
		errs: map[string]error{},
	}
	clock := time.Unix(1_700_000_000, 0)
	r := graceReconciler(client, resolver, time.Hour, &clock)
	// Cycle 1: both names want the address; the marker stays on old.
	if res := r.Rule(RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com", "old.example.com"}}); len(res.Relabelled) != 0 {
		t.Fatalf("cycle 1 relabelled %v", res.Relabelled)
	}
	// Cycle 2: old leaves the rule, a static takes the address, and
	// a.example.com, first in rule order, fails inside its grace window.
	resolver.errs["a.example.com"] = networkErr()
	clock = clock.Add(time.Minute)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com"}, Static: []StaticEntry{{CIDR: "203.0.113.7/32"}}}
	res := r.Rule(rule)
	if _, inGrace := res.Grace["a.example.com"]; !inGrace {
		t.Fatalf("a.example.com not in grace: %+v", res.Grace)
	}
	if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:static" {
		t.Errorf("comment = %q, want fqdn-sync:static", got)
	}
	if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) || len(client.removedCopy()) != 0 {
		t.Errorf("Relabelled %v removes %v", res.Relabelled, client.removedCopy())
	}
	view := AnalyseRule("default", client.entries["default"], nil, &res, rule)
	if e := entryByIP(t, view, "203.0.113.7/32"); e.Owner != ReservedOwner || e.RelabelTo != "" {
		t.Errorf("entries view: owner %q relabel_to %q", e.Owner, e.RelabelTo)
	}
	// With no known wanter, the FQDN in grace is still the target.
	w := Wants{
		First:   map[string]string{"203.0.113.7/32": "a.example.com"},
		Sources: cidrSet("a.example.com"),
		Known:   map[string]map[string]bool{ReservedOwner: cidrSet()},
	}
	if to, ok := relabelTarget("old.example.com", "203.0.113.7/32", w); !ok || to != "a.example.com" {
		t.Errorf("only a grace wanter: relabelTarget = (%q, %v)", to, ok)
	}
}

// Two stored forms of one address, both marked for a source that left: the
// same cycle rewrites every one of them, in either listing order, so no form
// keeps naming the source gone until a later cycle.
func TestReconcileRelabelsEveryStoredFormOfTheAddress(t *testing.T) {
	for _, order := range [][]string{{"203.0.113.7", "203.0.113.7/32"}, {"203.0.113.7/32", "203.0.113.7"}} {
		client := newFakeClient()
		for _, ip := range order {
			client.entries["default"] = append(client.entries["default"],
				WhitelistEntry{EntryType: 1, IP: ip, Comment: "fqdn-sync:old.example.com"})
		}
		resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
		NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}})
		for _, e := range client.entries["default"] {
			if owner, _, _ := parseMarker(e.Comment); owner != "home.example.com" {
				t.Errorf("listed %v: %s still says %q", order, e.IP, e.Comment)
			}
		}
		if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:home.example.com" {
			t.Errorf("listed %v: /32 comment = %q", order, got)
		}
	}
}

// listedInBothOrders runs check on a fresh client holding entries listed as
// given, then listed in reverse: Zoraxy lists a map, so either order happens.
func listedInBothOrders(t *testing.T, entries []WhitelistEntry, check func(t *testing.T, client *fakeClient)) {
	t.Helper()
	for _, reversed := range []bool{false, true} {
		list := append([]WhitelistEntry(nil), entries...)
		if reversed {
			for i, j := 0, len(list)-1; i < j; i, j = i+1, j-1 {
				list[i], list[j] = list[j], list[i]
			}
		}
		client := newFakeClient()
		client.entries["default"] = list
		name := "canonical listed first"
		if reversed {
			name = "canonical listed last"
		}
		t.Run(name, func(t *testing.T) { check(t, client) })
	}
}

// An adopted canonical entry and a marked legacy spelling of it: the cycle
// removes the legacy one and never writes the canonical key, so the
// operator's text after the marker survives byte for byte, whichever form
// Zoraxy lists last.
func TestReconcileNeverOverwritesAnAdoptedCommentWhileCleaningALegacyDuplicate(t *testing.T) {
	const adopted = "fqdn-sync:static office printer"
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: adopted},
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:static"},
	}, func(t *testing.T, client *fakeClient) {
		r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
		rule := RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "203.0.113.7/32"}}}
		res := r.Rule(rule)
		if got := storedComment(t, client, "default", "203.0.113.7/32"); got != adopted {
			t.Errorf("comment = %q, want %q", got, adopted)
		}
		if len(client.addedCopy()) != 0 || !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) || len(res.Relabelled) != 0 {
			t.Errorf("adds %v Removed %v Relabelled %v, want only the legacy form removed", client.addedCopy(), res.Removed, res.Relabelled)
		}
		if len(client.entries["default"]) != 1 {
			t.Errorf("entries = %+v", client.entries["default"])
		}
		res = r.Rule(rule)
		if len(client.addedCopy())+len(res.Removed)+len(res.Relabelled)+len(res.Errors) != 0 {
			t.Errorf("second cycle: adds %v %+v", client.addedCopy(), res)
		}
	})
}

// An admin's canonical entry and a marked legacy spelling: as before, the
// legacy one goes and the admin's entry is not touched.
func TestReconcileRemovesAMarkedLegacySpellingBesideAnAdminEntry(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "office"},
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:static"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(
			RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "203.0.113.7/32"}}})
		if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "office" {
			t.Errorf("admin comment = %q", got)
		}
		if len(client.addedCopy()) != 0 || !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) {
			t.Errorf("adds %v Removed %v", client.addedCopy(), res.Removed)
		}
	})
}

// A relabel on an address stored twice rewrites only the owner token of the
// canonical entry, keeping its text, and the legacy spelling goes.
func TestReconcileRelabelKeepsTheTextBesideALegacyDuplicate(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7/32", Comment: "fqdn-sync:old.example.com Mario &amp; Co"},
		{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:old.example.com"},
	}, func(t *testing.T, client *fakeClient) {
		resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"203.0.113.7"}}}
		res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}})
		if got := storedComment(t, client, "default", "203.0.113.7/32"); got != "fqdn-sync:home.example.com Mario &amp; Co" {
			t.Errorf("comment = %q", got)
		}
		if !reflect.DeepEqual(res.Relabelled, []string{"203.0.113.7/32"}) || !reflect.DeepEqual(res.Removed, []string{"203.0.113.7"}) || len(res.Added) != 0 {
			t.Errorf("Relabelled %v Removed %v Added %v", res.Relabelled, res.Removed, res.Added)
		}
	})
}

// Only legacy marked spellings of a wanted address are listed, one carrying
// an adopted entry's text after the marker: 3a writes the canonical key with
// that text, byte for byte (separator included), under the owner that wants
// the address now, and 3b then removes the legacy spellings. Whichever order
// Zoraxy lists them in, the same text is kept, and the next cycle writes
// nothing.
func TestReconcileCarriesTheTextOfALegacyOnlySpelling(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::7", Comment: "fqdn-sync:static  office &amp; printer"},
		{EntryType: 1, IP: "fd00:0:0::7/128", Comment: "fqdn-sync:static"},
	}, func(t *testing.T, client *fakeClient) {
		r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
		rule := RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "fd00::7/128"}}}
		res := r.Rule(rule)
		if got, want := storedComment(t, client, "default", "fd00::7/128"), "fqdn-sync:static  office &amp; printer"; got != want {
			t.Errorf("comment = %q, want %q", got, want)
		}
		if !reflect.DeepEqual(res.Added, []string{"fd00::7/128"}) || len(res.Errors) != 0 {
			t.Errorf("Added %v Errors %v", res.Added, res.Errors)
		}
		if len(client.entries["default"]) != 1 {
			t.Errorf("entries = %+v, want only the canonical key", client.entries["default"])
		}
		res = r.Rule(rule)
		if len(res.Added)+len(res.Removed)+len(res.Relabelled)+len(res.Errors) != 0 {
			t.Errorf("second cycle: %+v", res)
		}
	})
}

// Legacy spellings with different texts: the one kept is that of the first
// stored form, by byte order, that has text ("fd00:0:0::9/128" sorts before
// "fd00::9"), in either listing order, under the owner that wants the
// address now (an FQDN here, the legacy markers naming another).
func TestReconcileCarriesOneLegacyTextWhateverTheOrder(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::9", Comment: "fqdn-sync:old.example.com later"},
		{EntryType: 1, IP: "fd00:0:0::9/128", Comment: "fqdn-sync:old.example.com kept"},
		{EntryType: 1, IP: "fd00:0::9/128", Comment: "fqdn-sync:old.example.com"},
	}, func(t *testing.T, client *fakeClient) {
		resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"fd00::9"}}}
		res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}})
		if got, want := storedComment(t, client, "default", "fd00::9/128"), "fqdn-sync:home.example.com kept"; got != want {
			t.Errorf("comment = %q, want %q", got, want)
		}
		if len(res.Errors) != 0 || len(client.entries["default"]) != 1 {
			t.Errorf("Errors %v entries %+v", res.Errors, client.entries["default"])
		}
	})
}

// Every relabel gets a log line naming the entry, the rule and both owners,
// the rule and the owners quoted (they come from Zoraxy); a cycle with no
// relabel is silent.
func TestReconcileLogsEveryRelabel(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "10.42.0.5/32", Comment: "fqdn-sync:old.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"10.42.0.5"}}}
	r := NewReconciler(client, resolver, 0)
	var lines []string
	r.Logf = func(format string, args ...any) { lines = append(lines, fmt.Sprintf(format, args...)) }
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}}
	r.Rule(rule)
	want := []string{"relabel 10.42.0.5/32 on rule \"default\": \"old.example.com\" -> \"home.example.com\"\n"}
	if !reflect.DeepEqual(lines, want) {
		t.Errorf("log = %q, want %q", lines, want)
	}
	lines = nil
	r.Rule(rule)
	if len(lines) != 0 {
		t.Errorf("a cycle with no relabel logged %q", lines)
	}
}

// The canonical key is marked with no text and a legacy marked spelling of
// it carries an adopted entry's text: before 3b removes the legacy spelling,
// the canonical key is rewritten once with that text, byte for byte, under
// its own owner. Whichever order Zoraxy lists them in; the next cycle writes
// nothing.
func TestReconcileCarriesLegacyTextOntoABareCanonicalMarker(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::7/128", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "fd00::7", Comment: "fqdn-sync:static  office &amp; printer"},
	}, func(t *testing.T, client *fakeClient) {
		r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
		rule := RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "fd00::7/128"}}}
		res := r.Rule(rule)
		if got, want := storedComment(t, client, "default", "fd00::7/128"), "fqdn-sync:static  office &amp; printer"; got != want {
			t.Errorf("comment = %q, want %q", got, want)
		}
		if !reflect.DeepEqual(client.addedCopy(), []string{"fd00::7/128"}) || !reflect.DeepEqual(res.Removed, []string{"fd00::7"}) || len(res.Errors) != 0 {
			t.Errorf("adds %v Removed %v Errors %v, want one rewrite and the legacy spelling removed", client.addedCopy(), res.Removed, res.Errors)
		}
		res = r.Rule(rule)
		if len(client.addedCopy()) != 1 || len(res.Removed)+len(res.Relabelled)+len(res.Errors) != 0 {
			t.Errorf("second cycle: adds %v %+v", client.addedCopy(), res)
		}
	})
}

// The same, while the canonical key is relabelled on the same cycle: its new
// owner, and the legacy spelling's text.
func TestReconcileCarriesLegacyTextThroughARelabel(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::8/128", Comment: "fqdn-sync:old.example.com"},
		{EntryType: 1, IP: "fd00::8", Comment: "fqdn-sync:old.example.com Mario"},
	}, func(t *testing.T, client *fakeClient) {
		resolver := &fakeResolver{m: map[string][]string{"home.example.com": {"fd00::8"}}}
		res := NewReconciler(client, resolver, 0).Rule(RuleConfig{RuleID: "default", FQDNs: []string{"home.example.com"}})
		if got, want := storedComment(t, client, "default", "fd00::8/128"), "fqdn-sync:home.example.com Mario"; got != want {
			t.Errorf("comment = %q, want %q", got, want)
		}
		if len(client.entries["default"]) != 1 || len(res.Errors) != 0 {
			t.Errorf("entries %+v Errors %v", client.entries["default"], res.Errors)
		}
	})
}

// A canonical key that already has text is never written for a legacy
// spelling's text: its own text stays, the legacy spelling goes.
func TestReconcileKeepsTheCanonicalTextOverALegacyOne(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::9/128", Comment: "fqdn-sync:static mine"},
		{EntryType: 1, IP: "fd00::9", Comment: "fqdn-sync:static other"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(
			RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "fd00::9/128"}}})
		if got := storedComment(t, client, "default", "fd00::9/128"); got != "fqdn-sync:static mine" {
			t.Errorf("comment = %q", got)
		}
		if len(client.addedCopy()) != 0 || !reflect.DeepEqual(res.Removed, []string{"fd00::9"}) {
			t.Errorf("adds %v Removed %v", client.addedCopy(), res.Removed)
		}
	})
}

// The canonical key keeps its own text over a legacy spelling's different
// one: the spelling still goes, and the cycle says whose text was not kept,
// in the same family of notes as the manual-entry case below. Equal text, or
// none after the spelling's marker, loses nothing and says nothing.
func TestReconcileNotesADroppedLegacyTextBesideACanonicalOne(t *testing.T) {
	rule := RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "fd00::9/128"}}}
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::9/128", Comment: "fqdn-sync:static mine"},
		{EntryType: 1, IP: "fd00::9", Comment: "fqdn-sync:static Mario &amp; co"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(rule)
		if !reflect.DeepEqual(res.Removed, []string{"fd00::9"}) {
			t.Errorf("Removed = %v", res.Removed)
		}
		want := []string{`removed the marked spelling fd00::9 of fd00::9/128: the text after its marker ("Mario & co") was not kept, the entry keeps its own ("mine")`}
		if !reflect.DeepEqual(res.Notes, want) {
			t.Errorf("Notes = %q, want %q", res.Notes, want)
		}
	})
	for _, legacy := range []string{"fqdn-sync:static mine", "fqdn-sync:static   mine ", "fqdn-sync:static"} {
		listedInBothOrders(t, []WhitelistEntry{
			{EntryType: 1, IP: "fd00::9/128", Comment: "fqdn-sync:static mine"},
			{EntryType: 1, IP: "fd00::9", Comment: legacy},
		}, func(t *testing.T, client *fakeClient) {
			res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(rule)
			if !reflect.DeepEqual(res.Removed, []string{"fd00::9"}) || len(res.Notes) != 0 {
				t.Errorf("legacy %q: Removed %v Notes %q, want the spelling removed and no note", legacy, res.Removed, res.Notes)
			}
		})
	}
	// A bare canonical key and two spellings with different texts: one text
	// is carried onto the key, the other spelling's is the one not kept.
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00::9/128", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "fd00:0:0::9", Comment: "fqdn-sync:static first"},
		{EntryType: 1, IP: "fd00::9", Comment: "fqdn-sync:static second"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(rule)
		if got := storedComment(t, client, "default", "fd00::9/128"); got != "fqdn-sync:static first" {
			t.Errorf("comment = %q", got)
		}
		want := []string{`removed the marked spelling fd00::9 of fd00::9/128: the text after its marker ("second") was not kept, the entry keeps its own ("first")`}
		if !reflect.DeepEqual(res.Notes, want) {
			t.Errorf("Notes = %q, want %q", res.Notes, want)
		}
	})
	// The same with no canonical key listed: 3a writes it with one text.
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "fd00:0:0::9", Comment: "fqdn-sync:static first"},
		{EntryType: 1, IP: "fd00::9", Comment: "fqdn-sync:static second"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(rule)
		if got := storedComment(t, client, "default", "fd00::9/128"); got != "fqdn-sync:static first" {
			t.Errorf("comment = %q", got)
		}
		want := []string{`removed the marked spelling fd00::9 of fd00::9/128: the text after its marker ("second") was not kept, the entry keeps its own ("first")`}
		if !reflect.DeepEqual(res.Notes, want) {
			t.Errorf("Notes = %q, want %q", res.Notes, want)
		}
	})
}

// The canonical key is the operator's own (unmarked) entry: it is never
// written, the marked legacy spelling still goes, and when that spelling had
// text after its marker the cycle says so in its notes rather than drop it
// unsaid.
func TestReconcileNotesALegacyTextBesideAnAdminCanonical(t *testing.T) {
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "10.43.0.7/32", Comment: "office"},
		{EntryType: 1, IP: "10.43.0.7", Comment: "fqdn-sync:static lab bench"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(
			RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "10.43.0.7/32"}}})
		if got := storedComment(t, client, "default", "10.43.0.7/32"); got != "office" {
			t.Errorf("admin comment = %q", got)
		}
		if len(client.addedCopy()) != 0 || !reflect.DeepEqual(res.Removed, []string{"10.43.0.7"}) {
			t.Errorf("adds %v Removed %v", client.addedCopy(), res.Removed)
		}
		want := []string{`removed the marked spelling 10.43.0.7 beside the manual entry 10.43.0.7/32: the text after its marker ("lab bench") was not carried, the manual entry's comment stays`}
		if !reflect.DeepEqual(res.Notes, want) {
			t.Errorf("Notes = %q, want %q", res.Notes, want)
		}
	})
	// No text after the marker: nothing to say.
	listedInBothOrders(t, []WhitelistEntry{
		{EntryType: 1, IP: "10.43.0.8/32", Comment: "office"},
		{EntryType: 1, IP: "10.43.0.8", Comment: "fqdn-sync:static"},
	}, func(t *testing.T, client *fakeClient) {
		res := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0).Rule(
			RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "10.43.0.8/32"}}})
		if len(res.Notes) != 0 {
			t.Errorf("Notes = %q, want none", res.Notes)
		}
	})
}

// The rewrite that carries a legacy text fails: the legacy spelling, and so
// the text, stays; the error is reported and the next cycle carries it.
func TestReconcileKeepsTheLegacySpellingWhenTheCarryFails(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "fd00::7/128", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "fd00::7", Comment: "fqdn-sync:static office"},
	}
	r := NewReconciler(client, &fakeResolver{m: map[string][]string{}}, 0)
	rule := RuleConfig{RuleID: "default", Static: []StaticEntry{{CIDR: "fd00::7/128"}}}
	client.addErr = errors.New("zoraxy said no")
	res := r.Rule(rule)
	if len(client.removedCopy()) != 0 || len(res.Errors) != 1 || !strings.HasPrefix(res.Errors[0], "carry the text of fd00::7 to fd00::7/128: ") {
		t.Errorf("removes %v Errors %v, want nothing removed and the carry reported", client.removedCopy(), res.Errors)
	}
	client.addErr = nil
	r.Rule(rule)
	if got := storedComment(t, client, "default", "fd00::7/128"); got != "fqdn-sync:static office" || len(client.entries["default"]) != 1 {
		t.Errorf("after the retry: comment %q entries %+v", got, client.entries["default"])
	}
}

// Only a legacy spelling is listed, and the first source in rule order that
// wants the address is an FQDN keeping it through its grace window, while a
// static, whose state is known, wants it too. The canonical key 3a writes is
// marked like a relabel would mark it: by the first source known to want the
// address, so the static, with the spelling's text carried after it. The next
// cycle writes nothing, so the marker does not flip back.
func TestReconcileMarksACarriedKeyWithTheFirstKnownSource(t *testing.T) {
	for _, tc := range []struct{ legacy, want string }{
		{"fqdn-sync:a.example.com office", "fqdn-sync:static office"},
		{"fqdn-sync:a.example.com", "fqdn-sync:static"},
	} {
		client := newFakeClient()
		client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "10.20.0.7", Comment: tc.legacy}}
		clock := time.Unix(1_700_000_000, 0)
		r := graceReconciler(client, &failingResolver{err: networkErr()}, time.Hour, &clock)
		rule := RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com"}, Static: []StaticEntry{{CIDR: "10.20.0.7"}}}

		res := r.Rule(rule)

		if res.Grace["a.example.com"] == "" {
			t.Fatalf("%q: Grace = %v, want a.example.com in its grace window", tc.legacy, res.Grace)
		}
		if got := storedComment(t, client, "default", "10.20.0.7/32"); got != tc.want {
			t.Errorf("%q: comment = %q, want %q", tc.legacy, got, tc.want)
		}
		if !reflect.DeepEqual(res.Removed, []string{"10.20.0.7"}) || len(client.entries["default"]) != 1 {
			t.Errorf("%q: Removed %v entries %+v, want the spelling replaced by the key", tc.legacy, res.Removed, client.entries["default"])
		}
		adds := len(client.addedCopy())
		res = r.Rule(rule)
		if len(client.addedCopy()) != adds || len(res.Relabelled)+len(res.Removed) != 0 {
			t.Errorf("%q: second cycle wrote: adds %v %+v", tc.legacy, client.addedCopy(), res)
		}
	}
}
