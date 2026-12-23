package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func ipEntry(ip, comment string) WhitelistEntry {
	return WhitelistEntry{EntryType: 1, IP: ip, Comment: comment}
}

func findingCodes(e EntryView) []string {
	var out []string
	for _, f := range e.Findings {
		out = append(out, f.Code)
	}
	return out
}

func entryByIP(t *testing.T, v RuleView, ip string) EntryView {
	t.Helper()
	for _, e := range v.Entries {
		if e.IP == ip {
			return e
		}
	}
	t.Fatalf("no entry %q in %+v", ip, v.Entries)
	return EntryView{}
}

func TestAnalyseClassifiesManagedAndManual(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{
		"203.0.113.7/32":  "home.example.com",
		"173.245.48.0/20": "cloudflare",
		"198.51.100.1/32": "weird owner!",
	}}
	ips := []WhitelistEntry{
		ipEntry("203.0.113.7/32", MarkerPrefix+"home.example.com"),
		ipEntry("173.245.48.0/20", MarkerPrefix+"cloudflare"),
		ipEntry("198.51.100.1/32", MarkerPrefix+"weird!"),
		ipEntry("192.0.2.9", "router casa"),
	}
	v := AnalyseRule("r", ips, nil, res, RuleConfig{})
	if !v.Analysed {
		t.Fatal("Analysed must be true with a result")
	}
	cases := map[string][3]string{ // ip -> managed, owner, kind
		"203.0.113.7/32":  {"true", "home.example.com", "fqdn"},
		"173.245.48.0/20": {"true", "cloudflare", "provider"},
		"198.51.100.1/32": {"true", "weird!", "unknown"},
		"192.0.2.9":       {"false", "", ""},
	}
	for ip, want := range cases {
		e := entryByIP(t, v, ip)
		got := [3]string{"false", e.Owner, e.OwnerKind}
		if e.Managed {
			got[0] = "true"
		}
		if got != want {
			t.Errorf("%s: got %v, want %v", ip, got, want)
		}
	}
	if e := entryByIP(t, v, "192.0.2.9"); e.Canonical != "192.0.2.9/32" {
		t.Errorf("canonical = %q", e.Canonical)
	}
}

func TestAnalyseFlagsManualDuplicate(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{"203.0.113.7/32": "home.example.com"}}
	v := AnalyseRule("r", []WhitelistEntry{ipEntry("203.0.113.7/32", "mine")}, nil, res, RuleConfig{})
	e := v.Entries[0]
	if len(e.Findings) != 1 || e.Findings[0].Code != "manual_duplicate" || e.Findings[0].Detail != "home.example.com" {
		t.Fatalf("findings = %+v", e.Findings)
	}
}

func TestAnalyseMatchesAcrossSpellings(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{
		"2001:db8::/32":  "provider",
		"203.0.113.7/32": "v4.example.com",
	}}
	v := AnalyseRule("r", []WhitelistEntry{ipEntry("2001:DB8:0:0::/32", ""), ipEntry("203.0.113.7", "")}, nil, res, RuleConfig{})
	for _, ip := range []string{"2001:DB8:0:0::/32", "203.0.113.7"} {
		if got := findingCodes(entryByIP(t, v, ip)); !reflect.DeepEqual(got, []string{"manual_duplicate"}) {
			t.Errorf("%s: codes = %v", ip, got)
		}
	}
}

// A bare IPv6 address is matched by neither of Zoraxy's matchers, so a manual
// one authorises nothing: the plugin adds its own /128 beside it, and the view
// says what Zoraxy needs instead of calling it a duplicate.
func TestAnalyseFlagsBareIPv6(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{"2001:db8::1/128": "v6.example.com", "8.8.4.4/32": "v4.example.com"}}
	ips := []WhitelistEntry{
		ipEntry("2001:DB8::1", ""),
		ipEntry("2001:db8::1/128", MarkerPrefix+"v6.example.com"),
		ipEntry("::ffff:8.8.4.4", ""),
		ipEntry("2001:db8::9", ""), // wanted by nobody: still unmatched
	}
	for _, r := range []*ReconcileResult{res, nil} {
		v := AnalyseRule("r", ips, nil, r, RuleConfig{})
		for ip, want := range map[string]Finding{
			"2001:DB8::1":    {"bare_ipv6", "2001:db8::1/128"},
			"::ffff:8.8.4.4": {"bare_ipv6", "8.8.4.4/32"},
			"2001:db8::9":    {"bare_ipv6", "2001:db8::9/128"},
		} {
			if got := entryByIP(t, v, ip).Findings; !reflect.DeepEqual(got, []Finding{want}) {
				t.Errorf("%s (result %v): findings = %+v, want [%+v]", ip, r != nil, got, want)
			}
		}
		if got := entryByIP(t, v, "2001:db8::1/128").Findings; len(got) != 0 {
			t.Errorf("the plugin's /128: findings = %+v", got)
		}
	}
}

func TestAnalyseFlagsContainedEntries(t *testing.T) {
	ips := []WhitelistEntry{ipEntry("10.0.0.0/24", ""), ipEntry("10.0.0.5/32", ""), ipEntry("10.0.0.0/24", "dup")}
	v := AnalyseRule("r", ips, nil, nil, RuleConfig{})
	var inner EntryView
	for _, e := range v.Entries {
		if e.IP == "10.0.0.5/32" {
			inner = e
		}
		if e.IP == "10.0.0.0/24" && len(e.Findings) != 0 {
			t.Errorf("equal prefixes are not strictly contained: %+v", e.Findings)
		}
	}
	if len(inner.Findings) != 1 || inner.Findings[0] != (Finding{"contained", "10.0.0.0/24"}) {
		t.Fatalf("findings = %+v", inner.Findings)
	}
}

func TestAnalyseFlagsPendingRemoval(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{}}
	ips := []WhitelistEntry{ipEntry("203.0.113.7/32", MarkerPrefix+"gone.example.com"), ipEntry("192.0.2.1", "manual")}
	v := AnalyseRule("r", ips, nil, res, RuleConfig{})
	if got := findingCodes(entryByIP(t, v, "203.0.113.7/32")); !reflect.DeepEqual(got, []string{"pending_removal"}) {
		t.Fatalf("managed codes = %v", got)
	}
	if got := findingCodes(entryByIP(t, v, "192.0.2.1")); len(got) != 0 {
		t.Fatalf("manual codes = %v", got)
	}
}

func TestAnalyseFlagsRestored(t *testing.T) {
	res := &ReconcileResult{
		Desired:  map[string]string{"203.0.113.7/32": "home.example.com"},
		Restored: []RestoredEvent{{CIDR: "203.0.113.7/32", Owner: "home.example.com", At: "2026-12-19T10:00:00Z"}},
	}
	v := AnalyseRule("r", []WhitelistEntry{ipEntry("203.0.113.7/32", MarkerPrefix+"home.example.com")}, nil, res, RuleConfig{})
	f := v.Entries[0].Findings
	if len(f) != 1 || f[0] != (Finding{"restored", "2026-12-19T10:00:00Z"}) {
		t.Fatalf("findings = %+v", f)
	}
}

func TestAnalyseListsWildcardsAsNotAnalysed(t *testing.T) {
	res := &ReconcileResult{Desired: map[string]string{}}
	v := AnalyseRule("r", []WhitelistEntry{ipEntry("192.168.1.*", "lan")}, nil, res, RuleConfig{})
	e := v.Entries[0]
	if e.Canonical != "" || len(e.Findings) != 1 || e.Findings[0].Code != "not_analysed" {
		t.Fatalf("entry = %+v", e)
	}
}

func TestAnalyseDecodesStoredComments(t *testing.T) {
	v := AnalyseRule("r",
		[]WhitelistEntry{ipEntry("192.0.2.1", "Mario &amp; Co &#34;nuovo&#34;")},
		[]WhitelistEntry{{EntryType: 2, CC: "IT", Comment: "a &amp; b"}}, nil, RuleConfig{})
	if got := v.Entries[0].Comment; got != `Mario & Co "nuovo"` {
		t.Errorf("comment = %q", got)
	}
	if got := v.Countries[0]; got != (CountryView{CC: "IT", Comment: "a & b"}) {
		t.Errorf("country = %+v", got)
	}
}

func TestAnalyseBeforeFirstCycle(t *testing.T) {
	ips := []WhitelistEntry{ipEntry("203.0.113.7/32", MarkerPrefix+"x.example.com"), ipEntry("10.0.0.0/8", ""), ipEntry("10.1.1.1", "")}
	for name, res := range map[string]*ReconcileResult{"nil": nil, "listfailed": {ListFailed: true, Desired: map[string]string{}}} {
		v := AnalyseRule("r", ips, nil, res, RuleConfig{Incomplete: true})
		if v.Analysed {
			t.Errorf("%s: Analysed must be false", name)
		}
		if !v.Incomplete {
			t.Errorf("%s: Incomplete not carried", name)
		}
		for _, e := range v.Entries {
			for _, c := range findingCodes(e) {
				if c != "contained" {
					t.Errorf("%s: %s has finding %s", name, e.IP, c)
				}
			}
		}
		if got := findingCodes(entryByIP(t, v, "10.1.1.1")); !reflect.DeepEqual(got, []string{"contained"}) {
			t.Errorf("%s: contained missing: %v", name, got)
		}
	}
}

func TestAnalyseSortsEntries(t *testing.T) {
	ips := []WhitelistEntry{
		ipEntry("zzz*", ""), ipEntry("10.0.0.0/24", ""), ipEntry("2001:db8::1", ""),
		ipEntry("10.0.0.0/8", ""), ipEntry("9.9.9.9", ""), ipEntry("aaa*", ""),
	}
	cs := []WhitelistEntry{{CC: "US"}, {CC: "IT"}}
	v := AnalyseRule("r", ips, cs, nil, RuleConfig{})
	var got []string
	for _, e := range v.Entries {
		got = append(got, e.IP)
	}
	want := []string{"9.9.9.9", "10.0.0.0/8", "10.0.0.0/24", "2001:db8::1", "aaa*", "zzz*"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order = %v, want %v", got, want)
	}
	if v.Countries[0].CC != "IT" || v.Countries[1].CC != "US" {
		t.Errorf("countries = %+v", v.Countries)
	}
}

// Two spellings of one address tie on the prefix; Zoraxy lists them in map
// order. The view orders them by their stored text, so the rows (each with
// its own Adopt) do not swap between polls.
func TestAnalyseOrdersTwoSpellingsStably(t *testing.T) {
	for _, ips := range [][]WhitelistEntry{
		{ipEntry("10.40.0.7/32", "back"), ipEntry("10.40.0.7", "front")},
		{ipEntry("10.40.0.7", "front"), ipEntry("10.40.0.7/32", "back")},
	} {
		v := AnalyseRule("r", ips, nil, nil, RuleConfig{})
		if len(v.Entries) != 2 || v.Entries[0].IP != "10.40.0.7" || v.Entries[1].IP != "10.40.0.7/32" {
			t.Errorf("order = %+v, want 10.40.0.7 then 10.40.0.7/32", v.Entries)
		}
	}
}

// A rule's entries are listed whatever the state; the state says why the
// findings that need a desired set are or are not there.
func TestAnalyseReportsItsState(t *testing.T) {
	ips := []WhitelistEntry{ipEntry("203.0.113.7/32", MarkerPrefix+"x.example.com")}
	withSources := RuleConfig{FQDNs: []string{"x.example.com"}}
	for _, tc := range []struct {
		name string
		res  *ReconcileResult
		rule RuleConfig
		want string
	}{
		{"result", &ReconcileResult{Desired: map[string]string{}}, withSources, StateAnalysed},
		{"empty rule with a result", &ReconcileResult{Desired: map[string]string{}}, RuleConfig{}, StateAnalysed},
		{"list failed", &ReconcileResult{ListFailed: true, Desired: map[string]string{}}, withSources, StateListFailed},
		{"no result, sources", nil, withSources, StateBeforeFirstCycle},
		{"no result, provider only", nil, RuleConfig{Providers: []string{"cloudflare"}}, StateBeforeFirstCycle},
		{"no result, no sources", nil, RuleConfig{}, StateNoSources},
	} {
		v := AnalyseRule("r", ips, nil, tc.res, tc.rule)
		if v.State != tc.want || v.Analysed != (tc.want == StateAnalysed) {
			t.Errorf("%s: state = %q analysed = %v, want %q", tc.name, v.State, v.Analysed, tc.want)
		}
		if len(v.Entries) != 1 || v.Entries[0].Owner != "x.example.com" {
			t.Errorf("%s: entries = %+v", tc.name, v.Entries)
		}
	}
}

func TestAnalyseNamesTheStaticOwner(t *testing.T) {
	ips := []WhitelistEntry{ipEntry("10.0.0.0/24", MarkerPrefix+ReservedOwner), ipEntry("203.0.113.7/32", MarkerPrefix+"x.example.com")}
	v := AnalyseRule("r", ips, nil, nil, RuleConfig{})
	e := entryByIP(t, v, "10.0.0.0/24")
	if !e.Managed || e.Owner != ReservedOwner || e.OwnerKind != "static" {
		t.Errorf("entry = %+v, want owner kind static", e)
	}
	if got := entryByIP(t, v, "203.0.113.7/32").OwnerKind; got != "fqdn" {
		t.Errorf("fqdn owner kind = %q", got)
	}
}

func TestAnalyseARuleWithOnlyStaticsHasSources(t *testing.T) {
	v := AnalyseRule("r", nil, nil, nil, RuleConfig{Static: []StaticEntry{{CIDR: "10.0.0.1"}}})
	if v.State != StateBeforeFirstCycle {
		t.Errorf("state = %q, want %q", v.State, StateBeforeFirstCycle)
	}
}

func viewOf(t *testing.T, cfg *Config, rule RuleConfig, ips []WhitelistEntry, res *ReconcileResult) RuleView {
	t.Helper()
	eff, origins, _ := Flatten(cfg, rule)
	return AnalyseRuleVia("r", ips, nil, res, eff, origins)
}

func TestAnalyseNamesWhoWantsAnEntryNow(t *testing.T) {
	cfg := &Config{}
	rule := RuleConfig{FQDNs: []string{"home.example.com"}, Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "10.0.0.1"}}}
	res := &ReconcileResult{Desired: map[string]string{
		"203.0.113.7/32":  "home.example.com",
		"173.245.48.0/20": "cloudflare",
		"10.0.0.1/32":     ReservedOwner,
	}}
	ips := []WhitelistEntry{
		// Marked as the old owner, now wanted by home.example.com.
		ipEntry("203.0.113.7/32", MarkerPrefix+"old.example.com"),
		ipEntry("173.245.48.0/20", MarkerPrefix+"cloudflare"),
		ipEntry("10.0.0.1/32", MarkerPrefix+ReservedOwner),
		ipEntry("192.0.2.9/32", MarkerPrefix+"gone.example.com"),
	}
	v := viewOf(t, cfg, rule, ips, res)
	for ip, want := range map[string]string{
		"203.0.113.7/32": "home.example.com", "173.245.48.0/20": "cloudflare",
		"10.0.0.1/32": ReservedOwner, "192.0.2.9/32": "",
	} {
		e := entryByIP(t, v, ip)
		if e.WantedBy != want {
			t.Errorf("%s wanted_by = %q, want %q", ip, e.WantedBy, want)
		}
		if want != "" && !reflect.DeepEqual(e.Via, []string{"rule"}) {
			t.Errorf("%s via = %v, want [rule]", ip, e.Via)
		}
		if want == "" && len(e.Via) != 0 {
			t.Errorf("%s via = %v, want none", ip, e.Via)
		}
	}
	if e := entryByIP(t, v, "203.0.113.7/32"); e.Owner != "old.example.com" {
		t.Errorf("owner = %q: the marker owner must stay apart from wanted_by", e.Owner)
	}
	if b, _ := json.Marshal(entryByIP(t, v, "192.0.2.9/32")); !strings.Contains(string(b), `"via":[]`) {
		t.Errorf("via must be an array: %s", b)
	}
}

func TestAnalyseShowsTemplatePaths(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "t_l", Name: "Lavoro", Templates: []string{"t_a"}, FQDNs: []string{"l.example.com"}},
		{ID: "t_a", Name: "Lavoro Amm", FQDNs: []string{"amm.example.com", "both.example.com"}},
	}}
	rule := RuleConfig{Templates: []string{"t_l"}, FQDNs: []string{"both.example.com"}}
	res := &ReconcileResult{Desired: map[string]string{
		"203.0.113.1/32": "amm.example.com", "203.0.113.2/32": "both.example.com", "203.0.113.3/32": "l.example.com",
	}}
	ips := []WhitelistEntry{
		ipEntry("203.0.113.1/32", ""), ipEntry("203.0.113.2/32", ""), ipEntry("203.0.113.3/32", ""),
	}
	v := viewOf(t, cfg, rule, ips, res)
	for ip, want := range map[string][]string{
		"203.0.113.1/32": {"Lavoro → Lavoro Amm"},
		"203.0.113.2/32": {"rule", "Lavoro → Lavoro Amm"},
		"203.0.113.3/32": {"Lavoro"},
	} {
		if got := entryByIP(t, v, ip).Via; !reflect.DeepEqual(got, want) {
			t.Errorf("%s via = %v, want %v", ip, got, want)
		}
	}
}

// A rule whose sources all come from templates is not "without sources".
func TestAnalyseDecidesNoSourcesOnTheEffectiveRule(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{{ID: "t_a", Name: "A", FQDNs: []string{"a.example.com"}}}}
	if v := viewOf(t, cfg, RuleConfig{Templates: []string{"t_a"}}, nil, nil); v.State != StateBeforeFirstCycle {
		t.Errorf("state = %q, want before_first_cycle", v.State)
	}
	if v := viewOf(t, cfg, RuleConfig{}, nil, nil); v.State != StateNoSources {
		t.Errorf("state = %q, want no_sources", v.State)
	}
}

// When the marker's owner still wants the address but is not the first
// source that does, the view carries the owner's own paths beside the
// wanting source's, so the panel can say how the owner reaches the rule.
func TestAnalyseCarriesTheOwnersOwnPaths(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Lavoro", FQDNs: []string{"tpl.example.com"}}}}
	rule := RuleConfig{FQDNs: []string{"home.example.com"}, Templates: []string{"t_aaaaaaaaaa"}}
	res := &ReconcileResult{Desired: map[string]string{"203.0.113.7/32": "home.example.com", "203.0.113.8/32": "home.example.com"}}
	ips := []WhitelistEntry{
		ipEntry("203.0.113.7/32", MarkerPrefix+"tpl.example.com"),
		ipEntry("203.0.113.8/32", MarkerPrefix+"home.example.com"),
	}
	v := viewOf(t, cfg, rule, ips, res)
	e := entryByIP(t, v, "203.0.113.7/32")
	if !reflect.DeepEqual(e.Via, []string{"rule"}) || !reflect.DeepEqual(e.OwnerVia, []string{"Lavoro"}) {
		t.Errorf("via %v owner_via %v, want [rule] and [Lavoro]", e.Via, e.OwnerVia)
	}
	same := entryByIP(t, v, "203.0.113.8/32")
	if b, _ := json.Marshal(same); !strings.Contains(string(b), `"owner_via":[]`) {
		t.Errorf("owner_via must be an empty array when the owner is the wanting source: %s", b)
	}
}
