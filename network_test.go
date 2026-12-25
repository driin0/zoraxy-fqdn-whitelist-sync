package main

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

const (
	routerV4  = "198.51.100.7"
	routerV6  = "2a00:1:2:3::1"
	routerNet = "2a00:1:2:3::/64"
)

func netRule(on bool) RuleConfig {
	return RuleConfig{RuleID: "r1", FQDNs: []FQDNEntry{{Name: "router.example.com", IPv6Network: on}}}
}

func stored(c *fakeClient, rule string) []string {
	out := []string{}
	for _, e := range c.entries[rule] {
		out = append(out, e.IP)
	}
	sort.Strings(out)
	return out
}

func wantStored(t *testing.T, c *fakeClient, want ...string) {
	t.Helper()
	sort.Strings(want)
	if got := stored(c, "r1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("whitelist = %v, want %v", got, want)
	}
}

func netReconciler(t *testing.T, unroutable ...string) (*Reconciler, *fakeClient, *fakeResolver) {
	t.Helper()
	client := newFakeClient()
	client.entries = map[string][]WhitelistEntry{}
	res := &fakeResolver{m: map[string][]string{"router.example.com": {routerV4, routerV6}}, fail: map[string]bool{}}
	r := NewReconciler(client, res, time.Hour)
	r.Logf = nil
	set, err := NewUnroutableSet(unroutable)
	if err != nil {
		t.Fatal(err)
	}
	r.Unroutable = set
	return r, client, res
}

func TestIPv6NetworkAuthorisesTheSlash64AndFollowsIt(t *testing.T) {
	r, client, res := netReconciler(t)
	r.Rule(netRule(false))
	wantStored(t, client, routerV4+"/32", routerV6+"/128")

	got := r.Rule(netRule(true))
	wantStored(t, client, routerV4+"/32", routerNet)
	if n := got.Networks["router.example.com"]; !reflect.DeepEqual(n, map[string]string{routerV6: routerNet}) {
		t.Errorf("Networks = %v", n)
	}
	if len(got.Restored) != 0 || len(got.Errors) != 0 {
		t.Errorf("restored %v, errors %v", got.Restored, got.Errors)
	}
	if again := r.Rule(netRule(true)); len(again.Added)+len(again.Removed)+len(again.Relabelled) != 0 {
		t.Errorf("a second cycle wrote: %+v", again)
	}

	res.m["router.example.com"] = []string{routerV4, "2a00:9:9:9::1"}
	r.Rule(netRule(true))
	wantStored(t, client, routerV4+"/32", "2a00:9:9:9::/64")

	r.Rule(netRule(false))
	wantStored(t, client, routerV4+"/32", "2a00:9:9:9::1/128")
}

func TestIPv6NetworkOfTwoAddressesOnOneNetworkIsOneEntry(t *testing.T) {
	r, client, res := netReconciler(t)
	res.m["router.example.com"] = []string{routerV6, "2a00:1:2:3::2"}
	r.Rule(netRule(true))
	wantStored(t, client, routerNet)
}

// The never-authorise list wins over the option: the address alone is let in,
// and none at all when it is the address that is listed.
func TestIPv6NetworkOverlappingUnroutableFallsBackToTheAddress(t *testing.T) {
	r, client, _ := netReconciler(t, "2a00:1:2:3::bad/128")
	got := r.Rule(netRule(true))
	wantStored(t, client, routerV4+"/32", routerV6+"/128")
	if len(got.Notes) != 1 || !strings.Contains(got.Notes[0], "overlaps unroutable_cidrs") {
		t.Errorf("notes = %v", got.Notes)
	}

	r, client, _ = netReconciler(t, routerV6)
	r.Rule(netRule(true))
	wantStored(t, client, routerV4+"/32")
}

// While DNS fails, grace holds what was authorised and widens nothing.
func TestIPv6NetworkUnderGrace(t *testing.T) {
	cases := []struct {
		name          string
		before, after bool
		restart       bool
		want          []string
	}{
		{"network kept", true, true, false, []string{routerV4 + "/32", routerNet}},
		{"network kept after a restart", true, true, true, []string{routerV4 + "/32", routerNet}},
		{"turned on: not widened until DNS answers", false, true, false, []string{routerV4 + "/32", routerV6 + "/128"}},
		{"turned on after a restart", false, true, true, []string{routerV4 + "/32", routerV6 + "/128"}},
		{"turned off: narrowed to the known address", true, false, false, []string{routerV4 + "/32", routerV6 + "/128"}},
		{"turned off after a restart: the address is not known", true, false, true, []string{routerV4 + "/32"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, client, res := netReconciler(t)
			r.Rule(netRule(c.before))
			if c.restart {
				r = NewReconciler(client, res, time.Hour)
				r.Logf = nil
			}
			res.fail["router.example.com"] = true
			for i := 0; i < 3; i++ {
				r.Rule(netRule(c.after))
				wantStored(t, client, c.want...)
			}
			res.fail["router.example.com"] = false
			r.Rule(netRule(c.after))
			if c.after {
				wantStored(t, client, routerV4+"/32", routerNet)
			} else {
				wantStored(t, client, routerV4+"/32", routerV6+"/128")
			}
		})
	}
}

func TestIPv6NetworkUnderGraceWhenOnlyTheIPv6LookupFails(t *testing.T) {
	r, client, _ := netReconciler(t)
	r.Rule(netRule(true))
	r.Resolver = &stubResolver{ips: []string{routerV4}, err: missing(familyIPv6)}
	for i := 0; i < 3; i++ {
		r.Rule(netRule(true))
		wantStored(t, client, routerV4+"/32", routerNet)
	}
	r.Rule(netRule(false))
	wantStored(t, client, routerV4+"/32", routerV6+"/128")
}

// One lookup serves every rule, each in the form it wants.
func TestIPv6NetworkIsPerRule(t *testing.T) {
	r, client, res := netReconciler(t)
	cfg := &Config{Rules: []RuleConfig{netRule(true), netRule(false)}}
	cfg.Rules[1].RuleID = "r2"
	for i := 0; i < 2; i++ {
		r.All(cfg, false)
		wantStored(t, client, routerV4+"/32", routerNet)
		if got := stored(client, "r2"); !reflect.DeepEqual(got, []string{routerV4 + "/32", routerV6 + "/128"}) {
			t.Errorf("r2 = %v", got)
		}
		res.fail["router.example.com"] = true
	}
}

// netConfig: the template holds the name without the option, the rule with it.
func netConfig(own, tpl bool) *Config {
	return &Config{Schema: CurrentSchema, IntervalSeconds: 30, UnroutableCIDRs: []string{},
		Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Sites", FQDNs: []FQDNEntry{{Name: "router.example.com", IPv6Network: tpl}}}},
		Rules: []RuleConfig{{RuleID: "r1", Templates: []string{"t_aaaaaaaaaa"},
			FQDNs: []FQDNEntry{{Name: "router.example.com", IPv6Network: own}}}}}
}

func TestIPv6NetworkIsJoinedAcrossTheRuleAndItsTemplates(t *testing.T) {
	for _, own := range []bool{false, true} {
		for _, tpl := range []bool{false, true} {
			cfg := netConfig(own, tpl)
			eff, _, _ := Flatten(cfg, cfg.Rules[0])
			if len(eff.FQDNs) != 1 || eff.FQDNs[0].IPv6Network != (own || tpl) {
				t.Errorf("own %v, template %v: %+v", own, tpl, eff.FQDNs)
			}
			if cfg.Rules[0].FQDNs[0].IPv6Network != own || cfg.Templates[0].FQDNs[0].IPv6Network != tpl {
				t.Error("Flatten changed the config")
			}
		}
	}
}

// Whatever moves a source, what the rule authorises stays the same.
func TestMovesKeepTheIPv6Network(t *testing.T) {
	refs := SourceRefs{FQDNs: []string{"router.example.com"}}
	owner := Target{Rule: "r1"}
	report := &CopyReport{}
	move, _ := OpSourcesToTemplate(owner, refs, "t_aaaaaaaaaa", "", true, report)
	for name, op := range map[string]Op{
		"move to the template": move,
		"unpack here":          OpUnpackHere("t_aaaaaaaaaa", owner, &CopyReport{}),
		"unpack everywhere":    OpUnpackEverywhere("t_aaaaaaaaaa", &CopyReport{}),
	} {
		for _, own := range []bool{false, true} {
			cfg := netConfig(own, !own)
			if err := op(cfg); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			if eff, _, _ := Flatten(cfg, cfg.Rules[0]); len(eff.FQDNs) != 1 || !eff.FQDNs[0].IPv6Network {
				t.Errorf("%s, own %v: the network was lost: %+v", name, own, eff.FQDNs)
			}
		}
	}
	// A copy that turns the option on says so.
	cfg := netConfig(false, false)
	if err := OpCopySources(SourceSet{FQDNs: []FQDNEntry{{Name: "router.example.com", IPv6Network: true}}}, owner, report)(cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.Rules[0].FQDNs[0].IPv6Network || len(report.Added.FQDNs) != 1 || len(report.AlreadyPresent.FQDNs) != 0 {
		t.Errorf("copy: %+v, report %+v", cfg.Rules[0].FQDNs, report)
	}
}

func TestANetworkTheTemplateDoesNotBringIsNoDuplicate(t *testing.T) {
	for _, c := range []struct {
		own, tpl bool
		want     int
	}{{false, false, 1}, {false, true, 1}, {true, true, 1}, {true, false, 0}} {
		cfg := netConfig(c.own, c.tpl)
		same, _ := Duplicates(cfg, Target{Rule: "r1"}, "t_aaaaaaaaaa")
		if len(same) != c.want {
			t.Errorf("own %v, template %v: duplicates %v", c.own, c.tpl, same)
		}
		err := OpAbsorb(Target{Rule: "r1"}, "t_aaaaaaaaaa", SourceRefs{FQDNs: []string{"router.example.com"}})(cfg)
		if (err == nil) != (c.want == 1) {
			t.Errorf("own %v, template %v: absorb = %v", c.own, c.tpl, err)
		}
	}
}

func TestIPv6NetworkSurvivesSaveExportAndImport(t *testing.T) {
	cfg := netConfig(true, false)
	file, err := BuildExport(cfg, "all", "", "", nil, time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(b), `"ipv6_network":true`) != 1 {
		t.Errorf("the export holds the option other than once, where it is on: %s", b)
	}
	back, err := ParseImport(b)
	if err != nil {
		t.Fatal(err)
	}
	clean, _, _ := back.Sanitise(nil)
	if !clean.Rules[0].FQDNs[0].IPv6Network || clean.Templates[0].FQDNs[0].IPv6Network {
		t.Errorf("import: rule %+v, template %+v", clean.Rules[0].FQDNs, clean.Templates[0].FQDNs)
	}
	a, c := cfg.Templates[0], cloneTemplate(cfg.Templates[0])
	c.FQDNs[0].IPv6Network = true
	if sameTemplateContent(a, c) {
		t.Error("two templates that authorise different networks count as the same")
	}
}

func TestIPv6NetworkEndpoint(t *testing.T) {
	a := &APIServer{Store: loadStore(t, noUnroutable), Trigger: make(chan struct{}, 4)}
	if err := a.Store.AddFQDN("r1", "router.example.com", "home"); err != nil {
		t.Fatal(err)
	}
	post := func(rev, value, on string) int {
		return postForm(a, a.handleAttach("ipv6_network"), url.Values{"rule_id": {"r1"}, "value": {value}, "on": {on}, "revision": {rev}}).Code
	}
	rev := a.Store.Revision()
	for _, c := range []struct {
		rev, value, on string
		want           int
	}{
		{"", "router.example.com", "1", http.StatusBadRequest},
		{rev, "router.example.com", "yes", http.StatusBadRequest},
		{rev, "other.example.com", "1", http.StatusBadRequest},
		{rev, "router.example.com", "1", http.StatusOK},
		{rev, "router.example.com", "0", http.StatusConflict},
	} {
		if got := post(c.rev, c.value, c.on); got != c.want {
			t.Errorf("rev %q value %q on %q = %d, want %d", c.rev, c.value, c.on, got, c.want)
		}
	}
	want := []FQDNEntry{{Name: "router.example.com", Note: "home", IPv6Network: true}}
	if got := a.Store.Snapshot().Rules[0].FQDNs; !reflect.DeepEqual(got, want) {
		t.Errorf("stored %+v, want %+v", got, want)
	}
}

// What the preview announces is what the next cycle does, with DNS answering
// and failing, on random sequences of changes.
func TestPreviewOfTheIPv6NetworkMatchesTheCycle(t *testing.T) {
	for seed := int64(0); seed < 300; seed++ {
		rng := rand.New(rand.NewSource(seed))
		s := loadStore(t, `{"schema":4,"unroutable_cidrs":["2a00:1:2:4::bad/128"],"dns_failure_grace_seconds":3600,
			"rules":[{"rule_id":"r1","fqdns":[{"name":"a.example.com"},{"name":"b.example.com"}],"static":[]}]}`)
		r, client, res := netReconciler(t, "2a00:1:2:4::bad/128")
		names := []string{"a.example.com", "b.example.com"}
		addrs := []string{routerV6, "2a00:1:2:3::2", "2a00:1:2:4::1", "2a00:1:2:5::1"}
		for _, n := range names {
			res.m[n] = []string{addrs[rng.Intn(len(addrs))]}
		}
		log := ""
		results := r.All(s.Snapshot(), false)
		for step := 0; step < 8; step++ {
			n := names[rng.Intn(2)]
			on := rng.Intn(2) == 0
			res.fail[n] = rng.Intn(3) == 0
			// The outage or the recovery is seen before the change.
			// Twice: a name held by grace gives up its address for a network
			// another name has just brought on the cycle after.
			r.All(s.Snapshot(), false)
			results = r.All(s.Snapshot(), false)
			op := OpSetIPv6Network(Target{Rule: "r1"}, n, on)
			log += fmt.Sprintf("%s on=%v fail=%v; ", n, on, res.fail)
			p, err := s.Preview(op, results, client.ListWhitelistIP)
			if err != nil {
				t.Fatal(err)
			}
			if err := s.Apply(op, p.Revision); err != nil {
				t.Fatal(err)
			}
			results = r.All(s.Snapshot(), false)
			added, removed := []string{}, []string{}
			for _, d := range p.Rules {
				added, removed = append(added, d.Added...), append(removed, d.Removed...)
			}
			if fmt.Sprint(added, removed) != fmt.Sprint(results[0].Added, results[0].Removed) {
				t.Fatalf("seed %d, %s\npreview +%v -%v\ncycle   +%v -%v\nholds %v", seed, log, added, removed, results[0].Added, results[0].Removed, stored(client, "r1"))
			}
		}
	}
}
