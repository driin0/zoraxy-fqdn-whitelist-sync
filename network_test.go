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
	if got := stored(c, "r1"); strings.Join(got, " ") != strings.Join(want, " ") {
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
	if got := post(a.Store.Revision(), "router.example.com", "0"); got != http.StatusOK {
		t.Fatalf("turning it off = %d", got)
	}
	want[0].IPv6Network = false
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

// The /64 around a translated IPv4 address, a link-local one or a Teredo one
// is nobody's site: the address alone is let in.
func TestIPv6NetworkIsOnlyASites(t *testing.T) {
	for addr, want := range map[string]string{
		"2a00:1:2:3::1":            "2a00:1:2:3::/64",
		"fd12:3456:789a:1::1":      "fd12:3456:789a:1::/64",
		"64:ff9b::c000:907":        "64:ff9b::c000:907/128",
		"64:ff9b:1::c000:907":      "64:ff9b:1::c000:907/128",
		"fe80::21c:42ff:fe00:8":    "fe80::21c:42ff:fe00:8/128",
		"ff02::1":                  "ff02::1/128",
		"2001:0:4136:e378:8000::1": "2001:0:4136:e378:8000::1/128",
		"2001:4860:4860::8888":     "2001:4860:4860::/64",
	} {
		r, client, res := netReconciler(t)
		res.m["router.example.com"] = []string{addr}
		got := r.Rule(netRule(true))
		wantStored(t, client, want)
		if alone := strings.HasSuffix(want, "/128"); alone != (len(got.Notes) == 1 && strings.Contains(got.Notes[0], "is not the network of one site")) {
			t.Errorf("%s: notes = %v", addr, got.Notes)
		}
	}
}

// Switching the form keeps the old entry until the new one is in place, also
// while DNS fails.
func TestIPv6NetworkSwitchKeepsTheOldFormWhenTheAddFails(t *testing.T) {
	forms := map[bool]string{false: routerV6 + "/128", true: routerNet}
	for _, on := range []bool{false, true} {
		for _, failing := range []bool{false, true} {
			if on && failing {
				continue // turning it on adds nothing while DNS fails
			}
			r, client, res := netReconciler(t)
			res.m["router.example.com"] = []string{routerV6}
			r.Rule(netRule(!on))
			res.fail["router.example.com"] = failing
			client.addErr = fmt.Errorf("zoraxy: 502")
			for i := 0; i < 2; i++ {
				if got := r.Rule(netRule(on)); len(got.Removed) != 0 || len(got.Errors) == 0 {
					t.Errorf("on %v, failing %v: removed %v, errors %v", on, failing, got.Removed, got.Errors)
				}
				wantStored(t, client, forms[!on])
			}
			client.addErr = nil
			r.Rule(netRule(on))
			wantStored(t, client, forms[on])
		}
	}
	// An address that moved elsewhere is no other form: the old network goes.
	r, client, res := netReconciler(t)
	res.m["router.example.com"] = []string{routerV6}
	r.Rule(netRule(true))
	res.m["router.example.com"] = []string{"2a00:9:9:9::1"}
	client.addErr = fmt.Errorf("zoraxy: 502")
	r.Rule(netRule(true))
	wantStored(t, client)
}

// Two names of one site share the network, which is marked for one of them.
// Whatever is switched off or removed while DNS fails, the other keeps its own
// address; a name that never had the network gains nothing from it.
func TestIPv6NetworkSharedUnderGrace(t *testing.T) {
	const a, b, c = "2a00:1:2:3::a", "2a00:1:2:3::b", "2a00:1:2:3::c"
	rule := func(static bool, names ...FQDNEntry) RuleConfig {
		rc := RuleConfig{RuleID: "r1", FQDNs: names}
		if static {
			rc.Static = []StaticEntry{{CIDR: routerNet}}
		}
		return rc
	}
	name := func(n string, on bool) FQDNEntry { return FQDNEntry{Name: n + ".example.com", IPv6Network: on} }
	setup := func(static bool) (*Reconciler, *fakeClient) {
		r, client, res := netReconciler(t)
		for n, ip := range map[string]string{"a": a, "b": b, "c": c} {
			res.m[n+".example.com"] = []string{ip}
		}
		if static {
			r.Rule(rule(true)) // the static first: the network is marked for it
		}
		r.Rule(rule(static, name("a", true), name("b", true)))
		r.Resolver.Resolve("c.example.com")
		r.lastResolved["c.example.com"] = []string{c + "/128"} // known from another rule
		for _, n := range []string{"a", "b", "c"} {
			res.fail[n+".example.com"] = true
		}
		return r, client
	}

	r, client := setup(false)
	r.Rule(rule(false, name("a", false), name("b", true)))
	wantStored(t, client, a+"/128", routerNet)
	r.Rule(rule(false, name("a", false), name("b", false)))
	wantStored(t, client, a+"/128", b+"/128")

	r, client = setup(false)
	r.Rule(rule(false, name("a", true), name("b", false)))
	r.Rule(rule(false, name("b", false)))
	wantStored(t, client, b+"/128")

	r, client = setup(true)
	r.Rule(rule(false, name("a", false), name("b", true)))
	wantStored(t, client, a+"/128", routerNet)

	r, client = setup(true)
	r.Rule(rule(true, name("a", true), name("c", false)))
	wantStored(t, client, routerNet)
}

// While DNS fails after a restart, an address marked for the name is its only
// record: a network brought by another source does not replace it.
func TestIPv6NetworkOfAnotherSourceDoesNotReplaceTheMarkedAddress(t *testing.T) {
	r, client, res := netReconciler(t)
	res.m["router.example.com"] = []string{routerV6}
	r.Rule(netRule(false))
	r = NewReconciler(client, res, time.Hour)
	r.Logf = nil
	res.fail["router.example.com"] = true
	with := netRule(true)
	with.Static = []StaticEntry{{CIDR: routerNet}}
	r.Rule(with)
	wantStored(t, client, routerV6+"/128", routerNet)
	r.Rule(netRule(true))
	wantStored(t, client, routerV6+"/128")
}

// The network's marker follows the source that wants it, as an address's does.
func TestIPv6NetworkIsRelabelled(t *testing.T) {
	r, client, _ := netReconciler(t)
	with := netRule(true)
	with.Static = []StaticEntry{{CIDR: routerNet}}
	r.Rule(with)
	owner := func() string {
		for _, e := range client.entries["r1"] {
			if e.IP == routerNet {
				o, _, _ := parseMarker(e.Comment)
				return o
			}
		}
		return ""
	}
	if owner() != "router.example.com" {
		t.Fatalf("marked for %q", owner())
	}
	with.FQDNs[0].IPv6Network = false
	if got := r.Rule(with); !reflect.DeepEqual(got.Relabelled, []string{routerNet}) || owner() != ReservedOwner {
		t.Errorf("relabelled %v, marked for %q", got.Relabelled, owner())
	}
	with.FQDNs[0].IPv6Network, with.Static = true, nil
	if got := r.Rule(with); !reflect.DeepEqual(got.Relabelled, []string{routerNet}) || owner() != "router.example.com" {
		t.Errorf("relabelled %v, marked for %q", got.Relabelled, owner())
	}
}

// A list written by hand can name an FQDN twice: one switch, all its entries.
// The entry in place can be marked for another source of the rule than the one
// being switched: one that leaves on the same cycle, or one whose state is
// unknown, so the marker did not move. It stays until the new form is in.
func TestIPv6NetworkSwitchKeepsAnEntryMarkedForAnotherSource(t *testing.T) {
	const a, b = "2a00:1:2:3::a", "2a00:1:2:3::b"
	name := func(n string, on bool) FQDNEntry { return FQDNEntry{Name: n + ".example.com", IPv6Network: on} }
	rule := func(names ...FQDNEntry) RuleConfig { return RuleConfig{RuleID: "r1", FQDNs: names} }
	for what, c := range map[string]struct {
		next  RuleConfig
		fails []string
		mid   []string
	}{
		"its source removed":       {rule(name("b", false)), nil, []string{routerNet}},
		"both switched off":        {rule(name("a", false), name("b", false)), nil, []string{routerNet, a + "/128"}},
		"its source fails":         {rule(name("a", false), name("b", false)), []string{"a"}, []string{routerNet, a + "/128"}},
		"the switched one fails":   {rule(name("a", false), name("b", false)), []string{"b"}, []string{routerNet, a + "/128"}},
		"its source gone, failing": {rule(name("b", false)), []string{"b"}, []string{routerNet}},
	} {
		r, client, res := netReconciler(t)
		res.m["a.example.com"], res.m["b.example.com"] = []string{a}, []string{b}
		r.Rule(rule(name("a", true), name("b", true)))
		for _, n := range c.fails {
			res.fail[n+".example.com"] = true
		}
		client.refused = map[string]bool{b + "/128": true}
		for i := 0; i < 3; i++ {
			r.Rule(c.next)
			if got := stored(client, "r1"); !reflect.DeepEqual(got, c.mid) {
				t.Errorf("%s, cycle %d: whitelist = %v, want %v", what, i+1, got, c.mid)
			}
		}
		client.refused = nil
		r.Rule(c.next)
		if got := stored(client, "r1"); !containsString(got, b+"/128") || containsString(got, routerNet) {
			t.Errorf("%s: once the add works the whitelist = %v", what, got)
		}
	}

	// Turned on: the address is still marked for a name that moved away over
	// IPv6 while its IPv4 lookup fails.
	r, client, _ := netReconciler(t)
	res := familyResolver{"c.example.com": {routerV4, a}, "router.example.com": {a}}
	r.Resolver = res
	r.Rule(rule(name("c", false), name("router", false)))
	res["c.example.com"] = []string{"2a00:9:9:9::1"} // and no IPv4 answer
	r.Rule(rule(name("c", false), name("router", false)))
	client.refused = map[string]bool{routerNet: true}
	r.Rule(rule(name("c", false), name("router", true)))
	wantStored(t, client, routerV4+"/32", "2a00:9:9:9::1/128", a+"/128")
	client.refused = nil
	r.Rule(rule(name("c", false), name("router", true)))
	wantStored(t, client, routerV4+"/32", "2a00:9:9:9::1/128", routerNet)
}

// familyResolver answers each name with its addresses; a family with none is a
// failed lookup when the other one has some.
type familyResolver map[string][]string

func (f familyResolver) Resolve(fqdn string) ([]string, error) {
	ips := f[fqdn]
	for _, family := range []string{familyIPv4, familyIPv6} {
		if fqdn != "router.example.com" && len(entriesOfFamily(ips, family)) == 0 {
			return ips, &PartialError{Family: family, Err: fmt.Errorf("timeout")}
		}
	}
	return ips, nil
}

// The entry kept because the new one was refused may go with the source it is
// marked for. While DNS fails the FQDN keeps its address through all of it, and
// a preview knows it.
func TestIPv6NetworkSharedIsRememberedAcrossAFailedAdd(t *testing.T) {
	const b = "2a00:1:2:3::b"
	for _, half := range []bool{false, true} {
		s := loadStore(t, `{"schema":4,"unroutable_cidrs":[],"dns_failure_grace_seconds":3600,"rules":[{"rule_id":"r1","static":[{"cidr":"`+routerNet+`"}],"fqdns":[{"name":"b.example.com","ipv6_network":true}]}]}`)
		r, client, _ := netReconciler(t)
		client.AddWhitelistIP("r1", routerNet, MarkerPrefix+ReservedOwner)
		res := familyResolver{"b.example.com": {routerV4, b}}
		full := &fakeResolver{m: map[string][]string{"b.example.com": {b}}, fail: map[string]bool{}}
		r.Resolver = full
		if half {
			r.Resolver = res
		}
		r.All(s.Snapshot(), false)
		full.fail["b.example.com"], res["b.example.com"] = true, []string{routerV4}
		client.refused = map[string]bool{b + "/128": true}
		if err := s.Apply(OpSetIPv6Network(Target{Rule: "r1"}, "b.example.com", false), ""); err != nil {
			t.Fatal(err)
		}
		r.All(s.Snapshot(), false)
		results := r.All(s.Snapshot(), false)
		if results[0].Grace["b.example.com"] == "" || containsString(stored(client, "r1"), b+"/128") {
			t.Fatalf("half %v: grace %v, whitelist %v", half, results[0].Grace, stored(client, "r1"))
		}
		remove := OpRemoveSources(Target{Rule: "r1"}, SourceRefs{Statics: []string{routerNet}})
		// Turned on again as the static goes, the network is the FQDN's.
		p, err := s.Preview(func(next *Config) error {
			if err := remove(next); err != nil {
				return err
			}
			return OpSetIPv6Network(Target{Rule: "r1"}, "b.example.com", true)(next)
		}, results, client.ListWhitelistIP)
		if err != nil || len(p.Rules) != 1 || len(p.Rules[0].Removed) != 0 || !containsString(p.Rules[0].HeldByGrace, routerNet) {
			t.Errorf("half %v: previewed %+v, %v", half, p.Rules, err)
		}
		if err := s.Apply(remove, ""); err != nil {
			t.Fatal(err)
		}
		client.refused = nil
		if got := r.All(s.Snapshot(), false)[0]; !reflect.DeepEqual(got.Added, []string{b + "/128"}) {
			t.Errorf("half %v: added %v", half, got.Added)
		}
	}
}

// Turned on while DNS fails, the option takes over no network another source
// brought: it goes with that source, as with the option off.
func TestIPv6NetworkTurnedOnUnderGraceTakesOverNoNetwork(t *testing.T) {
	for _, manual := range []bool{false, true} {
		for _, on := range []bool{false, true} {
			r, client, res := netReconciler(t)
			res.m["router.example.com"] = []string{routerV6}
			want := []string{routerV6 + "/128"}
			if manual {
				client.AddWhitelistIP("r1", routerV6+"/128", "by hand")
			} else {
				r.lastResolved["router.example.com"] = []string{routerV6 + "/128"} // known from another rule
				want = nil
			}
			with := netRule(false)
			with.Static = []StaticEntry{{CIDR: routerNet}}
			if manual {
				r.Rule(with)
			} else {
				r.Rule(RuleConfig{RuleID: "r1", Static: with.Static})
			}
			res.fail["router.example.com"] = true
			with.FQDNs[0].IPv6Network = on
			r.Rule(with)
			wantStored(t, client, append([]string{routerNet}, want...)...)
			r.Rule(netRule(on))
			wantStored(t, client, want...)
		}
	}
}

// A network that now overlaps unroutable_cidrs goes even if the address cannot
// be added in its place.
func TestIPv6NetworkTurnedUnroutableGoesThoughTheAddFails(t *testing.T) {
	r, client, res := netReconciler(t)
	res.m["router.example.com"] = []string{routerV6}
	r.Rule(netRule(true))
	r.Unroutable, _ = NewUnroutableSet([]string{"2a00:1:2:3::bad/128"})
	client.addErr = fmt.Errorf("zoraxy: 502")
	r.Rule(netRule(true))
	wantStored(t, client)
}

func TestIPv6NetworkOfANameWrittenTwice(t *testing.T) {
	twice := []FQDNEntry{{Name: "router.example.com", Note: "home"}, {Name: "router.example.com", IPv6Network: true}}
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{{RuleID: "r1", FQDNs: cloneFQDNs(twice)}}}
	if err := OpSetIPv6Network(Target{Rule: "r1"}, "router.example.com", false)(cfg); err != nil {
		t.Fatal(err)
	}
	if eff, _, _ := Flatten(cfg, cfg.Rules[0]); eff.FQDNs[0].IPv6Network {
		t.Error("still on after it was turned off")
	}
	file, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"scope":"all","templates":[],
		"rules":[{"rule_id":"r1","fqdns":[{"name":"router.example.com","note":"home"},{"name":"router.example.com","ipv6_network":true}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	clean, _, _ := file.Sanitise(nil)
	if got := clean.Rules[0].FQDNs; !reflect.DeepEqual(got, []FQDNEntry{{Name: "router.example.com", Note: "home", IPv6Network: true}}) {
		t.Errorf("imported %+v", got)
	}
}

// Moved to a template, or removed because a template brings it, a name written
// twice stays what the two entries made it.
func TestMovesJoinANameWrittenTwice(t *testing.T) {
	const tpl = "t_aaaaaaaaaa"
	refs := SourceRefs{FQDNs: []string{"router.example.com"}}
	config := func(inTemplate string) *Config {
		cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tpl, Name: "Sites"}},
			Rules: []RuleConfig{{RuleID: "r1", Templates: []string{tpl}, FQDNs: []FQDNEntry{{Name: "router.example.com", Note: "home"}, {Name: "router.example.com", IPv6Network: true}}}}}
		if inTemplate != "" {
			cfg.Templates[0].FQDNs = []FQDNEntry{{Name: "router.example.com", Note: "home", IPv6Network: inTemplate == "on"}}
		}
		return cfg
	}
	for _, move := range []bool{true, false} {
		cfg := config("")
		op, _ := OpSourcesToTemplate(Target{Rule: "r1"}, refs, tpl, "", move, &CopyReport{})
		if err := op(cfg); err != nil {
			t.Fatal(err)
		}
		if got := cfg.Templates[0].FQDNs; !reflect.DeepEqual(got, []FQDNEntry{{Name: "router.example.com", Note: "home", IPv6Network: true}}) {
			t.Errorf("move %v: the template has %+v", move, got)
		}
	}
	if same, _ := Duplicates(config("off"), Target{Rule: "r1"}, tpl); len(same) != 0 {
		t.Errorf("duplicates %+v, and removing them would narrow the rule", same)
	}
	if same, _ := Duplicates(config("on"), Target{Rule: "r1"}, tpl); len(same) != 1 {
		t.Errorf("duplicates %+v, want the name once", same)
	}
}

type clientEntries struct{ *fakeClient }

func (clientEntries) ListWhitelistCountry(string) ([]WhitelistEntry, error) { return nil, nil }

// What the addresses gained and lost do not say, the report does.
func TestPreviewReportsTheIPv6Network(t *testing.T) {
	const name, tpl = "router.example.com", "t_aaaaaaaaaa"
	var lookup Resolver // for the last cycle, when set
	run := func(cfg string, unroutable []string, ips []string, fail bool, tg Target, on bool) *NetworkReport {
		t.Helper()
		s := loadStore(t, cfg)
		r, client, res := netReconciler(t, unroutable...)
		res.m[name] = ips
		r.All(s.Snapshot(), false)
		res.fail[name] = fail
		if lookup != nil {
			r.Resolver = lookup
		}
		results := r.All(s.Snapshot(), false)
		p, err := s.PreviewIPv6Network(tg, name, on, results, client.ListWhitelistIP)
		if err != nil {
			t.Fatal(err)
		}
		plain, err := s.Preview(OpSetIPv6Network(tg, name, on), results, client.ListWhitelistIP)
		if err != nil || !reflect.DeepEqual(plain.Rules, p.Rules) || plain.Revision != p.Revision || plain.IPv6Network != nil {
			t.Errorf("the change itself is previewed differently: %+v, %+v, %v", plain, p, err)
		}
		// And the panel gets it.
		a := &APIServer{Store: s, Status: &StatusStore{}, Entries: clientEntries{client}}
		a.Status.Set(results, time.Now())
		w := postForm(a, a.handlePreview, url.Values{"op": {"ipv6_network"}, "rule_id": {tg.Rule}, "template_id": {tg.Template},
			"value": {name}, "on": {map[bool]string{true: "1", false: "0"}[on]}})
		var sent Preview
		if err := json.Unmarshal(w.Body.Bytes(), &sent); err != nil || !reflect.DeepEqual(sent.IPv6Network, p.IPv6Network) {
			t.Errorf("api/preview = %d %s", w.Code, w.Body)
		}
		return p.IPv6Network
	}
	both := `{"schema":4,"unroutable_cidrs":[],"templates":[{"id":"` + tpl + `","name":"Sites","fqdns":[{"name":"` + name + `","ipv6_network":true}]}],
		"rules":[{"rule_id":"r1","templates":["` + tpl + `"],"fqdns":[{"name":"` + name + `","ipv6_network":true}]},{"rule_id":"r2","templates":["` + tpl + `"]},{"rule_id":"r3"}]}`
	one := `{"schema":4,"unroutable_cidrs":["2a00:1:2:3::bad/128"],"rules":[{"rule_id":"r1","fqdns":[{"name":"` + name + `"}]}]}`
	bad := []string{"2a00:1:2:3::bad/128"}
	for what, c := range map[string]struct{ got, want *NetworkReport }{
		"kept by the template": {run(both, nil, []string{routerV6}, false, Target{Rule: "r1"}, false),
			&NetworkReport{Rules: []string{"r1"}, Kept: []string{"r1"}, Refused: []string{}}},
		"kept on one rule of two": {run(both, nil, []string{routerV6}, false, Target{Template: tpl}, false),
			&NetworkReport{Rules: []string{"r1", "r2"}, Kept: []string{"r1"}, Refused: []string{}}},
		"refused": {run(one, bad, []string{routerV4, routerV6}, false, Target{Rule: "r1"}, true),
			&NetworkReport{Rules: []string{"r1"}, Kept: []string{}, Refused: []string{routerV6}}},
		"one refused, one allowed": {run(one, bad, []string{routerV6, "2a00:9:9:9::1"}, false, Target{Rule: "r1"}, true),
			&NetworkReport{Rules: []string{"r1"}, Kept: []string{}, Refused: []string{routerV6}, Allowed: true}},
		"DNS failing": {run(one, nil, []string{"2a00:9:9:9::1"}, true, Target{Rule: "r1"}, true),
			&NetworkReport{Rules: []string{"r1"}, Kept: []string{}, Refused: []string{}, Allowed: true, Failing: true}},
	} {
		if !reflect.DeepEqual(c.got, c.want) {
			t.Errorf("%s: %+v, want %+v", what, c.got, c.want)
		}
	}

	// One family failing: only IPv6 has a network to wait for. An address the
	// never-authorise list covers is offline, not refused.
	for what, c := range map[string]struct {
		lookup halfAnswer
		ips    []string
		want   *NetworkReport
	}{
		"IPv4 failing":          {halfAnswer{familyIPv4, routerV6}, []string{routerV4, routerV6}, &NetworkReport{Allowed: true}},
		"IPv4 failing, refused": {halfAnswer{familyIPv4, "2a00:1:2:3::2"}, []string{routerV4, "2a00:1:2:3::2"}, &NetworkReport{Refused: []string{"2a00:1:2:3::2"}}},
		"IPv6 failing":          {halfAnswer{familyIPv6, routerV4}, []string{routerV4, routerV6}, &NetworkReport{Allowed: true, Failing: true}},
	} {
		lookup = c.lookup
		c.want.Rules, c.want.Kept = []string{"r1"}, []string{}
		if c.want.Refused == nil {
			c.want.Refused = []string{}
		}
		var blocked []string
		cfg := `{"schema":4,"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":[{"name":"` + name + `"}]}]}`
		if len(c.want.Refused) > 0 {
			blocked, cfg = bad, one
		}
		if got := run(cfg, blocked, c.ips, false, Target{Rule: "r1"}, true); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: %+v, want %+v", what, got, c.want)
		}
	}
	lookup = nil
	if got := run(one, bad, []string{"2a00:1:2:3::bad"}, false, Target{Rule: "r1"}, true); len(got.Refused) != 0 || got.Allowed {
		t.Errorf("offline: %+v", got)
	}
}

// halfAnswer is a lookup whose failing family got no answer, and the address
// the other one gave.
type halfAnswer struct{ failing, ip string }

func (h halfAnswer) Resolve(string) ([]string, error) {
	return []string{h.ip}, &PartialError{Family: h.failing, Err: fmt.Errorf("timeout")}
}

// After a restart with DNS failing, a preview knows a network only by its
// marker: turned off it goes, kept on it stays.
func TestPreviewOfANetworkKnownByItsMarkerAlone(t *testing.T) {
	s := loadStore(t, `{"schema":4,"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":[{"name":"router.example.com","ipv6_network":true}]}]}`)
	_, client, _ := netReconciler(t)
	client.AddWhitelistIP("r1", routerNet, "fqdn-sync:router.example.com")
	p, err := s.Preview(OpSetIPv6Network(Target{Rule: "r1"}, "router.example.com", false), nil, client.ListWhitelistIP)
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Rules) != 1 || len(p.Rules[0].Added) != 0 || !reflect.DeepEqual(p.Rules[0].Removed, []string{routerNet}) || len(p.Rules[0].Unpredictable) != 1 {
		t.Errorf("preview = %+v", p.Rules)
	}
}
