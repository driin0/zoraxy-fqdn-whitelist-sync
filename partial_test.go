package main

import (
	"errors"
	"net"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// dnsReply is what scriptedDNS answers to one question. drop leaves it
// unanswered; a zero reply is NOERROR with no address.
type dnsReply struct {
	ip    string
	rcode byte
	delay time.Duration
	drop  bool
}

// startScriptedDNS answers each question with reply(name, v6) and records the
// names asked.
func startScriptedDNS(t *testing.T, reply func(name string, v6 bool) dnsReply) (addr string, asked func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { pc.Close() })
	var mu sync.Mutex
	var names []string
	go func() {
		buf := make([]byte, 512)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return // closed by cleanup
			}
			q := append([]byte(nil), buf[:n]...)
			_, name := buildDNSResponse(q, "192.0.2.1")
			if name == "" {
				continue
			}
			end := 12 + len(name) + 2 // the labels, their first length byte and the root
			v6 := q[end+1] == 28
			mu.Lock()
			names = append(names, name)
			mu.Unlock()
			go func() {
				r := reply(name, v6)
				if r.drop {
					return
				}
				time.Sleep(r.delay)
				resp := append([]byte{q[0], q[1], 0x81, 0x80 | r.rcode, 0, 1, 0, 0, 0, 0, 0, 0}, q[12:end+4]...)
				if r.ip != "" {
					resp[7] = 1
					rr := net.ParseIP(r.ip)
					if !v6 {
						rr = rr.To4()
					}
					resp = append(resp, 0xc0, 0x0c, 0, q[end+1], 0, 1, 0, 0, 0, 60, 0, byte(len(rr)))
					resp = append(resp, rr...)
				}
				pc.WriteTo(resp, from)
			}()
		}
	}()
	return pc.LocalAddr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), names...)
	}
}

const servfail, nxdomain = 2, 3

// Each family's lookup is classified on its own. The combined lookup of Go
// hid a failed half behind the other one, and called a failed A beside an
// empty AAAA "no such host", depending on which answer came last.
func TestLookupClassifiesEachFamilyOnItsOwn(t *testing.T) {
	both := func(v4, v6 dnsReply) func(string, bool) dnsReply {
		return func(_ string, six bool) dnsReply {
			if six {
				return v6
			}
			return v4
		}
	}
	late := 20 * time.Millisecond
	cases := []struct {
		name     string
		v4, v6   dnsReply
		ips      []string
		family   string // the family of the PartialError, "" for none
		notFound bool
		fails    bool // any other error
	}{
		{name: "both", v4: dnsReply{ip: "198.18.0.7"}, v6: dnsReply{ip: "2001:db8::7"}, ips: []string{"198.18.0.7", "2001:db8::7"}},
		{name: "IPv4 only", v4: dnsReply{ip: "198.18.0.7"}, ips: []string{"198.18.0.7"}},
		{name: "IPv6 only", v6: dnsReply{ip: "2001:db8::7"}, ips: []string{"2001:db8::7"}},
		{name: "AAAA fails", v4: dnsReply{ip: "198.18.0.7"}, v6: dnsReply{rcode: servfail}, ips: []string{"198.18.0.7"}, family: familyIPv6},
		{name: "A fails", v4: dnsReply{rcode: servfail}, v6: dnsReply{ip: "2001:db8::7"}, ips: []string{"2001:db8::7"}, family: familyIPv4},
		{name: "A fails, AAAA empty and late", v4: dnsReply{rcode: servfail}, v6: dnsReply{delay: late}, family: familyIPv4},
		{name: "A fails late, AAAA empty", v4: dnsReply{rcode: servfail, delay: late}, family: familyIPv4},
		{name: "both fail", v4: dnsReply{rcode: servfail}, v6: dnsReply{rcode: servfail}, fails: true},
		{name: "no such name", v4: dnsReply{rcode: nxdomain}, v6: dnsReply{rcode: nxdomain}, notFound: true},
		{name: "a name without addresses", notFound: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			addr, _ := startScriptedDNS(t, both(tc.v4, tc.v6))
			ips, err := NewResolver([]string{addr}).Resolve("host.example.net")
			if len(ips) != len(tc.ips) || (len(ips) > 0 && !reflect.DeepEqual(ips, tc.ips)) {
				t.Errorf("ips = %v, want %v", ips, tc.ips)
			}
			var partial *PartialError
			family := ""
			if errors.As(err, &partial) {
				family = partial.Family
			}
			if family != tc.family {
				t.Errorf("err = %v, want a partial failure of %q", err, tc.family)
			}
			if IsNameNotFound(err) != tc.notFound {
				t.Errorf("err = %v, not found should be %v", err, tc.notFound)
			}
			if (err != nil) != (tc.fails || tc.notFound || tc.family != "") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// The search list of resolv.conf is never walked for a dotted name: a wildcard
// in a search domain would answer with an unrelated address.
func TestLookupAsksForTheNameAlone(t *testing.T) {
	addr, asked := startScriptedDNS(t, func(name string, _ bool) dnsReply {
		if name == "host.example.net" {
			return dnsReply{rcode: servfail}
		}
		return dnsReply{ip: "198.18.99.99"}
	})
	if ips, err := NewResolver([]string{addr}).Resolve("host.example.net"); err == nil || len(ips) > 0 {
		t.Errorf("Resolve = %v, %v; want a failure", ips, err)
	}
	for _, name := range asked() {
		if name != "host.example.net" {
			t.Errorf("the server was asked for %q", name)
		}
	}
	for in, want := range map[string]string{"a.example.com": "a.example.com.", "a.example.com.": "a.example.com.", "nas": "nas"} {
		if got := rooted(in); got != want {
			t.Errorf("rooted(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFallbackResolverPartialAnswers(t *testing.T) {
	half := func(ips ...string) *stubResolver {
		return &stubResolver{ips: ips, err: &PartialError{Family: familyIPv6, Err: networkErr()}}
	}
	cases := []struct {
		name      string
		resolvers []Resolver
		ips       []string
		partial   bool
	}{
		{"the next server has the whole answer", []Resolver{half("203.0.113.7"), &stubResolver{ips: []string{"203.0.113.7", "2001:db8::7"}}}, []string{"203.0.113.7", "2001:db8::7"}, false},
		{"the next server fails", []Resolver{half("203.0.113.7"), &stubResolver{err: networkErr()}}, []string{"203.0.113.7"}, true},
		{"the next server knows no such name", []Resolver{half("203.0.113.7"), &stubResolver{err: notFoundErr()}}, []string{"203.0.113.7"}, true},
		// The first server is the one the operator trusts: a later one, which
		// may hold another view, fills only the family that failed.
		{"the next server holds another view", []Resolver{half("203.0.113.7"), &stubResolver{ips: []string{"203.0.113.8", "2001:db8::8"}}}, []string{"203.0.113.7", "2001:db8::8"}, false},
		{"the next server has no address of the missing family", []Resolver{half("203.0.113.7"), &stubResolver{ips: []string{"203.0.113.8"}}}, []string{"203.0.113.7"}, false},
		{"the next server answers the missing family alone", []Resolver{half("203.0.113.7"), &stubResolver{ips: []string{"2001:db8::8"}, err: missing(familyIPv4)}}, []string{"203.0.113.7", "2001:db8::8"}, false},
		{"the next server misses the same family", []Resolver{half("203.0.113.7"), half("203.0.113.8"), &stubResolver{ips: []string{"203.0.113.9", "2001:db8::9"}}}, []string{"203.0.113.7", "2001:db8::9"}, false},
		{"a half answer without addresses decides nothing", []Resolver{half(), &stubResolver{ips: []string{"203.0.113.8"}}}, []string{"203.0.113.8"}, false},
		{"addresses win over none", []Resolver{half(), half("203.0.113.7")}, []string{"203.0.113.7"}, true},
	}
	for _, tc := range cases {
		ips, err := (FallbackResolver{resolvers: tc.resolvers}).Resolve("a.example.com")
		var p *PartialError
		if !reflect.DeepEqual(ips, tc.ips) || errors.As(err, &p) != tc.partial || (err != nil) != tc.partial {
			t.Errorf("%s: Resolve = %v, %v", tc.name, ips, err)
		}
	}
}

// partialRig reconciles one FQDN on rule r1 through a resolver whose answer
// each step sets, with one hour of grace and a clock the test moves.
type partialRig struct {
	*Reconciler
	client *fakeClient
	res    *stubResolver
	at     time.Time
}

func newPartialRig() *partialRig {
	client, res := newFakeClient(), &stubResolver{}
	p := &partialRig{client: client, res: res, at: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
	p.Reconciler = NewReconciler(client, res, time.Hour)
	p.now = func() time.Time { return p.at }
	return p
}

func (p *partialRig) step(after time.Duration, err error, ips ...string) ReconcileResult {
	p.at = p.at.Add(after)
	p.res.ips, p.res.err = ips, err
	return p.All(&Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: fq("a.example.com")}}}, false)[0]
}

func missing(family string) error { return &PartialError{Family: family, Err: networkErr()} }

// A family that fails while the other answers keeps its addresses through a
// grace window of its own, then goes; the other one follows the answers.
func TestPartialAnswerKeepsTheFailingFamily(t *testing.T) {
	const v4, moved, v6 = "198.18.0.7", "198.18.0.8", "2001:4860::7"
	p := newPartialRig()
	p.step(0, nil, v4, v6)

	res := p.step(time.Minute, missing(familyIPv6), moved)
	if !reflect.DeepEqual(res.Removed, []string{v4 + "/32"}) || !reflect.DeepEqual(res.Added, []string{moved + "/32"}) {
		t.Errorf("removed %v, added %v: the IPv4 address should follow the answer and the IPv6 one stay", res.Removed, res.Added)
	}
	if res.Grace["a.example.com"] == "" || len(res.Errors) != 1 || !strings.Contains(res.Errors[0], "last known IPv6") {
		t.Errorf("grace %v, errors %v: the failure should be reported", res.Grace, res.Errors)
	}
	if res = p.step(30*time.Minute, missing(familyIPv6), moved); len(res.Removed) != 0 {
		t.Errorf("removed %v inside the window", res.Removed)
	}

	res = p.step(31*time.Minute, missing(familyIPv6), moved)
	if !reflect.DeepEqual(res.Removed, []string{v6 + "/128"}) || len(res.Notes) != 1 {
		t.Errorf("removed %v, notes %v: the window is over", res.Removed, res.Notes)
	}
	// The server never answers for IPv6: from here on that is no failure.
	res = p.step(time.Minute, missing(familyIPv6), moved)
	if len(res.Errors)+len(res.Notes)+len(res.Removed)+len(res.Added) != 0 {
		t.Errorf("errors %v, notes %v, removed %v, added %v: want a quiet cycle", res.Errors, res.Notes, res.Removed, res.Added)
	}
	// And the IPv4 address still has a whole window of its own.
	if res = p.step(time.Minute, networkErr()); len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
		t.Errorf("removed %v, grace %v: a whole failure after a partial one lost its window", res.Removed, res.Grace)
	}
}

// The usual DDNS name has no IPv6 address: a failed A beside an empty AAAA is
// a failure, not an answer that the name is gone.
func TestFailedIPv4BesideNoIPv6IsProtected(t *testing.T) {
	p := newPartialRig()
	p.step(0, nil, "198.18.0.7")
	if res := p.step(time.Minute, missing(familyIPv4)); len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
		t.Errorf("removed %v, grace %v", res.Removed, res.Grace)
	}
	if res := p.step(2*time.Hour, missing(familyIPv4)); !reflect.DeepEqual(res.Removed, []string{"198.18.0.7/32"}) {
		t.Errorf("removed %v after the window", res.Removed)
	}
}

// After a restart the markers stand in for the last resolution, per family.
func TestPartialAnswerAfterARestart(t *testing.T) {
	p := newPartialRig()
	p.client.AddWhitelistIP("r1", "2001:4860::7/128", "fqdn-sync:a.example.com")
	p.client.AddWhitelistIP("r1", "198.18.0.9/32", "fqdn-sync:a.example.com")
	if res := p.step(0, missing(familyIPv6), "198.18.0.7"); !reflect.DeepEqual(res.Removed, []string{"198.18.0.9/32"}) {
		t.Errorf("removed %v, want the old IPv4 address alone", res.Removed)
	}
}

// Rules sharing an FQDN see the same state in one cycle, and one lookup.
func TestPartialAnswerOnTwoRules(t *testing.T) {
	p := newPartialRig()
	calls := 0
	p.Resolver = resolverFunc(func(string) ([]string, error) { calls++; return p.res.ips, p.res.err })
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: fq("a.example.com")}, {RuleID: "r2", FQDNs: fq("a.example.com")}}}
	p.res.ips = []string{"198.18.0.7", "2001:4860::7"}
	p.All(cfg, false)
	if calls != 1 {
		t.Errorf("%d lookups for one FQDN on two rules, want 1", calls)
	}
	p.res.ips, p.res.err = []string{"198.18.0.7"}, missing(familyIPv6)
	for i, res := range p.All(cfg, false) {
		if len(res.Removed) != 0 || res.Grace["a.example.com"] == "" {
			t.Errorf("rule %d: removed %v, grace %v", i, res.Removed, res.Grace)
		}
	}
	p.at = p.at.Add(2 * time.Hour)
	for i, res := range p.All(cfg, false) {
		if !reflect.DeepEqual(res.Removed, []string{"2001:4860::7/128"}) {
			t.Errorf("rule %d: removed %v after the window", i, res.Removed)
		}
	}
}

type resolverFunc func(string) ([]string, error)

func (f resolverFunc) Resolve(fqdn string) ([]string, error) { return f(fqdn) }

// Grace holds what is there and never adds: an address the operator covered
// by hand and then deleted stays deleted while the lookup fails.
func TestGraceNeverAdds(t *testing.T) {
	p := newPartialRig()
	p.client.AddWhitelistIP("r1", "198.18.0.7", "office")
	p.step(0, nil, "198.18.0.7")
	p.client.RemoveWhitelistIP("r1", "198.18.0.7")
	if res := p.step(time.Minute, networkErr()); len(res.Added) != 0 || len(res.Grace) != 0 {
		t.Errorf("added %v, grace %v", res.Added, res.Grace)
	}
}

// The whitelist is read after the lookups, which can take seconds: an entry
// the operator writes meanwhile is seen, and left alone.
func TestEntryWrittenDuringTheLookupIsSeen(t *testing.T) {
	p := newPartialRig()
	p.step(0, nil, "198.18.0.1")
	p.Resolver = resolverFunc(func(string) ([]string, error) {
		p.client.AddWhitelistIP("r1", "198.18.0.1/32", "office")
		p.client.AddWhitelistIP("r1", "198.18.0.2/32", "home")
		return []string{"198.18.0.2"}, nil
	})
	res := p.step(time.Minute, nil)
	if len(res.Added)+len(res.Removed) != 0 {
		t.Errorf("added %v, removed %v: both addresses are the operator's now", res.Added, res.Removed)
	}
}

// Each family has one clock, whether it fails alone or together with the other:
// a change between the two does not start its window again.
func TestGraceWindowOfAFamilyDoesNotRestart(t *testing.T) {
	const v4, v6 = "198.18.0.7", "2001:4860::7"
	p := newPartialRig() // one hour of grace
	p.step(0, nil, v4, v6)
	p.step(time.Minute, networkErr())               // 00:01 IPv4 begins to fail
	p.step(58*time.Minute, missing(familyIPv4), v6) // 00:59 IPv6 is back
	res := p.step(2*time.Minute, networkErr())      // 01:01 both again
	if !reflect.DeepEqual(res.Removed, []string{v4 + "/32"}) {
		t.Errorf("removed %v an hour after IPv4 began to fail, want its address", res.Removed)
	}
	if res.Grace["a.example.com"] != "1h0m0s" || !reflect.DeepEqual(res.Resolved["a.example.com"], []string{v6 + "/128"}) {
		t.Errorf("grace %v over %v: IPv6 has just begun to fail", res.Grace, res.Resolved)
	}
	// The other way round: a half failure after a whole one.
	p = newPartialRig()
	p.step(0, nil, v4, v6)
	p.step(time.Minute, networkErr())
	res = p.step(61*time.Minute, missing(familyIPv4), v6)
	if !reflect.DeepEqual(res.Removed, []string{v4 + "/32"}) {
		t.Errorf("removed %v, want the IPv4 address: its lookup has failed for an hour", res.Removed)
	}
}

// A family that answers "no address" gives its addresses up, even while the
// other family fails: a later failure must not bring them back.
func TestGraceKeepsNothingAFamilyAnsweredAway(t *testing.T) {
	const v4, v6 = "198.18.0.7", "2001:4860::7"
	for _, restart := range []bool{false, true} {
		p := newPartialRig()
		answers := map[string]struct {
			ips []string
			err error
		}{}
		p.Resolver = resolverFunc(func(n string) ([]string, error) { return answers[n].ips, answers[n].err })
		cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: fq("f.example.com", "g.example.com")}}}
		step := func(fIPs []string, fErr error, gIPs []string, gErr error) ReconcileResult {
			p.at = p.at.Add(time.Minute)
			answers["f.example.com"] = struct {
				ips []string
				err error
			}{fIPs, fErr}
			answers["g.example.com"] = struct {
				ips []string
				err error
			}{gIPs, gErr}
			return p.All(cfg, false)[0]
		}
		if restart {
			p.client.AddWhitelistIP("r1", v4+"/32", "fqdn-sync:f.example.com")
			p.client.AddWhitelistIP("r1", v6+"/128", "fqdn-sync:f.example.com")
		} else {
			step([]string{v4, v6}, nil, nil, notFoundErr())
		}
		// f: no IPv6 address, IPv4 unknown. g wants the same IPv6 address.
		step(nil, missing(familyIPv4), []string{v6}, nil)
		// f fails whole and g is gone.
		res := step(nil, networkErr(), nil, notFoundErr())
		if !reflect.DeepEqual(res.Removed, []string{v6 + "/128"}) {
			t.Errorf("restart %v: removed %v, want the address no source wants", restart, res.Removed)
		}
	}
}
