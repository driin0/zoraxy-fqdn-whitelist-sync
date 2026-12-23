package main

import "testing"

func TestCanonicalPrefix(t *testing.T) {
	cases := []struct {
		in, want string
		ok       bool
	}{
		{"1.2.3.4", "1.2.3.4/32", true},
		{"1.2.3.4/32", "1.2.3.4/32", true},
		{"203.0.113.7/24", "203.0.113.0/24", true},
		{"2001:DB8::1", "2001:db8::1/128", true},
		{"2001:DB8::/32", "2001:db8::/32", true},
		{"::ffff:192.0.2.1", "192.0.2.1/32", true},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24", true},
		{"::ffff:192.0.2.1/128", "192.0.2.1/32", true},
		{"::ffff:1.2.3.4/96", "0.0.0.0/0", true},
		{"::ffff:1.2.3.4/64", "", false},
		{"2001:db8::1/32", "2001:db8::/32", true},
		{"0.0.0.0/0", "0.0.0.0/0", true},
		{"::/0", "::/0", true},
		{"192.168.1.*", "", false},
		// A zoned address names an interface of this host, not a client
		// address; PrefixFrom would turn it into the invalid Prefix.
		{"fe80::1%eth0", "", false},
		{"fe80::1%eth0/64", "", false},
		{"not an address", "", false},
	}
	for _, c := range cases {
		got, ok := canonicalPrefix(c.in)
		if ok != c.ok {
			t.Errorf("canonicalPrefix(%q) ok = %v, want %v", c.in, ok, c.ok)
			continue
		}
		if ok && got.String() != c.want {
			t.Errorf("canonicalPrefix(%q) = %s, want %s", c.in, got, c.want)
		}
	}
}

func TestParseMarker(t *testing.T) {
	cases := []struct {
		in, owner, rest string
		ok              bool
	}{
		{"fqdn-sync:host.example.net", "host.example.net", "", true},
		{"fqdn-sync:static router casa Mario", "static", "router casa Mario", true},
		{"fqdn-sync:static\trouter", "static", "router", true},
		{"router casa Mario", "", "", false},
	}
	for _, c := range cases {
		owner, rest, ok := parseMarker(c.in)
		if owner != c.owner || rest != c.rest || ok != c.ok {
			t.Errorf("parseMarker(%q) = (%q, %q, %v), want (%q, %q, %v)",
				c.in, owner, rest, ok, c.owner, c.rest, c.ok)
		}
	}
}

// An admin entry stored with host bits set ("10.0.0.5/24") authorises the same
// network as the masked prefix a provider returns, so the plugin must not add
// a second copy. A provider is the only way to reach this: an FQDN resolves to
// a single address, never a network.
func TestReconcileTreatsAdminCIDRWithHostBitsAsTheSameAuthorisation(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{{EntryType: 1, IP: "10.0.0.5/24"}}
	r := newProviderReconciler(client, &fakeFetcher{prefixes: []string{"10.0.0.0/24"}})

	res := r.Rule(RuleConfig{RuleID: "default", Providers: []string{"cloudflare"}})

	if len(res.Providers) != 1 || res.Providers[0].Error != "" {
		t.Fatalf("provider status = %+v, want a healthy fetch (otherwise this test proves nothing)", res.Providers)
	}
	if len(client.addedCopy()) != 0 || len(res.Added) != 0 {
		t.Errorf("added %v / %v, want none: the admin entry already authorises it", client.addedCopy(), res.Added)
	}
	if len(client.removedCopy()) != 0 {
		t.Errorf("removed %v, the admin entry must be untouched", client.removedCopy())
	}
}

// Entries written by v1.2.1 are already canonical; widening canonicalEntry to
// masked prefixes must not make 3b see them as legacy forms.
func TestReconcileDoesNotChurnPluginWrittenEntries(t *testing.T) {
	client := newFakeClient()
	client.entries["default"] = []WhitelistEntry{
		{EntryType: 1, IP: "1.2.3.4/32", Comment: "fqdn-sync:a.example.com"},
		{EntryType: 1, IP: "2001:db8::1/128", Comment: "fqdn-sync:a.example.com"},
	}
	resolver := &fakeResolver{m: map[string][]string{"a.example.com": {"1.2.3.4", "2001:db8::1"}}}
	rec := NewReconciler(client, resolver, 0)
	rule := RuleConfig{RuleID: "default", FQDNs: []string{"a.example.com"}}

	for i := 0; i < 2; i++ {
		res := rec.Rule(rule)
		if len(res.Added) != 0 || len(res.Removed) != 0 {
			t.Fatalf("cycle %d: Added = %v, Removed = %v, want no churn", i, res.Added, res.Removed)
		}
	}
	if len(client.addedCopy()) != 0 || len(client.removedCopy()) != 0 {
		t.Errorf("client saw adds %v removes %v", client.addedCopy(), client.removedCopy())
	}
}

// Zoraxy matches a whitelist entry with MatchIpWildcard (exactly four
// dot-separated octets) or MatchIpCIDR (needs a "/"); there is no exact-match
// path. Checked against both functions copied verbatim from v3.3.5.
func TestZoraxyCanMatch(t *testing.T) {
	for entry, want := range map[string]bool{
		"1.2.3.4":              true,
		"1.2.3.4/32":           true,
		"10.0.0.5/24":          true,
		"2001:db8::1/128":      true,
		"::ffff:8.8.4.0/120":   true,
		"2001:db8::1":          false,
		"2001:DB8:0:0:0:0:0:1": false,
		"::ffff:8.8.4.4":       false,
		"192.168.1.*":          false, // a wildcard is matched, but never canonical: never compared
	} {
		if got := zoraxyCanMatch(entry); got != want {
			t.Errorf("zoraxyCanMatch(%q) = %v, want %v", entry, got, want)
		}
	}
}

// A prefix canonicalPrefix rejects passes through unchanged, so a stored entry
// this plugin cannot interpret is never rewritten.
func TestCanonicalEntryPassesThroughARejectedMappedPrefix(t *testing.T) {
	const in = "::ffff:1.2.3.4/64"
	if got := canonicalEntry(in); got != in {
		t.Errorf("canonicalEntry(%q) = %q, want it unchanged", in, got)
	}
}

// Whitespace right after the prefix leaves the owner empty but the comment is
// still the plugin's.
func TestParseMarkerWithWhitespaceRightAfterThePrefix(t *testing.T) {
	cases := []struct{ in, owner, rest string }{
		{MarkerPrefix + " x", "", "x"},
		{MarkerPrefix, "", ""},
	}
	for _, c := range cases {
		owner, rest, ok := parseMarker(c.in)
		if owner != c.owner || rest != c.rest || !ok {
			t.Errorf("parseMarker(%q) = (%q, %q, %v), want (%q, %q, true)", c.in, owner, rest, ok, c.owner, c.rest)
		}
	}
}
