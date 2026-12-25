package main

import (
	"errors"
	"fmt"
	"net/netip"
)

// IPv6NetworkBits is the prefix FQDNEntry.IPv6Network authorises: the size of
// one local network. Not configurable: a wider one would reach the sites
// next door.
const IPv6NetworkBits = 64

// networkOf is the network around a single IPv6 address in canonical form.
// ok is false for IPv4 and for anything that is not a single address.
func networkOf(entry string) (network string, ok bool) {
	p, err := netip.ParsePrefix(entry)
	if err != nil || !p.IsSingleIP() || !p.Addr().Is6() {
		return "", false
	}
	return netip.PrefixFrom(p.Addr(), IPv6NetworkBits).Masked().String(), true
}

// isSingleAddress reports whether a canonical entry is one address. A value
// that is no CIDR at all is not a network, and counts as one.
func isSingleAddress(entry string) bool {
	p, err := netip.ParsePrefix(entry)
	return err != nil || p.IsSingleIP()
}

// sitePrefixes hold the addresses whose /64 is a local network of one site:
// global unicast and unique local.
var (
	sitePrefixes    = []netip.Prefix{netip.MustParsePrefix("2000::/3"), netip.MustParsePrefix("fc00::/7")}
	notSitePrefixes = []netip.Prefix{netip.MustParsePrefix("2001::/32")} // Teredo: the /64 is a relay server's
)

// isSiteAddress reports whether the /64 around an address is one site's. It is
// not for a translated IPv4 address (64:ff9b::/96 holds every IPv4 address in
// one /64), nor for a link-local one, whose /64 is every neighbour's.
func isSiteAddress(entry string) bool {
	p, err := netip.ParsePrefix(entry)
	if err != nil {
		return false
	}
	in := func(set []netip.Prefix) bool {
		for _, q := range set {
			if q.Contains(p.Addr()) {
				return true
			}
		}
		return false
	}
	return in(sitePrefixes) && !in(notSitePrefixes)
}

// networkRefusal is why the network around entry, a single address in
// canonical form, is not authorised, or "".
func networkRefusal(entry string, u *UnroutableSet) string {
	n, ok := networkOf(entry)
	switch {
	case !ok:
		return ""
	case !isSiteAddress(entry):
		return "is not the network of one site"
	case u.Overlaps(n):
		return "overlaps unroutable_cidrs"
	}
	return ""
}

// wantedForm is what an FQDN wants authorised for one of its addresses
// (canonical form): the address, or with network set the network around it.
// Where that is refused (networkRefusal, given as refused) the address alone
// stands in for it.
func wantedForm(entry string, network bool, u *UnroutableSet) (form, refused string) {
	if !network {
		return entry, ""
	}
	n, ok := networkOf(entry)
	if !ok {
		return entry, ""
	}
	if refused = networkRefusal(entry, u); refused != "" {
		return entry, refused
	}
	return n, ""
}

// keptForm is the form in which grace keeps entry, an address the FQDN last
// resolved to, or an entry whose marker names it when no address is known.
// Grace authorises nothing that was not authorised already:
//   - the network, when the FQDN held it until now: it is marked for it, or
//     for another source it shared the network with (via);
//   - the address alone, when that is owned and the network is not the
//     FQDN's (the option was just turned on, or the network is there for
//     another source and goes with it);
//   - the address inside a network the FQDN held until now (the option was
//     just turned off).
//
// owned and marked answer for this rule's whitelist: owned by the plugin, and
// marked for this FQDN. via is the FQDN's part of the rule's last
// ReconcileResult.via.
func keptForm(entry string, network bool, u *UnroutableSet, owned, marked func(string) bool, via map[string]string) (string, bool) {
	if !isSingleAddress(entry) {
		// A network known from its marker alone: which address in it was the
		// FQDN's is not known, so without the option there is nothing to keep.
		return entry, network && owned(entry)
	}
	form, _ := wantedForm(entry, network, u)
	if form != entry && owned(form) && (marked(form) || heldVia(via, entry)) {
		return form, true
	}
	if owned(entry) {
		return entry, true
	}
	if n, ok := networkOf(entry); ok && owned(n) && (marked(n) || heldVia(via, entry)) {
		return entry, true
	}
	return "", false
}

// heldVia reports whether via (keptForm) holds the address entry, which it
// names as resolved or in canonical form.
func heldVia(via map[string]string, entry string) bool {
	for addr := range via {
		if toCIDR(addr) == entry {
			return true
		}
	}
	return false
}

// otherForm reports whether a and b are one address and the network around it.
func otherForm(a, b string) bool {
	if n, ok := networkOf(a); ok && n == b {
		return true
	}
	n, ok := networkOf(b)
	return ok && n == a
}

// OpSetIPv6Network turns IPv6Network on or off for one own FQDN of t: for
// every entry naming it, as a list written by hand can hold two and Flatten
// joins them.
func OpSetIPv6Network(t Target, fqdn string, on bool) Op {
	return touching(t, func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		if fqdnIndex(*refs.FQDNs, fqdn) < 0 {
			return fmt.Errorf("fqdn %q not found in %s", fqdn, refs.Label)
		}
		for i := range *refs.FQDNs {
			if (*refs.FQDNs)[i].Name == fqdn {
				(*refs.FQDNs)[i].IPv6Network = on
			}
		}
		return nil
	})
}

// NetworkReport is what a preview of an ipv6_network change adds: what the
// addresses gained and lost do not tell. Rules are those the change reaches
// that Zoraxy may hold, and Kept, when the option is turned off, those of them
// where the same FQDN has it from another source, so its network stays.
// Refused are the addresses whose network is not authorised (networkRefusal),
// and Allowed says that some address has one that is. Failing says that some
// of those rules hold the FQDN through its grace window with no IPv6 answer:
// nothing is widened until it resolves.
type NetworkReport struct {
	Rules   []string `json:"rules"`
	Kept    []string `json:"kept"`
	Refused []string `json:"refused"`
	Allowed bool     `json:"allowed"`
	Failing bool     `json:"failing"`
}

// PreviewIPv6Network is Preview of OpSetIPv6Network, with its NetworkReport.
func (s *ConfigStore) PreviewIPv6Network(t Target, fqdn string, on bool, results []ReconcileResult, list func(string) ([]WhitelistEntry, error)) (Preview, error) {
	n := &NetworkReport{Rules: []string{}, Kept: []string{}, Refused: []string{}}
	p, err := s.previewWith(OpSetIPv6Network(t, fqdn, on), results, list, func(after *Config, last lastSeen, u *UnroutableSet) {
		refused := map[string]bool{}
		for _, rule := range after.Rules {
			if t.Rule != rule.RuleID && (t.Template == "" || !reaches(after, Target{Rule: rule.RuleID}, t.Template)) {
				continue
			}
			n.Rules = append(n.Rules, rule.RuleID)
			if !on {
				eff, _, _ := Flatten(after, rule)
				if i := fqdnIndex(eff.FQDNs, fqdn); i >= 0 && eff.FQDNs[i].IPv6Network {
					n.Kept = append(n.Kept, rule.RuleID)
				}
				continue
			}
			ips, _, graced := last.resolution(rule.RuleID, fqdn, true)
			answered := false // over IPv6, while the IPv4 lookup may be failing
			for _, ip := range ips {
				entry := toCIDR(ip)
				if _, v6 := networkOf(entry); !v6 {
					continue
				}
				held, _ := last.graceOf(rule.RuleID, fqdn, entry)
				answered = answered || !held
				if ownedAddressIsUnroutable(u, entry) {
					continue
				}
				if networkRefusal(entry, u) != "" {
					refused[ip] = true
				} else {
					n.Allowed = true
				}
			}
			n.Failing = n.Failing || graced && !answered
		}
		n.Refused = append(n.Refused, sortedKeys(refused)...)
	})
	if err != nil {
		return Preview{}, err
	}
	p.IPv6Network = n
	return p, nil
}

// parseOn reads the "on" parameter of the ipv6_network change.
func parseOn(v string) (bool, error) {
	switch v {
	case "1":
		return true, nil
	case "0":
		return false, nil
	}
	return false, errors.New("on must be 1 or 0")
}
