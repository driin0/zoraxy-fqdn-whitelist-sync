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

// wantedForm is what an FQDN wants authorised for one of its addresses
// (canonical form): the address, or with network set the network around it.
// A network overlapping the never-authorise list is refused, and the address
// alone stands in for it.
func wantedForm(entry string, network bool, u *UnroutableSet) (form string, refused bool) {
	if !network {
		return entry, false
	}
	n, ok := networkOf(entry)
	if !ok {
		return entry, false
	}
	if u.Overlaps(n) {
		return entry, true
	}
	return n, false
}

// keptForm is the form in which grace keeps entry, an address the FQDN last
// resolved to, or an entry whose marker names it when no address is known.
// Grace authorises nothing that was not authorised already: the form wanted
// now when the plugin owns it, the address alone when only that is owned (the
// option was just turned on), or the address inside the network this FQDN
// holds (just turned off). owned and marked answer for this rule's whitelist:
// owned by the plugin, and marked for this FQDN.
func keptForm(entry string, network bool, u *UnroutableSet, owned, marked func(string) bool) (string, bool) {
	if !isSingleAddress(entry) {
		// A network known from its marker alone: which address in it was the
		// FQDN's is not known, so without the option there is nothing to keep.
		return entry, network && owned(entry)
	}
	form, _ := wantedForm(entry, network, u)
	if owned(form) || owned(entry) {
		if !owned(form) {
			form = entry
		}
		return form, true
	}
	if n, ok := networkOf(entry); ok && form == entry && marked(n) {
		return entry, true
	}
	return "", false
}

// OpSetIPv6Network turns IPv6Network on or off for one own FQDN of t.
func OpSetIPv6Network(t Target, fqdn string, on bool) Op {
	return touching(t, func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		i := fqdnIndex(*refs.FQDNs, fqdn)
		if i < 0 {
			return fmt.Errorf("fqdn %q not found in %s", fqdn, refs.Label)
		}
		(*refs.FQDNs)[i].IPv6Network = on
		return nil
	})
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
