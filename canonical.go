package main

import (
	"net/netip"
	"strings"
	"unicode"
)

// canonicalPrefix parses an address or a prefix into the one form the plugin
// compares and writes: a bare address becomes its single-host prefix (/32 or
// /128), an IPv4-mapped IPv6 address is unmapped, and host bits are masked off
// ("203.0.113.7/24" is the network 203.0.113.0/24). An IPv4-mapped prefix of /96
// or longer is unmapped (::ffff:192.0.2.0/120 is 192.0.2.0/24); a shorter one
// is rejected. Anything else — a Zoraxy wildcard such as 192.168.1.*,
// garbage — reports false.
func canonicalPrefix(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		a, bits := p.Addr(), p.Bits()
		if a.Is4In6() {
			// An IPv4-mapped prefix shorter than /96 reaches beyond the
			// mapped block and has no IPv4 equivalent: not analysable,
			// rather than guessed (clamping would yield 0.0.0.0/0). From /96
			// up the length minus the 96 mapping bits is the IPv4 length.
			if bits < 96 {
				return netip.Prefix{}, false
			}
			return netip.PrefixFrom(a.Unmap(), bits-96).Masked(), true
		}
		return p.Masked(), true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		// A zone names an interface of this host, not a client address, and
		// PrefixFrom would turn it into the invalid Prefix.
		if a.Zone() != "" {
			return netip.Prefix{}, false
		}
		a = a.Unmap()
		return netip.PrefixFrom(a, a.BitLen()), true
	}
	return netip.Prefix{}, false
}

// zoraxyCanMatch reports whether Zoraxy can match a client against a stored
// entry. IsIPWhitelisted has no exact-match path: it tries MatchIpWildcard,
// which needs exactly four dot-separated octets, and MatchIpCIDR, which needs a
// "/". So a CIDR in any spelling matches, a dotted-quad IPv4 matches, and a
// bare IPv6 address — ::ffff:a.b.c.d included — matches nothing at all.
func zoraxyCanMatch(entry string) bool {
	if strings.Contains(entry, "/") {
		return true
	}
	a, err := netip.ParseAddr(entry)
	return err == nil && a.Is4()
}

// canonicalEntry maps a stored whitelist entry to the form this plugin writes,
// so a bare address, its /32 (or /128) and a CIDR with host bits set are all
// one authorisation. What does not parse (a wildcard) is returned unchanged:
// it is not something we own or would ever write.
func canonicalEntry(entry string) string {
	if p, ok := canonicalPrefix(entry); ok {
		return p.String()
	}
	return entry
}

// parseMarker splits an entry comment into the plugin's owner token and the
// free text that follows. ok is false when the comment is not ours (it does
// not start with MarkerPrefix). The owner runs to the first Unicode whitespace;
// rest is what follows, trimmed, and may be empty.
func parseMarker(comment string) (owner, rest string, ok bool) {
	if !strings.HasPrefix(comment, MarkerPrefix) {
		return "", "", false
	}
	body := comment[len(MarkerPrefix):]
	i := strings.IndexFunc(body, unicode.IsSpace)
	if i < 0 {
		return body, "", true
	}
	return body[:i], strings.TrimSpace(body[i:]), true
}

// relabelledComment is comment with its owner token replaced by to. What
// follows the token (an adopted entry's original comment, HTML-escaped as
// Zoraxy stored it) is kept byte for byte, separator included, so a later
// release or rollback can still give it back (releasedCommentOf). A comment
// that is not ours becomes the bare marker.
func relabelledComment(comment, to string) string {
	if !strings.HasPrefix(comment, MarkerPrefix) {
		return MarkerPrefix + to
	}
	body := comment[len(MarkerPrefix):]
	i := strings.IndexFunc(body, unicode.IsSpace)
	if i < 0 {
		return MarkerPrefix + to
	}
	return MarkerPrefix + to + body[i:]
}
