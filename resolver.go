package main

import (
	"context"
	"errors"
	"net"
	"strings"
	"time"
)

// Resolver answers the addresses of an FQDN. An error of type *PartialError
// comes with the addresses of the family that did answer; any other error
// comes with none.
type Resolver interface {
	Resolve(fqdn string) ([]string, error)
}

// The two address families, as PartialError names them.
const (
	familyIPv4 = "IPv4"
	familyIPv6 = "IPv6"
)

// PartialError says that one family's lookup failed for a reason that leaves
// its answer unknown, while the other family answered (with addresses, or
// with none). The addresses returned beside it are not the whole answer.
type PartialError struct {
	Family string // the family that failed
	Err    error
}

func (e *PartialError) Error() string { return e.Family + " lookup failed: " + e.Err.Error() }
func (e *PartialError) Unwrap() error { return e.Err }

// systemLookupTimeout bounds a lookup through the system resolver, which may
// try several servers of its own, more than once, 5 seconds each.
const systemLookupTimeout = 15 * time.Second

// NetResolver uses the host's own resolver.
type NetResolver struct{}

func (NetResolver) Resolve(fqdn string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), systemLookupTimeout)
	defer cancel()
	return lookupFamilies(ctx, net.DefaultResolver, fqdn)
}

// lookupFamilies asks for the IPv4 and the IPv6 addresses separately. One
// combined lookup hides which half failed: Go answers the surviving family
// with no error, and reports a failed A beside an empty AAAA as "no such
// host" whenever the empty answer arrives last. Either would revoke
// addresses on a transient failure.
func lookupFamilies(ctx context.Context, r *net.Resolver, fqdn string) ([]string, error) {
	if net.ParseIP(fqdn) != nil {
		return []string{fqdn}, nil
	}
	name := rooted(fqdn)
	type answer struct {
		ips []net.IP
		err error
	}
	v6 := make(chan answer, 1)
	go func() {
		ips, err := r.LookupIP(ctx, "ip6", name)
		v6 <- answer{ips, err}
	}()
	ips4, err4 := r.LookupIP(ctx, "ip4", name)
	six := <-v6

	unknown4, unknown6 := familyUnknown(err4), familyUnknown(six.err)
	ips := ipsToStrings(append(ips4, six.ips...))
	switch {
	case unknown4 && unknown6:
		return nil, err4
	case unknown4:
		return ips, &PartialError{Family: familyIPv4, Err: err4}
	case unknown6:
		return ips, &PartialError{Family: familyIPv6, Err: six.err}
	case len(ips) == 0:
		// Both families say there is nothing. One of them may say so with
		// an error that is not a DNS one (see familyUnknown).
		if IsNameNotFound(err4) {
			return nil, err4
		}
		if IsNameNotFound(six.err) {
			return nil, six.err
		}
		return nil, &net.DNSError{Err: "no such host", Name: fqdn, IsNotFound: true}
	}
	return ips, nil
}

// familyUnknown reports whether a family's lookup left its answer unknown. No
// such name and no address of this family are both answers; the second comes
// as a net.AddrError when the hosts file has the name in the other family only.
func familyUnknown(err error) bool {
	var addrErr *net.AddrError
	return err != nil && !IsNameNotFound(err) && !errors.As(err, &addrErr)
}

// rooted ends a dotted name with a dot, so the search list of resolv.conf is
// not walked: a wildcard in a search domain would otherwise answer for a name
// that failed, with an unrelated address. A single label, possible only in a
// hand-edited config, resolves through that list and nowhere else.
func rooted(name string) string {
	if !strings.Contains(name, ".") || strings.HasSuffix(name, ".") {
		return name
	}
	return name + "."
}

// DNSServerResolver queries one specific DNS server instead of the system
// resolver. This exists because the host's resolver cannot always be trusted
// to answer for the FQDNs we sync: in a split-horizon setup, a private DNS
// zone attached to the network the proxy runs in silently overrides the public
// authoritative answer, and a wildcard record there makes every name under the
// domain resolve to one unrelated address. The whitelist would then be built
// from that wrong address.
type DNSServerResolver struct {
	r    *net.Resolver
	addr string
}

func (d DNSServerResolver) Resolve(fqdn string) ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ips, err := lookupFamilies(ctx, d.r, fqdn)
	return ips, askedOf(err, d.addr)
}

// askedOf names in a lookup error the server that was asked. Go names the one
// of resolv.conf, since it knows nothing of what Dial does. The error is
// copied: Go may hand the same one to lookups running together.
func askedOf(err error, server string) error {
	var p *PartialError
	if errors.As(err, &p) {
		return &PartialError{Family: p.Family, Err: askedOf(p.Err, server)}
	}
	var dnsErr *net.DNSError
	if !errors.As(err, &dnsErr) || dnsErr.Server == "" {
		return err
	}
	asked := *dnsErr
	asked.Server = server
	return &asked
}

// FallbackResolver queries resolvers in order, moving on when one fails for a
// reason that leaves the answer unknown (timeout, refused, SERVFAIL). It stops
// at the first success and, importantly, at the first authoritative
// "no such name": that is an answer, and asking another server would only
// repeat it. A server that answers one family with addresses is believed for
// that family: the later ones, which may hold another view of the name, fill
// only the one that failed. When none does, the partial answer is returned. One
// that has no address and a failure decides nothing, and is returned only when
// no later server says more.
type FallbackResolver struct {
	resolvers []Resolver
}

func (f FallbackResolver) Resolve(fqdn string) ([]string, error) {
	var lastErr error
	var partialIPs []string // the addresses of the family partial did answer
	var partial *PartialError
	for _, r := range f.resolvers {
		ips, err := r.Resolve(fqdn)
		var p *PartialError
		half := errors.As(err, &p)
		if len(partialIPs) > 0 {
			if err == nil || (half && p.Family != partial.Family) {
				return append(partialIPs, entriesOfFamily(ips, partial.Family)...), nil
			}
			continue
		}
		if err == nil {
			return ips, nil
		}
		if half {
			if partial == nil || len(ips) > 0 {
				partialIPs, partial = append([]string(nil), ips...), p
			}
			continue
		}
		// "No such name" contradicts a server that half answered: with a
		// partial answer in hand it settles nothing.
		if IsNameNotFound(err) && partial == nil {
			return nil, err
		}
		lastErr = err
	}
	if partial != nil {
		return partialIPs, partial
	}
	return nil, lastErr
}

// IsNameNotFound reports whether err means the name authoritatively does not
// exist, as opposed to the resolver being unreachable. Callers use this to
// decide between "the record was deleted, drop its IPs" and "we do not know,
// keep what we have".
func IsNameNotFound(err error) bool {
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return false
}

// NewResolver returns a resolver querying the given servers in order. An empty
// list (or a list of empty strings) means the system resolver. A server may
// omit the port, in which case 53 is assumed.
func NewResolver(servers []string) Resolver {
	resolvers := make([]Resolver, 0, len(servers))
	for _, s := range servers {
		if s == "" {
			resolvers = append(resolvers, NetResolver{})
			continue
		}
		resolvers = append(resolvers, newDNSServerResolver(s))
	}
	switch len(resolvers) {
	case 0:
		return NetResolver{}
	case 1:
		return resolvers[0]
	default:
		return FallbackResolver{resolvers: resolvers}
	}
}

func newDNSServerResolver(server string) Resolver {
	addr := withDefaultDNSPort(server)
	return DNSServerResolver{addr: addr, r: &net.Resolver{
		// PreferGo plus a custom Dial is what actually bypasses the system
		// resolver — without it cgo may answer from the host's configuration.
		PreferGo: true,
		Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, addr)
		},
	}}
}

// withDefaultDNSPort appends :53 unless the address already carries a port.
// It handles bare IPv6 literals, which must be bracketed before a port.
func withDefaultDNSPort(addr string) string {
	if _, _, err := net.SplitHostPort(addr); err == nil {
		return addr
	}
	if ip := net.ParseIP(addr); ip != nil && ip.To4() == nil {
		return "[" + addr + "]:53"
	}
	return addr + ":53"
}

func ipsToStrings(ips []net.IP) []string {
	out := make([]string, 0, len(ips))
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}
