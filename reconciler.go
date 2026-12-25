package main

import (
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"sort"
	"strings"
	"time"
)

const MarkerPrefix = "fqdn-sync:"

type ReconcileResult struct {
	RuleID   string
	Resolved map[string][]string // fqdn -> resolved IPs
	// Grace holds, per FQDN currently inside its grace window with IPs kept, a
	// human-readable remaining time. It exists so the UI can render "failing
	// but still authorised" as its own state instead of hiding it in Errors.
	// Like every other map here it is allocated fresh each cycle and never
	// mutated after the result is published (see StatusStore.Snapshot).
	Grace map[string]string
	// Offline holds, per FQDN, the unroutable addresses it resolved to. Such
	// an answer is the DDNS service positively reporting the device as
	// unreachable, so it is neither a success nor a failure and gets a state
	// of its own — rendering it as ok would be a lie the operator acts on.
	Offline map[string][]string
	// Networks holds, per FQDN, the addresses in Resolved that are authorised
	// through the network around them (FQDNEntry.IPv6Network), each with that
	// network.
	Networks map[string]map[string]string
	Added    []string
	Removed  []string
	// Relabelled holds the stored keys whose marker was rewritten this cycle
	// to name the source that wants them now (see relabelTarget). Stored
	// keys, not addresses: it could hold several per address.
	Relabelled []string
	// Errors are the cycle's errors as text; ErrorDetails the same ones, in
	// the same order, each saying what it is about. addError writes both.
	Errors       []string
	ErrorDetails []ErrorDetail
	// Notes are facts of this cycle worth saying that are no fault, such as
	// a marked legacy spelling's text dropped beside the operator's own
	// entry for the address. The panel lists them under the rule's header.
	Notes []string
	// Providers holds one entry per provider configured on this rule, healthy
	// or not. Built fresh each cycle — see the doc comment on ProviderStatus.
	Providers []ProviderStatus
	// Statics holds one entry per static configured on this rule, in config
	// order. Built fresh each cycle, like Providers.
	Statics []StaticStatus
	// Desired is the rule's desired set for this cycle, canonical form ->
	// owner (an FQDN, a provider id or ReservedOwner): exactly the map step 3a iterates.
	// Allocated per cycle and only read after 3a, so publishing it by
	// reference is safe.
	Desired map[string]string
	// Restored is a copy of the rule's log of entries the plugin added back
	// after they vanished outside it — see RestoredEvent. Copied fresh every
	// cycle so a published result never shares a backing array with the log.
	Restored []RestoredEvent
	// ListFailed is set when the whitelist could not be read this cycle. Desired
	// is then empty, which is not "this rule wants nothing": a consumer must
	// not treat the result as an analysis of the rule.
	ListFailed bool
	// IncompleteReason is why removals were frozen on this cycle (one of the
	// Incomplete* constants), or "". Set by All from the effective rule, so
	// the panel can explain a freeze no static row accounts for, such as an
	// unknown template. A string, so publishing by reference stays safe.
	IncompleteReason string
	// via is what the next cycle, and a preview of it, take for this one's
	// Networks: those, plus the addresses switched out of their network whose
	// own entry could not be added. They are still let in through the network,
	// and a failing FQDN must not lose track of them.
	via map[string]map[string]string
	// wants is who wanted what on this cycle, for relabelTarget; unexported,
	// so it stays out of the status JSON.
	wants Wants
	// graceSince is, per family kept by grace (familyClock), when its lookup
	// began to fail: a preview of another grace window needs it.
	graceSince map[string]time.Time
}

// ErrorDetail is one entry of Errors with what the panel needs to place it.
type ErrorDetail struct {
	Text string `json:"text"`
	// Kind ("fqdn", "provider" or "static") and Owner name the source the
	// error belongs to: its row shows it. Both empty when no source accounts
	// for it, such as an add Zoraxy refused.
	Kind  string `json:"kind,omitempty"`
	Owner string `json:"owner,omitempty"`
	// Reason is an FQDN's lookup error alone.
	Reason string `json:"reason,omitempty"`
	// Note marks a report that is no fault: nothing is missing from the
	// whitelist because of it.
	Note bool `json:"note,omitempty"`
	// Cycle names the templates of a cycle, the closing one repeated.
	Cycle []string `json:"cycle,omitempty"`
}

func (r *ReconcileResult) addError(d ErrorDetail) {
	r.Errors = append(r.Errors, d.Text)
	r.ErrorDetails = append(r.ErrorDetails, d)
}

// Wants is who wanted what on one cycle of one rule: what relabelTarget
// decides on, built by Rule() and published (unexported) on the result so the
// entries view asks the same question of the same answer.
type Wants struct {
	// First is the desired set: canonical form -> the first source in rule
	// order that wants it (FQDNs, then providers, then statics).
	First map[string]string
	// FirstKnown is First counting only sources whose state is known: an
	// FQDN that only keeps the address through its grace window, or a
	// provider through its owned entries, is skipped. A relabel prefers it.
	FirstKnown map[string]string
	// Known holds, per source whose state is known this cycle, the canonical
	// forms it wants: an FQDN that resolved, one that answered NXDOMAIN
	// (wanting nothing), a provider authorised from its fetched or cached
	// ranges, and ReservedOwner (statics are config, always known). A source
	// absent here (an FQDN whose lookup failed otherwise, a provider with no
	// usable ranges) is unknown, and an entry is never relabelled away from it.
	Known map[string]map[string]bool
	// Sources are the sources of the effective rule (its own and those its
	// templates reach). A marker naming anything else names a source gone.
	Sources map[string]bool
	// Frozen is set when the rule was incomplete: a missing template may
	// still want the address under its marker, so nothing is relabelled.
	Frozen bool
}

// relabelTarget answers whether a plugin entry marked for owner should be
// relabelled, and to whom: the first source whose state is known that wants
// cidr (FirstKnown), or failing one the first that wants it at all, when owner's
// state is known and it does not want cidr (gone from the rule, resolved
// without it or answering NXDOMAIN, a static removed, a provider's ranges
// without it). An empty owner names nobody and counts as not wanting it. When owner still wants
// the address, or its state is unknown, or nobody else wants it (the entry
// is then revoked as usual), the answer is no, so markers never flip between
// cycles. The caller passes only entries marked by the plugin.
func relabelTarget(owner, cidr string, w Wants) (string, bool) {
	if w.Frozen {
		return "", false
	}
	// A source known to want the address comes before one that only keeps
	// it through a grace window, whatever the rule order: the marker would
	// otherwise move to a name that may no longer want it.
	first, wanted := w.FirstKnown[cidr]
	if !wanted {
		first, wanted = w.First[cidr]
	}
	if !wanted || first == owner {
		return "", false
	}
	if owner != "" && w.Sources[owner] {
		wants, known := w.Known[owner]
		if !known || wants[cidr] {
			return "", false
		}
	}
	return first, true
}

// RestoredEvent records a managed entry that was present and owned at the end
// of one cycle, gone at the start of the next with the plugin having removed
// nothing, and added back by step 3a. Kept in memory for restoredRetention,
// at most restoredCap per rule; not persisted, so a deletion made while the
// plugin was down is restored unreported.
type RestoredEvent struct {
	CIDR  string `json:"cidr"`
	Owner string `json:"owner"`
	At    string `json:"at"` // RFC3339
}

// ProviderStatus is how one provider's outcome is reported to the UI. Like
// every other field on ReconcileResult it is built fresh each cycle and never
// mutated after publication — see StatusStore.Snapshot.
type ProviderStatus struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	// Prefixes are the ranges currently authorised for this provider, whether
	// they came from a fresh fetch, the cache, or the entries already owned.
	Prefixes []string `json:"prefixes"`
	// LastSuccess is RFC3339, empty if a fetch has never succeeded this run.
	LastSuccess string `json:"last_success"`
	// StaleFor is a human-readable age, set only while Error is set.
	StaleFor string `json:"stale_for"`
	Error    string `json:"error"`
	// Blocked says the ranges were refused this cycle for overlapping the
	// never-authorise list, rather than a fetch having failed. The two look
	// identical through Error alone, and the panel's fetch-failure copy is
	// false three times over here — the list is fresh, nothing failed to
	// refresh, and a range was revoked instead of kept — at the exact moment
	// the operator is checking whether their edit took effect. A bool, so the
	// publish-by-reference contract on ReconcileResult is unaffected.
	Blocked bool `json:"blocked"`
	// fetched is the whole list last fetched, blocked prefixes included: what
	// a preview of another never-authorise list is computed from.
	fetched []string
}

// StaticStatus is how one static's outcome is reported to the UI. CIDR is the
// canonical form, or the value as written when it does not canonicalise.
// Blocked says the static was refused this cycle (below the width floor or
// overlapping unroutable_cidrs); Error explains either that or why the value
// could not be read.
type StaticStatus struct {
	CIDR    string `json:"cidr"`
	Note    string `json:"note"`
	Blocked bool   `json:"blocked"`
	Error   string `json:"error"`
}

// toCIDR turns a single address into its single-host CIDR form (/32 for IPv4,
// /128 for IPv6). Zoraxy matches a whitelist entry with either MatchIpWildcard
// or MatchIpCIDR: the former splits on "." and bails unless it sees exactly
// four octets, so it can never match an IPv6 address, and the latter needs a
// CIDR mask to parse at all. A bare IPv6 therefore matches nothing and, under
// fail-closed, would deny access silently. Writing CIDR satisfies MatchIpCIDR
// for both families. Input that is not an address is returned as-is.
func toCIDR(ip string) string {
	return canonicalEntry(ip)
}

// ownedAddressIsUnroutable reports whether a canonical entry from ownedBy —
// a CIDR, either an FQDN's resolved address in host form ("a/32", "a/128") or
// a provider's own prefix such as "104.16.0.0/13" — falls in the blocklist.
// Overlaps is the test that is correct for both shapes: for a /32 or /128 it
// agrees exactly with Contains, since a single-host prefix can only ever be
// identical to or contained in a blocked range, never straddle its edge.
// For a wider provider prefix, Overlaps is the only correct test — Contains
// on the bare network address misses the case where only part of the prefix
// (not its first address) falls inside a range the operator adds later, or
// where the provider prefix is the wider one and contains the blocked range.
// canonicalEntry has already turned any bare address into a CIDR, so this only
// fails for something that is neither — a Zoraxy wildcard such as 192.0.2.*.
// Contains answers false for those, so they are kept rather than classified:
// the filter cannot judge what it cannot parse. (Formerly described as a
// fallback that stops such a value passing the filter; it does not.)
//
// A value that fails to parse as a CIDR (which should not happen for an
// owned entry) falls back to Contains rather than silently passing the
// filter.
func ownedAddressIsUnroutable(u *UnroutableSet, canonical string) bool {
	if _, _, err := net.ParseCIDR(canonical); err != nil {
		return u.Contains(canonical)
	}
	return u.Overlaps(canonical)
}

// keepableOwned returns the owned entries that may still be authorised.
//
// Grace protects against a failure that leaves the answer unknown; it must
// never protect an address that has to be refused whatever the reason it is
// there — an operator adding a range to unroutable_cidrs while a source is
// already failing, or a sentinel surviving an upgrade. Both the FQDN grace
// path and the provider fallback path go through here, which is the one piece
// the two passes genuinely share, and why it must reject on overlap rather
// than on bare membership: the fallback path is exactly where a provider
// prefix already on the whitelist gets re-evaluated against the blocklist.
func keepableOwned(u *UnroutableSet, owned []string) []string {
	if len(owned) == 0 {
		return nil
	}
	kept := make([]string, 0, len(owned))
	for _, entry := range owned {
		if ownedAddressIsUnroutable(u, entry) {
			continue
		}
		kept = append(kept, entry)
	}
	return kept
}

// Reconciler owns the state that must survive between cycles: how long each
// FQDN has been failing to resolve. The clock is injectable so grace-window
// tests do not sleep.
type Reconciler struct {
	Client   ZoraxyClient
	Resolver Resolver
	Grace    time.Duration
	// Unroutable filters out addresses that must never be authorised. A nil
	// set blocks nothing.
	Unroutable *UnroutableSet
	// Fetcher retrieves provider range lists. Injectable so no test reaches
	// the network.
	Fetcher ProviderFetcher
	// ProviderPeriod is how long a successful fetch is good for.
	ProviderPeriod time.Duration
	// Logf writes one line of the plugin's log (Zoraxy keeps the plugin's
	// stdout): fmt.Printf from NewReconciler, injectable so a test reads it.
	// Nil logs nothing.
	Logf func(format string, args ...any)

	now func() time.Time
	// failingSince is when the lookup of each address family of an FQDN began
	// to fail (see familyClock). One clock per family, whether it fails alone
	// or with the other: a change between the two must not start its grace
	// window again.
	failingSince map[string]time.Time
	// lastResolved holds, per FQDN, the canonical routable addresses of its
	// last successful resolution this run. It is what the grace path keeps:
	// a marker names the first source that wanted the address, and is
	// relabelled only once that source no longer does, so an entry this FQDN
	// still wants may name the static or another FQDN that claimed it first.
	// Memory only — after a restart the grace path falls back to the markers,
	// which name a source that wanted the address at the last cycle, until
	// the first successful resolution.
	lastResolved   map[string][]string
	providers      map[string]*providerState
	lastForced     time.Time
	forceThisCycle bool

	// ownedAtEnd holds, per rule id, the canonical forms of the plugin-owned
	// entries present on the whitelist when the rule's last cycle ended. A
	// rule with no entry here has not run yet, so nothing can be a restore.
	ownedAtEnd map[string]map[string]bool
	// networksAtEnd holds, per rule id, its last ReconcileResult.via: which
	// addresses were let in through a network another source may be the marker
	// of. Shared with the published result, so only read.
	networksAtEnd map[string]map[string]map[string]string
	// restored is the per-rule log behind ReconcileResult.Restored, oldest
	// first.
	restored map[string][]restoredRecord
	// cycle holds the lookups already made on this cycle, by FQDN. Set by
	// All for its own duration; nil when Rule is called on its own.
	cycle map[string]fqdnAnswer
}

// restoredRecord is a RestoredEvent with its time kept as a time.Time, so
// expiry compares instants rather than strings.
type restoredRecord struct {
	cidr, owner string
	at          time.Time
}

const (
	restoredRetention = 24 * time.Hour
	restoredCap       = 50
)

// providerState is the in-memory schedule and cache for one provider, keyed by
// provider id and shared across rules. It is deliberately not persisted: on a
// restart it is empty, which forces a fetch on the first cycle, and the plugin
// keeps its "nothing to flush on the way out" property.
type providerState struct {
	prefixes    []string
	lastSuccess time.Time
	nextAttempt time.Time
	lastErr     string
	// lastForcedSeen is stamped with r.now() whenever a forced cycle attempts
	// this provider. It exists only so shouldAttempt can tell "already handled
	// this forced cycle" apart from "still due" — without it, forceThisCycle
	// stays true for every rule in the cycle, and a provider shared by two
	// rules (or failing, and so never advancing nextAttempt) would be fetched
	// once per rule instead of once per cycle.
	lastForcedSeen time.Time
}

func NewReconciler(client ZoraxyClient, resolver Resolver, grace time.Duration) *Reconciler {
	return &Reconciler{
		Client:        client,
		Resolver:      resolver,
		Grace:         grace,
		Logf:          func(format string, args ...any) { fmt.Printf(format, args...) },
		now:           time.Now,
		failingSince:  map[string]time.Time{},
		lastResolved:  map[string][]string{},
		providers:     map[string]*providerState{},
		ownedAtEnd:    map[string]map[string]bool{},
		networksAtEnd: map[string]map[string]map[string]string{},
		restored:      map[string][]restoredRecord{},
	}
}

// Rule syncs one access rule's whitelist with the resolved IPs of its
// configured FQDNs. Only entries whose comment carries MarkerPrefix are
// treated as plugin-owned and are eligible for removal.
func (r *Reconciler) Rule(rule RuleConfig) ReconcileResult {
	result := ReconcileResult{
		RuleID:    rule.RuleID,
		Resolved:  map[string][]string{},
		Grace:     map[string]string{},
		Offline:   map[string][]string{},
		Networks:  map[string]map[string]string{},
		Providers: []ProviderStatus{},
		Statics:   []StaticStatus{},
		Desired:   map[string]string{},

		graceSince: map[string]time.Time{},
	}
	// incomplete gates removals in 3b. All() sets it from the config; the
	// static pass can also raise it for this cycle.
	incomplete := rule.Incomplete

	// 0. Ask the network first: DNS answers and provider lists can take
	// seconds, and the whitelist must be read after them. Read before, an
	// entry the operator adds in Zoraxy meanwhile would be missing from the
	// listing the writes below are decided on, and could be overwritten or
	// removed.
	answers := r.cycle
	if answers == nil { // called outside All
		answers = map[string]fqdnAnswer{}
	}
	for _, fqdn := range fqdnNames(rule.FQDNs) {
		if isReservedFQDN(fqdn) {
			continue
		}
		r.ask(answers, fqdn)
	}
	for _, id := range rule.Providers {
		r.refreshProvider(id)
	}

	// 1. Read the current whitelist: the grace path keeps only entries
	// we already own, and after a restart answers "what were this FQDN's last
	// known IPs?" from their markers, which is what keeps the plugin free of
	// its own persistent state.
	entries, err := r.Client.ListWhitelistIP(rule.RuleID)
	if err != nil {
		result.addError(ErrorDetail{Text: fmt.Sprintf("list %s: %v", rule.RuleID, err)})
		result.ListFailed = true
		// Nothing was seen, so the tracking of what was present is left as
		// the last cycle that did see the whitelist ended it.
		result.Restored = r.logRestored(rule.RuleID, nil)
		return result
	}
	// Compare by canonical (CIDR) form so that a bare "1.2.3.4" and a
	// "1.2.3.4/32" written by an admin — or by an older version of this
	// plugin — are recognised as the same authorisation instead of being
	// duplicated.
	adminPresent := map[string]bool{}       // canonical form of entries we do not own
	managed := map[string]string{}          // canonical form -> the IP string as stored (the last listed)
	ownedBy := map[string][]string{}        // fqdn -> canonical forms we hold for it
	canonicalComment := map[string]string{} // canonical form -> comment of the marked entry stored under that very key
	legacyOf := map[string][]string{}       // canonical form -> its other marked stored forms, in listing order
	// legacyText holds, per canonical form, the marked legacy spelling whose
	// comment has text after the marker (an adopted entry's), the first by
	// stored form so the listing order does not decide: 3a carries its text
	// when it writes the canonical key.
	legacyText := map[string]WhitelistEntry{}
	legacyComment := map[string]string{} // marked legacy stored form -> its comment
	for _, e := range entries {
		canonical := canonicalEntry(e.IP)
		owner, rest, marked := parseMarker(e.Comment)
		if !marked {
			// Only an entry Zoraxy can match authorises anything. A bare
			// IPv6 address matches nothing, so it must not stop the plugin
			// adding the /128 that does — as v1.2.1 did.
			if zoraxyCanMatch(e.IP) {
				adminPresent[canonical] = true
			}
			continue
		}
		managed[canonical] = e.IP
		if e.IP == canonical {
			canonicalComment[canonical] = e.Comment
		} else {
			legacyOf[canonical] = append(legacyOf[canonical], e.IP)
			legacyComment[e.IP] = e.Comment
			if prev, seen := legacyText[canonical]; rest != "" && (!seen || e.IP < prev.IP) {
				legacyText[canonical] = e
			}
		}
		ownedBy[owner] = append(ownedBy[owner], canonical)
	}

	// 2. Build the desired set: ip -> owning fqdn (first provenance wins).
	// wants records beside it who wants what, for the relabel in 3a'.
	desired := map[string]string{}
	wants := Wants{
		First:      desired,
		FirstKnown: map[string]string{},
		Known:      map[string]map[string]bool{ReservedOwner: {}},
		Sources:    map[string]bool{},
	}
	wantedKnown := func(entry, source string) {
		if _, exists := wants.FirstKnown[entry]; !exists {
			wants.FirstKnown[entry] = source
		}
	}
	viaNetwork := func(fqdn, addr, form string) {
		if result.Networks[fqdn] == nil {
			result.Networks[fqdn] = map[string]string{}
		}
		result.Networks[fqdn][addr] = form
	}
	for _, e := range rule.FQDNs {
		fqdn := e.Name
		if isReservedFQDN(fqdn) {
			reason := fmt.Sprintf("%q is reserved and cannot be an fqdn", fqdn)
			result.addError(ErrorDetail{Kind: "fqdn", Owner: fqdn, Reason: reason, Text: "resolve " + fqdn + ": " + reason})
			continue
		}
		wants.Sources[fqdn] = true
		answer := answers[fqdn]
		ips, err := answer.ips, answer.err
		// One family answered with addresses and the other one failed: what
		// was answered is used, what is missing is protected on its own.
		var partial *PartialError
		half := errors.As(err, &partial) && len(ips) > 0
		if err == nil || half {
			if half {
				delete(r.failingSince, familyClock(fqdn, otherFamily(partial.Family)))
			} else {
				delete(r.failingSince, familyClock(fqdn, familyIPv4))
				delete(r.failingSince, familyClock(fqdn, familyIPv6))
			}
			// Split the answer: an unroutable address is a statement that the
			// device is down, not a location. It is dropped from the desired
			// set, so whatever the device held before is revoked on this very
			// cycle — no grace, because nothing failed.
			routable := []string{}
			for _, ip := range ips {
				if r.Unroutable.Contains(ip) {
					result.Offline[fqdn] = append(result.Offline[fqdn], ip)
					continue
				}
				routable = append(routable, ip)
			}
			result.Resolved[fqdn] = routable
			// An all-offline answer is recorded too, as nothing: the DDNS
			// reported the device unreachable, and a later failure must not
			// revive the markers' older answer.
			// last holds the addresses, whatever form this rule wants them in:
			// another rule may want the other one.
			last := make([]string, 0, len(routable))
			known := map[string]bool{}
			for _, ip := range routable {
				addr := toCIDR(ip)
				last = append(last, addr)
				entry, refused := wantedForm(addr, e.IPv6Network, r.Unroutable)
				if refused != "" {
					result.Notes = append(result.Notes, fmt.Sprintf(
						"%s: the IPv6 network of %s %s, so only the address is authorised", fqdn, ip, refused))
				}
				if entry != addr {
					viaNetwork(fqdn, ip, entry)
				}
				known[entry] = true
				wantedKnown(entry, fqdn)
				if _, exists := desired[entry]; !exists {
					desired[entry] = fqdn
				}
			}
			// The device reported offline by one family is offline: there is
			// no other half to protect.
			if half && len(routable) > 0 {
				missing := func(entries []string) []string { return entriesOfFamily(entries, partial.Family) }
				held, forms := lastKnown(answer, e, r.Unroutable, managed, ownedBy[fqdn], r.networksAtEnd[rule.RuleID][fqdn])
				kept := keepableOwned(r.Unroutable, missing(held))
				left, inGrace := r.graceLeft(fqdn, partial.Family)
				if inGrace {
					// Unlimited by what this rule owns: another rule may
					// hold more of them.
					last = mergeEntries(last, missing(answer.last), missing(r.lastResolved[fqdn]), kept)
				}
				r.lastResolved[fqdn] = last
				if inGrace && len(kept) > 0 {
					for _, addr := range kept {
						entry := forms[addr]
						if entry != addr {
							viaNetwork(fqdn, addr, entry)
						}
						if _, exists := desired[entry]; !exists {
							desired[entry] = fqdn
						}
					}
					result.Resolved[fqdn] = append(routable, kept...)
					result.Grace[fqdn] = left.Round(time.Minute).String()
					result.graceSince[familyClock(fqdn, partial.Family)] = r.now().Add(left - r.Grace)
					result.addError(ErrorDetail{Kind: "fqdn", Owner: fqdn, Reason: err.Error(), Text: fmt.Sprintf(
						"resolve %s: %v (keeping its last known %s addresses, %s of grace left)", fqdn, err, partial.Family, left.Round(time.Minute))})
					// Not in wants.Known: half of its state is unknown, so no
					// marker naming it is moved.
					continue
				}
				// Nothing of that family to protect, or its window is over:
				// the family that answers is the whole answer from here on,
				// so a server that never answers for the other one does not
				// leave the FQDN failing for good.
				if len(kept) > 0 {
					result.Notes = append(result.Notes, fmt.Sprintf(
						"%s: %v, and its grace window is over: its last known %s addresses are no longer authorised", fqdn, err, partial.Family))
				}
				wants.Known[fqdn] = known
				continue
			}
			r.lastResolved[fqdn] = last
			wants.Known[fqdn] = known
			continue
		}
		if IsNameNotFound(err) {
			// An authoritative "this name does not exist": the record really
			// is gone, so fail closed at once regardless of the grace window.
			delete(r.failingSince, familyClock(fqdn, familyIPv4))
			delete(r.failingSince, familyClock(fqdn, familyIPv6))
			delete(r.lastResolved, fqdn)
			// Known, and wanting nothing: a marker naming it moves to the
			// next source that wants the address.
			wants.Known[fqdn] = map[string]bool{}
			result.addError(ErrorDetail{Kind: "fqdn", Owner: fqdn, Reason: err.Error(), Text: fmt.Sprintf("resolve %s: %v", fqdn, err)})
			continue
		}
		// A last known IP that now falls in the blocklist must never be kept:
		// grace protects against an unknown DNS failure, not against an
		// address that must never be authorised regardless of why it is
		// there (an operator adding a range to unroutable_cidrs while the
		// FQDN is already failing, or a sentinel entry surviving an upgrade).
		//
		// The last known IPs are the last successful resolution, limited to
		// entries the plugin owns on this rule whatever their marker: a marker
		// names the first source that wanted the address and is relabelled
		// only once that source no longer does, so an address this FQDN still
		// wants may carry the static's or another FQDN's. The limit keeps
		// grace from adding anything — it only holds what is there. Without a
		// resolution this run (a restart) the marker is all that is left, so
		// only entries naming this FQDN are kept: markers name a source that
		// wanted the address at the last cycle.
		//
		// Each family has its own window, tracked even when there is nothing to
		// keep, so that a later cycle in which this FQDN does own entries still
		// measures the outage from its first failure. left is the shortest of
		// those that hold something.
		last, forms := lastKnown(answer, e, r.Unroutable, managed, ownedBy[fqdn], r.networksAtEnd[rule.RuleID][fqdn])
		failing := []string{familyIPv4, familyIPv6}
		if partial != nil {
			// The other family did answer, with nothing.
			failing = []string{partial.Family}
			delete(r.failingSince, familyClock(fqdn, otherFamily(partial.Family)))
		}
		var kept []string
		var left time.Duration
		for _, family := range failing {
			familyLeft, inGrace := r.graceLeft(fqdn, family)
			held := keepableOwned(r.Unroutable, entriesOfFamily(last, family))
			if !inGrace || len(held) == 0 {
				continue
			}
			if len(kept) == 0 || familyLeft < left {
				left = familyLeft
			}
			kept = append(kept, held...)
			result.graceSince[familyClock(fqdn, family)] = r.now().Add(familyLeft - r.Grace)
		}
		if partial != nil {
			// What that family held before is over: a later failure of both
			// must not bring it back. As above, unlimited by what this rule
			// owns.
			missing := func(entries []string) []string { return entriesOfFamily(entries, partial.Family) }
			r.lastResolved[fqdn] = mergeEntries(missing(answer.last), missing(r.lastResolved[fqdn]), missing(ownedBy[fqdn]))
		}
		// An FQDN can legitimately keep nothing: its last resolution may hold
		// no owned entry (an admin entry covers it, or the add failed), no
		// marker may name it after a restart, or every candidate was
		// just filtered out above as blocklisted. With no last known IPs there
		// is nothing to protect, and claiming otherwise would assert the
		// opposite of what happened.
		if len(kept) > 0 {
			for _, addr := range kept {
				entry := forms[addr]
				if entry != addr {
					viaNetwork(fqdn, addr, entry)
				}
				if _, exists := desired[entry]; !exists {
					desired[entry] = fqdn
				}
			}
			// Report the kept IPs and the remaining window as a state of their
			// own, so the UI can distinguish "still authorised, protected" from
			// "revoked" instead of rendering both as a bare failure.
			result.Resolved[fqdn] = append([]string(nil), kept...)
			result.Grace[fqdn] = left.Round(time.Minute).String()
			result.addError(ErrorDetail{Kind: "fqdn", Owner: fqdn, Reason: err.Error(), Text: fmt.Sprintf(
				"resolve %s: %v (keeping last known IPs, %s of grace left)", fqdn, err, left.Round(time.Minute))})
			continue
		}
		result.addError(ErrorDetail{Kind: "fqdn", Owner: fqdn, Reason: err.Error(), Text: fmt.Sprintf("resolve %s: %v", fqdn, err)})
	}

	// 2b. Provider pass. Deliberately a second explicit pass rather than a
	// shared Source interface: an FQDN has three outcomes (resolved, an
	// authoritative NXDOMAIN, an ambiguous failure) and a provider has two,
	// the unroutable test is membership for an address and overlap for a
	// prefix, and the failure policy is a grace window against
	// keep-indefinitely. Both passes feed the same `desired` map, so unifying
	// them later — when a third *kind* of source appears, not a third provider
	// — stays cheap.
	for _, id := range rule.Providers {
		wants.Sources[id] = true
		st := r.providerStateFor(id) // refreshed at step 0
		provider, _ := LookupProvider(id)

		// What is actually authorised: the cache when there is one, otherwise
		// the entries this provider already owns in the whitelist. That
		// fallback is why no cache has to survive a restart.
		//
		// The cache is re-tested against the never-authorise list on every
		// cycle, not only on the cycle that fetched it. unroutable_cidrs is an
		// operator control that can change at any moment, while a fetch happens
		// twice a day: with the test only at fetch time, a range added from the
		// panel would stay authorised for the rest of the interval, and the one
		// control whose entire purpose is "never authorise this" would do
		// nothing. The FQDN pass re-checks its resolved addresses on every
		// cycle for the same reason. A cache that no longer passes counts as no
		// cache, so the owned entries below are filtered per prefix instead:
		// the blocked one is revoked, the provider's others survive.
		//
		// The rejection is reported for this cycle only and st.prefixes is left
		// alone. The cache is upstream data, not an authorisation, and it is
		// tested again before every use; keeping it is what lets the prefixes
		// come back within one tick if the operator takes the range out of the
		// list again, instead of at the next scheduled fetch. When a fetch
		// error is also outstanding this message replaces it, because it is the
		// one that explains what is authorised right now.
		reported := st.lastErr
		blocked := false
		authorised := st.prefixes
		if err := validateAgainstUnroutable(authorised, r.Unroutable); err != nil {
			reported = err.Error()
			blocked = true
			authorised = nil
		}
		if len(authorised) == 0 {
			authorised = keepableOwned(r.Unroutable, ownedBy[id])
		} else {
			// Ranges fetched or cached: the provider's state is known. The
			// fallback to owned entries above says nothing new, so it is not.
			known := map[string]bool{}
			for _, prefix := range authorised {
				known[prefix] = true
				wantedKnown(prefix, id)
			}
			wants.Known[id] = known
		}
		for _, prefix := range authorised {
			if _, exists := desired[prefix]; !exists {
				desired[prefix] = id
			}
		}

		status := ProviderStatus{
			ID:       id,
			Name:     provider.Name,
			Prefixes: append([]string(nil), authorised...),
			Error:    reported,
			Blocked:  blocked,
			fetched:  append([]string(nil), st.prefixes...),
		}
		if status.Name == "" {
			status.Name = id
		}
		if !st.lastSuccess.IsZero() {
			status.LastSuccess = st.lastSuccess.Format(time.RFC3339)
		}
		if reported != "" && !st.lastSuccess.IsZero() {
			status.StaleFor = r.now().Sub(st.lastSuccess).Round(time.Minute).String()
		}
		if reported != "" {
			result.addError(ErrorDetail{Kind: "provider", Owner: id, Text: fmt.Sprintf("provider %s: %s", id, reported)})
		}
		result.Providers = append(result.Providers, status)
	}

	// 2c. Static pass. A third explicit pass for the reason given at 2b: a
	// constant has no outcomes to classify and no failure policy, only the
	// checks below, re-run every cycle because unroutable_cidrs can change at
	// any moment and a hand-edited config skips the API's checks.
	//   - does not canonicalise: reported, and the rule is incomplete for this
	//     cycle (All() has normally said so already) — not added, nothing
	//     else removed but the unroutable;
	//   - below the width floor, or overlapping unroutable_cidrs: blocked, not
	//     desired, so an owned entry for it is revoked in 3b;
	//   - otherwise desired under ReservedOwner, unless an earlier pass already
	//     claimed it (first provenance wins).
	// No grace, no cache, no fallback: the value is in the config.
	for _, e := range rule.Static {
		status := StaticStatus{CIDR: e.CIDR, Note: e.Note}
		p, ok := canonicalPrefix(strings.TrimSpace(e.CIDR))
		switch {
		case !ok:
			incomplete = true
			status.Error = fmt.Sprintf("static %q is not an IP address or a CIDR: not authorised, removals suspended on this rule until it is fixed or removed", e.CIDR)
		default:
			status.CIDR = p.String()
			if _, err := normaliseStatic(status.CIDR); err != nil {
				status.Blocked = true
				status.Error = err.Error()
			} else if r.Unroutable.Overlaps(status.CIDR) {
				status.Blocked = true
				status.Error = fmt.Sprintf("static %s overlaps unroutable_cidrs: not authorised", status.CIDR)
			} else {
				wants.Sources[ReservedOwner] = true
				wants.Known[ReservedOwner][status.CIDR] = true
				wantedKnown(status.CIDR, ReservedOwner)
				if _, exists := desired[status.CIDR]; !exists {
					desired[status.CIDR] = ReservedOwner
				}
			}
		}
		if status.Error != "" {
			result.addError(ErrorDetail{Kind: "static", Owner: status.CIDR, Text: status.Error})
		}
		result.Statics = append(result.Statics, status)
	}

	// 3a. Add desired IPs not already authorised. An address whose exact
	// canonical form is already an admin entry is left alone — admin entries
	// must never be converted into plugin-owned ones by a collision. Note the
	// test is exact: an admin entry for a containing subnet is not consulted, so
	// an address inside it is still added in its own right.
	// authorised records which canonical forms are actually in the whitelist
	// once this step is done, so 3b can tell a completed replacement from a
	// failed one.
	//
	// An add is a restore when the canonical form was present and owned at the
	// end of this rule's previous cycle and is not on the whitelist in any form
	// now: the plugin removed nothing in between, so it vanished outside it. A
	// legacy entry being rewritten to CIDR is still listed, so it is not one.
	authorised := map[string]bool{}
	previous := r.ownedAtEnd[rule.RuleID] // nil before the rule's first cycle
	present := map[string]bool{}          // owned canonical forms once 3a/3b are done
	restoredNow := []restoredRecord{}
	for ip, fqdn := range desired {
		// A marked entry already under the canonical key is never written
		// here, whatever else is listed for the address: its comment may
		// carry an adopted entry's original text, which a plain marker
		// would overwrite for good. Its legacy spellings go in 3b.
		if _, marked := canonicalComment[ip]; adminPresent[ip] || marked {
			authorised[ip] = true
			continue
		}
		_, listed := managed[ip]
		// The key is marked as a relabel would mark it: by the first source
		// known to want the address, ahead of one that only keeps it through
		// a grace window, so the marker does not name a source that may no
		// longer want it (and 3a' would never move it away from one whose
		// state is unknown).
		owner := fqdn
		if known, ok := wants.FirstKnown[ip]; ok {
			owner = known
		}
		// Only legacy spellings are listed: the text after one's marker (an
		// adopted entry's original comment) moves to the canonical key byte
		// for byte, under that owner, so the 3b removal of the legacy
		// spellings does not lose it.
		comment := MarkerPrefix + owner
		if legacy, ok := legacyText[ip]; ok {
			comment = relabelledComment(legacy.Comment, owner)
		}
		if err := r.Client.AddWhitelistIP(rule.RuleID, ip, comment); err != nil {
			result.addError(ErrorDetail{Text: fmt.Sprintf("add %s: %v", ip, err)})
			// A previously present entry whose re-add failed stays tracked as
			// present, so the add that eventually lands is still reported as
			// the restore it is. An address never present is not carried.
			if previous[ip] && !listed {
				present[ip] = true
			}
			continue
		}
		authorised[ip] = true
		present[ip] = true
		result.Added = append(result.Added, ip)
		if previous[ip] && !listed {
			restoredNow = append(restoredNow, restoredRecord{cidr: ip, owner: owner, at: r.now()})
		}
	}

	// 3a'. Relabel: an entry whose marker names a source that no longer wants
	// it, while another source of the rule does, is re-added under the same
	// key with the marker of the first source that wants it (relabelTarget).
	// Zoraxy keys entries by address, so the add overwrites the comment: one
	// write, the entry never leaves (the adopt job's technique). Only the
	// owner token changes: the text after it (an adopted entry's original
	// comment) is kept as stored, so releasing the entry still gives the
	// operator's comment back. A failed write is reported and retried next
	// cycle; it removes nothing. Only the entry stored under
	// the canonical key, whatever the listing order: a relabel happens only
	// for an address some source wants, so its legacy spellings are removed
	// in 3b on this same cycle (or, on a frozen rule, nothing is relabelled).
	// Each relabel written is logged, and listed in Relabelled for the panel.
	wants.Frozen = incomplete
	for canonical, comment := range canonicalComment {
		owner, _, _ := parseMarker(comment)
		to, ok := relabelTarget(owner, canonical, wants)
		if !ok {
			continue
		}
		if err := r.Client.AddWhitelistIP(rule.RuleID, canonical, relabelledComment(comment, to)); err != nil {
			result.addError(ErrorDetail{Text: fmt.Sprintf("relabel %s: %v", canonical, err)})
			continue
		}
		canonicalComment[canonical] = relabelledComment(comment, to) // what 3b reads now
		result.Relabelled = append(result.Relabelled, canonical)
		if r.Logf != nil {
			r.Logf("relabel %s on rule %q: %q -> %q\n", canonical, rule.RuleID, owner, to)
		}
	}

	// 3b. Remove owned entries no longer desired, plus those still stored in a
	// legacy non-CIDR form once their canonical replacement is actually in
	// place.
	//
	// That last condition is not decoration. These are two separate loops, and
	// nothing used to connect them: if the add above failed, this removed the
	// legacy entry anyway and the address ended up authorised by neither form.
	// On a whitelist that locks somebody out — the precise outcome the whole
	// plugin exists to avoid — so a replacement that did not land keeps the old
	// entry, and the failed add is already reported as an error.
	// TestALegacyEntryIsKeptWhenItsReplacementCannotBeAdded holds this shut.
	//
	// The same holds between an FQDN's IPv6 address and the network around it,
	// when its IPv6Network has just been switched: the old form stays until the
	// new one is in place (awaited).
	//
	// An incomplete rule removes nothing — this cycle cannot know everything
	// the rule wants — except owned entries overlapping unroutable_cidrs: the
	// never-authorise list keeps working during a freeze.
	//
	// Every owned entry that is not successfully removed here — kept as
	// desired, kept by the freeze, or a removal that failed — is still present
	// at the end of the cycle.
	//
	// Every marked stored form of an address is handled, not only the one
	// listed last: a wanted address keeps its canonical entry as stored and
	// loses its legacy spellings; an unwanted one loses every form.
	awaited := func(canonical string) bool {
		if ownedAddressIsUnroutable(r.Unroutable, canonical) {
			return false
		}
		// Any FQDN of the rule, not the marker's alone: a marker names the
		// first source that wanted the entry, which may be the one that just
		// left while another is being switched.
		for fqdn, ips := range result.Resolved {
			for _, ip := range ips {
				form, ok := result.Networks[fqdn][ip]
				if !ok {
					form = toCIDR(ip)
				}
				if otherForm(form, canonical) && !authorised[form] {
					return true
				}
			}
		}
		return false
	}
	for canonical := range managed {
		_, want := desired[canonical]
		_, canon := canonicalComment[canonical]
		var drop []string
		switch {
		case want && canon:
			// The canonical entry is in place under the marker, untouched by
			// 3a: only its legacy spellings go.
			present[canonical] = true
			drop = legacyOf[canonical]
		case want && !authorised[canonical]:
			present[canonical] = true
			continue
		case want:
			drop = legacyOf[canonical]
		case canon && awaited(canonical):
			present[canonical] = true
			continue
		default:
			drop = legacyOf[canonical]
			if canon {
				drop = append([]string{canonical}, drop...)
			}
		}
		if len(drop) == 0 {
			continue
		}
		if incomplete && !ownedAddressIsUnroutable(r.Unroutable, canonical) {
			present[canonical] = true
			continue
		}
		// The canonical key carries a bare marker and a legacy spelling about
		// to go has text after its own (an adopted entry's comment): the key
		// is rewritten once with that text, byte for byte, under its own
		// owner, before the spelling goes. A failed rewrite keeps the legacy
		// spellings, so the text is not lost; the next cycle retries.
		if want && canon {
			if owner, rest, _ := parseMarker(canonicalComment[canonical]); rest == "" {
				if legacy, ok := legacyText[canonical]; ok {
					if err := r.Client.AddWhitelistIP(rule.RuleID, canonical, relabelledComment(legacy.Comment, owner)); err != nil {
						result.addError(ErrorDetail{Text: fmt.Sprintf("carry the text of %s to %s: %v", legacy.IP, canonical, err)})
						present[canonical] = true
						continue
					}
				}
			}
		}
		// The text the canonical key keeps once the spellings are gone: its
		// own, or failing one the legacy text carried onto it (by the rewrite
		// above, or by the 3a add). A dropped spelling whose text differs is
		// named in the notes, as beside a manual entry below.
		kept := ""
		if want && !adminPresent[canonical] {
			if canon {
				_, kept, _ = parseMarker(canonicalComment[canonical])
			}
			if kept == "" {
				_, kept, _ = parseMarker(legacyText[canonical].Comment)
			}
		}
		for _, stored := range drop {
			if err := r.Client.RemoveWhitelistIP(rule.RuleID, stored); err != nil {
				result.addError(ErrorDetail{Text: fmt.Sprintf("remove %s: %v", stored, err)})
				present[canonical] = true
				continue
			}
			// A legacy form removed once its CIDR form is in place: the
			// canonical form stays present through 3a, so present is not
			// touched here.
			result.Removed = append(result.Removed, stored)
			// Beside the operator's own entry for the address the key is
			// never written, so a text after the spelling's marker is not
			// carried: the cycle says so.
			if want && adminPresent[canonical] && !canon {
				if _, rest, _ := parseMarker(legacyComment[stored]); rest != "" {
					result.Notes = append(result.Notes, fmt.Sprintf("removed the marked spelling %s beside the manual entry %s: the text after its marker (%q) was not carried, the manual entry's comment stays", stored, canonical, html.UnescapeString(rest)))
				}
			}
			if want && !adminPresent[canonical] && stored != canonical {
				if _, rest, _ := parseMarker(legacyComment[stored]); rest != "" && rest != kept {
					result.Notes = append(result.Notes, fmt.Sprintf("removed the marked spelling %s of %s: the text after its marker (%q) was not kept, the entry keeps its own (%q)", stored, canonical, html.UnescapeString(rest), html.UnescapeString(kept)))
				}
			}
		}
	}
	r.ownedAtEnd[rule.RuleID] = present
	result.via = viaAtEnd(result, r.networksAtEnd[rule.RuleID], authorised)
	r.networksAtEnd[rule.RuleID] = result.via

	sort.Strings(result.Added)
	sort.Strings(result.Removed)
	sort.Strings(result.Relabelled)
	result.Desired = desired
	result.wants = wants
	result.Restored = r.logRestored(rule.RuleID, restoredNow)
	return result
}

// refreshProvider fetches a provider's list when it is due and records the
// outcome in its state. What is authorised from that state is decided in Rule.
func (r *Reconciler) refreshProvider(id string) {
	st := r.providerStateFor(id)
	provider, known := LookupProvider(id)
	switch {
	case !known:
		// Reachable only from a hand-edited config or a downgraded binary.
		// Treated exactly as a failed fetch with no new information: keep
		// what is owned, say so. Revoking would take a site down over a
		// downgrade.
		st.lastErr = fmt.Sprintf("unknown provider %q", id)
	case r.Fetcher == nil:
		// Not reachable from main.go, which wires one before the first
		// cycle; tests construct a Reconciler without. An invariant that
		// depends on the caller having wired a field is not an
		// invariant — a hand-edited "providers" key must not panic the
		// reconcile loop, it must fail like any other fetch.
		st.lastErr = "no provider fetcher configured"
	case r.shouldAttempt(st):
		// Stamped before the fetch, not after: a forced cycle must count
		// this as "attempted" whether the fetch that follows succeeds or
		// fails, or a failing provider on N rules would be retried N
		// times under force (it already can't happen on the schedule
		// path, since nextAttempt itself blocks a same-cycle repeat).
		if r.forceThisCycle {
			st.lastForcedSeen = r.now()
		}
		prefixes, err := r.Fetcher.Fetch(provider)
		// Shape and volume are checked here, on what the seam returned,
		// rather than left to the implementation behind it. parsePrefixList
		// does check every line it reads, but a guarantee that lives inside
		// one implementation is not a guarantee of the plugin: this
		// interface decides who may reach the proxied services, so its
		// rules belong to the caller. Order matters — an entry that is not
		// a CIDR would slip past validateAgainstUnroutable, which answers
		// "no overlap" for anything it cannot parse.
		if err == nil && len(prefixes) == 0 {
			// An empty answer is a failure, never an instruction to
			// authorise nothing. HTTPProviderFetcher refuses one of its own
			// accord, but that is again a guarantee living in a single
			// implementation: without this, any other fetcher returning
			// nothing would have lastSuccess stamped and lastErr cleared,
			// and the row would go green over a provider that authorises
			// nothing at all.
			err = fmt.Errorf("the fetch returned no prefixes")
		}
		if err == nil {
			err = checkPrefixList(prefixes)
		}
		// From here on every prefix is in the one spelling `desired` and
		// `managed` are keyed by — see canonicalPrefixList.
		if err == nil {
			prefixes, err = canonicalPrefixList(prefixes)
		}
		if err == nil {
			err = validateAgainstUnroutable(prefixes, r.Unroutable)
		}
		if err != nil {
			st.lastErr = err.Error()
			st.nextAttempt = r.now().Add(providerRetryInterval)
		} else {
			st.prefixes = prefixes
			st.lastSuccess = r.now()
			st.lastErr = ""
			// A zero ProviderPeriod — the field's own zero value before
			// runReconcileLoop sets it from config before the first cycle, so this is not reachable from main.go — must not read as
			// "due again immediately"; that would collapse the schedule
			// into a fetch on every tick.
			period := r.ProviderPeriod
			if period <= 0 {
				period = time.Duration(DefaultProviderIntervalSeconds) * time.Second
			}
			st.nextAttempt = r.now().Add(period)
		}
	}
}

// fqdnAnswer is one FQDN's lookup, made once per cycle whatever number of
// rules has it, with what was known of it when the cycle asked.
type fqdnAnswer struct {
	ips []string
	err error
	// last is lastResolved at that moment; hadLast is false when nothing has
	// resolved since the plugin started. Rules of one cycle must all see the
	// same, whichever comes first.
	last    []string
	hadLast bool
}

// ask fills answers with fqdn's lookup unless this cycle has already made it.
func (r *Reconciler) ask(answers map[string]fqdnAnswer, fqdn string) {
	if _, done := answers[fqdn]; done {
		return
	}
	a := fqdnAnswer{}
	a.last, a.hadLast = r.lastResolved[fqdn]
	if a.err = lookupable(fqdn); a.err == nil {
		a.ips, a.err = r.Resolver.Resolve(fqdn)
	}
	answers[fqdn] = a
}

// lastKnown is what a failing FQDN last wanted on a rule: its last resolution
// limited to managed, the entries the plugin owns there, or without one the
// entries whose marker names it. forms gives the entry each is kept as (see
// keptForm).
func lastKnown(a fqdnAnswer, e FQDNEntry, u *UnroutableSet, managed map[string]string, marked []string, via map[string]string) (last []string, forms map[string]string) {
	from := a.last
	if !a.hadLast {
		from = marked
	}
	owned := func(c string) bool { _, ok := managed[c]; return ok }
	mine := func(c string) bool { return containsString(marked, c) }
	forms = map[string]string{}
	for _, addr := range from {
		if form, ok := keptForm(addr, e.IPv6Network, u, owned, mine, via); ok {
			last = append(last, addr)
			forms[addr] = form
		}
	}
	return last, forms
}

// viaAtEnd is ReconcileResult.via: res.Networks and, from previous (the via of
// the cycle before), the addresses res still has whose own entry is not in
// authorised. res.Networks is published, so it is copied and not written.
func viaAtEnd(res ReconcileResult, previous map[string]map[string]string, authorised map[string]bool) map[string]map[string]string {
	via := map[string]map[string]string{}
	for fqdn, networks := range res.Networks {
		via[fqdn] = maps.Clone(networks)
	}
	for fqdn, ips := range res.Resolved {
		for _, ip := range ips {
			entry := toCIDR(ip)
			if _, in := res.Networks[fqdn][ip]; in || authorised[entry] || !heldVia(previous[fqdn], entry) {
				continue
			}
			if via[fqdn] == nil {
				via[fqdn] = map[string]string{}
			}
			via[fqdn][entry], _ = networkOf(entry)
		}
	}
	return via
}

// familyClock keys failingSince for one address family of an FQDN.
func familyClock(fqdn, family string) string { return fqdn + "\x00" + family }

func otherFamily(family string) string {
	if family == familyIPv4 {
		return familyIPv6
	}
	return familyIPv4
}

// entriesOfFamily keeps the canonical entries of one address family.
func entriesOfFamily(entries []string, family string) []string {
	var out []string
	for _, e := range entries {
		if strings.Contains(e, ":") == (family == familyIPv6) {
			out = append(out, e)
		}
	}
	return out
}

// mergeEntries returns the lists' entries in order, each once.
func mergeEntries(lists ...[]string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, l := range lists {
		for _, e := range l {
			if !seen[e] {
				seen[e] = true
				out = append(out, e)
			}
		}
	}
	return out
}

// logRestored appends this cycle's restores to the rule's log, drops events
// older than restoredRetention and all but the newest restoredCap, and returns
// a fresh copy for publication. Restores found in the same cycle share a time
// and are ordered by address, so the log and the panel are stable.
func (r *Reconciler) logRestored(ruleID string, fresh []restoredRecord) []RestoredEvent {
	sort.Slice(fresh, func(i, j int) bool { return fresh[i].cidr < fresh[j].cidr })
	now := r.now()
	kept := []restoredRecord{}
	for _, rec := range append(r.restored[ruleID], fresh...) {
		if now.Sub(rec.at) > restoredRetention {
			continue
		}
		kept = append(kept, rec)
	}
	if len(kept) > restoredCap {
		kept = kept[len(kept)-restoredCap:]
	}
	if len(kept) == 0 {
		delete(r.restored, ruleID)
	} else {
		r.restored[ruleID] = kept
	}
	out := make([]RestoredEvent, 0, len(kept))
	for _, rec := range kept {
		out = append(out, RestoredEvent{CIDR: rec.cidr, Owner: rec.owner, At: rec.at.Format(time.RFC3339)})
	}
	return out
}

// graceLeft reports how much of the grace window remains for a failing family
// of an FQDN, starting the window on the first failure of a run. ok is false
// when the window is disabled or has expired, meaning the caller must fail
// closed.
func (r *Reconciler) graceLeft(fqdn, family string) (time.Duration, bool) {
	if r.Grace <= 0 {
		return 0, false
	}
	clock := familyClock(fqdn, family)
	since, seen := r.failingSince[clock]
	if !seen {
		since = r.now()
		r.failingSince[clock] = since
	}
	left := r.Grace - r.now().Sub(since)
	if left <= 0 {
		return 0, false
	}
	return left, true
}

func (r *Reconciler) providerStateFor(id string) *providerState {
	if st, ok := r.providers[id]; ok {
		return st
	}
	st := &providerState{}
	r.providers[id] = st
	return st
}

// shouldAttempt answers "is it time to talk to this provider?". A zero
// nextAttempt means it has never been fetched, so the first cycle always does.
//
// The force branch is gated on lastForcedSeen rather than firing unconditionally:
// r.lastForced is stamped once per forced cycle (in All), before any rule
// runs, so "lastForcedSeen is before r.lastForced" is true exactly for a
// provider not yet attempted this forced cycle. Without that gate, the same
// provider configured on two rules — or one still failing, so nextAttempt
// never moves past now — would be fetched once per rule instead of once per
// cycle.
func (r *Reconciler) shouldAttempt(st *providerState) bool {
	if r.forceThisCycle && st.lastForcedSeen.Before(r.lastForced) {
		return true
	}
	return !r.now().Before(st.nextAttempt)
}

// All reconciles every rule in the config independently; an error on one rule
// does not stop the others. force comes from the UI's Refresh button and makes
// this cycle refetch provider lists regardless of their schedule — honoured at
// most once per providerForceFloor, evaluated here rather than per provider so
// several providers in one cycle share the one allowance.
func (r *Reconciler) All(cfg *Config, force bool) []ReconcileResult {
	r.forceThisCycle = force && !r.now().Before(r.lastForced.Add(providerForceFloor))
	if r.forceThisCycle {
		r.lastForced = r.now()
	}

	// Each FQDN is looked up once per cycle: rules sharing one get the same
	// answer, and a dead DNS server is waited for once.
	r.cycle = map[string]fqdnAnswer{}
	defer func() { r.cycle = nil }()

	results := []ReconcileResult{}
	configured := map[string]bool{}
	configuredProviders := map[string]bool{}
	configuredRules := map[string]bool{}
	for _, rule := range cfg.Rules {
		// Each rule is reconciled as its effective rule: its own sources and
		// every template it reaches. Rule() never sees a template.
		eff, _, problems := Flatten(cfg, rule)
		// A config written by a newer version may want things this binary
		// cannot see, and so may an unknown template or a static that does
		// not canonicalise: such a rule is incomplete — additions go ahead,
		// removals wait. Set here, before Rule runs, so the freeze gates this
		// very cycle.
		reason := incompleteReason(cfg, eff, problems)
		eff.Incomplete = reason != ""
		res := r.Rule(eff)
		res.IncompleteReason = reason
		for _, d := range flattenErrors(problems) {
			res.addError(d)
		}
		results = append(results, res)
		configuredRules[rule.RuleID] = true
		// Bookkeeping follows the effective rule too: an FQDN or a provider
		// reached only through a template is configured, so it keeps its
		// failure clock, last resolution and fetch schedule.
		for _, fqdn := range fqdnNames(eff.FQDNs) {
			configured[fqdn] = true
		}
		for _, id := range eff.Providers {
			configuredProviders[id] = true
		}
	}
	// Forget the failure history of FQDNs that are no longer configured.
	// Without this, an FQDN removed and later re-added would be judged against
	// the timestamp of its old outage: the window would look long expired and
	// the grace protection would be silently off for it.
	for key := range r.failingSince {
		if fqdn, _, _ := strings.Cut(key, "\x00"); !configured[fqdn] {
			delete(r.failingSince, key)
		}
	}
	// Likewise its last resolution: a re-added FQDN must not be granted grace
	// over addresses from its previous life.
	for fqdn := range r.lastResolved {
		if !configured[fqdn] {
			delete(r.lastResolved, fqdn)
		}
	}
	// Same reasoning for providers: a stale nextAttempt would otherwise make a
	// re-added provider look recently fetched when it has not been fetched at
	// all this configuration.
	for id := range r.providers {
		if !configuredProviders[id] {
			delete(r.providers, id)
		}
	}
	// And for rules: a rule removed and re-added starts over, with nothing to
	// compare against and no events left from its previous life.
	for id := range r.ownedAtEnd {
		if !configuredRules[id] {
			delete(r.ownedAtEnd, id)
			delete(r.networksAtEnd, id)
		}
	}
	for id := range r.restored {
		if !configuredRules[id] {
			delete(r.restored, id)
		}
	}
	return results
}

// flattenErrors describes the template graph's problems for result.Errors.
// Only an unknown template freezes the rule; a cycle or an over-deep chain is
// reported and reconciled in full.
func flattenErrors(p FlattenProblems) []ErrorDetail {
	var errs []ErrorDetail
	for _, id := range p.UnknownIDs {
		errs = append(errs, ErrorDetail{Text: fmt.Sprintf("template %q not found: removals suspended on this rule until the reference is fixed or removed", id)})
	}
	for _, c := range p.Cycles {
		errs = append(errs, ErrorDetail{Cycle: c, Text: fmt.Sprintf("templates form a cycle: %s (each template applied once)", strings.Join(c, " → "))})
	}
	if p.TooDeep {
		errs = append(errs, ErrorDetail{Note: true, Text: fmt.Sprintf("templates nested deeper than %d (applied in full)", MaxTemplateDepth)})
	}
	return errs
}
