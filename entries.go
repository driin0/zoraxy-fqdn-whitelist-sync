package main

import (
	"html"
	"net/netip"
	"sort"
	"strings"
)

// EntryView is one IP entry of a rule as the panel shows it: what Zoraxy
// stores, who owns it, and what looks wrong about it.
type EntryView struct {
	IP        string    `json:"ip"`        // as stored in Zoraxy
	Canonical string    `json:"canonical"` // "" when not analysable
	Comment   string    `json:"comment"`   // decoded with html.UnescapeString
	Managed   bool      `json:"managed"`
	Owner     string    `json:"owner"`      // marker owner token, "" if manual
	OwnerKind string    `json:"owner_kind"` // "fqdn" | "provider" | "static" | "unknown" | ""
	Findings  []Finding `json:"findings"`
	// WantedBy is who wants the entry now (the reconciler's Desired owner),
	// "" when nobody does; Owner is only what the marker says. Via names the
	// ways the wanting source reaches the rule: "rule" for one of its own,
	// "Lavoro → Lavoro Amm" for a template chain.
	WantedBy string   `json:"wanted_by"`
	Via      []string `json:"via"`
	// Adoptable says an adopt job would take this manual entry (see
	// MarkAdoptable). Not WantedBy == "static": Desired keeps the first
	// provenance, so a static on an FQDN's address reads as the FQDN's.
	Adoptable bool `json:"adoptable"`
}

// Finding is one observation about an entry. Code is one of manual_duplicate,
// restored, contained, pending_removal, not_analysed, bare_ipv6; Detail carries
// the covering CIDR, the owner that wants it, the restore time, or the CIDR
// Zoraxy needs in place of a bare IPv6 address.
type Finding struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// CountryView is a country entry; Comment is decoded like EntryView's.
type CountryView struct {
	CC      string `json:"cc"`
	Comment string `json:"comment"`
}

// The states of a RuleView. Only StateAnalysed has a desired set behind it;
// in every other the entries are still listed, with the findings that need
// none (contained, not_analysed, bare_ipv6).
const (
	StateAnalysed         = "analysed"
	StateBeforeFirstCycle = "before_first_cycle" // no cycle has run since the plugin started
	StateNoSources        = "no_sources"         // no FQDN, provider or static on this rule: no cycle will analyse it
	StateListFailed       = "list_failed"        // the last cycle could not read the whitelist
)

// RuleView is the read-only "all entries of this rule" listing.
type RuleView struct {
	RuleID string `json:"rule_id"`
	// State says why a rule is or is not analysed; Analysed is kept for
	// compatibility and is State == StateAnalysed.
	State      string `json:"state"`
	Analysed   bool   `json:"analysed"`
	Incomplete bool   `json:"incomplete"`
	// IncompleteReason is one of the Incomplete* constants while Incomplete
	// is set, "" otherwise. The handler sets it; AnalyseRule does not know it.
	IncompleteReason string        `json:"incomplete_reason"`
	Entries          []EntryView   `json:"entries"`
	Countries        []CountryView `json:"countries"`
}

// AnalyseRule combines Zoraxy's live listing of a rule with the reconciler's
// last result. Zoraxy stores comments HTML-escaped, so they are decoded here.
// Without a usable result (nil, or one whose whitelist listing failed — its
// empty Desired would read as "the rule wants nothing") only the findings that
// need no desired set are computed: contained and not_analysed.
//
// The state without a result is no_sources when the rule has no source, else
// before_first_cycle; the handler, which knows whether any cycle has run,
// turns the first into the second before one has.
func AnalyseRule(ruleID string, ips, countries []WhitelistEntry, res *ReconcileResult, rule RuleConfig) RuleView {
	return AnalyseRuleVia(ruleID, ips, countries, res, rule, nil)
}

// AnalyseRuleVia is AnalyseRule with the origins of the rule's sources (from
// Flatten), so each entry can say through which template its source arrives.
// rule must be the effective rule: the no_sources state is decided on it.
func AnalyseRuleVia(ruleID string, ips, countries []WhitelistEntry, res *ReconcileResult, rule RuleConfig, origins map[string]Origin) RuleView {
	state := StateAnalysed
	switch {
	case res != nil && res.ListFailed:
		state, res = StateListFailed, nil
	case res != nil:
	case len(rule.FQDNs) == 0 && len(rule.Providers) == 0 && len(rule.Static) == 0:
		state = StateNoSources
	default:
		state = StateBeforeFirstCycle
	}
	view := RuleView{
		RuleID:     ruleID,
		State:      state,
		Analysed:   res != nil,
		Incomplete: rule.Incomplete,
		Entries:    []EntryView{},
		Countries:  []CountryView{},
	}
	restored := map[string]string{}
	if res != nil {
		for _, ev := range res.Restored {
			restored[ev.CIDR] = ev.At
		}
	}

	type parsed struct {
		view   EntryView
		prefix netip.Prefix
		ok     bool
	}
	all := make([]parsed, 0, len(ips))
	for _, e := range ips {
		pv := parsed{view: EntryView{IP: e.IP, Comment: html.UnescapeString(e.Comment), Findings: []Finding{}, Via: []string{}}}
		pv.prefix, pv.ok = canonicalPrefix(e.IP)
		if pv.ok {
			pv.view.Canonical = pv.prefix.String()
		}
		if owner, _, ok := parseMarker(pv.view.Comment); ok {
			pv.view.Managed, pv.view.Owner = true, owner
			if owner == ReservedOwner {
				pv.view.OwnerKind = "static"
			} else if _, isProv := LookupProvider(owner); isProv {
				pv.view.OwnerKind = "provider"
			} else if validateFQDN(owner) == nil {
				pv.view.OwnerKind = "fqdn"
			} else {
				pv.view.OwnerKind = "unknown"
			}
		}
		all = append(all, pv)
	}

	for i := range all {
		pv := &all[i]
		add := func(code, detail string) {
			pv.view.Findings = append(pv.view.Findings, Finding{code, detail})
		}
		if !pv.ok {
			add("not_analysed", "")
			continue
		}
		// Zoraxy matches a bare IPv6 address against nothing, so a manual one
		// is not a duplicate of the plugin's entry: it authorises nothing,
		// and the plugin adds its own CIDR beside it.
		matchable := pv.view.Managed || zoraxyCanMatch(pv.view.IP)
		if !matchable {
			add("bare_ipv6", pv.view.Canonical)
		}
		if res != nil {
			want, wanted := res.Desired[pv.view.Canonical]
			if wanted {
				pv.view.WantedBy = want
				pv.view.Via = viaPaths(origins, want, pv.view.Canonical)
			}
			if !pv.view.Managed && matchable && wanted {
				add("manual_duplicate", want)
			}
			if pv.view.Managed && !wanted {
				add("pending_removal", "")
			}
			if at, ok := restored[pv.view.Canonical]; ok {
				add("restored", at)
			}
		}
		for j := range all {
			o := all[j]
			if j != i && o.ok && o.prefix.Bits() < pv.prefix.Bits() && o.prefix.Contains(pv.prefix.Addr()) {
				add("contained", o.view.IP)
				break
			}
		}
	}

	sort.SliceStable(all, func(i, j int) bool {
		a, b := all[i], all[j]
		if a.ok != b.ok {
			return a.ok
		}
		if !a.ok {
			return a.view.IP < b.view.IP
		}
		if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
			return c < 0
		}
		return a.prefix.Bits() < b.prefix.Bits()
	})
	for _, pv := range all {
		view.Entries = append(view.Entries, pv.view)
	}
	for _, c := range countries {
		view.Countries = append(view.Countries, CountryView{CC: c.CC, Comment: html.UnescapeString(c.Comment)})
	}
	sort.SliceStable(view.Countries, func(i, j int) bool { return view.Countries[i].CC < view.Countries[j].CC })
	return view
}

// MarkAdoptable sets Adoptable on the entries RunAdopt would adopt, given
// the rule's adoptable statics: a manual entry Zoraxy can match whose
// canonical form is one of them, while no marked entry holds that canonical
// key (RunAdopt skips it as already managed).
func MarkAdoptable(view *RuleView, statics map[string]bool) {
	markedKey := map[string]bool{}
	for _, e := range view.Entries {
		if e.Managed {
			markedKey[e.IP] = true
		}
	}
	for i := range view.Entries {
		e := &view.Entries[i]
		e.Adoptable = !e.Managed && e.Canonical != "" && statics[e.Canonical] &&
			zoraxyCanMatch(e.IP) && !markedKey[e.Canonical]
	}
}

// viaPaths lists how the source that wants canonical reaches the rule. The
// Desired owner is a FQDN, a provider id or ReservedOwner (a static address);
// the origin key is derived from it, and a source Flatten knows nothing about
// has no paths.
func viaPaths(origins map[string]Origin, owner, canonical string) []string {
	keys := []string{"fqdn:" + owner}
	if owner == ReservedOwner {
		keys = []string{"static:" + canonical}
	} else if _, isProv := LookupProvider(owner); isProv {
		keys = []string{"provider:" + owner}
	}
	via := []string{}
	for _, key := range keys {
		o, ok := origins[key]
		if !ok {
			continue
		}
		if o.Own {
			via = append(via, "rule")
		}
		for _, p := range o.Paths {
			via = append(via, strings.Join(p, " → "))
		}
	}
	return via
}
