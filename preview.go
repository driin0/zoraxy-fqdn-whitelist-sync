package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"sort"
	"strings"
	"time"
)

// ErrStaleRevision is what Apply returns when the config was saved since the
// revision the caller previewed: what it confirmed is no longer what would
// happen, so nothing is written.
var ErrStaleRevision = errors.New("the configuration changed since this preview: review the change again")

// processNonce makes revisions of different processes differ, so a preview
// taken before a restart cannot match the counter of the new process.
var processNonce = newProcessNonce()

func newProcessNonce() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		// As in newTemplateID: no nonce is better than a guessable one.
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	return hex.EncodeToString(b)
}

// Revision names what a preview analysed: "<process nonce>-<n>", n counting
// the successful updates and the jobs that wrote to Zoraxy. It changes on
// those and on nothing else.
func (s *ConfigStore) Revision() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.revisionLocked()
}

// revisionLocked is Revision for a caller already holding s.mu.
func (s *ConfigStore) revisionLocked() string {
	return fmt.Sprintf("%s-%d", processNonce, s.saves+s.jobWrites)
}

// beginJob returns the config a queued job runs on, and until endJob refuses
// the confirmation of any preview. A preview analyses the whitelist as well as
// the config, and a job rewrites comments there: one taken before an adoption
// omits the adopted entry from what a change would remove, so confirming it
// while the job runs would let the next cycle delete the operator's entry. The
// lock makes the two exclusive: a change is either saved before the job reads
// the config, or refused.
func (s *ConfigStore) beginJob() *Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobRunning = true
	return cloneConfig(s.cfg)
}

// endJob ends beginJob's hold. A job that wrote moves the revision, so no
// preview from before its end confirms. The config is unchanged: nothing is
// saved.
func (s *ConfigStore) endJob(wrote bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.jobRunning = false
	if wrote {
		s.jobWrites++
	}
}

// Apply saves op through update. A non-empty revision must still be the
// current one, with no job running, or Apply returns ErrStaleRevision and
// writes nothing; "" skips the check.
func (s *ConfigStore) Apply(op Op, revision string) error {
	return s.update(func(next *Config) error {
		// update runs this with the write lock held, so the revision read
		// here is the one this save would replace.
		if revision != "" && (s.jobRunning || revision != s.revisionLocked()) {
			return ErrStaleRevision
		}
		return op(next)
	})
}

// Adoptable is a manual entry equal to a static the change brings to a rule:
// the plugin adds nothing for it, and can take it over (see the design's
// Adoption). Stored is the entry as Zoraxy holds it, the spelling the adopt
// job keeps (the canonical key when it is manual, otherwise the first by
// byte order); Comment is decoded from Zoraxy's HTML-escaped form for
// display. Duplicates are the other manual spellings of the address the job
// would remove once the adopted entry is the plugin's, comments decoded: the
// attach dialog lists them and sends them back as remove.
type Adoptable struct {
	CIDR       string          `json:"cidr"`
	Stored     string          `json:"stored"`
	Comment    string          `json:"comment"`
	Duplicates []NamedSpelling `json:"duplicates,omitempty"`
}

// adoptableOf is the Adoptable for canonical c among the listed entries, and
// whether any manual spelling Zoraxy can match lists it: what the adopt job
// would keep and, beside it, the duplicates removeDuplicateSpellings takes.
func adoptableOf(entries []WhitelistEntry, c string) (Adoptable, bool) {
	var manual []WhitelistEntry
	for _, e := range entries {
		if _, _, marked := parseMarker(e.Comment); marked || canonicalEntry(e.IP) != c || !zoraxyCanMatch(e.IP) {
			continue
		}
		manual = append(manual, e)
	}
	if len(manual) == 0 {
		return Adoptable{}, false
	}
	sort.Slice(manual, func(i, j int) bool {
		if (manual[i].IP == c) != (manual[j].IP == c) {
			return manual[i].IP == c
		}
		return manual[i].IP < manual[j].IP
	})
	a := Adoptable{CIDR: c, Stored: manual[0].IP, Comment: html.UnescapeString(manual[0].Comment)}
	for _, e := range manual[1:] {
		a.Duplicates = append(a.Duplicates, NamedSpelling{IP: e.IP, Comment: html.UnescapeString(e.Comment)})
	}
	return a, true
}

// RuleDiff is the predicted effect of a change on one rule's whitelist.
// Added are canonical forms Zoraxy would gain, Removed the stored forms of
// plugin-owned entries it would lose (none while RemovalsSuspended).
// EntriesAfter counts the rule's listed entries after both. Unresolved are
// the rule's FQDNs with no resolution yet: they resolve on the first cycle,
// so their addresses are not in Added. Unpredictable are sources (such as
// "provider:cloudflare") with neither a last result nor an owned entry to
// predict from, or ("fqdn:<name>") an FQDN predicted only from the markers
// of its entries: their live outcome is unknown. PendingRemovals are owned
// entries already due for removal whatever the change (the next cycle
// removes them too). HeldByGrace are owned entries kept only by an FQDN's
// grace window: they go when it ends, which no preview can time.
// EntriesAfter counts Removed and PendingRemovals out.
type RuleDiff struct {
	RuleID            string      `json:"rule_id"`
	Added             []string    `json:"added"`
	Removed           []string    `json:"removed"`
	EntriesAfter      int         `json:"entries_after"`
	RemovalsSuspended bool        `json:"removals_suspended"`
	Unresolved        []string    `json:"unresolved_fqdns"`
	Unpredictable     []string    `json:"unpredictable"`
	Adoptable         []Adoptable `json:"adoptable"`
	PendingRemovals   []string    `json:"pending_removals"`
	HeldByGrace       []string    `json:"held_by_grace"`
}

// Preview is what a change would do, bound to the revision it was computed
// against: confirm it with Apply(op, Revision). Copy is what a copy, save as
// template or unpack would do to the config; Entries is the fingerprint of
// the manual entries such a change was built from, which the confirmation
// must send back.
type Preview struct {
	Revision          string     `json:"revision"`
	Rules             []RuleDiff `json:"rules"`
	NoWhitelistChange bool       `json:"no_whitelist_change"`
	// ResolversChange says the change asks other DNS servers for the FQDNs in
	// use: their answers are not known, so more may change than Rules lists.
	ResolversChange bool `json:"resolvers_change,omitempty"`
	// GoneRules are the rules the change reaches that Zoraxy no longer has:
	// nothing changes there, and they are not in Rules.
	GoneRules  []string      `json:"gone_rules,omitempty"`
	Copy       *CopyReport   `json:"copy,omitempty"`
	Entries    string        `json:"entries,omitempty"`
	Manual     []ManualEntry `json:"manual,omitempty"`
	Import     *ImportReport `json:"import,omitempty"`
	FileHash   string        `json:"file_hash,omitempty"`
	ParamsHash string        `json:"params_hash,omitempty"`
	Forget     *ForgetReport `json:"forget,omitempty"`
	// IPv6Network is set on the preview of an ipv6_network change only.
	IPv6Network *NetworkReport `json:"ipv6_network,omitempty"`
}

// errRuleGone is what Preview's list answers for a rule Zoraxy no longer has.
var errRuleGone = errors.New("the access rule is not in Zoraxy any more")

// Preview applies op to a clone of the config and predicts, for every rule
// whose effective sources change (through any depth of templates), what
// Zoraxy would gain and lose. It never writes: not the file, not the stored
// config, and list is only read. An error from op is returned as is.
//
// The prediction is what the reconciler would desire from the last results
// (the rule's own first): an FQDN's last resolution, a provider's last
// fetched prefixes, or failing those the entries whose marker names the
// source; statics as configured minus those refused by the width floor or
// unroutable_cidrs. A change of unroutable_cidrs or of the grace window counts
// too: an address set aside as offline comes in when its range leaves the
// list, and one held by grace goes when the shorter window is already over. Added is what the change newly desires that no entry
// Zoraxy can match holds yet; Removed is the owned entries the change makes
// removable, including those a lifted freeze was holding.
func (s *ConfigStore) Preview(op Op, results []ReconcileResult, list func(ruleID string) ([]WhitelistEntry, error)) (Preview, error) {
	return s.previewWith(op, results, list, nil)
}

// previewWith is Preview, with inspect (when given) called on the config after
// the change, the last results and its never-authorise list.
func (s *ConfigStore) previewWith(op Op, results []ReconcileResult, list func(ruleID string) ([]WhitelistEntry, error),
	inspect func(after *Config, last lastSeen, u *UnroutableSet)) (Preview, error) {
	s.mu.RLock()
	if s.cfg.TooNew() {
		s.mu.RUnlock()
		return Preview{}, ErrConfigTooNew
	}
	before := cloneConfig(s.cfg)
	revision := s.revisionLocked()
	s.mu.RUnlock()

	after := cloneConfig(before)
	if err := op(after); err != nil {
		return Preview{}, err
	}
	uBefore, err := NewUnroutableSet(before.UnroutableCIDRs)
	if err != nil {
		return Preview{}, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	uAfter, err := NewUnroutableSet(after.UnroutableCIDRs)
	if err != nil {
		return Preview{}, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	unroutableChanged := strings.Join(before.UnroutableCIDRs, ",") != strings.Join(after.UnroutableCIDRs, ",")
	last := lastSeenFrom(results, s.now())
	if inspect != nil {
		inspect(after, last, uAfter)
	}
	graceChanged := before.GraceSeconds != after.GraceSeconds
	resolversChanged := strings.Join(before.DNSServers, ",") != strings.Join(after.DNSServers, ",")

	p := Preview{Revision: revision, Rules: []RuleDiff{}, NoWhitelistChange: true}
	for _, id := range ruleIDsOf(after, before) {
		effBefore, _, problemsBefore := Flatten(before, ruleOf(before, id))
		effAfter, _, problemsAfter := Flatten(after, ruleOf(after, id))
		reasonBefore := incompleteReason(before, effBefore, problemsBefore)
		reasonAfter := incompleteReason(after, effAfter, problemsAfter)
		if resolversChanged && len(effAfter.FQDNs) > 0 {
			p.ResolversChange, p.NoWhitelistChange = true, false
		}
		if !unroutableChanged && !(graceChanged && last.holdsByGrace(id)) && reasonBefore == reasonAfter && sameSources(effBefore, effAfter) {
			continue
		}
		entries, err := list(id)
		if errors.Is(err, errRuleGone) {
			// The cycle cannot list it either, so it writes nothing there.
			p.GoneRules = append(p.GoneRules, id)
			continue
		}
		if err != nil {
			return Preview{}, fmt.Errorf("list %s: %w", id, err)
		}
		z := listedFrom(entries)
		// The rule's last result was computed with its sources before the
		// change: those are the FQDNs it answers for.
		covered := map[string]bool{}
		for _, fqdn := range fqdnNames(effBefore.FQDNs) {
			covered[fqdn] = true
		}
		d := diffRule(id, z,
			last.withGrace(before.GraceSeconds).predict(effBefore, z, uBefore, reasonBefore != "", covered),
			last.withGrace(after.GraceSeconds).predict(effAfter, z, uAfter, reasonAfter != "", covered),
			uBefore, uAfter)
		if len(d.Added) > 0 || len(d.Removed) > 0 {
			p.NoWhitelistChange = false
		}
		p.Rules = append(p.Rules, d)
	}
	return p, nil
}

// lastSeen is what the last cycle published. A rule is predicted from its
// own result first: within one cycle every rule sees the same resolution and
// fetch, but grace keeps only what each rule owns, so another rule's result
// can be narrower. Other rules' results serve a source the rule does not have
// yet (an FQDN gained through a template), but only an answer that does not
// depend on that rule's entries: an FQDN outside its grace window, a provider
// with a successful fetch. A per-rule fallback
// (grace over owned entries, a provider's owned prefixes) is rebuilt from the
// new rule's own entries instead.
type lastSeen struct {
	own       map[string]*ReconcileResult // rule id -> its last result
	resolved  map[string][]string         // fqdn -> addresses, offline ones included, from any rule, outside grace
	providers map[string][]string         // provider id -> fetched prefixes, from any rule
	failing   map[string]bool             // fqdns some rule holds only through grace
	now       time.Time
	grace     time.Duration // the window predict applies, see withGrace
}

func (l lastSeen) withGrace(seconds int) lastSeen {
	l.grace = time.Duration(seconds) * time.Second
	return l
}

func (l lastSeen) holdsByGrace(ruleID string) bool {
	own := l.own[ruleID]
	return own != nil && len(own.Grace) > 0
}

// graceOf says whether entry, which fqdn holds on ruleID, is there only by
// grace, and whether the window is over for it. An FQDN can hold one address
// family by grace and the other by an answer.
func (l lastSeen) graceOf(ruleID, fqdn, entry string) (graced, over bool) {
	own := l.own[ruleID]
	if own == nil || len(own.graceSince) == 0 {
		return true, false
	}
	family := familyIPv4
	if len(entriesOfFamily([]string{entry}, familyIPv6)) > 0 {
		family = familyIPv6
	}
	since, graced := own.graceSince[familyClock(fqdn, family)]
	return graced, graced && l.now.Sub(since) >= l.grace
}

// answered is what fqdn last resolved to, its offline addresses included:
// predict drops those the never-authorise list still covers.
func answered(res *ReconcileResult, fqdn string) []string {
	return append(append([]string(nil), res.Resolved[fqdn]...), res.Offline[fqdn]...)
}

func lastSeenFrom(results []ReconcileResult, now time.Time) lastSeen {
	l := lastSeen{now: now, own: map[string]*ReconcileResult{}, resolved: map[string][]string{},
		providers: map[string][]string{}, failing: map[string]bool{}}
	for i := range results {
		res := &results[i]
		if res.ListFailed {
			// Nothing was seen: the result says nothing about the rule.
			continue
		}
		l.own[res.RuleID] = res
		for fqdn := range res.Resolved {
			if _, graced := res.Grace[fqdn]; graced {
				l.failing[fqdn] = true
				continue
			}
			if _, ok := l.resolved[fqdn]; !ok {
				l.resolved[fqdn] = answered(res, fqdn)
			}
		}
		for _, ps := range res.Providers {
			if ps.LastSuccess == "" || len(l.providers[ps.ID]) > 0 {
				continue
			}
			if len(ps.fetched) > 0 {
				l.providers[ps.ID] = ps.fetched
			} else if len(ps.Prefixes) > 0 && !ps.Blocked {
				l.providers[ps.ID] = ps.Prefixes
			}
		}
	}
	return l
}

// resolution is an FQDN's last answer for ruleID, and how it was found.
// covered says the rule's own result was computed with the FQDN among its
// sources: that result is then the answer even when the FQDN is absent from
// it (it failed, and nothing was kept), and nothing else is consulted.
// graced says the answer is only what its grace window keeps.
func (l lastSeen) resolution(ruleID, fqdn string, covered bool) (ips []string, ok, graced bool) {
	if own := l.own[ruleID]; own != nil && covered {
		_, graced = own.Grace[fqdn]
		return answered(own, fqdn), true, graced
	}
	ips, ok = l.resolved[fqdn]
	return ips, ok, false
}

// prefixes is a provider's fetched prefixes for ruleID: its own result's,
// when that result reports the provider (what it authorised, when nothing has
// been fetched), else any rule's.
func (l lastSeen) prefixes(ruleID, id string) ([]string, bool) {
	if own := l.own[ruleID]; own != nil {
		for _, ps := range own.Providers {
			if ps.ID == id {
				if len(ps.fetched) > 0 {
					return ps.fetched, true
				}
				return ps.Prefixes, true
			}
		}
	}
	ps, ok := l.providers[id]
	return ps, ok
}

// listed is a rule's whitelist as step 1 of the reconciler reads it.
type listed struct {
	entries []WhitelistEntry
	held    map[string]bool           // canonical forms an entry Zoraxy can match holds
	manual  map[string]WhitelistEntry // canonical -> first matchable manual entry
	owned   map[string][]string       // canonical -> stored forms of plugin-owned entries
	ownedBy map[string][]string       // marker owner -> canonical forms
}

func listedFrom(entries []WhitelistEntry) listed {
	l := listed{entries: entries, held: map[string]bool{}, manual: map[string]WhitelistEntry{},
		owned: map[string][]string{}, ownedBy: map[string][]string{}}
	for _, e := range entries {
		c := canonicalEntry(e.IP)
		owner, _, marked := parseMarker(e.Comment)
		if marked {
			l.owned[c] = append(l.owned[c], e.IP)
			l.ownedBy[owner] = append(l.ownedBy[owner], c)
		}
		if !zoraxyCanMatch(e.IP) {
			continue
		}
		l.held[c] = true
		if _, seen := l.manual[c]; !marked && !seen {
			l.manual[c] = e
		}
	}
	return l
}

// prediction is one rule's predicted desired set, in canonical form, and
// whether removals would be frozen.
type prediction struct {
	desired       map[string]bool
	statics       map[string]bool // the desired forms an effective static wants
	graced        map[string]bool // desired forms an FQDN wants only through its grace window
	frozen        bool
	unresolved    []string
	unpredictable []string
}

// predict mirrors the reconciler's passes 2, 2b and 2c on eff, from the last
// results instead of live lookups. covered are the FQDNs the rule's own last
// result was computed with (the effective rule before the change). A source
// with no last result falls back, as the reconciler does after a restart, on
// the entries whose marker names it; such a source is unpredictable, since
// its live outcome is unknown. An FQDN with neither is unresolved (it can
// only add, on the first cycle).
func (l lastSeen) predict(eff RuleConfig, z listed, u *UnroutableSet, frozen bool, covered map[string]bool) prediction {
	p := prediction{desired: map[string]bool{}, statics: map[string]bool{}, graced: map[string]bool{}, frozen: frozen}
	fromOthers := map[string]bool{} // desired forms some source wants outside grace
	for _, e := range eff.FQDNs {
		fqdn := e.Name
		if isReservedFQDN(fqdn) {
			continue
		}
		owned := func(c string) bool { return len(z.owned[c]) > 0 }
		marked := func(c string) bool { return containsString(z.ownedBy[fqdn], c) }
		var via map[string]string
		if own := l.own[eff.RuleID]; own != nil {
			via = own.Networks[fqdn]
		}
		ips, ok, graced := l.resolution(eff.RuleID, fqdn, covered[fqdn])
		if !ok {
			// No answer independent of this rule's entries: what the cycle
			// keeps is rebuilt from this rule's markers, and is grace-held
			// if the FQDN is failing.
			ips = z.ownedBy[fqdn]
			graced = l.failing[fqdn]
			if len(ips) == 0 && !graced {
				p.unresolved = append(p.unresolved, fqdn)
				continue
			}
			p.unpredictable = append(p.unpredictable, "fqdn:"+fqdn)
		}
		for _, ip := range ips {
			entry := toCIDR(ip)
			if ownedAddressIsUnroutable(u, entry) {
				continue
			}
			held, over := false, false
			if graced {
				held, over = l.graceOf(eff.RuleID, fqdn, entry)
			}
			if over {
				continue
			}
			if held {
				form, keeps := keptForm(entry, e.IPv6Network, u, owned, marked, via)
				if !keeps {
					continue
				}
				entry = form
			} else if !e.IPv6Network && !isSingleAddress(entry) {
				// Known from the marker of a network alone: which address in
				// it the FQDN has is for the next cycle to say.
				continue
			} else {
				entry, _ = wantedForm(entry, e.IPv6Network, u)
			}
			p.desired[entry] = true
			if held {
				p.graced[entry] = true
			} else {
				fromOthers[entry] = true
			}
		}
	}
	for _, id := range eff.Providers {
		prefixes, ok := l.prefixes(eff.RuleID, id)
		// As pass 2b: a list with a blocked prefix counts as none, and
		// without a list what the provider already holds stays.
		if len(prefixes) == 0 || validateAgainstUnroutable(prefixes, u) != nil {
			prefixes = keepableOwned(u, z.ownedBy[id])
		}
		if !ok {
			p.unpredictable = append(p.unpredictable, "provider:"+id)
		}
		for _, prefix := range prefixes {
			p.desired[canonicalEntry(prefix)] = true
			fromOthers[canonicalEntry(prefix)] = true
		}
	}
	for _, e := range eff.Static {
		prefix, ok := canonicalPrefix(strings.TrimSpace(e.CIDR))
		if !ok {
			continue
		}
		c := prefix.String()
		if _, err := normaliseStatic(c); err != nil || u.Overlaps(c) {
			continue
		}
		p.desired[c] = true
		p.statics[c] = true
		fromOthers[c] = true
	}
	for c := range fromOthers {
		delete(p.graced, c)
	}
	return p
}

// removable is what step 3b would remove on one side of the change: the owned
// entries not desired, or while frozen only those overlapping
// unroutable_cidrs.
func (p prediction) removable(z listed, u *UnroutableSet) map[string]bool {
	out := map[string]bool{}
	for c := range z.owned {
		if p.desired[c] || (p.frozen && !ownedAddressIsUnroutable(u, c)) {
			continue
		}
		out[c] = true
	}
	return out
}

// diffRule compares two predictions against the rule's listed entries, the
// way step 3 of the reconciler would act on them. Removed is what the change
// makes removable — which includes everything a freeze was holding when the
// change lifts it — not merely what it stops desiring.
func diffRule(ruleID string, z listed, before, after prediction, uBefore, uAfter *UnroutableSet) RuleDiff {
	d := RuleDiff{
		RuleID:            ruleID,
		Added:             []string{},
		Removed:           []string{},
		RemovalsSuspended: after.frozen,
		Unresolved:        append([]string{}, after.unresolved...),
		Unpredictable:     append([]string{}, after.unpredictable...),
		Adoptable:         []Adoptable{},
		PendingRemovals:   []string{},
		HeldByGrace:       []string{},
	}
	for _, c := range sortedKeys(after.desired) {
		if !before.desired[c] && !z.held[c] {
			d.Added = append(d.Added, c)
		}
	}
	// Adoption is offered only for a static the change brings to the rule:
	// an address from an FQDN or a provider moves with its source.
	for _, c := range sortedKeys(after.statics) {
		if _, ok := z.manual[c]; ok && !before.statics[c] {
			if a, ok := adoptableOf(z.entries, c); ok {
				d.Adoptable = append(d.Adoptable, a)
			}
		}
	}
	wasRemovable := before.removable(z, uBefore)
	for _, c := range sortedKeys(after.removable(z, uAfter)) {
		if wasRemovable[c] {
			d.PendingRemovals = append(d.PendingRemovals, z.owned[c]...)
		} else {
			d.Removed = append(d.Removed, z.owned[c]...)
		}
	}
	sort.Strings(d.Removed)
	sort.Strings(d.PendingRemovals)
	for _, c := range sortedKeys(after.graced) {
		if _, owned := z.owned[c]; owned {
			d.HeldByGrace = append(d.HeldByGrace, c)
		}
	}
	d.EntriesAfter = len(z.entries) + len(d.Added) - len(d.Removed) - len(d.PendingRemovals)
	return d
}

// ruleIDsOf lists the rules of after, then those only before has.
func ruleIDsOf(after, before *Config) []string {
	seen := map[string]bool{}
	var ids []string
	for _, cfg := range []*Config{after, before} {
		for _, r := range cfg.Rules {
			if !seen[r.RuleID] {
				seen[r.RuleID] = true
				ids = append(ids, r.RuleID)
			}
		}
	}
	return ids
}

// ruleOf returns the rule named id, or an empty one when cfg has none.
func ruleOf(cfg *Config, id string) RuleConfig {
	for _, r := range cfg.Rules {
		if r.RuleID == id {
			return r
		}
	}
	return RuleConfig{RuleID: id}
}

// sameSources reports whether two effective rules want the same sources,
// whatever their order or where they come from. A note is not a
// source: it never reaches Zoraxy.
func sameSources(a, b RuleConfig) bool {
	return sameSet(fqdnKeys(a.FQDNs), fqdnKeys(b.FQDNs)) &&
		sameSet(a.Providers, b.Providers) &&
		sameSet(staticKeys(a.Static), staticKeys(b.Static))
}

func fqdnKeys(fqdns []FQDNEntry) []string {
	keys := make([]string, 0, len(fqdns))
	for _, e := range fqdns {
		key := e.Name
		if e.IPv6Network {
			key += "\x00network"
		}
		keys = append(keys, key)
	}
	return keys
}

func staticKeys(statics []StaticEntry) []string {
	keys := make([]string, 0, len(statics))
	for _, e := range statics {
		keys = append(keys, staticOriginKey(e.CIDR))
	}
	return keys
}

func sameSet(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	in := map[string]bool{}
	for _, v := range a {
		in[v] = true
	}
	for _, v := range b {
		if !in[v] {
			return false
		}
	}
	return true
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
