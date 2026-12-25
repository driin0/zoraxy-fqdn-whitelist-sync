package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"net/netip"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// SourceSet is the own sources of one rule or template, as written: nothing
// flattened, so a template reference stays a reference.
type SourceSet struct {
	Templates []string      `json:"templates"`
	FQDNs     []FQDNEntry   `json:"fqdns"`
	Providers []string      `json:"providers"`
	Static    []StaticEntry `json:"static"`
}

// NoteConflict records an FQDN (by name) or a static (by its canonical CIDR)
// present on both sides with different notes:
// the target's note was kept, the source's discarded.
type NoteConflict struct {
	Kind      string `json:"kind"` // fqdn | static
	Value     string `json:"value"`
	Kept      string `json:"kept"`
	Discarded string `json:"discarded"`
}

// Skipped is a source entry the copy refused, with the reason. One bad
// hand-edited entry must not block the rest.
type Skipped struct {
	Entry  string `json:"entry"`
	Reason string `json:"reason"`
}

// CopyReport says what a copy did. Added and AlreadyPresent partition the
// source's entries, one report line per source entry: a value the source
// itself lists twice is Added at its first occurrence and AlreadyPresent at
// the next, since by then the target holds it. ShortenedNotes lists the sources whose note was cut (filled by the
// manual-entry conversion, never by OpCopySources).
type CopyReport struct {
	Added          SourceSet      `json:"added"`
	AlreadyPresent SourceSet      `json:"already_present"`
	NoteConflicts  []NoteConflict `json:"note_conflicts"`
	Skipped        []Skipped      `json:"skipped"`
	ShortenedNotes []string       `json:"shortened_notes"`
}

// MarshalJSON encodes empty lists as [], never null: the panel iterates them.
func (s SourceSet) MarshalJSON() ([]byte, error) {
	type plain SourceSet
	if s.Templates == nil {
		s.Templates = []string{}
	}
	if s.FQDNs == nil {
		s.FQDNs = []FQDNEntry{}
	}
	if s.Providers == nil {
		s.Providers = []string{}
	}
	if s.Static == nil {
		s.Static = []StaticEntry{}
	}
	return json.Marshal(plain(s))
}

func (r CopyReport) MarshalJSON() ([]byte, error) {
	type plain CopyReport
	if r.NoteConflicts == nil {
		r.NoteConflicts = []NoteConflict{}
	}
	if r.Skipped == nil {
		r.Skipped = []Skipped{}
	}
	if r.ShortenedNotes == nil {
		r.ShortenedNotes = []string{}
	}
	return json.Marshal(plain(r))
}

// ownSources returns deep copies of t's own lists. A rule the config does not
// know has no sources; a missing template is an error.
func ownSources(cfg *Config, t Target) (SourceSet, error) {
	if t.Template == "" && strings.TrimSpace(t.Rule) == "" {
		return SourceSet{}, errors.New("target is empty: name a rule or a template")
	}
	if t.Template == "" && t.Rule != "" {
		known := false
		for i := range cfg.Rules {
			if cfg.Rules[i].RuleID == t.Rule {
				known = true
				break
			}
		}
		if !known {
			return SourceSet{}, nil
		}
	}
	probe := &Config{Rules: cfg.Rules, Templates: cfg.Templates}
	refs, err := sourcesOf(probe, t, false)
	if err != nil {
		return SourceSet{}, err
	}
	return SourceSet{
		Templates: append([]string(nil), *refs.Templates...),
		FQDNs:     append([]FQDNEntry(nil), *refs.FQDNs...),
		Providers: append([]string(nil), *refs.Providers...),
		Static:    append([]StaticEntry(nil), *refs.Static...),
	}, nil
}

// OpCopySources merges src into to by union, in src order, and fills report
// when the Op runs (reset first, so a preview and a save each get their own).
// Nothing is removed from the target. An FQDN already there, or a static
// under any spelling, keeps the target's note; a differing source note is
// reported. An FQDN there without IPv6Network gains it from a source that has
// it, and is then reported as added. A
// static that does not normalise, or overlaps unroutable_cidrs, is skipped
// with its reason rather than failing the copy.
func OpCopySources(src SourceSet, to Target, report *CopyReport) Op {
	return copySources(src, to, report, false)
}

// copySources is OpCopySources; verbatim carries statics as written (no
// normalisation, no unroutable check, deduplicated by staticKey) so a move
// never drops or rewrites one.
func copySources(src SourceSet, to Target, report *CopyReport, verbatim bool) Op {
	op := copySourcesBare(src, to, report, verbatim)
	if to.Template != "" || len(src.Templates) > 0 {
		return graphChecked(op)
	}
	return op
}

// copySourcesBare is copySources without the template-graph check, for an Op
// that runs its own check around the whole change.
func copySourcesBare(src SourceSet, to Target, report *CopyReport, verbatim bool) Op {
	return func(next *Config) error {
		*report = CopyReport{}
		refs, err := sourcesOf(next, to, true)
		if err != nil {
			return err
		}
		unroutable, err := NewUnroutableSet(next.UnroutableCIDRs)
		if err != nil {
			return err
		}
		for _, id := range src.Templates {
			if containsString(*refs.Templates, id) {
				report.AlreadyPresent.Templates = append(report.AlreadyPresent.Templates, id)
				continue
			}
			*refs.Templates = append(*refs.Templates, id)
			report.Added.Templates = append(report.Added.Templates, id)
		}
		// Where the target holds each value: looked up here rather than by
		// scanning the target for every source, which parsed every static
		// again for each one copied.
		fqdnAt := make(map[string]int, len(*refs.FQDNs))
		for i, f := range *refs.FQDNs {
			if !hasKey(fqdnAt, f.Name) {
				fqdnAt[f.Name] = i
			}
		}
		staticAt := make(map[string]int, len(*refs.Static))
		for i, e := range *refs.Static {
			if key := staticKey(e.CIDR); !hasKey(staticAt, key) {
				staticAt[key] = i
			}
		}
		for _, f := range src.FQDNs {
			if i, held := fqdnAt[f.Name]; held {
				if kept := (*refs.FQDNs)[i].Note; kept != f.Note {
					report.NoteConflicts = append(report.NoteConflicts,
						NoteConflict{Kind: "fqdn", Value: f.Name, Kept: kept, Discarded: f.Note})
				}
				if f.IPv6Network && !(*refs.FQDNs)[i].IPv6Network {
					// The source asks for more than the target's entry does:
					// union, or a move or an unpack would narrow the rule.
					(*refs.FQDNs)[i].IPv6Network = true
					report.Added.FQDNs = append(report.Added.FQDNs, f)
					continue
				}
				report.AlreadyPresent.FQDNs = append(report.AlreadyPresent.FQDNs, f)
				continue
			}
			fqdnAt[f.Name] = len(*refs.FQDNs)
			*refs.FQDNs = append(*refs.FQDNs, f)
			report.Added.FQDNs = append(report.Added.FQDNs, f)
		}
		for _, p := range src.Providers {
			if containsString(*refs.Providers, p) {
				report.AlreadyPresent.Providers = append(report.AlreadyPresent.Providers, p)
				continue
			}
			*refs.Providers = append(*refs.Providers, p)
			report.Added.Providers = append(report.Added.Providers, p)
		}
		for _, e := range src.Static {
			canonical := e.CIDR
			if !verbatim {
				var err error
				canonical, err = normaliseStatic(e.CIDR)
				if err != nil {
					report.Skipped = append(report.Skipped, Skipped{Entry: e.CIDR, Reason: err.Error()})
					continue
				}
				if unroutable.Overlaps(canonical) {
					report.Skipped = append(report.Skipped, Skipped{Entry: e.CIDR,
						Reason: fmt.Sprintf("static %s overlaps unroutable_cidrs: refused", canonical)})
					continue
				}
			}
			entry := StaticEntry{CIDR: canonical, Note: e.Note}
			key := staticKey(canonical)
			if i, held := staticAt[key]; held {
				if kept := (*refs.Static)[i].Note; kept != e.Note {
					report.NoteConflicts = append(report.NoteConflicts,
						NoteConflict{Kind: "static", Value: canonical, Kept: kept, Discarded: e.Note})
				}
				report.AlreadyPresent.Static = append(report.AlreadyPresent.Static, entry)
				continue
			}
			staticAt[key] = len(*refs.Static)
			*refs.Static = append(*refs.Static, entry)
			report.Added.Static = append(report.Added.Static, entry)
		}
		return nil
	}
}

func hasKey(m map[string]int, k string) bool {
	_, ok := m[k]
	return ok
}

// noteFromComment turns the comment Zoraxy stores into a note a static can
// carry: Zoraxy keeps comments HTML-escaped, so it is unescaped first; control
// characters and line breaks (breaksNoteLine) become a space; the result is
// trimmed and cut to
// MaxNoteChars runes, the last one "…" when it was cut.
func noteFromComment(stored string) (note string, shortened bool) {
	return cleanNote(html.UnescapeString(stored))
}

// cleanNote is noteFromComment without the unescaping, for text that is not
// HTML-escaped (an import file's JSON).
func cleanNote(s string) (note string, shortened bool) {
	s = strings.ToValidUTF8(s, " ")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || breaksNoteLine(r) {
			return ' '
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= MaxNoteChars {
		return s, false
	}
	r := []rune(s)[:MaxNoteChars-1]
	return strings.TrimSpace(string(r)) + "…", true
}

// bareIPv6CopyReason is why a copy skips a bare IPv6 manual entry: said of
// the rule it is copied from. The rule view says it its own way
// (bareIPv6EntryReason).
const bareIPv6CopyReason = "bare IPv6 authorises nobody on the source rule: add it by hand if intended"

// manualAsStatics converts a rule's manual whitelist entries (those without
// the plugin's marker) into statics, canonical, one per address. What cannot
// become a static is returned in skipped with the reason, so one odd entry does
// not block the rest. shortened lists the statics whose note was cut.
//
// Zoraxy lists a whitelist from a map, so its order changes between calls. The
// entries are therefore sorted first (see sortManualEntries): the result, and
// above all which note survives when one address is stored in two spellings,
// is the same on every call, so a preview and its confirmation agree.
func manualAsStatics(entries []WhitelistEntry, unroutable *UnroutableSet) (statics []StaticEntry, skipped []Skipped, shortened []string) {
	statics, skipped, shortened, _ = manualConvert(entries, unroutable)
	return statics, skipped, shortened
}

// ManualEntry is one manual entry a copy can convert, as the panel lists it
// to pick from: the stored form (what a pick names), the static it becomes
// and the note its comment gives. Two spellings of one address are two
// entries with one CIDR.
type ManualEntry struct {
	Stored string `json:"stored"`
	CIDR   string `json:"cidr"`
	Note   string `json:"note"`
}

// manualConvert is manualAsStatics, also listing every entry that converts,
// in the same order, each spelling of an address apart.
func manualConvert(entries []WhitelistEntry, unroutable *UnroutableSet) (statics []StaticEntry, skipped []Skipped, shortened []string, accepted []ManualEntry) {
	seen, seenSkip := map[string]bool{}, map[string]bool{}
	for _, e := range sortManualEntries(entries) {
		if _, _, managed := parseMarker(e.Comment); managed {
			continue
		}
		entry := strings.TrimSpace(e.IP)
		// One line per entry text: the same entry listed twice is one skip.
		skip := func(reason string) {
			if seenSkip[entry] {
				return
			}
			seenSkip[entry] = true
			skipped = append(skipped, Skipped{Entry: entry, Reason: reason})
		}
		prefix, ok := canonicalPrefix(entry)
		if !ok {
			skip("not an address or CIDR")
			continue
		}
		if !zoraxyCanMatch(e.IP) {
			if a, err := netip.ParseAddr(entry); err == nil && !a.Is4() {
				skip(bareIPv6CopyReason)
				continue
			}
		}
		if prefix.Addr().Is4() && prefix.Bits() < MinStaticBitsIPv4 {
			skip(fmt.Sprintf("wider than /%d", MinStaticBitsIPv4))
			continue
		}
		if prefix.Addr().Is6() && prefix.Bits() < MinStaticBitsIPv6 {
			skip(fmt.Sprintf("wider than /%d", MinStaticBitsIPv6))
			continue
		}
		canonical := prefix.String()
		if unroutable.Overlaps(canonical) {
			skip("in the never-authorise list")
			continue
		}
		note, cut := noteFromComment(e.Comment)
		accepted = append(accepted, ManualEntry{Stored: entry, CIDR: canonical, Note: note})
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		statics = append(statics, StaticEntry{CIDR: canonical, Note: note})
		if cut {
			shortened = append(shortened, canonical)
		}
	}
	return statics, skipped, shortened, accepted
}

// sortManualEntries returns a sorted copy of entries, leaving the caller's
// slice alone: by canonical prefix (address, then length), with the entries
// that do not canonicalise after all the others ordered by their trimmed text;
// ties broken by the trimmed raw text, then by the comment.
func sortManualEntries(entries []WhitelistEntry) []WhitelistEntry {
	type keyed struct {
		e      WhitelistEntry
		raw    string
		prefix netip.Prefix
		ok     bool
	}
	ks := make([]keyed, len(entries))
	for i, e := range entries {
		raw := strings.TrimSpace(e.IP)
		p, ok := canonicalPrefix(raw)
		ks[i] = keyed{e: e, raw: raw, prefix: p, ok: ok}
	}
	sort.SliceStable(ks, func(i, j int) bool {
		a, b := ks[i], ks[j]
		if a.ok != b.ok {
			return a.ok
		}
		if a.ok {
			if c := a.prefix.Addr().Compare(b.prefix.Addr()); c != 0 {
				return c < 0
			}
			if a.prefix.Bits() != b.prefix.Bits() {
				return a.prefix.Bits() < b.prefix.Bits()
			}
		}
		if a.raw != b.raw {
			return a.raw < b.raw
		}
		return a.e.Comment < b.e.Comment
	})
	out := make([]WhitelistEntry, len(ks))
	for i, k := range ks {
		out[i] = k.e
	}
	return out
}

// entriesFingerprint identifies what a manual-entry copy would do and why: the
// statics with their notes and the skipped entries with their reasons, sorted,
// so the listing order does not matter. The two kinds carry a tag so a static
// can never collide with a skipped entry. A confirmation is bound to it.
func entriesFingerprint(statics []StaticEntry, skipped []Skipped) string {
	lines := make([]string, 0, len(statics)+len(skipped))
	for _, st := range statics {
		lines = append(lines, "static\t"+st.CIDR+"\t"+st.Note)
	}
	for _, sk := range skipped {
		lines = append(lines, "skipped\t"+sk.Entry+"\t"+sk.Reason)
	}
	sort.Strings(lines)
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// templateParents lists every rule, then every template, whose own templates
// list holds id, in config order.
func templateParents(cfg *Config, id string) []Target {
	var out []Target
	for _, r := range cfg.Rules {
		if containsString(r.Templates, id) {
			out = append(out, Target{Rule: r.RuleID})
		}
	}
	for _, t := range cfg.Templates {
		if t.ID != id && containsString(t.Templates, id) {
			out = append(out, Target{Template: t.ID})
		}
	}
	return out
}

// mergeReports appends every list of from onto into.
func mergeReports(into *CopyReport, from CopyReport) {
	mergeSet := func(a *SourceSet, b SourceSet) {
		a.Templates = append(a.Templates, b.Templates...)
		a.FQDNs = append(a.FQDNs, b.FQDNs...)
		a.Providers = append(a.Providers, b.Providers...)
		a.Static = append(a.Static, b.Static...)
	}
	mergeSet(&into.Added, from.Added)
	mergeSet(&into.AlreadyPresent, from.AlreadyPresent)
	into.NoteConflicts = append(into.NoteConflicts, from.NoteConflicts...)
	into.Skipped = append(into.Skipped, from.Skipped...)
	into.ShortenedNotes = append(into.ShortenedNotes, from.ShortenedNotes...)
}

// unpackInto copies the template's own sources (its own template references
// included: they move up) into parent by union, then drops the reference to
// the template from parent. The template itself is left alone.
func unpackInto(next *Config, id string, parent Target, report *CopyReport) error {
	refs, err := sourcesOf(next, parent, false)
	if err != nil {
		return err
	}
	if !containsString(*refs.Templates, id) {
		return fmt.Errorf("template %q is not attached to %s", templateName(next, id), refs.Label)
	}
	src, err := ownSources(next, Target{Template: id})
	if err != nil {
		return err
	}
	// A reference to a template nobody has would move up into the parent and
	// leave it dangling. Say so here, naming the template being unpacked,
	// rather than let the graph check blame the parent.
	for _, ref := range src.Templates {
		if templateIndex(next, ref) < 0 {
			return fmt.Errorf("template %q references unknown template %q: detach the unknown reference from %q first, then unpack it",
				templateName(next, id), ref, templateName(next, id))
		}
	}
	// Statics move as they are: an unpack changes nothing in Zoraxy, so none
	// may be rewritten or dropped (an unparseable one keeps suspending removals).
	if err := copySourcesBare(src, parent, report, true)(next); err != nil {
		return err
	}
	return detachTemplate(parent, id)(next)
}

// OpUnpackHere replaces parent's reference to template id with the
// template's own sources, by union; the template stays for its other users.
// The report is reset when the Op runs. Nothing changes in Zoraxy: the
// parent's effective sources are the same before and after.
func OpUnpackHere(id string, parent Target, report *CopyReport) Op {
	return graphChecked(func(next *Config) error {
		*report = CopyReport{}
		return unpackInto(next, id, parent, report)
	})
}

// OpUnpackEverywhere unpacks id into every parent, then deletes it. report
// accumulates every parent's outcome.
func OpUnpackEverywhere(id string, report *CopyReport) Op {
	return graphChecked(func(next *Config) error {
		*report = CopyReport{}
		if templateIndex(next, id) < 0 {
			return fmt.Errorf("template %q not found", id)
		}
		for _, parent := range templateParents(next, id) {
			var one CopyReport
			if err := unpackInto(next, id, parent, &one); err != nil {
				return err
			}
			mergeReports(report, one)
		}
		return deleteTemplate(id)(next)
	})
}

// OpTemplateFromRule saves a rule's own sources, plus manual (entries already
// converted to statics), as a new template named name, and returns the new id
// up front. The rule is not changed and gains no reference. It is a copy: a
// static that fails validation is skipped with its reason in report, as in
// OpCopySources. A rule with nothing to save is refused. A rule the config
// does not know is a Zoraxy rule with no sources of its own (intended): only
// manual then goes into the template.
func OpTemplateFromRule(ruleID, name string, manual []StaticEntry, report *CopyReport) (Op, string) {
	id := newTemplateID()
	return graphChecked(func(next *Config) error {
		*report = CopyReport{}
		clean, err := validateTemplateName(next, name, "")
		if err != nil {
			return err
		}
		if err := claimTemplateID(next, id); err != nil {
			return err
		}
		src, err := ownSources(next, Target{Rule: ruleID})
		if err != nil {
			return err
		}
		src.Static = append(src.Static, manual...)
		if len(src.Templates)+len(src.FQDNs)+len(src.Providers)+len(src.Static) == 0 {
			return fmt.Errorf("rule %q has nothing to save", ruleID)
		}
		next.Templates = append(next.Templates, TemplateConfig{ID: id, Name: clean})
		if err := OpCopySources(src, Target{Template: id}, report)(next); err != nil {
			return err
		}
		// Statics were all the rule had, and none survived validation: an
		// empty template saves nothing.
		if t := next.Templates[templateIndex(next, id)]; len(t.Templates)+len(t.FQDNs)+len(t.Providers)+len(t.Static) == 0 {
			return fmt.Errorf("rule %q has nothing to save: every static was skipped", ruleID)
		}
		return nil
	}), id
}

// SourcePick names some items of a copy's or an import's source: template
// ids, FQDNs and provider ids by value, statics by CIDR (any spelling of the
// stored one matches). A nil *SourcePick takes every item.
type SourcePick struct {
	Templates []string
	FQDNs     []string
	Providers []string
	Statics   []string
}

func (p SourcePick) empty() bool {
	return len(p.Templates)+len(p.FQDNs)+len(p.Providers)+len(p.Statics) == 0
}

// notInSource is the refusal of a picked item the source does not hold.
func notInSource(label, value string) error {
	return fmt.Errorf("not in %s: %s", label, value)
}

// pickFrom returns the items of src that pick names, in src's order, each
// once. Every picked item must be in src, or the call is refused naming it;
// label names src in that refusal. A nil pick returns src unchanged; an empty
// one is refused.
func pickFrom(src SourceSet, pick *SourcePick, label string) (SourceSet, error) {
	if pick == nil {
		return src, nil
	}
	if pick.empty() {
		return SourceSet{}, errors.New("no source selected")
	}
	strs := func(have, asked []string) ([]string, error) {
		self := func(v string) string { return v }
		held, wanted := indexBy(have, self), indexBy(asked, self)
		for _, v := range asked {
			if !hasKey(held, v) {
				return nil, notInSource(label, v)
			}
		}
		var out []string
		for i, v := range have {
			if hasKey(wanted, v) && held[v] == i {
				out = append(out, v)
			}
		}
		return out, nil
	}
	var out SourceSet
	var err error
	if out.Templates, err = strs(src.Templates, pick.Templates); err != nil {
		return SourceSet{}, err
	}
	names, err := strs(fqdnNames(src.FQDNs), pick.FQDNs)
	if err != nil {
		return SourceSet{}, err
	}
	fqdnAt := indexBy(src.FQDNs, fqdnKey)
	for _, n := range names {
		out.FQDNs = append(out.FQDNs, src.FQDNs[fqdnAt[n]])
	}
	if out.Providers, err = strs(src.Providers, pick.Providers); err != nil {
		return SourceSet{}, err
	}
	staticAt := indexBy(src.Static, func(e StaticEntry) string { return staticKey(e.CIDR) })
	asked := map[string]bool{}
	for _, c := range pick.Statics {
		key := staticKey(c)
		if !hasKey(staticAt, key) {
			return SourceSet{}, notInSource(label, c)
		}
		asked[key] = true
	}
	for _, e := range src.Static {
		if key := staticKey(e.CIDR); asked[key] {
			delete(asked, key)
			out.Static = append(out.Static, e)
		}
	}
	return out, nil
}

// pickManual returns the manual entries (those without the plugin's marker)
// that cidrs names. A name equal to an entry's stored text takes the entries
// stored that way alone, so two spellings of one address are picked apart;
// any other name is matched by its canonical form and takes every entry
// stored under it. Every name must match one, or the call is refused naming
// it (label names the rule).
func pickManual(entries []WhitelistEntry, cidrs []string, label string) ([]WhitelistEntry, error) {
	key := func(s string) string {
		s = strings.TrimSpace(s)
		if p, ok := canonicalPrefix(s); ok {
			return p.String()
		}
		return s
	}
	manual := func(e WhitelistEntry) bool { _, _, managed := parseMarker(e.Comment); return !managed }
	stored, keys := map[string]bool{}, map[string]bool{}
	for _, e := range entries {
		if manual(e) {
			stored[strings.TrimSpace(e.IP)] = true
			keys[key(e.IP)] = true
		}
	}
	byText, byKey := map[string]bool{}, map[string]bool{}
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if stored[c] {
			byText[c] = true
			continue
		}
		k := key(c)
		if !keys[k] {
			return nil, notInSource(label, c)
		}
		byKey[k] = true
	}
	var out []WhitelistEntry
	for _, e := range entries {
		if manual(e) && (byText[strings.TrimSpace(e.IP)] || byKey[key(e.IP)]) {
			out = append(out, e)
		}
	}
	return out, nil
}
