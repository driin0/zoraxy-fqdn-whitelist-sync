package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxImportBytes bounds an import file; a larger body is refused unread.
const MaxImportBytes = 1 << 20

// MaxImportTemplates and MaxImportRules bound what one file may carry: the
// merge compares each template of the file with every one there.
const (
	MaxImportTemplates = 500
	MaxImportRules     = 500
)

// ParseImport reads an export file and refuses only structural faults: too
// large, not a JSON object, the wrong format or version, or written by a newer
// schema. Unknown fields are ignored. Every value is still untrusted: pass the
// result through Sanitise.
func ParseImport(b []byte) (ExportFile, error) {
	if len(b) > MaxImportBytes {
		return ExportFile{}, fmt.Errorf("the file is larger than 1 MiB")
	}
	// Windows editors add a UTF-8 byte order mark; encoding/json refuses it.
	b = bytes.TrimPrefix(b, []byte("\xef\xbb\xbf"))
	if t := bytes.TrimSpace(b); len(t) == 0 || t[0] != '{' {
		return ExportFile{}, fmt.Errorf("the file is not valid JSON")
	}
	var f ExportFile
	if err := json.Unmarshal(b, &f); err != nil {
		var typeErr *json.UnmarshalTypeError
		if errors.As(err, &typeErr) {
			msg := "the file does not have the expected structure"
			if typeErr.Field != "" {
				msg += ": " + typeErr.Field
			}
			return ExportFile{}, fmt.Errorf("%s", msg)
		}
		return ExportFile{}, fmt.Errorf("the file is not valid JSON")
	}
	if f.Format != ExportFormat {
		return ExportFile{}, fmt.Errorf("the file is not an fqdn-whitelist-sync export")
	}
	if f.Version != ExportVersion {
		return ExportFile{}, fmt.Errorf("unsupported export version %d", f.Version)
	}
	if f.Schema > CurrentSchema {
		return ExportFile{}, fmt.Errorf("the file was written by a newer version of this plugin")
	}
	if len(f.Templates) > MaxImportTemplates {
		return ExportFile{}, fmt.Errorf("the file holds more than %d templates", MaxImportTemplates)
	}
	if len(f.Rules) > MaxImportRules {
		return ExportFile{}, fmt.Errorf("the file holds more than %d rules", MaxImportRules)
	}
	return f, nil
}

// Sanitise returns a cleaned copy of the file: every value that fails the
// validators the panel already uses is dropped and listed in skipped with its
// reason; a template whose name is invalid is dropped whole. Statics come out
// canonical, notes cleaned and cut to MaxNoteChars (shortened lists the
// canonical CIDRs whose note was cut). Template references are kept as they
// are: whether one resolves is for the merge, which knows the config. Settings
// are carried over untouched; their setters validate them at import time.
// unroutable is the current never-authorise list; nil blocks nothing.
func (f ExportFile) Sanitise(unroutable *UnroutableSet) (out ExportFile, skipped []Skipped, shortened []string) {
	out = f
	out.Templates = []TemplateConfig{}
	out.Rules = []ExportRule{}
	out.DroppedTemplateIDs = nil
	if f.Settings != nil {
		s := *f.Settings
		s.DNSServers = cloneStrings(s.DNSServers)
		s.UnroutableCIDRs = cloneStrings(s.UnroutableCIDRs)
		out.Settings = &s
	}
	skipped = []Skipped{}
	shortened = []string{}
	skip := func(entry, reason string) { skipped = append(skipped, Skipped{Entry: entry, Reason: reason}) }

	clean := func(refs []string, fqdns []FQDNEntry, providers []string, statics []StaticEntry) SourceSet {
		set := SourceSet{Templates: []string{}, FQDNs: []FQDNEntry{}, Providers: []string{}, Static: []StaticEntry{}}
		seen := map[string]bool{}
		for _, id := range refs {
			if !seen["t"+id] {
				seen["t"+id] = true
				set.Templates = append(set.Templates, id)
			}
		}
		for _, e := range fqdns {
			fq := e.Name
			if err := validateFQDN(fq); err != nil {
				skip(fq, err.Error())
				continue
			}
			// ReservedOwner needs no check here: it has no dot, so
			// validateFQDN has already refused it.
			fq = strings.TrimSpace(fq)
			if !seen["f"+fq] {
				seen["f"+fq] = true
				note, cut := cleanNote(e.Note)
				if cut {
					shortened = append(shortened, fq)
				}
				set.FQDNs = append(set.FQDNs, FQDNEntry{Name: fq, Note: note, IPv6Network: e.IPv6Network})
			} else if e.IPv6Network {
				// Named twice: joined, as Flatten does with a config's.
				set.FQDNs[fqdnIndex(set.FQDNs, fq)].IPv6Network = true
			}
		}
		for _, p := range providers {
			if _, ok := LookupProvider(p); !ok {
				skip(p, "unknown provider")
				continue
			}
			if !seen["p"+p] {
				seen["p"+p] = true
				set.Providers = append(set.Providers, p)
			}
		}
		for _, e := range statics {
			canonical, err := normaliseStatic(e.CIDR)
			if err != nil {
				skip(e.CIDR, err.Error())
				continue
			}
			if unroutable.Overlaps(canonical) {
				skip(e.CIDR, fmt.Sprintf("static %s overlaps unroutable_cidrs: refused", canonical))
				continue
			}
			if seen["s"+staticKey(canonical)] {
				continue
			}
			seen["s"+staticKey(canonical)] = true
			note, cut := cleanNote(e.Note)
			if cut {
				shortened = append(shortened, canonical)
			}
			set.Static = append(set.Static, StaticEntry{CIDR: canonical, Note: note})
		}
		return set
	}

	for _, t := range f.Templates {
		name, err := validateTemplateNameForm(t.Name)
		if err != nil {
			skip(fmt.Sprintf("%q", t.Name), err.Error())
			out.DroppedTemplateIDs = append(out.DroppedTemplateIDs, t.ID)
			continue
		}
		set := clean(t.Templates, t.FQDNs, t.Providers, t.Static)
		out.Templates = append(out.Templates, TemplateConfig{ID: t.ID, Name: name,
			Templates: set.Templates, FQDNs: set.FQDNs, Providers: set.Providers, Static: set.Static})
	}
	for _, r := range f.Rules {
		set := clean(r.Templates, r.FQDNs, r.Providers, r.Static)
		name, _ := cleanNote(r.Name)
		out.Rules = append(out.Rules, ExportRule{RuleID: r.RuleID, Name: name,
			Templates: set.Templates, FQDNs: set.FQDNs, Providers: set.Providers, Static: set.Static})
	}
	return out, skipped, shortened
}

// ImportedTemplate says what the merge did with one file template. ID is the
// id it has in the config afterwards; NewName is empty unless it was renamed.
type ImportedTemplate struct {
	FileID  string `json:"file_id"`
	Name    string `json:"name"`
	Outcome string `json:"outcome"` // added | identical | copied
	ID      string `json:"id"`
	NewName string `json:"new_name"`
}

// SettingChange is one setting in the preview: the current value and the
// file's. Skipped holds the reason when the file's value was refused.
type SettingChange struct {
	Name    string `json:"name"`
	Current string `json:"current"`
	File    string `json:"file"`
	Skipped string `json:"skipped"`
}

// MaxSkippedListed bounds the skipped values a report lists; the rest are
// summed up in one closing entry. A 1 MiB file can hold hundreds of thousands
// of bad values.
const MaxSkippedListed = 1000

// ImportReport is what an import did, or would do. The Op fills Templates and
// appends its own skips to Skipped when it runs.
type ImportReport struct {
	Templates      []ImportedTemplate `json:"templates"`
	Rule           *CopyReport        `json:"rule"`
	Kept           *SourceSet         `json:"kept"`
	Settings       []SettingChange    `json:"settings"`
	Skipped        []Skipped          `json:"skipped"`
	ShortenedNotes []string           `json:"shortened_notes"`

	// opSkipped holds the skips OpImportTemplates makes, apart from Skipped
	// (the caller's), so neither side has to mind the other's ordering.
	opSkipped []Skipped
}

// AllSkipped is the caller's skips followed by the template merge's own.
func (r ImportReport) AllSkipped() []Skipped {
	all := make([]Skipped, 0, len(r.Skipped)+len(r.opSkipped))
	all = append(all, r.Skipped...)
	return append(all, r.opSkipped...)
}

// MarshalJSON encodes empty lists as [] and bounds the skipped list: the first
// MaxSkippedListed entries, then one summary entry. The report itself is left
// whole.
func (r ImportReport) MarshalJSON() ([]byte, error) {
	type plain ImportReport
	if r.Templates == nil {
		r.Templates = []ImportedTemplate{}
	}
	if r.Settings == nil {
		r.Settings = []SettingChange{}
	}
	if r.ShortenedNotes == nil {
		r.ShortenedNotes = []string{}
	}
	all := r.AllSkipped()
	if len(all) > MaxSkippedListed {
		more := len(all) - MaxSkippedListed
		all = append(all[:MaxSkippedListed:MaxSkippedListed], Skipped{Entry: "…", Reason: fmt.Sprintf("%d more skipped values not listed", more)})
	}
	r.Skipped = all
	return json.Marshal(plain(r))
}

// templateIDPattern is the shape newTemplateID mints. An id from a file that
// does not match it is not kept: it is mapped through deriveTemplateID.
var templateIDPattern = regexp.MustCompile(`^t_[a-z2-7]{10}$`)

// templateIDEncoding spells a derived id in the alphabet newTemplateID uses.
var templateIDEncoding = base32.NewEncoding(templateIDAlphabet).WithPadding(base32.NoPadding)

// deriveTemplateID is the n-th id an import may give the file template seed:
// "t_" plus the first ten characters of the lower-case base32 of
// sha256("fqdn-import\x00" + seed + "\x00" + n). Ids an import mints are
// derived, never random, so a preview and the confirmation saved under the
// same revision mint the same ones, and importing the same file again lands
// on the ids the first import made.
func deriveTemplateID(seed string, n int) string {
	sum := sha256.Sum256([]byte("fqdn-import\x00" + seed + "\x00" + strconv.Itoa(n)))
	return "t_" + templateIDEncoding.EncodeToString(sum[:])[:10]
}

// sameTemplateContent compares name and the four source lists as sets; FQDNs
// by name, note and IPv6Network, statics by staticKey plus note.
func sameTemplateContent(a, b TemplateConfig) bool {
	if a.Name != b.Name {
		return false
	}
	set := func(list []string) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, v := range list {
			m[v] = true
		}
		return m
	}
	statics := func(list []StaticEntry) map[string]bool {
		m := make(map[string]bool, len(list))
		for _, e := range list {
			m[staticKey(e.CIDR)+"\x00"+e.Note] = true
		}
		return m
	}
	fqdns := func(list []FQDNEntry) map[FQDNEntry]bool {
		m := make(map[FQDNEntry]bool, len(list))
		for _, e := range list {
			m[e] = true
		}
		return m
	}
	return reflect.DeepEqual(set(a.Templates), set(b.Templates)) &&
		reflect.DeepEqual(fqdns(a.FQDNs), fqdns(b.FQDNs)) &&
		reflect.DeepEqual(set(a.Providers), set(b.Providers)) &&
		reflect.DeepEqual(statics(a.Static), statics(b.Static))
}

// templateNames is the set of template names in a config, lower-cased, kept
// up to date as an import appends templates, with the next suffix number to
// try per base name: one probe per name, no rescan of the config.
type templateNames struct {
	taken map[string]bool
	next  map[string]int
	// probes counts the suffixed names importedName tried, so a test can
	// bound the work instead of timing it.
	probes int
}

func newTemplateNames(cfg *Config) *templateNames {
	n := &templateNames{taken: make(map[string]bool, len(cfg.Templates)), next: map[string]int{}}
	for _, t := range cfg.Templates {
		n.add(t.Name)
	}
	return n
}

func (n *templateNames) has(name string) bool { return n.taken[foldKey(name)] }
func (n *templateNames) add(name string)      { n.taken[foldKey(name)] = true }

// foldKey maps every rune to the smallest of its simple case folds, so two
// names share a key exactly when strings.EqualFold, which validateTemplateName
// uses, calls them equal.
func foldKey(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		min := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < min {
				min = f
			}
		}
		b.WriteRune(min)
	}
	return b.String()
}

// importedName returns the first of "<name> (imported)", "<name> (imported 2)",
// … that is not taken (in any case), cutting name so the result fits
// MaxTemplateNameChars. Names are only ever added during one import, so a
// suffix found taken stays taken and the search resumes where it stopped.
func (n *templateNames) importedName(name string) string {
	key := foldKey(name)
	i := n.next[key]
	if i < 1 {
		i = 1
	}
	for ; ; i++ {
		suffix := " (imported)"
		if i > 1 {
			suffix = fmt.Sprintf(" (imported %d)", i)
		}
		n.probes++
		if c := withImportedSuffix(name, suffix); !n.has(c) {
			n.next[key] = i + 1
			return c
		}
	}
}

// withImportedSuffix is name plus suffix, name cut so the result fits
// MaxTemplateNameChars: the one place a copy's name is spelled.
func withImportedSuffix(name, suffix string) string {
	base := []rune(name)
	if max := MaxTemplateNameChars - utf8.RuneCountInString(suffix); len(base) > max {
		base = base[:max]
	}
	return strings.TrimSpace(string(base)) + suffix
}

// isImportedCopyName reports whether local is exactly what importedName makes
// of name: "<name> (imported)" or "<name> (imported N)", after the same cut.
func isImportedCopyName(local, name string) bool {
	loc := importedSuffix.FindStringIndex(local)
	return loc != nil && local == withImportedSuffix(name, local[loc[0]:])
}

var importedSuffix = regexp.MustCompile(` \(imported( [0-9]+)?\)$`)

// OpImportTemplates merges the file's templates into the config by id. ids
// names the file templates to bring (nil: all); what they reference inside the
// file comes with them. Per template:
//   - same id, same content: nothing happens (identical);
//   - same id, other content: a copy under a new id, named "<name> (imported)"
//     (copied);
//   - new id: added under that id, suffixed the same way if its name is taken.
//
// Suffixes are given in file order, whatever order the references make the
// merge in: the first of a name is "(imported)", the next "(imported 2)".
//
// An id not in the plugin's own shape is first mapped to a derived one (see
// deriveTemplateID), and so is every copy's: the same file on the same config
// always mints the same ids, so a preview names the ids its confirmation saves
// and a second import of the file takes the identical path.
//
// References are rewired to the copies. A reference resolves first against the
// file's own templates; only an id the file never mentioned may resolve to the
// config. One that matches neither, or that belongs to a template the file
// carries but the import refused (empty or repeated id, invalid name), is
// dropped as an unknown template. A file whose templates reference each other
// in a cycle is refused. A conflicting template whose content already exists
// locally as an earlier import's copy is reused (identical), so importing the
// same file twice does not pile up copies. report's Templates and the Op's own
// skips are reset each time the Op runs; the caller's Skipped is never touched.
func OpImportTemplates(file ExportFile, ids []string, report *ImportReport) Op {
	return graphChecked(func(next *Config) error {
		report.Templates = []ImportedTemplate{}
		report.opSkipped = nil
		skip := func(entry, reason string) {
			report.opSkipped = append(report.opSkipped, Skipped{Entry: entry, Reason: reason})
		}

		refused := map[string]bool{}
		for _, id := range file.DroppedTemplateIDs {
			refused[id] = true
		}
		count := map[string]int{}
		for _, t := range file.Templates {
			count[t.ID]++
		}
		for _, id := range file.DroppedTemplateIDs {
			count[id]++
		}
		byID := map[string]TemplateConfig{}
		var order []string
		for _, t := range file.Templates {
			if t.ID == "" {
				skip(fmt.Sprintf("%q", t.Name), "template id is empty")
				continue
			}
			if count[t.ID] > 1 {
				skip(fmt.Sprintf("%q", t.Name), "duplicate template id in the file")
				refused[t.ID] = true
				continue
			}
			if _, err := validateTemplateNameForm(t.Name); err != nil {
				skip(fmt.Sprintf("%q", t.Name), err.Error())
				refused[t.ID] = true
				continue
			}
			byID[t.ID] = t
			order = append(order, t.ID)
		}

		// Choose: the named ids and everything they reach inside the file.
		want := map[string]bool{}
		var visit func(id string)
		visit = func(id string) {
			t, ok := byID[id]
			if !ok || want[id] {
				return
			}
			want[id] = true
			for _, ref := range t.Templates {
				visit(ref)
			}
		}
		if ids == nil {
			for _, id := range order {
				visit(id)
			}
		} else {
			for _, id := range ids {
				visit(id)
			}
		}

		names := newTemplateNames(next)
		local := make(map[string]bool, len(next.Templates))
		for _, t := range next.Templates {
			local[t.ID] = true
		}
		// Effective ids. One in the plugin's shape, or already local, is kept;
		// any other is mapped to the first derived id that is neither another
		// file template's id nor one already given out. A local template
		// already holding that derived id is taken as this one's earlier
		// import, so a second import of the same file lands on it.
		fileIDs := map[string]bool{}
		for _, t := range file.Templates {
			fileIDs[t.ID] = true
		}
		for _, id := range file.DroppedTemplateIDs {
			fileIDs[id] = true
		}
		eff := map[string]string{}
		given := map[string]bool{}
		for _, id := range order {
			if templateIDPattern.MatchString(id) || local[id] {
				eff[id] = id
				given[id] = true
			}
		}
		for _, id := range order {
			if _, ok := eff[id]; ok {
				continue
			}
			for n := 0; ; n++ {
				if c := deriveTemplateID(id, n); !fileIDs[c] && !given[c] {
					eff[id] = c
					given[c] = true
					break
				}
			}
		}
		// copyID is the first id derived from seed that nothing holds or will.
		copyID := func(seed string) string {
			for n := 0; ; n++ {
				if c := deriveTemplateID(seed, n); !local[c] && !fileIDs[c] && !given[c] {
					return c
				}
			}
		}
		done := map[string]ImportedTemplate{}
		appended := map[string]int{} // id -> index in next.Templates of a template this import adds
		matched := map[string]bool{} // earlier copies taken as one of the file's templates
		var path []string            // ids being processed, outermost first
		var cycleErr error
		var process func(id string)
		process = func(id string) {
			if _, ok := done[id]; ok || cycleErr != nil {
				return
			}
			for i, p := range path {
				if p == id {
					names := []string{}
					for _, q := range path[i:] {
						names = append(names, byID[q].Name)
					}
					names = append(names, byID[id].Name)
					cycleErr = fmt.Errorf("the file's templates form a cycle: %s", strings.Join(names, " → "))
					return
				}
			}
			path = append(path, id)
			defer func() { path = path[:len(path)-1] }()
			src := byID[id]
			name, _ := validateTemplateNameForm(src.Name)

			refs := []string{}
			for _, ref := range src.Templates {
				var resolved string
				switch {
				case want[ref]:
					process(ref)
					d, ok := done[ref]
					if !ok {
						return // a cycle was found
					}
					resolved = d.ID
				case refused[ref] || byID[ref].ID != "":
					// Carried by the file but not imported: never the config's.
					skip(ref, "unknown template")
					continue
				case ref != "" && templateIndex(next, ref) >= 0:
					resolved = ref
				default:
					skip(ref, "unknown template")
					continue
				}
				if !containsString(refs, resolved) {
					refs = append(refs, resolved)
				}
			}
			cand := TemplateConfig{ID: eff[id], Name: name, Templates: refs,
				FQDNs: cloneFQDNs(src.FQDNs), Providers: cloneStrings(src.Providers), Static: cloneStatics(src.Static)}

			it := ImportedTemplate{FileID: id, Name: name}
			if i := templateIndex(next, cand.ID); i >= 0 {
				if sameTemplateContent(next.Templates[i], cand) {
					it.Outcome, it.ID = "identical", cand.ID
					done[id] = it
					return
				}
				// An earlier import may already have made this copy. A template
				// of this same file is not one, whatever its name, and one copy
				// stands for one template of the file: two that hold the same
				// have two copies, and a third that uses the second must find
				// it, or it would read as changed and be copied again.
				for _, t := range next.Templates {
					if _, mine := appended[t.ID]; mine || matched[t.ID] {
						continue
					}
					if isImportedCopyName(t.Name, name) {
						probe := cand
						probe.Name = t.Name
						if sameTemplateContent(t, probe) {
							it.Outcome, it.ID = "identical", t.ID
							matched[t.ID] = true
							done[id] = it
							return
						}
					}
				}
				it.Outcome = "copied"
				cand.ID = copyID(id)
			} else {
				it.Outcome = "added"
			}
			// Named below, in file order: references set the order merged.
			it.ID = cand.ID
			appended[cand.ID] = len(next.Templates)
			next.Templates = append(next.Templates, cand)
			local[cand.ID] = true
			done[id] = it
		}
		for _, id := range order {
			if want[id] {
				process(id)
			}
		}
		if cycleErr != nil {
			return cycleErr
		}
		// Names, in file order, so the first file template of a name gets
		// "(imported)" and the next "(imported 2)", as the report lists them.
		// A copy is always suffixed; an added template only when its name is
		// taken, by the config or by one named before it.
		for _, id := range order {
			it, ok := done[id]
			if !ok {
				continue
			}
			if i, mine := appended[it.ID]; mine {
				name := next.Templates[i].Name
				if it.Outcome == "copied" || names.has(name) {
					it.NewName = names.importedName(name)
					next.Templates[i].Name = it.NewName
				}
				names.add(next.Templates[i].Name)
			}
			report.Templates = append(report.Templates, it)
		}
		return nil
	})
}

// OpImportRule brings one rule of the file onto target, a rule the operator
// chose (never matched by id or name). First the file rule's template closure
// is merged as OpImportTemplates does; then the rule's own sources, their
// template references rewired to what that merge assigned, are copied onto the
// target by union: the target's note wins and nothing on it is removed.
// report.Rule and report.Kept are rebuilt each time the Op runs; Kept is what
// the target has that the file rule does not.
func OpImportRule(file ExportFile, fromRule string, target Target, report *ImportReport) Op {
	return OpImportRulePicked(file, fromRule, target, nil, report)
}

// OpImportRulePicked is OpImportRule bringing only the FQDNs, providers and
// statics pick names (pickFrom; nil brings them all). The rule's templates
// always come with it, and Kept is still what the target has that the whole
// file rule does not.
func OpImportRulePicked(file ExportFile, fromRule string, target Target, pick *SourcePick, report *ImportReport) Op {
	return func(next *Config) error {
		if target.Template != "" {
			return fmt.Errorf("a rule can only be imported onto a rule, not a template")
		}
		var src *ExportRule
		for i := range file.Rules {
			if file.Rules[i].RuleID == fromRule {
				src = &file.Rules[i]
				break
			}
		}
		if src == nil {
			return fmt.Errorf("the file has no rule %q", fromRule)
		}
		view := &Config{Templates: file.Templates}
		ids := templateClosure(view, src.Templates)
		if err := OpImportTemplates(file, ids, report)(next); err != nil {
			return err
		}
		assigned := map[string]string{}
		for _, it := range report.Templates {
			assigned[it.FileID] = it.ID
		}
		carried := map[string]bool{}
		for _, t := range file.Templates {
			carried[t.ID] = true
		}
		for _, id := range file.DroppedTemplateIDs {
			carried[id] = true
		}
		set := SourceSet{Templates: []string{}, FQDNs: cloneFQDNs(src.FQDNs),
			Providers: cloneStrings(src.Providers), Static: cloneStatics(src.Static)}
		for _, ref := range src.Templates {
			id, ok := assigned[ref]
			if !ok && !carried[ref] && templateIndex(next, ref) >= 0 {
				id, ok = ref, true
			}
			if !ok {
				report.opSkipped = append(report.opSkipped, Skipped{Entry: ref, Reason: "unknown template"})
				continue
			}
			if !containsString(set.Templates, id) {
				set.Templates = append(set.Templates, id)
			}
		}

		own, err := ownSources(next, target)
		if err != nil {
			return err
		}
		kept := &SourceSet{}
		for _, id := range own.Templates {
			if !containsString(set.Templates, id) {
				kept.Templates = append(kept.Templates, id)
			}
		}
		theirNames := indexBy(set.FQDNs, fqdnKey)
		for _, f := range own.FQDNs {
			if !hasKey(theirNames, f.Name) {
				kept.FQDNs = append(kept.FQDNs, f)
			}
		}
		for _, p := range own.Providers {
			if !containsString(set.Providers, p) {
				kept.Providers = append(kept.Providers, p)
			}
		}
		theirs := map[string]bool{}
		for _, e := range set.Static {
			if c, err := normaliseStatic(e.CIDR); err == nil {
				theirs[staticKey(c)] = true
			}
		}
		for _, e := range own.Static {
			if !theirs[staticKey(e.CIDR)] {
				kept.Static = append(kept.Static, e)
			}
		}
		if pick != nil {
			own := SourceSet{FQDNs: set.FQDNs, Providers: set.Providers, Static: set.Static}
			picked, err := pickFrom(own, &SourcePick{FQDNs: pick.FQDNs, Providers: pick.Providers, Statics: pick.Statics},
				fmt.Sprintf("the file's rule %q", fromRule))
			if err != nil {
				return err
			}
			set.FQDNs, set.Providers, set.Static = picked.FQDNs, picked.Providers, picked.Static
		}
		report.Kept = kept
		report.Rule = &CopyReport{}
		return copySources(set, target, report.Rule, false)(next)
	}
}

func intString(n int) string { return fmt.Sprintf("%d", n) }

// OpImportSettings applies the file's settings, each through the validation
// its ConfigStore setter uses. An invalid value is listed in report.Settings
// with the reason and left unchanged; a valid one equal to the current value
// is listed too. One the file does not carry is neither listed nor changed.
// report.Settings is rebuilt each time the Op runs.
func OpImportSettings(s *ExportSettings, report *ImportReport) Op {
	return func(next *Config) error {
		report.Settings = []SettingChange{}
		if s == nil {
			return nil
		}
		add := func(name, current, file string, err error) bool {
			if s.absent[name] {
				return false
			}
			c := SettingChange{Name: name, Current: current, File: file}
			if err != nil {
				c.Skipped = err.Error()
			}
			report.Settings = append(report.Settings, c)
			return err == nil
		}
		join := func(l []string) string { return strings.Join(l, ", ") }

		if add("interval_seconds", intString(next.IntervalSeconds), intString(s.IntervalSeconds), validateInterval(s.IntervalSeconds)) {
			next.IntervalSeconds = s.IntervalSeconds
		}
		// A valid list is shown as it would be saved, so a padded copy of the
		// current value does not read as a change.
		shown := func(cleaned, raw []string, err error) string {
			if err != nil {
				return join(raw)
			}
			return join(cleaned)
		}
		dns, err := cleanDNSServers(s.DNSServers)
		if add("dns_servers", join(next.DNSServers), shown(dns, s.DNSServers, err), err) {
			next.DNSServers = dns
		}
		if add("grace_seconds", intString(next.GraceSeconds), intString(s.GraceSeconds), validateGraceSeconds(s.GraceSeconds)) {
			next.GraceSeconds = s.GraceSeconds
		}
		cidrs, err := cleanUnroutableCIDRs(s.UnroutableCIDRs)
		if add("unroutable_cidrs", join(next.UnroutableCIDRs), shown(cidrs, s.UnroutableCIDRs, err), err) {
			next.UnroutableCIDRs = cidrs
		}
		if add("provider_interval_seconds", intString(next.ProviderIntervalSeconds), intString(s.ProviderIntervalSeconds), validateProviderInterval(s.ProviderIntervalSeconds)) {
			next.ProviderIntervalSeconds = s.ProviderIntervalSeconds
		}
		return nil
	}
}

// OpImport is one import as one Op. Scope "templates" merges the file's
// templates; scope "rule" imports fromRule onto target. Either also applies
// the file's settings when withSettings is set and the file is scope "all"
// (a file with no template and only settings is a valid import). The rule
// is imported first, so its statics are checked against the current
// never-authorise list, not the file's. Any error leaves nothing applied.
func OpImport(file ExportFile, scope, fromRule string, target Target, withSettings bool, report *ImportReport) Op {
	return OpImportPicked(file, scope, fromRule, target, nil, withSettings, report)
}

// OpImportPicked is OpImport with the rule's pick (OpImportRulePicked); a
// pick on scope "templates" is refused.
func OpImportPicked(file ExportFile, scope, fromRule string, target Target, pick *SourcePick, withSettings bool, report *ImportReport) Op {
	return func(next *Config) error {
		report.Settings = []SettingChange{}
		switch scope {
		case "templates":
			if pick != nil {
				return fmt.Errorf("fqdns, providers and statics pick a rule's sources: only with scope rule")
			}
			if err := OpImportTemplates(file, nil, report)(next); err != nil {
				return err
			}
			if withSettings && file.Scope == "all" && file.Settings != nil {
				return OpImportSettings(file.Settings, report)(next)
			}
			return nil
		case "rule":
			if err := OpImportRulePicked(file, fromRule, target, pick, report)(next); err != nil {
				return err
			}
			if withSettings && file.Scope == "all" && file.Settings != nil {
				return OpImportSettings(file.Settings, report)(next)
			}
			return nil
		default:
			return fmt.Errorf("unknown import scope %q", scope)
		}
	}
}
