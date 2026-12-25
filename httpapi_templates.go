package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

// staleMessage is what a 409 says. It is fixed text rather than
// ErrStaleRevision's, which describes the store, not what the operator does.
const staleMessage = "the configuration changed since the preview — review it again"

// listFailure marks a failure to read Zoraxy while previewing, so the route
// answers 502 for it and 400 for a refused change.
type listFailure struct{ err error }

func (e listFailure) Error() string { return e.err.Error() }
func (e listFailure) Unwrap() error { return e.err }

// entriesChangedMessage is what a 409 says when a change built from a rule's
// manual entries no longer matches the preview the operator confirmed.
const entriesChangedMessage = "the source rule's entries changed since the preview — review it again"

// ruleEntriesChangedMessage is what a 409 says when the manual entries an
// adoption was previewed on are no longer what they were.
const ruleEntriesChangedMessage = "the rule's entries changed since the preview — review it again"

// entryRefusal is a requested entry that adopt_manual refuses: missing,
// managed, already a static, or one manualAsStatics skips. A preview answers
// it with 400; a confirmation, which follows a preview that accepted the
// entry, with the 409 of changed entries.
type entryRefusal struct{ msg string }

func (e entryRefusal) Error() string { return e.msg }

// errRevisionRequired is what a change that moves whitelists answers without
// the revision of the preview the operator confirmed.
var errRevisionRequired = errors.New("revision is required: preview the change first")

// targetOf reads the one rule or template a change applies to.
func targetOf(r *http.Request) (Target, error) {
	t := Target{Rule: r.FormValue("rule_id"), Template: r.FormValue("template_id")}
	if (t.Rule == "") == (t.Template == "") {
		return Target{}, errors.New("exactly one of rule_id and template_id is required")
	}
	return t, nil
}

// change is one request turned into an Op. Revision is what the operator
// confirmed; Required says the change cannot be saved without it. Report is
// filled each time Op runs, for the copy operations. Fingerprint, when set,
// identifies the manual entries the Op was built from: Entries (what the
// operator confirmed) must equal it, or the 409 says EntriesMessage
// (entriesChangedMessage when empty). CIDRs are the canonical statics an
// adopt_manual adds, for the adopt job queued after the save.
type change struct {
	Op          Op
	Revision    string
	Required    bool
	Canonical   string // the canonical static, for source/add of kind static
	Report      *CopyReport
	Fingerprint string
	Entries     string
	ID          string // the new template's id, for template_from_rule

	EntriesMessage string
	CIDRs          []string
	Keep           []string          // adopt_manual: the chosen stored forms, for Job.Keep
	Dups           *duplicatesReport // attach: the owner's sources the template already brings
	Manual         []ManualEntry     // copy_manual: the entries a pick names, by stored form
	Forget         *ForgetReport     // rule_forget: what the rule held
	// Preview, when set, previews the change in place of Store.Preview(Op).
	Preview func(results []ReconcileResult) (Preview, error)
}

// duplicatesReport is what an attach preview, and api/template/duplicates,
// say about the owner's own sources the template already brings.
type duplicatesReport struct {
	Duplicates  []SourceRef `json:"duplicates"`
	NoteDiffers []NoteDiff  `json:"note_differs"`
}

// refList reads one JSON array of strings; an absent or empty param is none.
func refList(r *http.Request, name string) ([]string, error) {
	raw := strings.TrimSpace(r.FormValue(name))
	if raw == "" {
		return nil, nil
	}
	var out []string
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return nil, fmt.Errorf("%s must be a JSON array of strings", name)
	}
	if hasBlank(out) {
		return nil, fmt.Errorf("%s must not hold an empty string", name)
	}
	return out, nil
}

// hasBlank reports an empty or all-space reference: it names no source, and
// refusing it as "not a source of" would read as a source with no name.
func hasBlank(list []string) bool {
	for _, v := range list {
		if strings.TrimSpace(v) == "" {
			return true
		}
	}
	return false
}

// refsOf reads the fqdns, providers and statics params as SourceRefs.
func refsOf(r *http.Request) (SourceRefs, error) {
	var refs SourceRefs
	var err error
	if refs.FQDNs, err = refList(r, "fqdns"); err != nil {
		return refs, err
	}
	if refs.Providers, err = refList(r, "providers"); err != nil {
		return refs, err
	}
	if refs.Statics, err = refList(r, "statics"); err != nil {
		return refs, err
	}
	return refs, nil
}

// pickOf reads the optional pick of a copy or an import: the templates
// (withTemplates), fqdns, providers and statics params, each a JSON array.
// With none of them present the answer is nil, every item; with any present,
// only the items named, an absent list naming none of its kind.
func pickOf(r *http.Request, withTemplates bool) (*SourcePick, error) {
	names := []string{"fqdns", "providers", "statics"}
	if withTemplates {
		names = append([]string{"templates"}, names...)
	}
	_ = r.FormValue("fqdns") // parses the form, multipart included
	present := false
	for _, n := range names {
		if _, ok := r.Form[n]; ok {
			present = true
		}
	}
	if !present {
		return nil, nil
	}
	pick := &SourcePick{}
	lists := map[string]*[]string{"templates": &pick.Templates, "fqdns": &pick.FQDNs, "providers": &pick.Providers, "statics": &pick.Statics}
	for _, n := range names {
		l, err := refList(r, n)
		if err != nil {
			return nil, err
		}
		*lists[n] = l
	}
	return pick, nil
}

// absorbOf reads attach's optional absorb param: a JSON SourceRefs object.
func absorbOf(r *http.Request) (SourceRefs, error) {
	var refs SourceRefs
	raw := strings.TrimSpace(r.FormValue("absorb"))
	if raw == "" {
		return refs, nil
	}
	if err := json.Unmarshal([]byte(raw), &refs); err != nil {
		return refs, errors.New("absorb must be a JSON object with fqdns, providers and statics")
	}
	if hasBlank(refs.FQDNs) || hasBlank(refs.Providers) || hasBlank(refs.Statics) {
		return refs, errors.New("absorb must not hold an empty string")
	}
	return refs, nil
}

// listRule reads a rule's IP whitelist from Zoraxy; a failure is a
// listFailure, so the route answers 502.
func (a *APIServer) listRule(ruleID string) ([]WhitelistEntry, error) {
	if a.Entries == nil {
		return nil, listFailure{errors.New("whitelist listing unavailable")}
	}
	entries, err := a.Entries.ListWhitelistIP(ruleID)
	if err != nil {
		return nil, listFailure{err}
	}
	return entries, nil
}

// listForPreview is listRule for Store.Preview: a rule deleted in Zoraxy
// answers errRuleGone, so it does not stop the previews of every template it
// still uses in the plugin's config.
func (a *APIServer) listForPreview(ruleID string) ([]WhitelistEntry, error) {
	entries, err := a.listRule(ruleID)
	if err != nil && a.Rules != nil && a.ruleGoneFromZoraxy(ruleID) == nil {
		return nil, errRuleGone
	}
	return entries, err
}

// manual is a rule's manual entries as statics, read live, with what was
// skipped or shortened and the fingerprint a confirmation is bound to. The
// never-authorise list is the current config's, so a change to it changes
// the fingerprint as well.
type manual struct {
	statics     []StaticEntry
	skipped     []Skipped
	shortened   []string
	fingerprint string
	entries     []ManualEntry // every entry that converts, each spelling apart
}

func (a *APIServer) manualOf(ruleID string) (manual, error) {
	return a.manualOfPicked(ruleID, nil)
}

// manualOfPicked is manualOf on the manual entries cidrs names (pickManual),
// every one when cidrs is nil. The fingerprint is of those alone, so a
// confirmation is bound to the entries picked. A name that is not a manual
// entry of the rule is an entryRefusal.
func (a *APIServer) manualOfPicked(ruleID string, cidrs []string) (manual, error) {
	entries, err := a.listRule(ruleID)
	if err != nil {
		return manual{}, err
	}
	if cidrs != nil {
		label := fmt.Sprintf("the manual entries of rule %q", ruleID)
		if entries, err = pickManual(entries, cidrs, label); err != nil {
			return manual{}, entryRefusal{err.Error()}
		}
	}
	u, err := NewUnroutableSet(a.Store.Snapshot().UnroutableCIDRs)
	if err != nil {
		return manual{}, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	m := manual{}
	m.statics, m.skipped, m.shortened, m.entries = manualConvert(entries, u)
	m.fingerprint = entriesFingerprint(m.statics, m.skipped)
	if cidrs != nil {
		// A pick is bound to the stored forms it took as well: two
		// spellings of one address are two different confirmations.
		m.fingerprint = pickedFingerprint(m.fingerprint, entries)
	}
	return m, nil
}

// pickedFingerprint binds a picked manual copy to the stored form and the
// comment of every entry it took, on top of what the copy would do.
func pickedFingerprint(base string, picked []WhitelistEntry) string {
	lines := []string{base}
	for _, e := range picked {
		lines = append(lines, "stored\t"+strings.TrimSpace(e.IP)+"\t"+e.Comment)
	}
	sort.Strings(lines[1:])
	sum := sha256.Sum256([]byte(strings.Join(lines, "\n")))
	return hex.EncodeToString(sum[:])
}

// withConversion runs op, then adds to report what the manual-entry
// conversion skipped or shortened (op resets the report first).
func withConversion(op Op, report *CopyReport, m manual) Op {
	return func(next *Config) error {
		if err := op(next); err != nil {
			return err
		}
		report.Skipped = append(append([]Skipped{}, m.skipped...), report.Skipped...)
		report.ShortenedNotes = append(report.ShortenedNotes, m.shortened...)
		return nil
	}
}

// copyTarget reads from_rule and the target of a copy, refusing a copy of a
// rule onto itself.
func copyTarget(r *http.Request) (string, Target, error) {
	from := r.FormValue("from_rule")
	if from == "" {
		return "", Target{}, errors.New("from_rule is required")
	}
	t, err := targetOf(r)
	if err != nil {
		return "", Target{}, err
	}
	if t.Rule == from {
		return "", Target{}, errors.New("source and target are the same rule")
	}
	return from, t, nil
}

// changeOf builds the Op named by op ("attach", "detach", "source_add",
// "source_remove", "template_delete", "copy_sources", "copy_manual",
// "template_from_rule", "unpack", "unpack_all", "adopt_manual",
// "sources_to_template", "sources_remove", "absorb", "ipv6_network",
// "rule_forget") from the request's
// parameters. The ops built from manual entries list them live: a listing
// failure is a listFailure.
func (a *APIServer) changeOf(r *http.Request, op string) (change, error) {
	c := change{Revision: r.FormValue("revision"), Entries: r.FormValue("entries")}
	switch op {
	case "adopt_manual":
		return a.adoptManualOf(r, c)
	case "rule_forget":
		return a.forgetOf(r, c)
	case "copy_sources":
		from, t, err := copyTarget(r)
		if err != nil {
			return c, err
		}
		pick, err := pickOf(r, true)
		if err != nil {
			return c, err
		}
		report := &CopyReport{}
		c.Report = report
		// The source is read from the config the Op runs on, so a preview
		// and its confirmation copy what that revision holds.
		c.Op = graphChecked(func(next *Config) error {
			*report = CopyReport{}
			src, err := ownSources(next, Target{Rule: from})
			if err != nil {
				return err
			}
			if src, err = pickFrom(src, pick, ownerLabel(next, Target{Rule: from})); err != nil {
				return err
			}
			return OpCopySources(src, t, report)(next)
		})
		c.Required = true
		return c, nil
	case "copy_manual":
		from, t, err := copyTarget(r)
		if err != nil {
			return c, err
		}
		var cidrs []string
		if _, picked := r.Form["cidrs"]; picked {
			raw := r.FormValue("cidrs")
			if cidrs = splitCIDRs(raw); len(cidrs) == 0 {
				return c, errors.New("no entry selected")
			}
			// Like the JSON lists: a blank item names no entry, and is
			// refused rather than dropped.
			if len(cidrs) != len(strings.Split(raw, ",")) {
				return c, errors.New("cidrs must not hold an empty item")
			}
		}
		m, err := a.manualOfPicked(from, cidrs)
		if err != nil {
			return c, err
		}
		report := &CopyReport{}
		c.Report = report
		c.Manual = m.entries
		c.Op = withConversion(OpCopySources(SourceSet{Static: m.statics}, t, report), report, m)
		c.Fingerprint = m.fingerprint
		c.Required = true
		return c, nil
	case "template_from_rule":
		ruleID := r.FormValue("rule_id")
		if ruleID == "" {
			return c, errors.New("rule_id is required")
		}
		report := &CopyReport{}
		c.Report = report
		var m manual
		switch r.FormValue("with_manual") {
		case "":
		case "1":
			var err error
			if m, err = a.manualOf(ruleID); err != nil {
				return c, err
			}
			c.Fingerprint = m.fingerprint
		default:
			return c, errors.New("with_manual must be 1 or empty")
		}
		op, id := OpTemplateFromRule(ruleID, r.FormValue("name"), m.statics, report)
		c.Op = withConversion(op, report, m)
		c.ID = id
		c.Required = true
		return c, nil
	case "unpack":
		parent, err := targetOf(r)
		if err != nil {
			return c, err
		}
		report := &CopyReport{}
		c.Report = report
		c.Op = OpUnpackHere(r.FormValue("id"), parent, report)
		c.Required = true
		return c, nil
	case "unpack_all":
		report := &CopyReport{}
		c.Report = report
		c.Op = OpUnpackEverywhere(r.FormValue("id"), report)
		c.Required = true
		return c, nil
	case "template_delete":
		c.Op = OpDeleteTemplate(r.FormValue("id"))
		c.Required = true
		return c, nil
	case "sources_to_template":
		owner, err := targetOf(r)
		if err != nil {
			return c, err
		}
		refs, err := refsOf(r)
		if err != nil {
			return c, err
		}
		var move bool
		switch r.FormValue("mode") {
		case "add":
		case "move":
			move = true
		default:
			return c, errors.New("mode must be add or move")
		}
		report := &CopyReport{}
		c.Report = report
		c.Op, c.ID = OpSourcesToTemplate(owner, refs, r.FormValue("to"), r.FormValue("new_name"), move, report)
		c.Required = true
		return c, nil
	case "sources_remove", "absorb":
		owner, err := targetOf(r)
		if err != nil {
			return c, err
		}
		refs, err := refsOf(r)
		if err != nil {
			return c, err
		}
		if op == "absorb" {
			c.Op = OpAbsorb(owner, r.FormValue("id"), refs)
		} else {
			c.Op = OpRemoveSources(owner, refs)
		}
		c.Required = true
		return c, nil
	case "attach", "detach":
		t, err := targetOf(r)
		if err != nil {
			return c, err
		}
		if op == "attach" {
			absorb, err := absorbOf(r)
			if err != nil {
				return c, err
			}
			id := r.FormValue("id")
			dups := &duplicatesReport{}
			c.Dups = dups
			attach := OpAttachAbsorb(t, id, absorb)
			// The duplicates are read from the config the Op runs on, before
			// it changes, so a preview lists what that revision holds.
			c.Op = func(next *Config) error {
				dups.Duplicates, dups.NoteDiffers = Duplicates(next, t, id)
				return attach(next)
			}
		} else {
			c.Op = OpDetachTemplate(t, r.FormValue("id"))
		}
		c.Required = true
		return c, nil
	case "ipv6_network":
		t, err := targetOf(r)
		if err != nil {
			return c, err
		}
		on, err := parseOn(r.FormValue("on"))
		if err != nil {
			return c, err
		}
		fqdn := r.FormValue("value")
		c.Op = OpSetIPv6Network(t, fqdn, on)
		c.Preview = func(results []ReconcileResult) (Preview, error) {
			return a.Store.PreviewIPv6Network(t, fqdn, on, results, a.listForPreview)
		}
		c.Required = true
		return c, nil
	case "source_add", "source_remove":
		t, err := targetOf(r)
		if err != nil {
			return c, err
		}
		c.Required = t.Template != ""
		value := r.FormValue("value")
		add := op == "source_add"
		switch r.FormValue("kind") {
		case "fqdn":
			if add {
				c.Op = OpAddFQDN(t, value, r.FormValue("note"))
			} else {
				c.Op = OpRemoveFQDN(t, value)
			}
		case "provider":
			if add {
				c.Op = OpAddProvider(t, value)
			} else {
				c.Op = OpRemoveProvider(t, value)
			}
		case "static":
			if add {
				c.Op, c.Canonical = OpAddStatic(t, value, r.FormValue("note"))
			} else {
				c.Op = OpRemoveStatic(t, value)
			}
		default:
			return c, errors.New("kind must be fqdn, provider or static")
		}
		return c, nil
	}
	return c, fmt.Errorf("unknown op %q", op)
}

// saveChange saves c, or answers the refusal itself and reports false.
func (a *APIServer) saveChange(w http.ResponseWriter, c change) bool {
	if c.Required && c.Revision == "" {
		writeErr(w, http.StatusBadRequest, errRevisionRequired.Error())
		return false
	}
	if c.Fingerprint != "" && c.Entries != c.Fingerprint {
		msg := entriesChangedMessage
		if c.EntriesMessage != "" {
			msg = c.EntriesMessage
		}
		writeErr(w, http.StatusConflict, msg)
		return false
	}
	if err := a.Store.Apply(c.Op, c.Revision); err != nil {
		if errors.Is(err, ErrStaleRevision) {
			writeErr(w, http.StatusConflict, staleMessage)
			return false
		}
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

// writeChange saves c and answers; extra is merged into the success body.
func (a *APIServer) writeChange(w http.ResponseWriter, c change, extra map[string]any) {
	if !a.saveChange(w, c) {
		return
	}
	a.trigger()
	body := map[string]any{"ok": true}
	for k, v := range extra {
		body[k] = v
	}
	writeJSON(w, http.StatusOK, body)
}

// writeChangeErr answers a request changeOf could not turn into an Op: 502
// when Zoraxy could not be read, 400 otherwise.
func writeChangeErr(w http.ResponseWriter, err error) {
	var lf listFailure
	if errors.As(err, &lf) {
		writeErr(w, http.StatusBadGateway, strings.TrimSpace(err.Error()))
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

func (a *APIServer) handleSourceChange(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := a.changeOf(r, op)
		if err != nil {
			writeChangeErr(w, err)
			return
		}
		extra := map[string]any{}
		if c.Canonical != "" {
			extra["value"] = c.Canonical
		}
		a.writeChange(w, c, extra)
	}
}

func (a *APIServer) handleSourceNote(w http.ResponseWriter, r *http.Request) {
	t, err := targetOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A note changes no address, so no revision is needed; one is honoured.
	a.writeChange(w, change{Op: OpSetSourceNote(t, r.FormValue("kind"), r.FormValue("value"), r.FormValue("note")), Revision: r.FormValue("revision")}, nil)
}

func (a *APIServer) handleAttach(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := a.changeOf(r, op)
		if err != nil {
			writeChangeErr(w, err)
			return
		}
		a.writeChange(w, c, nil)
	}
}

// handleSourcesToTemplate adds or moves an owner's own sources to a
// template; with new_name the answer names the new template's id.
func (a *APIServer) handleSourcesToTemplate(w http.ResponseWriter, r *http.Request) {
	c, err := a.changeOf(r, "sources_to_template")
	if err != nil {
		writeChangeErr(w, err)
		return
	}
	extra := map[string]any{}
	if c.ID != "" {
		extra["id"] = c.ID
	}
	a.writeChange(w, c, extra)
}

func (a *APIServer) handleSourcesRemove(w http.ResponseWriter, r *http.Request) {
	a.handleAttach("sources_remove")(w, r)
}

func (a *APIServer) handleAbsorb(w http.ResponseWriter, r *http.Request) {
	a.handleAttach("absorb")(w, r)
}

// handleDuplicates answers, for the row menu of an attached template, which
// of the owner's own sources the template (id) already brings. It reads the
// current config and writes nothing.
func (a *APIServer) handleDuplicates(w http.ResponseWriter, r *http.Request) {
	owner, err := targetOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	id := r.FormValue("id")
	cfg := a.Store.Snapshot()
	if templateIndex(cfg, id) < 0 {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("template %q not found", id))
		return
	}
	if owner.Template == id {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s is the owner itself", templateName(cfg, id)))
		return
	}
	// Duplicates answers an unknown owner with empty lists, which would read
	// as "nothing to absorb" for a page that no longer exists. A rule with no
	// configuration attaches nothing, so it is unknown here too.
	if _, err := sourcesOf(&Config{Rules: cfg.Rules, Templates: cfg.Templates}, owner, false); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	var d duplicatesReport
	d.Duplicates, d.NoteDiffers = Duplicates(cfg, owner, id)
	writeJSON(w, http.StatusOK, d)
}

// requireRevision answers 400 and reports false when the confirmation names
// no revision. The handlers that list a rule's whitelist call it first, so a
// request that cannot be saved is refused before Zoraxy is read (400, never a
// 502 from the listing).
func requireRevision(w http.ResponseWriter, r *http.Request) bool {
	if r.FormValue("revision") == "" {
		writeErr(w, http.StatusBadRequest, errRevisionRequired.Error())
		return false
	}
	return true
}

// handleCopyManual serves copy_manual. A picked manual entry the source rule
// no longer holds is the 409 of changed entries: the preview it follows
// accepted it.
func (a *APIServer) handleCopyManual(w http.ResponseWriter, r *http.Request) {
	if !requireRevision(w, r) {
		return
	}
	c, err := a.changeOf(r, "copy_manual")
	var refused entryRefusal
	switch {
	case err == nil:
		a.writeChange(w, c, nil)
	case !errors.As(err, &refused):
		writeChangeErr(w, err)
	default:
		writeErr(w, http.StatusConflict, entriesChangedMessage)
	}
}

func (a *APIServer) handleTemplateFromRule(w http.ResponseWriter, r *http.Request) {
	// Only with_manual lists the rule's whitelist.
	if r.FormValue("with_manual") != "" && !requireRevision(w, r) {
		return
	}
	c, err := a.changeOf(r, "template_from_rule")
	if err != nil {
		writeChangeErr(w, err)
		return
	}
	a.writeChange(w, c, map[string]any{"id": c.ID})
}

func (a *APIServer) handleTemplateCreate(w http.ResponseWriter, r *http.Request) {
	op, id := OpCreateTemplate(r.FormValue("name"))
	a.writeChange(w, change{Op: op}, map[string]any{"id": id})
}

func (a *APIServer) handleTemplateRename(w http.ResponseWriter, r *http.Request) {
	a.writeChange(w, change{Op: OpRenameTemplate(r.FormValue("id"), r.FormValue("name"))}, nil)
}

func (a *APIServer) handleTemplateDelete(w http.ResponseWriter, r *http.Request) {
	c, _ := a.changeOf(r, "template_delete")
	a.writeChange(w, c, nil)
}

// adoptManualOf builds adopt_manual: the stored entries named in cidrs, read
// live from rule_id, become statics of the rule itself. Every requested entry
// must be a candidate (see staticCandidacy), or the whole request is refused;
// so is a request naming two spellings of one address (one static, whose note
// and kept comment would come from different entries: adopt one, and the job
// removes the other as a duplicate). Every note must find its entry (by the
// stored form, or its canonical form), or the request is refused naming it.
// The confirmation is bound to the chosen entries' canonical forms and stored
// comments; the notes and the never-authorise list follow from them and from
// the revision.
func (a *APIServer) adoptManualOf(r *http.Request, c change) (change, error) {
	ruleID := r.FormValue("rule_id")
	if ruleID == "" {
		return c, errors.New("rule_id is required")
	}
	asked := splitCIDRs(r.FormValue("cidrs"))
	if len(asked) == 0 {
		return c, errors.New("cidrs is required")
	}
	overrides, err := noteOverrides(r.FormValue("notes"))
	if err != nil {
		return c, err
	}
	entries, err := a.listRule(ruleID)
	if err != nil {
		return c, err
	}
	cfg := a.Store.Snapshot()
	u, err := NewUnroutableSet(cfg.UnroutableCIDRs)
	if err != nil {
		return c, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	marks := staticCandidacy(entries, u, effectiveStaticKeys(cfg, ruleID))
	byIP := map[string]WhitelistEntry{}
	for _, e := range entries {
		byIP[strings.TrimSpace(e.IP)] = e
	}
	var chosen []WhitelistEntry
	var bound []StaticEntry
	spelledAs := map[string]string{} // canonical form -> the spelling chosen for it
	seen := map[string]bool{}
	for _, ip := range asked {
		if seen[ip] {
			continue
		}
		seen[ip] = true
		e, ok := byIP[ip]
		if !ok {
			return c, entryRefusal{fmt.Sprintf("%s is not an entry of this rule", ip)}
		}
		m, manual := marks[e.IP]
		switch {
		case !manual:
			return c, entryRefusal{fmt.Sprintf("%s is managed by the plugin", ip)}
		case m.reason != "":
			return c, entryRefusal{fmt.Sprintf("%s: %s", ip, m.reason)}
		case m.static:
			return c, entryRefusal{fmt.Sprintf("%s is already a static of this rule: adopt it with Adopt", ip)}
		}
		if other, twice := spelledAs[m.canonical]; twice {
			return c, fmt.Errorf("%s and %s are two spellings of one address: adopt one of them, and the other is removed as a duplicate", other, ip)
		}
		spelledAs[m.canonical] = ip
		chosen = append(chosen, e)
		bound = append(bound, StaticEntry{CIDR: m.canonical, Note: e.Comment})
	}
	byCanonical, err := placeNotes(overrides, spelledAs)
	if err != nil {
		return c, err
	}
	statics, _, shortened := manualAsStatics(chosen, u)
	for i := range statics {
		if n, ok := byCanonical[statics[i].CIDR]; ok {
			statics[i].Note = n
		}
	}
	report := &CopyReport{}
	c.Report = report
	c.Op = withConversion(adoptAsStatic(ruleID, statics, report), report, manual{shortened: shortened})
	c.Fingerprint = entriesFingerprint(bound, nil)
	c.EntriesMessage = ruleEntriesChangedMessage
	c.Required = true
	for _, st := range statics {
		c.CIDRs = append(c.CIDRs, st.CIDR)
	}
	for _, e := range chosen {
		c.Keep = append(c.Keep, e.IP)
	}
	return c, nil
}

// placeNotes keys each note by the canonical form of the entry it is for:
// the note's key is the stored form chosen, or its canonical form. A key that
// matches no chosen entry is refused (a note dropped without a word reads as
// saved), and so are two keys for one entry. chosen maps each canonical form
// to the stored form chosen for it.
func placeNotes(notes map[string]string, chosen map[string]string) (map[string]string, error) {
	keys := make([]string, 0, len(notes))
	for k := range notes {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	stored := map[string]string{} // stored form -> canonical form
	for canonical, ip := range chosen {
		stored[ip] = canonical
	}
	out := map[string]string{}
	notedAs := map[string]string{} // canonical form -> the key its note came under
	for _, k := range keys {
		canonical, ok := stored[k]
		if !ok {
			if _, isChosen := chosen[canonicalEntry(k)]; isChosen {
				canonical, ok = canonicalEntry(k), true
			}
		}
		if !ok {
			return nil, fmt.Errorf("note for %s: not one of the entries to adopt", k)
		}
		if other, twice := notedAs[canonical]; twice {
			return nil, fmt.Errorf("notes name %s and %s for one address: give the note once", other, k)
		}
		notedAs[canonical] = k
		out[canonical] = notes[k]
	}
	return out, nil
}

// noteOverrides reads adopt_manual's optional notes: a JSON object from a
// stored form (or its canonical form) to the note the operator wrote. Each
// goes through validateNote, and a refused one is a plain error (400), whose
// message names the form; placeNotes then finds each one its entry.
func noteOverrides(raw string) (map[string]string, error) {
	out := map[string]string{}
	if strings.TrimSpace(raw) == "" {
		return out, nil
	}
	var all map[string]string
	if err := json.Unmarshal([]byte(raw), &all); err != nil {
		return nil, errors.New("notes must be a JSON object from address to note")
	}
	ips := make([]string, 0, len(all))
	for ip := range all {
		ips = append(ips, ip)
	}
	sort.Strings(ips)
	for _, ip := range ips {
		clean, err := validateNote(all[ip])
		if err != nil {
			return nil, fmt.Errorf("note for %s: %v", ip, err)
		}
		out[strings.TrimSpace(ip)] = clean
	}
	return out, nil
}

// OpAdoptAsStatic adds chosen (canonical statics with their notes) to the
// rule's own statics, never to a template. It refuses the whole change when
// one of them is no longer a candidate on the config it runs on: already a
// static of the rule (own or through a template), too wide, or in the
// never-authorise list.
func OpAdoptAsStatic(ruleID string, chosen []StaticEntry) Op {
	return adoptAsStatic(ruleID, chosen, &CopyReport{})
}

// adoptAsStatic is OpAdoptAsStatic filling report, for the preview.
func adoptAsStatic(ruleID string, chosen []StaticEntry, report *CopyReport) Op {
	add := copySources(SourceSet{Static: chosen}, Target{Rule: ruleID}, report, false)
	return func(next *Config) error {
		*report = CopyReport{}
		if len(chosen) == 0 {
			return errors.New("no entry to adopt")
		}
		u, err := NewUnroutableSet(next.UnroutableCIDRs)
		if err != nil {
			return fmt.Errorf("unroutable_cidrs: %w", err)
		}
		have := effectiveStaticKeys(next, ruleID)
		for _, e := range chosen {
			canonical, err := normaliseStatic(e.CIDR)
			if err != nil || have[canonical] || u.Overlaps(canonical) {
				return fmt.Errorf("%s is no longer a manual entry that can become a static", e.CIDR)
			}
		}
		return add(next)
	}
}

// handleAdoptManual saves adopt_manual under the previewed revision and
// entries, then queues the adopt job for the same canonical CIDRs: config
// first, comment second (see handleAdopt). The job removes only the duplicate
// spellings the dialog listed (remove, read before anything is saved).
// Without a job queue the save stands and the answer is 503.
func (a *APIServer) handleAdoptManual(w http.ResponseWriter, r *http.Request) {
	if !requireRevision(w, r) {
		return
	}
	remove, err := removeOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	c, err := a.changeOf(r, "adopt_manual")
	if err != nil {
		var refused entryRefusal
		switch {
		case !errors.As(err, &refused):
			writeChangeErr(w, err)
		default:
			// The preview accepted every entry, so one refused now has
			// changed since.
			writeErr(w, http.StatusConflict, ruleEntriesChangedMessage)
		}
		return
	}
	if !a.saveChange(w, c) {
		return
	}
	if a.Jobs == nil {
		a.trigger()
		writeErr(w, http.StatusServiceUnavailable, errJobsUnavailable.Error())
		return
	}
	id := a.Jobs.Enqueue(Job{Kind: JobAdopt, RuleID: r.FormValue("rule_id"), CIDRs: c.CIDRs, Keep: c.Keep,
		Remove: remove, RemoveNamedOnly: true})
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": id})
}

// handlePreview answers what a change would do, and writes nothing.
func (a *APIServer) handlePreview(w http.ResponseWriter, r *http.Request) {
	op := r.FormValue("op")
	switch op {
	case "attach", "detach", "source_add", "source_remove", "template_delete",
		"copy_sources", "copy_manual", "template_from_rule", "unpack", "unpack_all", "adopt_manual",
		"sources_to_template", "sources_remove", "absorb", "ipv6_network", "rule_forget":
	default:
		writeErr(w, http.StatusBadRequest, "op must be attach, detach, source_add, source_remove, template_delete, "+
			"copy_sources, copy_manual, template_from_rule, unpack, unpack_all, adopt_manual, "+
			"sources_to_template, sources_remove, absorb, ipv6_network or rule_forget")
		return
	}
	c, err := a.changeOf(r, op)
	if err != nil {
		writeChangeErr(w, err)
		return
	}
	if op == "rule_forget" {
		a.previewForget(w, c)
		return
	}
	_, results := a.Status.Snapshot()
	preview := c.Preview
	if preview == nil {
		preview = func(results []ReconcileResult) (Preview, error) {
			return a.Store.Preview(c.Op, results, a.listForPreview)
		}
	}
	p, err := preview(results)
	if err != nil {
		// The Op may have filled part of the report before failing: none of
		// it is returned.
		writeChangeErr(w, err)
		return
	}
	p.Copy = c.Report
	p.Entries = c.Fingerprint
	p.Manual = c.Manual
	if c.Dups != nil {
		writeJSON(w, http.StatusOK, struct {
			Preview
			duplicatesReport
		}{p, *c.Dups})
		return
	}
	writeJSON(w, http.StatusOK, p)
}

func (a *APIServer) registerTemplates(uiPath string) {
	http.HandleFunc(uiPath+"/api/template/create", postOnly(a.handleTemplateCreate))
	http.HandleFunc(uiPath+"/api/template/rename", postOnly(a.handleTemplateRename))
	http.HandleFunc(uiPath+"/api/template/delete", postOnly(a.handleTemplateDelete))
	http.HandleFunc(uiPath+"/api/template/attach", postOnly(a.handleAttach("attach")))
	http.HandleFunc(uiPath+"/api/template/detach", postOnly(a.handleAttach("detach")))
	http.HandleFunc(uiPath+"/api/source/add", postOnly(a.handleSourceChange("source_add")))
	http.HandleFunc(uiPath+"/api/source/remove", postOnly(a.handleSourceChange("source_remove")))
	http.HandleFunc(uiPath+"/api/source/note", postOnly(a.handleSourceNote))
	http.HandleFunc(uiPath+"/api/source/ipv6-network", postOnly(a.handleAttach("ipv6_network")))
	http.HandleFunc(uiPath+"/api/copy/sources", postOnly(a.handleAttach("copy_sources")))
	http.HandleFunc(uiPath+"/api/copy/manual", postOnly(a.handleCopyManual))
	http.HandleFunc(uiPath+"/api/template/from-rule", postOnly(a.handleTemplateFromRule))
	http.HandleFunc(uiPath+"/api/template/unpack", postOnly(a.handleAttach("unpack")))
	http.HandleFunc(uiPath+"/api/template/unpack-all", postOnly(a.handleAttach("unpack_all")))
	http.HandleFunc(uiPath+"/api/sources/to-template", postOnly(a.handleSourcesToTemplate))
	http.HandleFunc(uiPath+"/api/sources/remove", postOnly(a.handleSourcesRemove))
	http.HandleFunc(uiPath+"/api/template/absorb", postOnly(a.handleAbsorb))
	http.HandleFunc(uiPath+"/api/template/duplicates", getOnly(a.handleDuplicates))
	http.HandleFunc(uiPath+"/api/adopt-manual", postOnly(a.handleAdoptManual))
	http.HandleFunc(uiPath+"/api/preview", postOnly(a.handlePreview))
	http.HandleFunc(uiPath+"/api/rule/forget", postOnly(a.handleRuleForget))
	http.HandleFunc(uiPath+"/api/import/preview", postOnly(a.handleImportPreview))
	http.HandleFunc(uiPath+"/api/import", postOnly(a.handleImport))
}
