package main

import (
	"errors"
	"fmt"
	"net/http"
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
// operator confirmed) must equal it.
type change struct {
	Op          Op
	Revision    string
	Required    bool
	Canonical   string // the canonical static, for source/add of kind static
	Report      *CopyReport
	Fingerprint string
	Entries     string
	ID          string // the new template's id, for template_from_rule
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

// manual is a rule's manual entries as statics, read live, with what was
// skipped or shortened and the fingerprint a confirmation is bound to. The
// never-authorise list is the current config's, so a change to it changes
// the fingerprint as well.
type manual struct {
	statics     []StaticEntry
	skipped     []Skipped
	shortened   []string
	fingerprint string
}

func (a *APIServer) manualOf(ruleID string) (manual, error) {
	entries, err := a.listRule(ruleID)
	if err != nil {
		return manual{}, err
	}
	u, err := NewUnroutableSet(a.Store.Snapshot().UnroutableCIDRs)
	if err != nil {
		return manual{}, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	m := manual{}
	m.statics, m.skipped, m.shortened = manualAsStatics(entries, u)
	m.fingerprint = entriesFingerprint(m.statics, m.skipped)
	return m, nil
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
// "template_from_rule", "dissolve", "dissolve_all") from the request's
// parameters. The ops built from manual entries list them live: a listing
// failure is a listFailure.
func (a *APIServer) changeOf(r *http.Request, op string) (change, error) {
	c := change{Revision: r.FormValue("revision"), Entries: r.FormValue("entries")}
	switch op {
	case "copy_sources":
		from, t, err := copyTarget(r)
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
			return OpCopySources(src, t, report)(next)
		})
		c.Required = true
		return c, nil
	case "copy_manual":
		from, t, err := copyTarget(r)
		if err != nil {
			return c, err
		}
		m, err := a.manualOf(from)
		if err != nil {
			return c, err
		}
		report := &CopyReport{}
		c.Report = report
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
	case "dissolve":
		parent, err := targetOf(r)
		if err != nil {
			return c, err
		}
		report := &CopyReport{}
		c.Report = report
		c.Op = OpDissolveHere(r.FormValue("id"), parent, report)
		c.Required = true
		return c, nil
	case "dissolve_all":
		report := &CopyReport{}
		c.Report = report
		c.Op = OpDissolveEverywhere(r.FormValue("id"), report)
		c.Required = true
		return c, nil
	case "template_delete":
		c.Op = OpDeleteTemplate(r.FormValue("id"))
		c.Required = true
		return c, nil
	case "attach", "detach":
		t, err := targetOf(r)
		if err != nil {
			return c, err
		}
		if op == "attach" {
			c.Op = OpAttachTemplate(t, r.FormValue("id"))
		} else {
			c.Op = OpDetachTemplate(t, r.FormValue("id"))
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
				c.Op = OpAddFQDN(t, value)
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
		writeErr(w, http.StatusConflict, entriesChangedMessage)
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

func (a *APIServer) handleStaticNote(w http.ResponseWriter, r *http.Request) {
	t, err := targetOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// A note changes no address, so no revision is needed; one is honoured.
	a.writeChange(w, change{Op: OpSetStaticNote(t, r.FormValue("cidr"), r.FormValue("note")), Revision: r.FormValue("revision")}, nil)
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

// handleCopy serves copy_sources, copy_manual, dissolve and dissolve_all.
func (a *APIServer) handleCopy(op string) http.HandlerFunc {
	return a.handleAttach(op)
}

func (a *APIServer) handleTemplateFromRule(w http.ResponseWriter, r *http.Request) {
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

// handlePreview answers what a change would do, and writes nothing.
func (a *APIServer) handlePreview(w http.ResponseWriter, r *http.Request) {
	op := r.FormValue("op")
	switch op {
	case "attach", "detach", "source_add", "source_remove", "template_delete",
		"copy_sources", "copy_manual", "template_from_rule", "dissolve", "dissolve_all":
	default:
		writeErr(w, http.StatusBadRequest, "op must be attach, detach, source_add, source_remove, template_delete, "+
			"copy_sources, copy_manual, template_from_rule, dissolve or dissolve_all")
		return
	}
	c, err := a.changeOf(r, op)
	if err != nil {
		writeChangeErr(w, err)
		return
	}
	_, results := a.Status.Snapshot()
	p, err := a.Store.Preview(c.Op, results, a.listRule)
	if err != nil {
		// The Op may have filled part of the report before failing: none of
		// it is returned.
		writeChangeErr(w, err)
		return
	}
	p.Copy = c.Report
	p.Entries = c.Fingerprint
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
	http.HandleFunc(uiPath+"/api/static/note", postOnly(a.handleStaticNote))
	http.HandleFunc(uiPath+"/api/copy/sources", postOnly(a.handleCopy("copy_sources")))
	http.HandleFunc(uiPath+"/api/copy/manual", postOnly(a.handleCopy("copy_manual")))
	http.HandleFunc(uiPath+"/api/template/from-rule", postOnly(a.handleTemplateFromRule))
	http.HandleFunc(uiPath+"/api/template/dissolve", postOnly(a.handleCopy("dissolve")))
	http.HandleFunc(uiPath+"/api/template/dissolve-all", postOnly(a.handleCopy("dissolve_all")))
	http.HandleFunc(uiPath+"/api/preview", postOnly(a.handlePreview))
	http.HandleFunc(uiPath+"/api/import/preview", postOnly(a.handleImportPreview))
	http.HandleFunc(uiPath+"/api/import", postOnly(a.handleImport))
}
