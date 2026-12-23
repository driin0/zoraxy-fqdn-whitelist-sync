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
// confirmed; Required says the change cannot be saved without it.
type change struct {
	Op        Op
	Revision  string
	Required  bool
	Canonical string // the canonical static, for source/add of kind static
}

// changeOf builds the Op named by op ("attach", "detach", "source_add",
// "source_remove", "template_delete") from the request's parameters.
func changeOf(r *http.Request, op string) (change, error) {
	c := change{Revision: r.FormValue("revision")}
	switch op {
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

func (a *APIServer) handleSourceChange(op string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, err := changeOf(r, op)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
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
		c, err := changeOf(r, op)
		if err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		a.writeChange(w, c, nil)
	}
}

func (a *APIServer) handleTemplateCreate(w http.ResponseWriter, r *http.Request) {
	op, id := OpCreateTemplate(r.FormValue("name"))
	a.writeChange(w, change{Op: op}, map[string]any{"id": id})
}

func (a *APIServer) handleTemplateRename(w http.ResponseWriter, r *http.Request) {
	a.writeChange(w, change{Op: OpRenameTemplate(r.FormValue("id"), r.FormValue("name"))}, nil)
}

func (a *APIServer) handleTemplateDelete(w http.ResponseWriter, r *http.Request) {
	c, _ := changeOf(r, "template_delete")
	a.writeChange(w, c, nil)
}

// handlePreview answers what a change would do, and writes nothing.
func (a *APIServer) handlePreview(w http.ResponseWriter, r *http.Request) {
	op := r.FormValue("op")
	switch op {
	case "attach", "detach", "source_add", "source_remove", "template_delete":
	default:
		writeErr(w, http.StatusBadRequest, "op must be attach, detach, source_add, source_remove or template_delete")
		return
	}
	c, err := changeOf(r, op)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, results := a.Status.Snapshot()
	list := func(ruleID string) ([]WhitelistEntry, error) {
		if a.Entries == nil {
			return nil, listFailure{errors.New("whitelist listing unavailable")}
		}
		entries, err := a.Entries.ListWhitelistIP(ruleID)
		if err != nil {
			return nil, listFailure{err}
		}
		return entries, nil
	}
	p, err := a.Store.Preview(c.Op, results, list)
	if err != nil {
		var lf listFailure
		if errors.As(err, &lf) {
			writeErr(w, http.StatusBadGateway, strings.TrimSpace(err.Error()))
			return
		}
		writeErr(w, http.StatusBadRequest, err.Error())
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
	http.HandleFunc(uiPath+"/api/static/note", postOnly(a.handleStaticNote))
	http.HandleFunc(uiPath+"/api/preview", postOnly(a.handlePreview))
}
