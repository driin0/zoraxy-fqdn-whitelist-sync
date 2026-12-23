package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
)

// fileChangedMessage is what a 409 says when the file confirmed is not the
// one previewed: the operator picked another in the browser.
const fileChangedMessage = "the file changed since the preview — review it again"

// choicesChangedMessage is what a 409 says when the choices confirmed (scope,
// source rule, target, settings, pick) are not the ones previewed.
const choicesChangedMessage = "the choices changed since the preview — review it again"

// importBodyLimit bounds an import request: the file plus room for the other
// fields. A larger body is refused before it is read whole.
const importBodyLimit = MaxImportBytes + 64<<10

// errHashRequired is what a confirmation answers without the hash of the
// file its preview analysed.
var errHashRequired = errors.New("file_hash is required: preview the import first")

// fileHash is the hex sha256 of the exact bytes previewed.
func fileHash(file string) string {
	sum := sha256.Sum256([]byte(file))
	return hex.EncodeToString(sum[:])
}

// errParamsHashRequired is what a confirmation answers without the hash of
// the choices its preview analysed.
var errParamsHashRequired = errors.New("params_hash is required: preview the import first")

// importChoiceFields are the form fields that choose what an import does. A
// single-valued choice counts by its value, empty and absent alike; a pick
// list counts by its presence too, since an absent one means "everything".
var importChoiceFields = []string{"scope", "from_rule", "rule_id", "template_id", "with_settings"}
var importPickFields = []string{"templates", "fqdns", "providers", "statics"}

// importParamsHash is the hex sha256 of the file's hash and every choice the
// form makes, as the server reads them: the preview answers it, and the
// confirmation must carry the same, so what is saved is what was previewed.
func importParamsHash(form url.Values) string {
	choices := map[string][]string{"file_hash": {fileHash(form.Get("file"))}}
	for _, k := range importChoiceFields {
		choices[k] = []string{form.Get(k)}
	}
	for _, k := range importPickFields {
		if v, ok := form[k]; ok {
			choices["pick:"+k] = v
		}
	}
	b, _ := json.Marshal(choices) // map keys are sorted: one encoding per form
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// readImportForm parses the request under the body cap, urlencoded or
// multipart. It answers the refusal itself and reports false.
func readImportForm(w http.ResponseWriter, r *http.Request) bool {
	r.Body = http.MaxBytesReader(w, r.Body, importBodyLimit)
	// ParseMultipartForm drops ParseForm's error on a urlencoded body, so a
	// body over the cap would read as a form without the file: parse first.
	err := r.ParseForm()
	if err == nil {
		err = r.ParseMultipartForm(importBodyLimit)
	}
	if err == nil || errors.Is(err, http.ErrNotMultipart) {
		return true
	}
	var tooBig *http.MaxBytesError
	if errors.As(err, &tooBig) {
		writeErr(w, http.StatusBadRequest, "the file is larger than 1 MiB, or too many sources are ticked for one import")
		return false
	}
	writeErr(w, http.StatusBadRequest, "the request could not be read: "+err.Error())
	return false
}

// importOf turns the request's file and choices into one Op and a fresh
// report. The file is sanitised against the current never-authorise list, and
// what Sanitise skipped or shortened is in the report before the Op is built:
// the Op keeps its own skips apart and never touches these.
func (a *APIServer) importOf(r *http.Request) (Op, *ImportReport, error) {
	text := r.FormValue("file")
	if text == "" {
		return nil, nil, errors.New("file is required")
	}
	parsed, err := ParseImport([]byte(text))
	if err != nil {
		return nil, nil, err
	}
	scope := r.FormValue("scope")
	var fromRule string
	var target Target
	switch scope {
	case "templates":
	case "rule":
		if fromRule = r.FormValue("from_rule"); fromRule == "" {
			return nil, nil, errors.New("from_rule is required")
		}
		// A template target reaches OpImportRule, which refuses it.
		if tpl := r.FormValue("template_id"); tpl != "" {
			target = Target{Template: tpl}
		} else if target.Rule = r.FormValue("rule_id"); target.Rule == "" {
			return nil, nil, errors.New("rule_id is required")
		}
	default:
		return nil, nil, errors.New("scope must be templates or rule")
	}
	var withSettings bool
	switch r.FormValue("with_settings") {
	case "":
	case "1":
		withSettings = true
	default:
		return nil, nil, errors.New("with_settings must be 1 or empty")
	}
	pick, err := pickOf(r, false)
	if err != nil {
		return nil, nil, err
	}
	u, err := NewUnroutableSet(a.Store.Snapshot().UnroutableCIDRs)
	if err != nil {
		return nil, nil, fmt.Errorf("unroutable_cidrs: %w", err)
	}
	file, skipped, shortened := parsed.Sanitise(u)
	report := &ImportReport{Skipped: skipped, ShortenedNotes: shortened}
	return OpImportPicked(file, scope, fromRule, target, pick, withSettings, report), report, nil
}

// handleImportPreview answers what importing the file would do, with the
// report and the hash a confirmation must carry. It writes nothing.
func (a *APIServer) handleImportPreview(w http.ResponseWriter, r *http.Request) {
	if !readImportForm(w, r) {
		return
	}
	op, report, err := a.importOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	_, results := a.Status.Snapshot()
	p, err := a.Store.Preview(op, results, a.listForPreview)
	if err != nil {
		// The Op may have filled part of the report: none of it is returned.
		writeChangeErr(w, err)
		return
	}
	p.Import = report
	p.FileHash = fileHash(r.FormValue("file"))
	p.ParamsHash = importParamsHash(r.Form)
	writeJSON(w, http.StatusOK, p)
}

// handleImport saves an import the operator previewed: the revision must
// still be current, the file must be the one previewed, byte for byte, and
// the choices the ones previewed (params_hash). The hashes are checked before
// anything that could save, the file's first.
func (a *APIServer) handleImport(w http.ResponseWriter, r *http.Request) {
	if !readImportForm(w, r) {
		return
	}
	revision := r.FormValue("revision")
	if revision == "" {
		writeErr(w, http.StatusBadRequest, errRevisionRequired.Error())
		return
	}
	hash := r.FormValue("file_hash")
	if hash == "" {
		writeErr(w, http.StatusBadRequest, errHashRequired.Error())
		return
	}
	if hash != fileHash(r.FormValue("file")) {
		writeErr(w, http.StatusConflict, fileChangedMessage)
		return
	}
	params := r.FormValue("params_hash")
	if params == "" {
		writeErr(w, http.StatusBadRequest, errParamsHashRequired.Error())
		return
	}
	if params != importParamsHash(r.Form) {
		writeErr(w, http.StatusConflict, choicesChangedMessage)
		return
	}
	op, _, err := a.importOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.writeChange(w, change{Op: op, Revision: revision, Required: true}, nil)
}
