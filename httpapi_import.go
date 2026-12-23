package main

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
)

// fileChangedMessage is what a 409 says when the file confirmed is not the
// one previewed: the operator picked another in the browser.
const fileChangedMessage = "the file changed since the preview — review it again"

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
		writeErr(w, http.StatusBadRequest, "the file is larger than 1 MiB")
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
	p, err := a.Store.Preview(op, results, a.listRule)
	if err != nil {
		// The Op may have filled part of the report: none of it is returned.
		writeChangeErr(w, err)
		return
	}
	p.Import = report
	p.FileHash = fileHash(r.FormValue("file"))
	writeJSON(w, http.StatusOK, p)
}

// handleImport saves an import the operator previewed: the revision must
// still be current and the file must be the one previewed, byte for byte. The
// hash is checked before anything that could save.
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
	op, _, err := a.importOf(r)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.writeChange(w, change{Op: op, Revision: revision, Required: true}, nil)
}
