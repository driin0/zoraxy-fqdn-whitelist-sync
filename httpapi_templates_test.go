package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

const tplCfg = `{"rules":[{"rule_id":"r1"},{"rule_id":"r2"}],"templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["a.example.com"]}]}`
const tplID = "t_aaaaaaaaaa"

type fakeIPs struct{ err error }

func (f fakeIPs) ListWhitelistIP(string) ([]WhitelistEntry, error)      { return nil, f.err }
func (f fakeIPs) ListWhitelistCountry(string) ([]WhitelistEntry, error) { return nil, nil }

func tplAPI(t *testing.T) (*APIServer, *ConfigStore) {
	api, store := newAPIServer(t, tplCfg, &fakeLister{})
	api.Entries = fakeIPs{}
	return api, store
}

func post(h http.HandlerFunc, form url.Values) (*httptest.ResponseRecorder, map[string]any) {
	rec := postStatic(h, "/x", form)
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	return rec, body
}

func wantOK(t *testing.T, rec *httptest.ResponseRecorder, body map[string]any, api *APIServer) {
	t.Helper()
	if rec.Code != http.StatusOK || body["ok"] != true {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body)
	}
	if _, has := body["error"]; has {
		t.Error("a successful body must not carry an error key")
	}
	if !drained(api.Trigger) {
		t.Error("a successful write did not trigger a cycle")
	}
}

func wantRefused(t *testing.T, rec *httptest.ResponseRecorder, code int, api *APIServer) {
	t.Helper()
	if rec.Code != code {
		t.Fatalf("code = %d, want %d, body %s", rec.Code, code, rec.Body)
	}
	if drained(api.Trigger) {
		t.Error("a refused write triggered a cycle")
	}
}

func TestStateCarriesTemplatesAndRevision(t *testing.T) {
	api, store := tplAPI(t)
	rec := httptest.NewRecorder()
	api.handleState(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	var body struct {
		Templates []TemplateConfig `json:"templates"`
		Revision  string           `json:"revision"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Templates) != 1 || body.Templates[0].Name != "Office" || body.Revision != store.Revision() {
		t.Errorf("state = %+v, revision want %s", body, store.Revision())
	}
	// With none, templates is still an array.
	api2, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	rec = httptest.NewRecorder()
	api2.handleState(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if !strings.Contains(rec.Body.String(), `"templates":[]`) {
		t.Errorf("state without templates: %s", rec.Body)
	}
}

func TestTemplateCreateRenameDelete(t *testing.T) {
	api, store := tplAPI(t)
	rec, body := post(api.handleTemplateCreate, url.Values{"name": {"Branch"}})
	wantOK(t, rec, body, api)
	id, _ := body["id"].(string)
	if id == "" || templateIndex(store.Snapshot(), id) < 0 {
		t.Fatalf("created id %q not in config", id)
	}
	rev := store.Revision()
	rec, body = post(api.handleTemplateRename, url.Values{"id": {id}, "name": {"Branch 2"}})
	wantOK(t, rec, body, api)
	if templateName(store.Snapshot(), id) != "Branch 2" || store.Revision() == rev {
		t.Error("rename not applied")
	}
	// refusals
	rec, _ = post(api.handleTemplateCreate, url.Values{"name": {"Office"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handleTemplateRename, url.Values{"id": {"t_nope"}, "name": {"X"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	// delete needs a revision
	rec, _ = post(api.handleTemplateDelete, url.Values{"id": {id}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, body = post(api.handleTemplateDelete, url.Values{"id": {id}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	if templateIndex(store.Snapshot(), id) >= 0 {
		t.Error("template not deleted")
	}
	rec, _ = post(api.handleTemplateDelete, url.Values{"id": {"t_nope"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestAttachAndDetach(t *testing.T) {
	api, store := tplAPI(t)
	rec, _ := post(api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "id": {tplID}})
	wantRefused(t, rec, http.StatusBadRequest, api) // no revision
	rec, body := post(api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "id": {tplID}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Templates; len(got) != 1 || got[0] != tplID {
		t.Fatalf("templates = %v", got)
	}
	rec, _ = post(api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "id": {tplID}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api) // already attached
	rec, _ = post(api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "template_id": {tplID}, "id": {tplID}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api) // both targets
	rec, _ = post(api.handleAttach("detach"), url.Values{"rule_id": {"r1"}, "id": {tplID}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, body = post(api.handleAttach("detach"), url.Values{"rule_id": {"r1"}, "id": {tplID}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	rec, _ = post(api.handleAttach("detach"), url.Values{"rule_id": {"r1"}, "id": {tplID}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api) // not attached
}

func TestSourceAddRemoveOnARuleAndATemplate(t *testing.T) {
	api, store := tplAPI(t)
	// Rule target: revision optional.
	rec, body := post(api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"fqdn"}, "value": {"b.example.com"}})
	wantOK(t, rec, body, api)
	rec, body = post(api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"provider"}, "value": {"cloudflare"}})
	wantOK(t, rec, body, api)
	rec, body = post(api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"static"}, "value": {"10.0.0.5/24"}, "note": {"hq"}})
	wantOK(t, rec, body, api)
	if body["value"] != "10.0.0.0/24" {
		t.Errorf("canonical = %v", body["value"])
	}
	r := store.Snapshot().Rules[0]
	if len(r.FQDNs) != 1 || len(r.Providers) != 1 || len(r.Static) != 1 || r.Static[0].Note != "hq" {
		t.Fatalf("rule = %+v", r)
	}
	// Template target: revision required.
	rec, _ = post(api.handleSourceChange("source_add"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"c.example.com"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, body = post(api.handleSourceChange("source_add"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"c.example.com"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	rec, _ = post(api.handleSourceChange("source_remove"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"c.example.com"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, body = post(api.handleSourceChange("source_remove"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"c.example.com"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	rec, body = post(api.handleSourceChange("source_remove"), url.Values{"rule_id": {"r1"}, "kind": {"static"}, "value": {"10.0.0.0/24"}})
	wantOK(t, rec, body, api)
	// Refusals.
	rec, _ = post(api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"bogus"}, "value": {"x"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handleSourceChange("source_add"), url.Values{"kind": {"fqdn"}, "value": {"x.example.com"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"fqdn"}, "value": {"not a host"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handleSourceChange("source_remove"), url.Values{"rule_id": {"r1"}, "kind": {"fqdn"}, "value": {"gone.example.com"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestStaticNoteRoute(t *testing.T) {
	api, store := tplAPI(t)
	post(api.handleStaticAdd, url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.1"}})
	drained(api.Trigger)
	rec, body := post(api.handleStaticNote, url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.1"}, "note": {"new"}})
	wantOK(t, rec, body, api)
	if store.Snapshot().Rules[0].Static[0].Note != "new" {
		t.Error("note not set")
	}
	rec, _ = post(api.handleStaticNote, url.Values{"rule_id": {"r1"}, "cidr": {"10.9.9.9"}, "note": {"x"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestTemplateRoutesAnswer409OnAStaleRevision(t *testing.T) {
	api, store := tplAPI(t)
	stale := store.Revision()
	if err := store.AddFQDN("r2", "z.example.com"); err != nil {
		t.Fatal(err)
	}
	want := "the configuration changed since the preview — review it again"
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{
		"attach":  {api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "id": {tplID}}},
		"detach":  {api.handleAttach("detach"), url.Values{"rule_id": {"r1"}, "id": {tplID}}},
		"delete":  {api.handleTemplateDelete, url.Values{"id": {tplID}}},
		"source":  {api.handleSourceChange("source_add"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"q.example.com"}}},
		"rulesrc": {api.handleSourceChange("source_add"), url.Values{"rule_id": {"r1"}, "kind": {"fqdn"}, "value": {"q.example.com"}}},
	} {
		c.form.Set("revision", stale)
		rec, body := post(c.h, c.form)
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != want {
			t.Errorf("%s: error = %v", name, body["error"])
		}
	}
}

func TestTemplateWritesRequireARevision(t *testing.T) {
	api, store := tplAPI(t)
	rev := store.Revision()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{
		"attach": {api.handleAttach("attach"), url.Values{"rule_id": {"r1"}, "id": {tplID}}},
		"detach": {api.handleAttach("detach"), url.Values{"template_id": {tplID}, "id": {tplID}}},
		"delete": {api.handleTemplateDelete, url.Values{"id": {tplID}}},
		"add":    {api.handleSourceChange("source_add"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"q.example.com"}}},
		"remove": {api.handleSourceChange("source_remove"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"a.example.com"}}},
	} {
		rec, body := post(c.h, c.form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, "revision") {
			t.Errorf("%s: error = %q, want it to name the revision", name, s)
		}
	}
	if store.Revision() != rev {
		t.Error("a refused write changed the store")
	}
}

func TestTemplateWritesRefusedOnATooNewConfig(t *testing.T) {
	api, _ := newAPIServer(t, tooNewConfig(), &fakeLister{})
	rec, body := post(api.handleTemplateCreate, url.Values{"name": {"X"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, ErrConfigTooNew.Error()) {
		t.Errorf("error = %q", s)
	}
}

func TestPreviewRouteNeverWrites(t *testing.T) {
	api, store := tplAPI(t)
	path := store.path
	fileBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rev := store.Revision()
	for _, form := range []url.Values{
		{"op": {"attach"}, "rule_id": {"r1"}, "id": {tplID}},
		{"op": {"source_add"}, "template_id": {tplID}, "kind": {"fqdn"}, "value": {"n.example.com"}},
		{"op": {"source_remove"}, "template_id": {tplID}, "kind": {"fqdn"}, "value": {"a.example.com"}},
		{"op": {"source_add"}, "rule_id": {"r1"}, "kind": {"static"}, "value": {"10.1.1.1"}},
		{"op": {"template_delete"}, "id": {tplID}},
	} {
		rec, body := post(api.handlePreview, form)
		if rec.Code != http.StatusOK {
			t.Fatalf("%v: code = %d, body %s", form, rec.Code, rec.Body)
		}
		if _, has := body["error"]; has {
			t.Error("a successful preview carries an error key")
		}
		if body["revision"] != rev {
			t.Errorf("preview revision = %v, want %s", body["revision"], rev)
		}
	}
	if store.Revision() != rev {
		t.Error("a preview changed the revision")
	}
	fileAfter, _ := os.ReadFile(path)
	if string(fileAfter) != string(fileBefore) {
		t.Error("a preview rewrote the config file")
	}
	if drained(api.Trigger) {
		t.Error("a preview triggered a cycle")
	}
}

func TestPreviewRouteRefusals(t *testing.T) {
	api, _ := tplAPI(t)
	rec, _ := post(api.handlePreview, url.Values{"op": {"nope"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handlePreview, url.Values{"op": {"attach"}, "rule_id": {"r1"}, "id": {"t_nope"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	rec, _ = post(api.handlePreview, url.Values{"op": {"source_add"}, "kind": {"fqdn"}, "value": {"x.example.com"}})
	wantRefused(t, rec, http.StatusBadRequest, api)

	// A Zoraxy failure while listing is a bad gateway, and still no write.
	api.Entries = fakeIPs{err: os.ErrDeadlineExceeded}
	if err := api.Store.AddFQDN("r1", "l.example.com"); err != nil {
		t.Fatalf("setup: %v", err)
	}
	before := api.Store.Snapshot()
	rec, _ = post(api.handlePreview, url.Values{"op": {"attach"}, "rule_id": {"r1"}, "id": {tplID}})
	if rec.Code != http.StatusBadGateway {
		t.Errorf("listing failure: code = %d, body %s", rec.Code, rec.Body)
	}
	if !reflect.DeepEqual(api.Store.Snapshot(), before) {
		t.Error("a refused preview changed the config")
	}
}
