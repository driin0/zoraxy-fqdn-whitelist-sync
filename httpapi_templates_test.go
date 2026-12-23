package main

import (
	"encoding/json"
	"errors"
	"fmt"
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
	wantRefusedAs(t, "", rec, code, api)
}

// wantRefusedAs is wantRefused for a loop or a long test: its messages start
// with the case, so a failure says which one.
func wantRefusedAs(t *testing.T, name string, rec *httptest.ResponseRecorder, code int, api *APIServer) {
	t.Helper()
	if name != "" {
		name += ": "
	}
	if rec.Code != code {
		t.Fatalf("%scode = %d, want %d, body %s", name, rec.Code, code, rec.Body)
	}
	if drained(api.Trigger) {
		t.Errorf("%sa refused write triggered a cycle", name)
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

const entriesChanged = "the source rule's entries changed since the preview — review it again"

// copyAPI has rules r1 (target) and r2 (source), a template attached to r1,
// and a never-authorise list that leaves the documentation ranges routable.
func copyAPI(t *testing.T, ips []WhitelistEntry) (*APIServer, *ConfigStore, *fakeEntries) {
	t.Helper()
	api, store := newAPIServer(t, `{"unroutable_cidrs":["10.0.0.0/8"],
	 "rules":[{"rule_id":"r1","templates":["t_aaaaaaaaaa"]},
	          {"rule_id":"r2","fqdns":["b.example.com"],"providers":["cloudflare"],"static":[{"cidr":"198.51.100.4/32","note":"lab"}]}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["a.example.com"]},
	              {"id":"t_bbbbbbbbbb","name":"Branch","fqdns":["c.example.com"]}]}`, &fakeLister{})
	fe := &fakeEntries{ips: ips}
	api.Entries = fe
	return api, store, fe
}

type previewBody struct {
	Revision          string        `json:"revision"`
	NoWhitelistChange bool          `json:"no_whitelist_change"`
	Copy              *CopyReport   `json:"copy"`
	Entries           string        `json:"entries"`
	Manual            []ManualEntry `json:"manual"`
}

func previewOf(t *testing.T, api *APIServer, form url.Values) previewBody {
	t.Helper()
	rec, _ := post(api.handlePreview, form)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview %v: code = %d, body %s", form, rec.Code, rec.Body)
	}
	var p previewBody
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCopyRoutesRequireARevision(t *testing.T) {
	api, store, _ := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	rev := store.Revision()
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{
		"copy_sources":  {api.handleAttach("copy_sources"), url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}}},
		"copy_manual":   {api.handleCopyManual, url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}}},
		"from_rule":     {api.handleTemplateFromRule, url.Values{"rule_id": {"r2"}, "name": {"Saved"}}},
		"from_rule_man": {api.handleTemplateFromRule, url.Values{"rule_id": {"r2"}, "name": {"Saved"}, "with_manual": {"1"}}},
		"unpack":        {api.handleAttach("unpack"), url.Values{"id": {tplID}, "rule_id": {"r1"}}},
		"unpack_all":    {api.handleAttach("unpack_all"), url.Values{"id": {tplID}}},
	} {
		rec, body := post(c.h, c.form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, "revision") {
			t.Errorf("%s: error = %q, want it to name the revision", name, s)
		}
		// A stale revision is a conflict.
		c.form.Set("revision", "stale-0")
		rec, body = post(c.h, c.form)
		if name == "copy_manual" || name == "from_rule_man" {
			// No fingerprint either: the entries check answers first.
			wantRefused(t, rec, http.StatusConflict, api)
			continue
		}
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != staleMessage {
			t.Errorf("%s: error = %v, want the stale message", name, body["error"])
		}
	}
	if store.Revision() != rev {
		t.Error("a refused write changed the store")
	}
}

func TestCopyManualRefusesWhenTheEntriesChanged(t *testing.T) {
	api, store, fe := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	form := url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}}
	p := previewOf(t, api, form)
	if p.Entries == "" {
		t.Fatal("a copy_manual preview carries no entries fingerprint")
	}
	confirm := func(entries string) (*httptest.ResponseRecorder, map[string]any) {
		return post(api.handleCopyManual, url.Values{"from_rule": {"r2"}, "rule_id": {"r1"},
			"revision": {p.Revision}, "entries": {entries}})
	}
	rev := store.Revision()

	// Without the fingerprint, and with another one: 409, nothing saved.
	for _, entries := range []string{"", "0000"} {
		rec, body := confirm(entries)
		wantRefusedAs(t, fmt.Sprintf("entries %q", entries), rec, http.StatusConflict, api)
		if body["error"] != entriesChanged {
			t.Errorf("entries %q: error = %v", entries, body["error"])
		}
	}
	// The source rule gained an entry since the preview.
	fe.ips = append(fe.ips, WhitelistEntry{IP: "198.51.100.9", Comment: "new"})
	rec, body := confirm(p.Entries)
	wantRefusedAs(t, "source gained an entry", rec, http.StatusConflict, api)
	if body["error"] != entriesChanged {
		t.Errorf("changed entries: error = %v", body["error"])
	}
	fe.ips = fe.ips[:1]
	// A listing failure at confirmation is a bad gateway.
	fe.ipErr = os.ErrDeadlineExceeded
	rec, _ = confirm(p.Entries)
	wantRefusedAs(t, "listing failure", rec, http.StatusBadGateway, api)
	fe.ipErr = nil
	if store.Revision() != rev || len(store.Snapshot().Rules[0].Static) != 0 {
		t.Fatal("refused confirmations: one saved")
	}

	// Unchanged entries: saved.
	rec, body = confirm(p.Entries)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}) {
		t.Errorf("unchanged entries: r1 statics = %+v", got)
	}

	// The never-authorise list is part of the binding: a preview taken
	// before it changed no longer matches.
	fe.ips = []WhitelistEntry{{IP: "203.0.113.8", Comment: "second"}}
	p = previewOf(t, api, form)
	if err := store.SetUnroutableCIDRs([]string{"10.0.0.0/8", "203.0.113.0/24"}); err != nil {
		t.Fatal(err)
	}
	rec, body = confirm(p.Entries)
	wantRefusedAs(t, "changed never-authorise list", rec, http.StatusConflict, api)
	if body["error"] != entriesChanged {
		t.Errorf("changed list: error = %v", body["error"])
	}
}

// A fingerprinted route still checks the revision: the right entries do not
// excuse a configuration that moved since the preview.
func TestCopyManualRefusesAStaleRevisionWithTheRightEntries(t *testing.T) {
	api, store, _ := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	p := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}})
	if p.Entries == "" {
		t.Fatal("a copy_manual preview carries no entries fingerprint")
	}
	if err := store.SetInterval(MinIntervalSeconds + 7); err != nil {
		t.Fatal(err)
	}
	moved := store.Revision()
	if moved == p.Revision {
		t.Fatal("the revision did not move")
	}
	rec, body := post(api.handleCopyManual, url.Values{"from_rule": {"r2"}, "rule_id": {"r1"},
		"revision": {p.Revision}, "entries": {p.Entries}})
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != staleMessage {
		t.Errorf("error = %v, want the stale message", body["error"])
	}
	if store.Revision() != moved || len(store.Snapshot().Rules[0].Static) != 0 {
		t.Error("a stale confirmation saved")
	}
}

func TestPreviewOfCopyManualCarriesTheReport(t *testing.T) {
	long := strings.Repeat("x", 250)
	ips := []WhitelistEntry{
		{IP: "203.0.113.7", Comment: "office &amp; lab"},
		{IP: "198.51.100.0/24", Comment: long},
		{IP: "*", Comment: "anyone"},
		{IP: "2001:db8::1", Comment: "bare"},
		{IP: "203.0.0.0/7", Comment: "wide"},
		{IP: "10.1.1.1", Comment: "private"},
		{IP: "203.0.113.50", Comment: MarkerPrefix + "b.example.com"},
	}
	api, store, _ := copyAPI(t, ips)
	rev := store.Revision()
	p := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}})
	if p.Copy == nil {
		t.Fatal("preview carries no copy report")
	}
	u, _ := NewUnroutableSet([]string{"10.0.0.0/8"})
	statics, skipped, _ := manualAsStatics(ips, u)
	if p.Entries != entriesFingerprint(statics, skipped) {
		t.Errorf("entries = %q, want the fingerprint of the live entries", p.Entries)
	}
	// Both lists come in sort order (address, then length; unparseable
	// last), not in the order Zoraxy listed them.
	added := p.Copy.Added.Static
	if len(added) != 2 || added[0].CIDR != "198.51.100.0/24" || added[1] != (StaticEntry{CIDR: "203.0.113.7/32", Note: "office & lab"}) {
		t.Errorf("added = %+v", added)
	}
	wantSkipped := []Skipped{
		{Entry: "10.1.1.1", Reason: "in the never-authorise list"},
		{Entry: "203.0.0.0/7", Reason: "wider than /8"},
		{Entry: "2001:db8::1", Reason: "bare IPv6 authorises nobody on the source rule: add it by hand if intended"},
		{Entry: "*", Reason: "not an address or CIDR"},
	}
	if !reflect.DeepEqual(p.Copy.Skipped, wantSkipped) {
		t.Errorf("skipped = %+v, want %+v", p.Copy.Skipped, wantSkipped)
	}
	if !reflect.DeepEqual(p.Copy.ShortenedNotes, []string{"198.51.100.0/24"}) {
		t.Errorf("shortened = %v", p.Copy.ShortenedNotes)
	}
	if store.Revision() != rev {
		t.Error("a preview changed the revision")
	}

	// copy_sources: the source rule's own sources, no fingerprint.
	p = previewOf(t, api, url.Values{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"}})
	if p.Entries != "" || p.Copy == nil || !reflect.DeepEqual(p.Copy.Added.FQDNs, []string{"b.example.com"}) ||
		!reflect.DeepEqual(p.Copy.Added.Providers, []string{"cloudflare"}) {
		t.Errorf("copy_sources preview = %+v", p)
	}
	// A refused preview returns no report.
	rec, body := post(api.handlePreview, url.Values{"op": {"copy_sources"}, "from_rule": {"r2"}, "template_id": {"t_nope"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if _, has := body["copy"]; has {
		t.Error("a refused preview carries a report")
	}
}

func TestPreviewOfUnpackSaysNoWhitelistChange(t *testing.T) {
	api, store, _ := copyAPI(t, nil)
	for _, form := range []url.Values{
		{"op": {"unpack"}, "id": {tplID}, "rule_id": {"r1"}},
		{"op": {"unpack_all"}, "id": {tplID}},
	} {
		p := previewOf(t, api, form)
		if !p.NoWhitelistChange {
			t.Errorf("%v: no_whitelist_change = false", form)
		}
		if p.Copy == nil || !reflect.DeepEqual(p.Copy.Added.FQDNs, []string{"a.example.com"}) {
			t.Errorf("%v: copy = %+v", form, p.Copy)
		}
		if p.Entries != "" {
			t.Errorf("%v: an unpack carries an entries fingerprint", form)
		}
	}
	rec, body := post(api.handleAttach("unpack"), url.Values{"id": {tplID}, "rule_id": {"r1"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	cfg := store.Snapshot()
	if len(cfg.Rules[0].Templates) != 0 || !reflect.DeepEqual(cfg.Rules[0].FQDNs, []string{"a.example.com"}) || templateIndex(cfg, tplID) < 0 {
		t.Errorf("after unpack: rule %+v", cfg.Rules[0])
	}
	rec, body = post(api.handleAttach("unpack_all"), url.Values{"id": {"t_bbbbbbbbbb"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	if templateIndex(store.Snapshot(), "t_bbbbbbbbbb") >= 0 {
		t.Error("unpack_all left the template")
	}
	// Not attached: refused.
	rec, _ = post(api.handleAttach("unpack"), url.Values{"id": {tplID}, "rule_id": {"r2"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestCopySourcesRefusesTheSameRule(t *testing.T) {
	api, store, _ := copyAPI(t, nil)
	rev := store.Revision()
	for _, op := range []string{"copy_sources", "copy_manual"} {
		rec, body := post(api.handlePreview, url.Values{"op": {op}, "from_rule": {"r1"}, "rule_id": {"r1"}})
		wantRefused(t, rec, http.StatusBadRequest, api)
		if body["error"] != "source and target are the same rule" {
			t.Errorf("%s preview: error = %v", op, body["error"])
		}
		rec, body = post(api.handleAttach(op), url.Values{"from_rule": {"r1"}, "rule_id": {"r1"}, "revision": {rev}})
		wantRefused(t, rec, http.StatusBadRequest, api)
		if body["error"] != "source and target are the same rule" {
			t.Errorf("%s: error = %v", op, body["error"])
		}
		rec, _ = post(api.handleAttach(op), url.Values{"rule_id": {"r1"}, "revision": {rev}})
		wantRefused(t, rec, http.StatusBadRequest, api) // no from_rule
	}
	// Copy sources to a rule is a union saved under the revision.
	rec, body := post(api.handleAttach("copy_sources"), url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}, "revision": {rev}})
	wantOK(t, rec, body, api)
	r1 := store.Snapshot().Rules[0]
	if !reflect.DeepEqual(r1.FQDNs, []string{"b.example.com"}) || !reflect.DeepEqual(r1.Templates, []string{tplID}) {
		t.Errorf("r1 after copy = %+v", r1)
	}
}

func TestTemplateFromRuleAnswersTheNewID(t *testing.T) {
	api, store, fe := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	rec, body := post(api.handleTemplateFromRule, url.Values{"rule_id": {"r2"}, "name": {"Saved"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	id, _ := body["id"].(string)
	cfg := store.Snapshot()
	i := templateIndex(cfg, id)
	if id == "" || i < 0 {
		t.Fatalf("id %q not in config", id)
	}
	if tpl := cfg.Templates[i]; tpl.Name != "Saved" || !reflect.DeepEqual(tpl.FQDNs, []string{"b.example.com"}) || len(tpl.Static) != 1 {
		t.Errorf("template = %+v", tpl)
	}

	// With the manual entries: bound to the preview's fingerprint.
	form := url.Values{"op": {"template_from_rule"}, "rule_id": {"r2"}, "name": {"With manual"}, "with_manual": {"1"}}
	p := previewOf(t, api, form)
	if p.Entries == "" || p.Copy == nil || len(p.Copy.Added.Static) != 2 {
		t.Fatalf("preview = %+v", p)
	}
	confirm := url.Values{"rule_id": {"r2"}, "name": {"With manual"}, "with_manual": {"1"}, "revision": {p.Revision}, "entries": {p.Entries}}
	fe.ips = nil
	rec, body = post(api.handleTemplateFromRule, confirm)
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != entriesChanged {
		t.Errorf("error = %v", body["error"])
	}
	fe.ips = []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}}
	rec, body = post(api.handleTemplateFromRule, confirm)
	wantOK(t, rec, body, api)
	id2, _ := body["id"].(string)
	cfg = store.Snapshot()
	if i := templateIndex(cfg, id2); i < 0 || len(cfg.Templates[i].Static) != 2 {
		t.Errorf("template with manual entries = %+v", cfg.Templates)
	}
	// Without with_manual, no fingerprint is asked.
	p = previewOf(t, api, url.Values{"op": {"template_from_rule"}, "rule_id": {"r2"}, "name": {"Plain"}})
	if p.Entries != "" {
		t.Errorf("plain preview carries entries %q", p.Entries)
	}
	// A listing failure is a bad gateway.
	fe.ipErr = os.ErrDeadlineExceeded
	rec, _ = post(api.handlePreview, form)
	wantRefused(t, rec, http.StatusBadGateway, api)
}

const ruleEntriesChanged = "the rule's entries changed since the preview — review it again"

// adoptAPI has rule r1 with an FQDN and the template Office (static
// 10.40.0.6/32) attached, a job queue, and a never-authorise list of its own.
func adoptAPI(t *testing.T, ips []WhitelistEntry) (*APIServer, *ConfigStore, *fakeEntries) {
	t.Helper()
	api, store := newAPIServer(t, `{"unroutable_cidrs":["10.99.0.0/16"],
	 "rules":[{"rule_id":"r1","fqdns":["a.example.com"],"templates":["t_aaaaaaaaaa"]}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","static":[{"cidr":"10.40.0.6/32"}]}]}`, &fakeLister{})
	fe := &fakeEntries{ips: ips}
	api.Entries = fe
	api.Jobs = NewJobQueue()
	return api, store, fe
}

func adoptForm(cidrs string) url.Values {
	return url.Values{"op": {"adopt_manual"}, "rule_id": {"r1"}, "cidrs": {cidrs}}
}

func confirmAdopt(api *APIServer, p previewBody, cidrs string) (*httptest.ResponseRecorder, map[string]any) {
	return post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs},
		"revision": {p.Revision}, "entries": {p.Entries}})
}

// queuedJob takes the one queued job off the queue.
func queuedJob(t *testing.T, api *APIServer) Job {
	t.Helper()
	var jobs []Job
	api.Jobs.drain(func(j Job) []JobOutcome { jobs = append(jobs, j); return nil }, nil)
	if len(jobs) != 1 {
		t.Fatalf("queued jobs = %+v, want one", jobs)
	}
	return jobs[0]
}

func TestAdoptManualAddsStaticsThenQueuesTheJob(t *testing.T) {
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "Mario &amp; Co"},
		{EntryType: 1, IP: "10.40.0.0/24", Comment: "lan"},
		{EntryType: 1, IP: "192.168.1.*", Comment: "wild"},
	}
	api, store, _ := adoptAPI(t, ips)
	cidrs := "10.40.0.9/32,10.40.0.0/24"
	before := store.Snapshot()
	p := previewOf(t, api, adoptForm(cidrs))
	if p.Entries == "" || p.Copy == nil {
		t.Fatalf("preview = %+v, want entries and copy", p)
	}
	wantStatics := []StaticEntry{{CIDR: "10.40.0.0/24", Note: "lan"}, {CIDR: "10.40.0.9/32", Note: "Mario & Co"}}
	if !reflect.DeepEqual(p.Copy.Added.Static, wantStatics) {
		t.Errorf("preview copy adds %+v, want %+v", p.Copy.Added.Static, wantStatics)
	}
	if !p.NoWhitelistChange {
		t.Error("the preview of an adoption says the whitelist changes")
	}
	if !reflect.DeepEqual(store.Snapshot(), before) || api.Jobs.queued() != 0 {
		t.Fatal("a preview saved or queued something")
	}

	rec, body := confirmAdopt(api, p, cidrs)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, wantStatics) {
		t.Errorf("r1 statics = %+v, want %+v", got, wantStatics)
	}
	if got := store.Snapshot().Templates[0].Static; len(got) != 1 {
		t.Errorf("the template changed: %+v", got)
	}
	id, _ := body["job"].(string)
	if st, ok := api.Jobs.Status(id); !ok || st.Kind != "adopt" || st.State != "queued" {
		t.Fatalf("job %q: %+v, %v", id, st, ok)
	}
	job := queuedJob(t, api)
	if job.Kind != JobAdopt || job.RuleID != "r1" || strings.Join(job.CIDRs, ",") != "10.40.0.0/24,10.40.0.9/32" {
		t.Fatalf("queued job = %+v", job)
	}

	// The job, on the saved config, takes both entries and leaves the
	// wildcard alone.
	c := newFakeClient()
	c.entries["r1"] = append([]WhitelistEntry(nil), ips...)
	out := RunAdopt(c, store.Snapshot(), job)
	wantOutcome(t, out, "10.40.0.9/32", OutcomeDone)
	wantOutcome(t, out, "10.40.0.0/24", OutcomeDone)
	for ip, comment := range map[string]string{
		"10.40.0.9/32": "fqdn-sync:static Mario &amp; Co",
		"10.40.0.0/24": "fqdn-sync:static lan",
		"192.168.1.*":  "wild",
	} {
		if e, ok := entryOf(c, "r1", ip); !ok || e.Comment != comment {
			t.Errorf("%s: %+v, %v, want comment %q", ip, e, ok, comment)
		}
	}

	// Without a job queue the static is still saved (config first), and the
	// answer says the job could not be queued.
	api2, store2, _ := adoptAPI(t, ips)
	api2.Jobs = nil
	p = previewOf(t, api2, adoptForm("10.40.0.9/32"))
	rec, body = confirmAdopt(api2, p, "10.40.0.9/32")
	if rec.Code != http.StatusServiceUnavailable || body["error"] != errJobsUnavailable.Error() {
		t.Fatalf("no queue: code = %d, body %s", rec.Code, rec.Body)
	}
	if got := store2.Snapshot().Rules[0].Static; len(got) != 1 || got[0].CIDR != "10.40.0.9/32" {
		t.Errorf("no queue: statics = %+v, want the save kept", got)
	}
}

// Review Focus 1: the entry is edited, deleted or adopted by someone else
// between preview and confirm: 409, nothing saved, nothing queued. Changed
// after the save, the job skips it and the static stays.
func TestAdoptManualRefusesWhenTheEntriesChanged(t *testing.T) {
	orig := []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "Mario"},
		{EntryType: 1, IP: "10.40.0.10/32", Comment: "Luigi"},
	}
	api, store, fe := adoptAPI(t, append([]WhitelistEntry(nil), orig...))
	cidrs := "10.40.0.9/32"
	p := previewOf(t, api, adoptForm(cidrs))
	rev := store.Revision()

	for name, ips := range map[string][]WhitelistEntry{
		"edited":  {{EntryType: 1, IP: "10.40.0.9/32", Comment: "Mario Rossi"}, orig[1]},
		"deleted": {orig[1]},
		"adopted": {{EntryType: 1, IP: "10.40.0.9/32", Comment: "fqdn-sync:static Mario"}, orig[1]},
	} {
		fe.ips = ips
		rec, body := confirmAdopt(api, p, cidrs)
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != ruleEntriesChanged {
			t.Errorf("%s: error = %v", name, body["error"])
		}
	}
	fe.ips = append([]WhitelistEntry(nil), orig...)
	// Another entry of the rule changing does not matter: the binding is to
	// the chosen ones.
	fe.ips[1].Comment = "Luigi Verdi"
	// No fingerprint, or another one.
	for _, entries := range []string{"", "0000"} {
		rec, body := post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs},
			"revision": {p.Revision}, "entries": {entries}})
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != ruleEntriesChanged {
			t.Errorf("entries %q: error = %v", entries, body["error"])
		}
	}
	// No revision.
	rec, body := post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs}, "entries": {p.Entries}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, "revision") {
		t.Errorf("no revision: error = %q", s)
	}
	// A listing failure is a bad gateway.
	fe.ipErr = os.ErrDeadlineExceeded
	rec, _ = confirmAdopt(api, p, cidrs)
	wantRefused(t, rec, http.StatusBadGateway, api)
	fe.ipErr = nil
	if store.Revision() != rev || len(store.Snapshot().Rules[0].Static) != 0 || api.Jobs.queued() != 0 {
		t.Fatal("a refused confirmation saved or queued")
	}

	// The right entries under a configuration that moved: the stale message.
	if err := store.SetInterval(MinIntervalSeconds + 7); err != nil {
		t.Fatal(err)
	}
	rec, body = confirmAdopt(api, p, cidrs)
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != staleMessage {
		t.Errorf("stale: error = %v", body["error"])
	}
	if len(store.Snapshot().Rules[0].Static) != 0 || api.Jobs.queued() != 0 {
		t.Fatal("a stale confirmation saved or queued")
	}

	// Saved, then the entry is deleted before the job runs: the job skips it
	// and says why; the static stays.
	p = previewOf(t, api, adoptForm(cidrs))
	rec, body = confirmAdopt(api, p, cidrs)
	wantOK(t, rec, body, api)
	job := queuedJob(t, api)
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{fe.ips[1]}
	o := wantOutcome(t, RunAdopt(c, store.Snapshot(), job), "10.40.0.9/32", OutcomeSkipped)
	if o.Detail != "no manual entry for this address any more" {
		t.Errorf("detail = %q", o.Detail)
	}
	if got := store.Snapshot().Rules[0].Static; len(got) != 1 || got[0].CIDR != "10.40.0.9/32" {
		t.Errorf("statics = %+v, want the static kept", got)
	}
}

// Review Focus 3: a request naming an entry that cannot become a static is
// refused whole, with its reason, and nothing is saved. The Op re-checks on
// the config it runs on.
func TestAdoptManualRefusesANonCandidate(t *testing.T) {
	api, store, _ := adoptAPI(t, []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "Mario"},
		{EntryType: 1, IP: "192.168.1.*", Comment: "wild"},
		{EntryType: 1, IP: "10.40.0.6/32", Comment: "template static"},
		{EntryType: 1, IP: "10.40.0.7/32", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "10.40.0.12", Comment: "by hand"},
		{EntryType: 1, IP: "10.40.0.12/32", Comment: "fqdn-sync:a.example.com"},
	})
	rev := store.Revision()
	for cidrs, wantErr := range map[string]string{
		"10.40.0.9/32,192.168.1.*":  "192.168.1.*: not an address or CIDR",
		"10.40.0.9/32,10.40.0.6/32": "10.40.0.6/32 is already a static of this rule",
		"10.40.0.9/32,10.40.0.7/32": "10.40.0.7/32 is managed by the plugin",
		"10.40.0.9/32,10.40.0.8/32": "10.40.0.8/32 is not an entry of this rule",
		"10.40.0.9/32,10.40.0.12":   "10.40.0.12: already authorised by a.example.com",
		"":                          "cidrs is required",
	} {
		rec, body := post(api.handlePreview, adoptForm(cidrs))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("preview %q: code = %d, body %s", cidrs, rec.Code, rec.Body)
			continue
		}
		if s, _ := body["error"].(string); !strings.Contains(s, wantErr) {
			t.Errorf("preview %q: error = %q, want it to contain %q", cidrs, s, wantErr)
		}
	}
	// A direct confirmation that includes it: refused, nothing saved or
	// queued.
	good := previewOf(t, api, adoptForm("10.40.0.9/32"))
	rec, _ := confirmAdopt(api, good, "10.40.0.9/32,192.168.1.*")
	wantRefused(t, rec, http.StatusConflict, api)
	if store.Revision() != rev || len(store.Snapshot().Rules[0].Static) != 0 || api.Jobs.queued() != 0 {
		t.Fatal("a refused request saved or queued")
	}

	// The Op itself, on a config where the entry stopped being a candidate:
	// already a static (own or through a template), too wide, never-authorise.
	for name, chosen := range map[string]StaticEntry{
		"template": {CIDR: "10.40.0.6/32"},
		"wide":     {CIDR: "10.0.0.0/7"},
		"never":    {CIDR: "10.99.0.1/32"},
	} {
		err := store.Apply(OpAdoptAsStatic("r1", []StaticEntry{{CIDR: "10.40.0.9/32"}, chosen}), "")
		want := chosen.CIDR + " is no longer a manual entry that can become a static"
		if err == nil || err.Error() != want {
			t.Errorf("%s: err = %v, want %q", name, err, want)
		}
	}
	if err := store.Apply(addStaticOp("r1", "10.40.0.11/32"), ""); err != nil {
		t.Fatal(err)
	}
	err := store.Apply(OpAdoptAsStatic("r1", []StaticEntry{{CIDR: "10.40.0.11/32"}}), "")
	if err == nil || err.Error() != "10.40.0.11/32 is no longer a manual entry that can become a static" {
		t.Errorf("own static: err = %v", err)
	}
	if got := store.Snapshot().Rules[0].Static; len(got) != 1 {
		t.Errorf("a refused Op saved: %+v", got)
	}
}

// addStaticOp adds a static with no note to a rule.
func addStaticOp(ruleID, cidr string) Op {
	op, _ := OpAddStatic(Target{Rule: ruleID}, cidr, "")
	return op
}

// Two spellings of one address chosen in one adoption would make one
// static whose note came from one entry while the job keeps the other's
// comment. Refused, preview and confirmation alike, naming both; adopting one
// spelling removes the other as a duplicate (TestRunAdopt... and e2e).
func TestAdoptManualRefusesTwoSpellingsOfOneAddress(t *testing.T) {
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "second"},
		{EntryType: 1, IP: "10.40.0.9", Comment: "first"},
	}
	api, store, _ := adoptAPI(t, ips)
	rev := store.Revision()
	cidrs := "10.40.0.9/32,10.40.0.9"
	rec, _ := post(api.handlePreview, adoptForm(cidrs))
	const want = "10.40.0.9/32 and 10.40.0.9 are two spellings of one address"
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
		t.Errorf("preview: code = %d, body %s", rec.Code, rec.Body)
	}
	p := previewOf(t, api, adoptForm("10.40.0.9"))
	rec, _ = post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs},
		"revision": {p.Revision}, "entries": {p.Entries}})
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), want) {
		t.Errorf("confirm: code = %d, body %s", rec.Code, rec.Body)
	}
	if store.Revision() != rev || api.Jobs.queued() != 0 {
		t.Error("a refused adoption saved or queued something")
	}
	// One spelling alone is fine: its comment is the note.
	if got := p.Copy.Added.Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "10.40.0.9/32", Note: "first"}}) {
		t.Errorf("one spelling: preview adds %+v", got)
	}
}

// Review Focus 2: a hostile or long comment becomes a clean note, cut to the
// limit; Zoraxy's comment keeps the stored text after the marker.
func TestAdoptManualNoteFromComment(t *testing.T) {
	hostile := "&lt;img src=x onerror=alert(1)&gt;\tMario &amp; Co"
	long := strings.Repeat("y", 300)
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: hostile},
		{EntryType: 1, IP: "10.40.0.10/32", Comment: long},
	}
	api, store, _ := adoptAPI(t, ips)
	cidrs := "10.40.0.9/32,10.40.0.10/32"
	p := previewOf(t, api, adoptForm(cidrs))
	cut := strings.Repeat("y", MaxStaticNoteChars-1) + "…"
	want := []StaticEntry{
		{CIDR: "10.40.0.9/32", Note: "<img src=x onerror=alert(1)> Mario & Co"},
		{CIDR: "10.40.0.10/32", Note: cut},
	}
	if !reflect.DeepEqual(p.Copy.Added.Static, want) {
		t.Errorf("preview adds %+v, want %+v", p.Copy.Added.Static, want)
	}
	if !reflect.DeepEqual(p.Copy.ShortenedNotes, []string{"10.40.0.10/32"}) {
		t.Errorf("shortened = %v", p.Copy.ShortenedNotes)
	}
	rec, body := confirmAdopt(api, p, cidrs)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, want) {
		t.Errorf("statics = %+v", got)
	}
	c := newFakeClient()
	c.entries["r1"] = append([]WhitelistEntry(nil), ips...)
	RunAdopt(c, store.Snapshot(), queuedJob(t, api))
	for ip, stored := range map[string]string{"10.40.0.9/32": hostile, "10.40.0.10/32": long} {
		if e, _ := entryOf(c, "r1", ip); e.Comment != "fqdn-sync:static "+stored {
			t.Errorf("%s: comment = %q", ip, e.Comment)
		}
	}
}

// Adopt as static queues the job with the chosen stored forms in Keep, in
// the order asked, so the job keeps the spelling the dialog said it would.
func TestAdoptManualQueuesTheChosenSpellings(t *testing.T) {
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "2001:DB8::7/128", Comment: "upper"},
		{EntryType: 1, IP: "2001:db8:0::7/128", Comment: "long"},
	}
	api, _, _ := adoptAPI(t, ips)
	cidrs := "2001:db8:0::7/128"
	p := previewOf(t, api, adoptForm(cidrs))
	rec, body := confirmAdopt(api, p, cidrs)
	wantOK(t, rec, body, api)
	job := queuedJob(t, api)
	if strings.Join(job.CIDRs, ",") != "2001:db8::7/128" || strings.Join(job.Keep, ",") != "2001:db8:0::7/128" {
		t.Errorf("queued job = %+v", job)
	}
}

// Adopt as static binds the job's removals to the dialog too: the duplicate
// spellings it listed travel as remove, with their comments, and the job
// removes no other. A malformed remove is refused before anything is saved.
func TestAdoptManualBindsRemovalsToTheDialog(t *testing.T) {
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "2001:DB8::7/128", Comment: "upper"},
		{EntryType: 1, IP: "2001:db8:0::7/128", Comment: "long"},
	}
	api, store, _ := adoptAPI(t, ips)
	cidrs := "2001:db8:0::7/128"
	p := previewOf(t, api, adoptForm(cidrs))
	before := store.Snapshot()
	rec, body := post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs},
		"revision": {p.Revision}, "entries": {p.Entries}, "remove": {"2001:DB8::7/128"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, "remove") {
		t.Errorf("error = %q", s)
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused remove saved the config")
	}
	rec, body = post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {cidrs},
		"revision": {p.Revision}, "entries": {p.Entries}, "remove": {`[{"ip":"2001:DB8::7/128","comment":"upper"}]`}})
	wantOK(t, rec, body, api)
	job := queuedJob(t, api)
	if !job.RemoveNamedOnly || !reflect.DeepEqual(job.Remove, []NamedSpelling{{IP: "2001:DB8::7/128", Comment: "upper"}}) {
		t.Errorf("queued job = %+v", job)
	}
}

// An operator's note replaces the comment-derived one, on the preview and on
// the confirmation alike; an empty one clears it, a key outside cidrs is
// ignored, and the fingerprint does not follow the notes.
func TestAdoptManualNoteOverride(t *testing.T) {
	ips := []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "from the comment"},
		{EntryType: 1, IP: "10.40.0.10/32", Comment: "kept as is"},
		{EntryType: 1, IP: "10.40.0.11/32", Comment: "to clear"},
		{EntryType: 1, IP: "10.40.0.12/32", Comment: "not asked"},
	}
	api, store, _ := adoptAPI(t, ips)
	cidrs := "10.40.0.9/32,10.40.0.10/32,10.40.0.11/32"
	notes := `{"10.40.0.9/32":"  Mario & Co  ","10.40.0.11/32":""}`
	form := adoptForm(cidrs)
	form.Set("notes", notes)
	p := previewOf(t, api, form)
	want := []StaticEntry{
		{CIDR: "10.40.0.9/32", Note: "Mario & Co"},
		{CIDR: "10.40.0.10/32", Note: "kept as is"},
		{CIDR: "10.40.0.11/32"},
	}
	if !reflect.DeepEqual(p.Copy.Added.Static, want) {
		t.Errorf("preview adds %+v, want %+v", p.Copy.Added.Static, want)
	}
	if p.Entries != previewOf(t, api, adoptForm(cidrs)).Entries {
		t.Error("the fingerprint follows the notes")
	}
	confirm := url.Values{"rule_id": {"r1"}, "cidrs": {cidrs}, "revision": {p.Revision}, "entries": {p.Entries}, "notes": {notes}}
	rec, body := post(api.handleAdoptManual, confirm)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, want) {
		t.Errorf("statics = %+v, want %+v", got, want)
	}
}

func TestAdoptManualRefusesAnInvalidNote(t *testing.T) {
	api, store, _ := adoptAPI(t, []WhitelistEntry{{EntryType: 1, IP: "10.40.0.9/32", Comment: "x"}})
	rev := store.Revision()
	for name, notes := range map[string]string{
		"control": `{"10.40.0.9/32":"a\u0007b"}`,
		"long":    `{"10.40.0.9/32":"` + strings.Repeat("y", MaxStaticNoteChars+1) + `"}`,
		"json":    `[1`,
	} {
		form := adoptForm("10.40.0.9/32")
		form.Set("notes", notes)
		rec, _ := post(api.handlePreview, form)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: preview code = %d, body %s", name, rec.Code, rec.Body)
		}
		if name != "json" && !strings.Contains(rec.Body.String(), "note for 10.40.0.9/32: ") {
			t.Errorf("%s: body = %s", name, rec.Body)
		}
		p := previewOf(t, api, adoptForm("10.40.0.9/32"))
		rec, _ = post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {"10.40.0.9/32"},
			"revision": {p.Revision}, "entries": {p.Entries}, "notes": {notes}})
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: confirm code = %d, body %s", name, rec.Code, rec.Body)
		}
	}
	if store.Revision() != rev {
		t.Error("a refused note saved something")
	}
}

// A note is keyed by the stored form picked, or by its canonical form
// (what the panel falls back to when it cannot tell the stored one); either
// is placed. Naming both for one entry is refused, and so is a note for an
// address that is not among the entries to adopt: it would be dropped without
// a word.
func TestAdoptManualPlacesOrRefusesEveryNote(t *testing.T) {
	api, store, _ := adoptAPI(t, []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9", Comment: "bare"},
		{EntryType: 1, IP: "10.40.0.12/32", Comment: "not asked"},
	})
	rev := store.Revision()
	form := adoptForm("10.40.0.9")
	form.Set("notes", `{"10.40.0.9/32":"by canonical"}`)
	p := previewOf(t, api, form)
	if want := []StaticEntry{{CIDR: "10.40.0.9/32", Note: "by canonical"}}; !reflect.DeepEqual(p.Copy.Added.Static, want) {
		t.Errorf("canonical key: preview adds %+v, want %+v", p.Copy.Added.Static, want)
	}
	for name, c := range map[string]struct{ notes, want string }{
		"both":  {`{"10.40.0.9":"a","10.40.0.9/32":"b"}`, "notes name 10.40.0.9 and 10.40.0.9/32 for one address: give the note once"},
		"other": {`{"10.40.0.9":"a","10.40.0.12/32":"lost"}`, "note for 10.40.0.12/32: not one of the entries to adopt"},
	} {
		form := adoptForm("10.40.0.9")
		form.Set("notes", c.notes)
		rec, _ := post(api.handlePreview, form)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: preview code = %d, body %s", name, rec.Code, rec.Body)
		}
		p := previewOf(t, api, adoptForm("10.40.0.9"))
		rec, _ = post(api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {"10.40.0.9"},
			"revision": {p.Revision}, "entries": {p.Entries}, "notes": {c.notes}})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), c.want) {
			t.Errorf("%s: confirm code = %d, body %s", name, rec.Code, rec.Body)
		}
	}
	if store.Revision() != rev {
		t.Error("a refused note saved something")
	}
}

// --- picking what to copy ---------------------------------------------------

func TestCopySourcesCopiesOnlyThePickedSources(t *testing.T) {
	api, store, _ := copyAPI(t, nil)
	// The static named in another spelling of the stored one; no provider.
	form := url.Values{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"},
		"templates": {`[]`}, "fqdns": {`["b.example.com"]`}, "providers": {`[]`}, "statics": {`["198.51.100.4"]`}}
	p := previewOf(t, api, form)
	if p.Copy == nil {
		t.Fatal("no copy report")
	}
	want := SourceSet{FQDNs: []string{"b.example.com"}, Static: []StaticEntry{{CIDR: "198.51.100.4/32", Note: "lab"}}}
	if got, _ := json.Marshal(p.Copy.Added); string(got) != string(mustJSON(t, want)) {
		t.Errorf("added = %s, want %s", got, mustJSON(t, want))
	}
	form.Del("op")
	form.Set("revision", p.Revision)
	rec, body := post(api.handleAttach("copy_sources"), form)
	wantOK(t, rec, body, api)
	r1 := store.Snapshot().Rules[0]
	if !reflect.DeepEqual(r1.FQDNs, []string{"b.example.com"}) || len(r1.Providers) != 0 ||
		!reflect.DeepEqual(r1.Static, []StaticEntry{{CIDR: "198.51.100.4/32", Note: "lab"}}) ||
		!reflect.DeepEqual(r1.Templates, []string{tplID}) {
		t.Errorf("r1 after a picked copy = %+v", r1)
	}
}

func TestCopySourcesPicksTemplatesToo(t *testing.T) {
	api, store, _ := copyAPI(t, nil)
	// r2 uses Branch: copied to r1 only when picked.
	if err := store.Apply(OpAttachTemplate(Target{Rule: "r2"}, "t_bbbbbbbbbb"), store.Revision()); err != nil {
		t.Fatal(err)
	}
	form := url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}, "fqdns": {`["b.example.com"]`}}
	p := previewOf(t, api, url.Values{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "fqdns": {`["b.example.com"]`}})
	if len(p.Copy.Added.Templates) != 0 || len(p.Copy.Added.Providers) != 0 || len(p.Copy.Added.Static) != 0 {
		t.Errorf("a pick of one FQDN added %+v", p.Copy.Added)
	}
	form.Set("templates", `["t_bbbbbbbbbb"]`)
	form.Set("revision", p.Revision)
	rec, body := post(api.handleAttach("copy_sources"), form)
	wantOK(t, rec, body, api)
	if r1 := store.Snapshot().Rules[0]; !reflect.DeepEqual(r1.Templates, []string{tplID, "t_bbbbbbbbbb"}) {
		t.Errorf("r1 templates = %v", r1.Templates)
	}
}

func TestCopySourcesRefusesAPickNotInTheSource(t *testing.T) {
	api, store, _ := copyAPI(t, nil)
	rev := store.Revision()
	for name, kv := range map[string][2]string{
		"fqdn":     {"fqdns", `["x.example.com"]`},
		"provider": {"providers", `["fastly"]`},
		"static":   {"statics", `["198.51.100.5"]`},
		"template": {"templates", `["t_aaaaaaaaaa"]`}, // r1's, not r2's
	} {
		val := strings.Trim(kv[1], `[]"`)
		for _, h := range []http.HandlerFunc{api.handlePreview, api.handleAttach("copy_sources")} {
			form := url.Values{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "revision": {rev}, kv[0]: {kv[1]}}
			rec, body := post(h, form)
			wantRefused(t, rec, http.StatusBadRequest, api)
			if want := `not in rule "r2": ` + val; body["error"] != want {
				t.Errorf("%s: error = %v, want %q", name, body["error"], want)
			}
		}
	}
	// A pick of nothing, and a blank value.
	for _, form := range []url.Values{
		{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "fqdns": {`[]`}},
		{"op": {"copy_sources"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "fqdns": {`[" "]`}},
	} {
		rec, _ := post(api.handlePreview, form)
		wantRefused(t, rec, http.StatusBadRequest, api)
	}
	if store.Revision() != rev {
		t.Error("a refused pick changed the store")
	}
}

func TestCopyManualCopiesOnlyThePickedEntries(t *testing.T) {
	ips := []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}, {IP: "198.51.100.9", Comment: "lab"}}
	api, store, fe := copyAPI(t, ips)
	full := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}})
	// The stored form and the canonical one both name an entry.
	var prints []string
	for _, cidrs := range []string{"203.0.113.7", "203.0.113.7/32"} {
		p := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {cidrs}})
		if !reflect.DeepEqual(p.Copy.Added.Static, []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}) {
			t.Errorf("cidrs %q: added = %+v", cidrs, p.Copy.Added.Static)
		}
		prints = append(prints, p.Entries)
	}
	if prints[0] != prints[1] || prints[0] == full.Entries || prints[0] == "" {
		t.Errorf("the fingerprint does not bind the picked entries: %q", prints)
	}
	p := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {"203.0.113.7"}})
	confirm := func(cidrs, entries string) (*httptest.ResponseRecorder, map[string]any) {
		form := url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}, "revision": {p.Revision}, "entries": {entries}}
		if cidrs != "-" {
			form.Set("cidrs", cidrs)
		}
		return post(api.handleCopyManual, form)
	}
	rev := store.Revision()
	// The whole copy under the pick's fingerprint, and the pick under the
	// whole copy's: neither is what was previewed.
	for _, c := range [][2]string{{"-", p.Entries}, {"203.0.113.7", full.Entries}, {"198.51.100.9", p.Entries}} {
		rec, body := confirm(c[0], c[1])
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != entriesChanged {
			t.Errorf("cidrs %q: error = %v", c[0], body["error"])
		}
	}
	// A picked entry gone from the source rule since the preview.
	fe.ips = ips[1:]
	rec, body := confirm("203.0.113.7", p.Entries)
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != entriesChanged {
		t.Errorf("gone entry: error = %v", body["error"])
	}
	fe.ips = ips
	if store.Revision() != rev {
		t.Fatal("a refused confirmation saved")
	}
	rec, body = confirm("203.0.113.7", p.Entries)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}) {
		t.Errorf("r1 statics = %+v", got)
	}
}

func TestCopyManualRefusesAPickNotInTheEntries(t *testing.T) {
	api, store, _ := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"},
		{IP: "203.0.113.50", Comment: MarkerPrefix + "b.example.com"}})
	rev := store.Revision()
	// Unknown, and managed by the plugin: neither is a manual entry.
	for _, ip := range []string{"192.0.2.77", "203.0.113.50"} {
		rec, body := post(api.handlePreview, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {ip}})
		wantRefused(t, rec, http.StatusBadRequest, api)
		if want := `not in the manual entries of rule "r2": ` + ip; body["error"] != want {
			t.Errorf("error = %v, want %q", body["error"], want)
		}
	}
	rec, _ := post(api.handlePreview, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {" , "}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if store.Revision() != rev {
		t.Error("a refused pick changed the store")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The panel picks manual entries by their stored form: two spellings of one
// address are two rows, and ticking one takes that entry alone, its comment
// included, and binds the confirmation to it.
func TestCopyManualPicksOneOfTwoSpellings(t *testing.T) {
	ips := []WhitelistEntry{{IP: "198.51.100.9", Comment: "short"}, {IP: "198.51.100.9/32", Comment: "long"},
		{IP: "2001:db8::1", Comment: "bare"}}
	api, store, _ := copyAPI(t, ips)
	full := previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}})
	want := []ManualEntry{{Stored: "198.51.100.9", CIDR: "198.51.100.9/32", Note: "short"},
		{Stored: "198.51.100.9/32", CIDR: "198.51.100.9/32", Note: "long"}}
	if !reflect.DeepEqual(full.Manual, want) {
		t.Errorf("manual = %+v, want %+v (the bare IPv6 is skipped, not listed)", full.Manual, want)
	}
	pick := func(cidrs string) previewBody {
		return previewOf(t, api, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {cidrs}})
	}
	long, short := pick("198.51.100.9/32"), pick("198.51.100.9")
	if !reflect.DeepEqual(long.Copy.Added.Static, []StaticEntry{{CIDR: "198.51.100.9/32", Note: "long"}}) ||
		!reflect.DeepEqual(short.Copy.Added.Static, []StaticEntry{{CIDR: "198.51.100.9/32", Note: "short"}}) {
		t.Errorf("added: long %+v, short %+v", long.Copy.Added.Static, short.Copy.Added.Static)
	}
	if long.Entries == short.Entries {
		t.Error("two spellings picked apart share a fingerprint")
	}
	confirm := func(cidrs, entries string) (*httptest.ResponseRecorder, map[string]any) {
		return post(api.handleCopyManual, url.Values{"from_rule": {"r2"}, "rule_id": {"r1"},
			"revision": {long.Revision}, "entries": {entries}, "cidrs": {cidrs}})
	}
	rev := store.Revision()
	rec, body := confirm("198.51.100.9", long.Entries)
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != entriesChanged || store.Revision() != rev {
		t.Errorf("the other spelling under this one's fingerprint: %v", body["error"])
	}
	rec, body = confirm("198.51.100.9/32", long.Entries)
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "198.51.100.9/32", Note: "long"}}) {
		t.Errorf("r1 statics = %+v", got)
	}
}

// A blank item in copy_manual's cidrs is refused like a blank in the JSON
// lists, not dropped.
func TestCopyManualRefusesABlankPick(t *testing.T) {
	api, _, _ := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	for _, cidrs := range []string{"203.0.113.7,", "203.0.113.7, ,", ",203.0.113.7"} {
		rec, body := post(api.handlePreview, url.Values{"op": {"copy_manual"}, "from_rule": {"r2"}, "rule_id": {"r1"}, "cidrs": {cidrs}})
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, "empty") {
			t.Errorf("cidrs %q: error = %q", cidrs, s)
		}
	}
}

// A confirmation without a revision is refused before Zoraxy is read: a
// failing listing must not turn that 400 into a 502.
func TestConfirmWithoutARevisionIsRefusedBeforeListing(t *testing.T) {
	api, _, fe := copyAPI(t, []WhitelistEntry{{IP: "203.0.113.7", Comment: "office"}})
	fe.ipErr = errors.New("zoraxy down")
	for name, c := range map[string]struct {
		h    http.HandlerFunc
		form url.Values
	}{
		"copy_manual":   {api.handleCopyManual, url.Values{"from_rule": {"r2"}, "rule_id": {"r1"}}},
		"from_rule_man": {api.handleTemplateFromRule, url.Values{"rule_id": {"r2"}, "name": {"Saved"}, "with_manual": {"1"}}},
		"adopt_manual":  {api.handleAdoptManual, url.Values{"rule_id": {"r1"}, "cidrs": {"203.0.113.7"}}},
	} {
		rec, body := post(c.h, c.form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, "revision") {
			t.Errorf("%s: error = %q, want it to name the revision", name, s)
		}
	}
}
