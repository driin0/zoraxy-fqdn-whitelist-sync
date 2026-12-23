package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"testing"
)

// moveAPI: R uses Office (nesting Nested) and holds a copy of Office's
// a.example.com; Q uses Office too; Elsewhere is used by nobody.
func moveAPI(t *testing.T) (*APIServer, *ConfigStore) {
	t.Helper()
	api, store := newAPIServer(t, `{"unroutable_cidrs":["10.0.0.0/8"],
	 "rules":[{"rule_id":"R","templates":["t_aaaaaaaaaa"],"fqdns":["r.example.com","a.example.com"],
	           "static":[{"cidr":"203.0.113.5/32","note":"desk"},{"cidr":"198.51.100.2/32","note":"mine"}]},
	          {"rule_id":"Q","templates":["t_aaaaaaaaaa"]},
	          {"rule_id":"P","fqdns":["a.example.com"],"static":[{"cidr":"198.51.100.2/32","note":"mine"}]}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["a.example.com"],"templates":["t_nnnnnnnnnn"]},
	              {"id":"t_nnnnnnnnnn","name":"Nested","static":[{"cidr":"198.51.100.2/32","note":"theirs"}]},
	              {"id":"t_xxxxxxxxxx","name":"Elsewhere","fqdns":["x.example.com"]}]}`, &fakeLister{})
	api.Entries = &fakeEntries{}
	return api, store
}

type movePreview struct {
	Revision    string      `json:"revision"`
	Rules       []RuleDiff  `json:"rules"`
	Copy        *CopyReport `json:"copy"`
	Duplicates  []SourceRef `json:"duplicates"`
	NoteDiffers []NoteDiff  `json:"note_differs"`
}

func movePreviewOf(t *testing.T, api *APIServer, form url.Values) (movePreview, map[string]any) {
	t.Helper()
	rec, _ := post(api.handlePreview, form)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview %v: code = %d, body %s", form, rec.Code, rec.Body)
	}
	var p movePreview
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &raw)
	return p, raw
}

func withOp(form url.Values, op string) url.Values {
	out := url.Values{"op": {op}}
	for k, v := range form {
		out[k] = v
	}
	return out
}

func ruleIDsOfDiffs(ds []RuleDiff) []string {
	out := []string{}
	for _, d := range ds {
		out = append(out, d.RuleID)
	}
	return out
}

func TestSourcesToTemplateMovePreviewAndConfirm(t *testing.T) {
	api, store := moveAPI(t)
	form := url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "statics": {`["203.0.113.5/32"]`},
		"to": {"t_aaaaaaaaaa"}, "mode": {"move"}}
	p, _ := movePreviewOf(t, api, withOp(form, "sources_to_template"))
	// The owner shows no change; Q, which uses Office too, gains the static.
	if got := ruleIDsOfDiffs(p.Rules); !reflect.DeepEqual(got, []string{"Q"}) {
		t.Errorf("rules = %v, want only Q", got)
	}
	if len(p.Rules) == 1 && !reflect.DeepEqual(p.Rules[0].Added, []string{"203.0.113.5/32"}) {
		t.Errorf("Q added %v", p.Rules[0].Added)
	}
	if p.Copy == nil || !reflect.DeepEqual(p.Copy.Added.FQDNs, fq("r.example.com")) {
		t.Errorf("report = %+v", p.Copy)
	}
	// Without a revision: refused.
	rec, _ := post(api.handleSourcesToTemplate, form)
	wantRefused(t, rec, http.StatusBadRequest, api)
	form.Set("revision", p.Revision)
	rec, body := post(api.handleSourcesToTemplate, form)
	wantOK(t, rec, body, api)
	if _, has := body["id"]; has {
		t.Error("an existing target answers no id")
	}
	cfg := store.Snapshot()
	if r := ruleOf(cfg, "R"); !reflect.DeepEqual(r.FQDNs, fq("a.example.com")) || len(r.Static) != 1 {
		t.Errorf("R = %+v", r)
	}
	if tpl := cfg.Templates[0]; !containsString(fqdnNames(tpl.FQDNs), "r.example.com") || len(tpl.Static) != 1 {
		t.Errorf("Office = %+v", tpl)
	}
}

func TestSourcesToTemplateNewNameAnswersTheID(t *testing.T) {
	api, store := moveAPI(t)
	form := url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "new_name": {"Fresh"}, "mode": {"move"},
		"revision": {store.Revision()}}
	rec, body := post(api.handleSourcesToTemplate, form)
	wantOK(t, rec, body, api)
	id, _ := body["id"].(string)
	cfg := store.Snapshot()
	if id == "" || templateIndex(cfg, id) < 0 || !containsString(ruleOf(cfg, "R").Templates, id) {
		t.Errorf("id %q: not created and attached; R = %+v", id, ruleOf(cfg, "R"))
	}
}

func TestSourcesRoutesRefusals(t *testing.T) {
	api, store := moveAPI(t)
	rev := store.Revision()
	for name, c := range map[string]struct {
		form url.Values
		want string
	}{
		"reached":   {url.Values{"rule_id": {"R"}, "fqdns": {`["x.example.com"]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, `not a source of rule "R": x.example.com`},
		"elsewhere": {url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "to": {"t_xxxxxxxxxx"}, "mode": {"move"}}, `move needs a template rule "R" uses: Elsewhere`},
		"mode":      {url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"copy"}}, "mode must be add or move"},
		"json":      {url.Values{"rule_id": {"R"}, "fqdns": {`r.example.com`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "fqdns must be a JSON array of strings"},
		"owner":     {url.Values{"fqdns": {`["r.example.com"]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "exactly one of rule_id and template_id is required"},
		"self":      {url.Values{"template_id": {"t_aaaaaaaaaa"}, "fqdns": {`["a.example.com"]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "Office is the source's own template"},
		// Named like attach's refusal, so the panel says one thing for both.
		"missing to": {url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "to": {"t_nope"}, "mode": {"add"}}, `unknown template "t_nope"`},
		// An empty string names no source: said as such, never "not a source of".
		"empty fqdn":     {url.Values{"rule_id": {"R"}, "fqdns": {`[""]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "fqdns must not hold an empty string"},
		"blank provider": {url.Values{"rule_id": {"R"}, "providers": {`[" "]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "providers must not hold an empty string"},
		"empty static":   {url.Values{"rule_id": {"R"}, "statics": {`["198.51.100.2/32",""]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"add"}}, "statics must not hold an empty string"},
	} {
		rec, body := post(api.handlePreview, withOp(c.form, "sources_to_template"))
		wantRefused(t, rec, http.StatusBadRequest, api)
		if body["error"] != c.want {
			t.Errorf("%s: error = %v, want %q", name, body["error"], c.want)
		}
		c.form.Set("revision", rev)
		rec, body = post(api.handleSourcesToTemplate, c.form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if body["error"] != c.want {
			t.Errorf("%s confirm: error = %v, want %q", name, body["error"], c.want)
		}
	}
	rec, body := post(api.handleSourcesRemove, url.Values{"rule_id": {"R"}, "fqdns": {`["x.example.com"]`}, "revision": {rev}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if body["error"] != `not a source of rule "R": x.example.com` {
		t.Errorf("remove: error = %v", body["error"])
	}
	if store.Revision() != rev {
		t.Error("a refusal saved")
	}
}

func TestSourcesRemoveBatch(t *testing.T) {
	api, store := moveAPI(t)
	form := url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com","a.example.com"]`}, "statics": {`["203.0.113.5/32"]`}}
	p, _ := movePreviewOf(t, api, withOp(form, "sources_remove"))
	if got := ruleIDsOfDiffs(p.Rules); !reflect.DeepEqual(got, []string{"R"}) {
		t.Errorf("rules = %v, want R", got)
	}
	form.Set("revision", p.Revision)
	rec, body := post(api.handleSourcesRemove, form)
	wantOK(t, rec, body, api)
	if r := ruleOf(store.Snapshot(), "R"); len(r.FQDNs) != 0 || !reflect.DeepEqual(r.Static, []StaticEntry{{CIDR: "198.51.100.2/32", Note: "mine"}}) {
		t.Errorf("R = %+v", r)
	}
}

func TestAttachPreviewCarriesDuplicatesAndAbsorbs(t *testing.T) {
	api, store := moveAPI(t)
	form := url.Values{"rule_id": {"P"}, "id": {"t_aaaaaaaaaa"}}
	p, raw := movePreviewOf(t, api, withOp(form, "attach"))
	wantDup := []SourceRef{{Kind: "fqdn", Value: "a.example.com"}, {Kind: "static", Value: "198.51.100.2/32"}}
	if !reflect.DeepEqual(p.Duplicates, wantDup) {
		t.Errorf("duplicates = %+v, want %+v", p.Duplicates, wantDup)
	}
	if want := []NoteDiff{{Kind: "static", Value: "198.51.100.2/32", OwnNote: "mine", TemplateNote: "theirs"}}; !reflect.DeepEqual(p.NoteDiffers, want) {
		t.Errorf("note_differs = %+v", p.NoteDiffers)
	}
	// Present as arrays even when empty.
	_, raw = movePreviewOf(t, api, withOp(url.Values{"rule_id": {"P"}, "id": {"t_xxxxxxxxxx"}}, "attach"))
	if d, ok := raw["duplicates"].([]any); !ok || len(d) != 0 {
		t.Errorf("duplicates = %v, want []", raw["duplicates"])
	}
	if d, ok := raw["note_differs"].([]any); !ok || len(d) != 0 {
		t.Errorf("note_differs = %v, want []", raw["note_differs"])
	}
	// Detach carries neither.
	_, raw = movePreviewOf(t, api, withOp(url.Values{"rule_id": {"R"}, "id": {"t_aaaaaaaaaa"}}, "detach"))
	if _, has := raw["duplicates"]; has {
		t.Error("a detach preview carries duplicates")
	}

	// Attach and absorb in one confirmation.
	form.Set("absorb", `{"fqdns":["a.example.com"],"statics":["198.51.100.2/32"]}`)
	p, _ = movePreviewOf(t, api, withOp(form, "attach"))
	form.Set("revision", p.Revision)
	rec, body := post(api.handleAttach("attach"), form)
	wantOK(t, rec, body, api)
	r := ruleOf(store.Snapshot(), "P")
	if !reflect.DeepEqual(r.Templates, []string{"t_aaaaaaaaaa"}) || len(r.FQDNs) != 0 || len(r.Static) != 0 {
		t.Errorf("P = %+v, want Office attached and nothing of its own", r)
	}
	// A bad absorb param is refused.
	rec, body = post(api.handlePreview, url.Values{"op": {"attach"}, "rule_id": {"Q"}, "id": {"t_xxxxxxxxxx"}, "absorb": {`[1]`}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if body["error"] != "absorb must be a JSON object with fqdns, providers and statics" {
		t.Errorf("error = %v", body["error"])
	}
	rec, body = post(api.handlePreview, url.Values{"op": {"attach"}, "rule_id": {"Q"}, "id": {"t_xxxxxxxxxx"}, "absorb": {`{"fqdns":[""]}`}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if body["error"] != "absorb must not hold an empty string" {
		t.Errorf("empty ref: error = %v", body["error"])
	}
}

func TestAbsorbRoute(t *testing.T) {
	api, store := moveAPI(t)
	form := url.Values{"rule_id": {"R"}, "id": {"t_aaaaaaaaaa"}, "fqdns": {`["a.example.com"]`}, "statics": {`["198.51.100.2/32"]`}}
	p, _ := movePreviewOf(t, api, withOp(form, "absorb"))
	if len(p.Rules) != 0 {
		t.Errorf("absorb changes rules %v", ruleIDsOfDiffs(p.Rules))
	}
	form.Set("revision", p.Revision)
	rec, body := post(api.handleAbsorb, form)
	wantOK(t, rec, body, api)
	if r := ruleOf(store.Snapshot(), "R"); !reflect.DeepEqual(r.FQDNs, fq("r.example.com")) || len(r.Static) != 1 {
		t.Errorf("R = %+v", r)
	}
	// Not brought, and not attached.
	for msg, f := range map[string]url.Values{
		"not brought by Office: r.example.com":          {"rule_id": {"R"}, "id": {"t_aaaaaaaaaa"}, "fqdns": {`["r.example.com"]`}},
		`absorb needs a template rule "P" uses: Office`: {"rule_id": {"P"}, "id": {"t_aaaaaaaaaa"}, "fqdns": {`["a.example.com"]`}},
	} {
		f.Set("revision", store.Revision())
		rec, body := post(api.handleAbsorb, f)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if body["error"] != msg {
			t.Errorf("error = %v, want %q", body["error"], msg)
		}
	}
}

func TestDuplicatesRoute(t *testing.T) {
	api, _ := moveAPI(t)
	rec := httptest.NewRecorder()
	api.handleDuplicates(rec, httptest.NewRequest(http.MethodGet, "/x?rule_id=R&id=t_aaaaaaaaaa", nil))
	var body struct {
		Duplicates  []SourceRef `json:"duplicates"`
		NoteDiffers []NoteDiff  `json:"note_differs"`
	}
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	want := []SourceRef{{Kind: "fqdn", Value: "a.example.com"}, {Kind: "static", Value: "198.51.100.2/32"}}
	if !reflect.DeepEqual(body.Duplicates, want) || len(body.NoteDiffers) != 1 {
		t.Errorf("body = %+v", body)
	}
	// An owner that does not exist, or the template asked about as its own
	// owner, is a bad question, not an empty answer.
	for _, q := range []string{"/x?rule_id=R", "/x?id=t_aaaaaaaaaa", "/x?rule_id=R&id=t_nope",
		"/x?rule_id=nope&id=t_aaaaaaaaaa", "/x?template_id=t_nope&id=t_aaaaaaaaaa", "/x?template_id=t_aaaaaaaaaa&id=t_aaaaaaaaaa"} {
		rec = httptest.NewRecorder()
		api.handleDuplicates(rec, httptest.NewRequest(http.MethodGet, q, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: code = %d", q, rec.Code)
		}
	}
}

// Every new route binds its confirmation to the previewed revision.
func TestSourcesRoutesAnswer409AfterAnUnrelatedSave(t *testing.T) {
	for name, c := range map[string]struct {
		op   string
		h    func(*APIServer) http.HandlerFunc
		form url.Values
	}{
		"to_template": {"sources_to_template", func(a *APIServer) http.HandlerFunc { return a.handleSourcesToTemplate },
			url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}, "to": {"t_aaaaaaaaaa"}, "mode": {"move"}}},
		"remove": {"sources_remove", func(a *APIServer) http.HandlerFunc { return a.handleSourcesRemove },
			url.Values{"rule_id": {"R"}, "fqdns": {`["r.example.com"]`}}},
		"absorb": {"absorb", func(a *APIServer) http.HandlerFunc { return a.handleAbsorb },
			url.Values{"rule_id": {"R"}, "id": {"t_aaaaaaaaaa"}, "fqdns": {`["a.example.com"]`}}},
		"attach_absorb": {"attach", func(a *APIServer) http.HandlerFunc { return a.handleAttach("attach") },
			url.Values{"rule_id": {"P"}, "id": {"t_aaaaaaaaaa"}, "absorb": {`{"fqdns":["a.example.com"]}`}}},
	} {
		api, store := moveAPI(t)
		p, _ := movePreviewOf(t, api, withOp(c.form, c.op))
		if err := store.SetInterval(MinIntervalSeconds + 7); err != nil {
			t.Fatal(err)
		}
		moved := store.Revision()
		before := store.Snapshot()
		c.form.Set("revision", p.Revision)
		rec, body := post(c.h(api), c.form)
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != staleMessage {
			t.Errorf("%s: error = %v", name, body["error"])
		}
		if store.Revision() != moved || !reflect.DeepEqual(store.Snapshot(), before) {
			t.Errorf("%s: a stale confirmation saved", name)
		}
	}
}
