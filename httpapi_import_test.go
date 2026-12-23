package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
)

const fileChanged = "the file changed since the preview — review it again"

const choicesChanged = "the choices changed since the preview — review it again"

// importAPI has rules r1 (with its own sources) and r2 (empty), one template,
// and a never-authorise list that leaves the documentation ranges routable.
func importAPI(t *testing.T) (*APIServer, *ConfigStore) {
	t.Helper()
	api, store := newAPIServer(t, `{"unroutable_cidrs":["10.0.0.0/8"],
	 "rules":[{"rule_id":"r1","fqdns":["own.example.com"],"static":[{"cidr":"203.0.113.7/32","note":"mio"}]},
	          {"rule_id":"r2"}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["a.example.com"]}]}`, &fakeLister{})
	api.Entries = fakeIPs{}
	return api, store
}

// importText is an export file: a new template, the local template's id with
// other content, and one rule "src" reaching the new template.
func importText(extraFQDN string) string {
	fqdns := `"new.example.com"`
	if extraFQDN != "" {
		fqdns += `,"` + extraFQDN + `"`
	}
	return `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,
	 "exported_at":"2026-12-19T10:00:00Z","scope":"all",
	 "settings":{"interval_seconds":120,"dns_servers":[],"grace_seconds":0,"unroutable_cidrs":["10.0.0.0/8"],"provider_interval_seconds":3600},
	 "templates":[{"id":"t_bbbbbbbbbb","name":"Branch","fqdns":["b.example.com"]},
	              {"id":"t_aaaaaaaaaa","name":"Office","fqdns":["other.example.com"]}],
	 "rules":[{"rule_id":"src","name":"Source","templates":["t_bbbbbbbbbb"],"fqdns":[` + fqdns + `],
	           "providers":["cloudflare"],
	           "static":[{"cidr":"198.51.100.4/32","note":"lab"},{"cidr":"10.1.2.3/32","note":""},
	                     {"cidr":"192.0.2.9/32","note":"` + strings.Repeat("n", 250) + `"}]}]}`
}

func hashOf(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func importForm(file string, kv ...string) url.Values {
	f := url.Values{"file": {file}}
	for i := 0; i+1 < len(kv); i += 2 {
		f.Set(kv[i], kv[i+1])
	}
	return f
}

type importPreviewBody struct {
	Revision   string          `json:"revision"`
	FileHash   string          `json:"file_hash"`
	ParamsHash string          `json:"params_hash"`
	Import     json.RawMessage `json:"import"`
}

// confirmOf is form with the preview's revision and both its hashes: what the
// panel's confirmation sends.
func confirmOf(form url.Values, p importPreviewBody) url.Values {
	c := url.Values{}
	for k, v := range form {
		c[k] = append([]string(nil), v...)
	}
	c.Set("revision", p.Revision)
	c.Set("file_hash", p.FileHash)
	c.Set("params_hash", p.ParamsHash)
	return c
}

func importPreviewOf(t *testing.T, api *APIServer, form url.Values) importPreviewBody {
	t.Helper()
	rec, _ := post(api.handleImportPreview, form)
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: code = %d, body %s", rec.Code, rec.Body)
	}
	var p importPreviewBody
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestImportRefusesAChangedFile(t *testing.T) {
	api, store := importAPI(t)
	fileA := importText("")
	p := importPreviewOf(t, api, importForm(fileA, "scope", "rule", "from_rule", "src", "rule_id", "r2"))
	if p.FileHash != hashOf(fileA) {
		t.Fatalf("file_hash = %q, want the sha256 of the bytes previewed", p.FileHash)
	}
	before := store.Snapshot()

	// Another file picked in the browser between preview and confirm.
	fileB := importText("late.example.com")
	rec, body := post(api.handleImport, importForm(fileB, "scope", "rule", "from_rule", "src", "rule_id", "r2",
		"revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != fileChanged {
		t.Errorf("error = %v", body["error"])
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused import changed the config")
	}

	// The config edited in another tab: the same file answers the stale message.
	if err := store.AddFQDN("r1", "tab.example.com", ""); err != nil {
		t.Fatal(err)
	}
	before = store.Snapshot()
	rec, body = post(api.handleImport, importForm(fileA, "scope", "rule", "from_rule", "src", "rule_id", "r2",
		"revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != staleMessage {
		t.Errorf("error = %v", body["error"])
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a stale import changed the config")
	}

	// Reviewed again, the same file saves.
	p = importPreviewOf(t, api, importForm(fileA, "scope", "rule", "from_rule", "src", "rule_id", "r2"))
	rec, body = post(api.handleImport, importForm(fileA, "scope", "rule", "from_rule", "src", "rule_id", "r2",
		"revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantOK(t, rec, body, api)
	if len(body) != 1 {
		t.Errorf("confirm body = %v, want only ok", body)
	}
	cfg := store.Snapshot()
	r2 := cfg.Rules[1]
	if !reflect.DeepEqual(r2.FQDNs, fq("new.example.com")) || !reflect.DeepEqual(r2.Templates, []string{"t_bbbbbbbbbb"}) {
		t.Errorf("r2 = %+v", r2)
	}
	// The static inside the current never-authorise list was not saved.
	for _, s := range r2.Static {
		if strings.HasPrefix(s.CIDR, "10.") {
			t.Errorf("unroutable static saved: %+v", r2.Static)
		}
	}
	if cfg.IntervalSeconds == 120 {
		t.Error("settings imported without with_settings")
	}
}

// Another file and a stale revision together: the file's message wins (the
// hash is checked before the revision), and nothing is saved.
func TestImportChangedFileWinsOverAStaleRevision(t *testing.T) {
	api, store := importAPI(t)
	fileA := importText("")
	p := importPreviewOf(t, api, importForm(fileA, "scope", "rule", "from_rule", "src", "rule_id", "r2"))
	if err := store.AddFQDN("r1", "tab.example.com", ""); err != nil {
		t.Fatal(err)
	}
	before := store.Snapshot()
	fileB := importText("late.example.com")
	rec, body := post(api.handleImport, importForm(fileB, "scope", "rule", "from_rule", "src", "rule_id", "r2",
		"revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != fileChanged {
		t.Errorf("error = %v, want the changed-file message", body["error"])
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused import changed the config")
	}
}

func TestImportRequiresRevisionAndHash(t *testing.T) {
	api, store := importAPI(t)
	file := importText("")
	p := importPreviewOf(t, api, importForm(file, "scope", "templates"))
	before := store.Snapshot()

	rec, body := post(api.handleImport, importForm(file, "scope", "templates", "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, "revision") {
		t.Errorf("no revision: error = %q", s)
	}
	rec, body = post(api.handleImport, importForm(file, "scope", "templates", "revision", p.Revision))
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, "file_hash") {
		t.Errorf("no file_hash: error = %q", s)
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused import changed the config")
	}

	rec, body = post(api.handleImport, importForm(file, "scope", "templates", "revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash))
	wantOK(t, rec, body, api)
	if n := len(store.Snapshot().Templates); n != 3 {
		t.Errorf("templates after import = %d, want 3 (Office, Branch, the copy)", n)
	}
}

func TestImportPreviewCarriesTheReport(t *testing.T) {
	api, store := importAPI(t)
	path := store.path
	fileBefore, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rev := store.Revision()
	file := importText("bad host.example.com")

	rec, _ := post(api.handleImportPreview, importForm(file, "scope", "rule", "from_rule", "src", "rule_id", "r2", "with_settings", "1"))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body)
	}
	raw := rec.Body.String()
	// r2 has no sources: kept is all empty lists, never null.
	if !strings.Contains(raw, `"kept":{"templates":[],"fqdns":[],"providers":[],"static":[]}`) {
		t.Errorf("kept is not encoded with empty lists: %s", raw)
	}
	var whole importPreviewBody
	if err := json.Unmarshal(rec.Body.Bytes(), &whole); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(whole.Import), "null") {
		t.Errorf("the import report encodes a null: %s", whole.Import)
	}
	var p struct {
		Revision string       `json:"revision"`
		FileHash string       `json:"file_hash"`
		Import   ImportReport `json:"import"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if p.Revision != rev || p.FileHash != hashOf(file) {
		t.Errorf("revision = %q, file_hash = %q", p.Revision, p.FileHash)
	}
	rep := p.Import
	if rep.Rule == nil || !reflect.DeepEqual(rep.Rule.Added.FQDNs, fq("new.example.com")) {
		t.Errorf("rule = %+v", rep.Rule)
	}
	reasons := map[string]string{}
	for _, s := range rep.Skipped {
		reasons[s.Entry] = s.Reason
	}
	if reasons["bad host.example.com"] == "" {
		t.Errorf("the invalid fqdn is not listed: %+v", rep.Skipped)
	}
	if reasons["10.1.2.3/32"] == "" {
		t.Errorf("the static in the current never-authorise list is not listed: %+v", rep.Skipped)
	}
	if !reflect.DeepEqual(rep.ShortenedNotes, []string{"192.0.2.9/32"}) {
		t.Errorf("shortened = %v", rep.ShortenedNotes)
	}
	if len(rep.Templates) != 1 || rep.Templates[0].FileID != "t_bbbbbbbbbb" || rep.Templates[0].Outcome != "added" {
		t.Errorf("templates = %+v (only the rule's closure is imported)", rep.Templates)
	}
	if len(rep.Settings) != 5 || rep.Settings[0].Name != "interval_seconds" || rep.Settings[0].File != "120" {
		t.Errorf("settings = %+v", rep.Settings)
	}

	// Scope templates: every template, the conflict as a copy.
	p2 := importPreviewOf(t, api, importForm(file, "scope", "templates", "from_rule", "ignored", "rule_id", "ignored"))
	var rep2 ImportReport
	if err := json.Unmarshal(p2.Import, &rep2); err != nil {
		t.Fatal(err)
	}
	if got := outcomes(rep2); got["t_bbbbbbbbbb"] != "added" || got["t_aaaaaaaaaa"] != "copied" {
		t.Errorf("outcomes = %v", got)
	}

	// The panel may send the form as multipart.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	_ = mw.WriteField("file", file)
	_ = mw.WriteField("scope", "templates")
	_ = mw.Close()
	req := httptest.NewRequest(http.MethodPost, "/x", &mp)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	mrec := httptest.NewRecorder()
	api.handleImportPreview(mrec, req)
	if mrec.Code != http.StatusOK || !strings.Contains(mrec.Body.String(), hashOf(file)) {
		t.Errorf("multipart: code = %d, body %s", mrec.Code, mrec.Body)
	}

	// A run whose Op fails answers the error and no report.
	for name, form := range map[string]url.Values{
		"unknown rule":    importForm(file, "scope", "rule", "from_rule", "nope", "rule_id", "r2"),
		"no from_rule":    importForm(file, "scope", "rule", "rule_id", "r2"),
		"no rule_id":      importForm(file, "scope", "rule", "from_rule", "src"),
		"template target": importForm(file, "scope", "rule", "from_rule", "src", "template_id", "t_aaaaaaaaaa"),
		"bad scope":       importForm(file, "scope", "all"),
		"bad settings":    importForm(file, "scope", "templates", "with_settings", "yes"),
		"not ours":        importForm(`{"format":"other","version":1}`, "scope", "templates"),
		"no file":         importForm("", "scope", "templates"),
	} {
		rec, body := post(api.handleImportPreview, form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if _, has := body["import"]; has {
			t.Errorf("%s: a failed preview carries a report: %s", name, rec.Body)
		}
		if s, _ := body["error"].(string); s == "" {
			t.Errorf("%s: no error: %s", name, rec.Body)
		}
	}

	if store.Revision() != rev {
		t.Error("a preview changed the revision")
	}
	if fileAfter, _ := os.ReadFile(path); string(fileAfter) != string(fileBefore) {
		t.Error("a preview rewrote the config file")
	}
}

func TestImportRefusesAnOversizeBody(t *testing.T) {
	api, store := importAPI(t)
	before := store.Snapshot()
	want := map[string]string{"file": "the file is larger than 1 MiB",
		"body": "the file is larger than 1 MiB, or too many sources are ticked for one import"}

	// Within the body cap but over the file limit: ParseImport refuses it.
	big := `{"format":"fqdn-whitelist-sync-export","pad":"` + strings.Repeat("x", MaxImportBytes) + `"}`
	// Over the body cap: the reader stops it.
	huge := strings.Repeat("x", MaxImportBytes+64<<10+1)
	for name, file := range map[string]string{"file": big, "body": huge} {
		for route, h := range map[string]http.HandlerFunc{"preview": api.handleImportPreview, "confirm": api.handleImport} {
			form := importForm(file, "scope", "templates", "revision", store.Revision(), "file_hash", hashOf(file))
			form.Set("params_hash", importParamsHash(form))
			rec, body := post(h, form)
			wantRefused(t, rec, http.StatusBadRequest, api)
			if body["error"] != want[name] {
				t.Errorf("%s/%s: error = %v", name, route, body["error"])
			}
		}
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("an oversize import changed the config")
	}
}

// The panel sends the file as multipart FormData (urlencoding would inflate
// the JSON up to three times over and push valid files past the cap), so the
// cap must hold on that path too: a multipart body over the body cap, and a
// multipart file over 1 MiB within it, both answer the size refusal.
func TestImportRefusesAnOversizeMultipartBody(t *testing.T) {
	api, store := importAPI(t)
	before := store.Snapshot()
	want := map[string]string{"file": "the file is larger than 1 MiB",
		"body": "the file is larger than 1 MiB, or too many sources are ticked for one import"}

	big := `{"format":"fqdn-whitelist-sync-export","pad":"` + strings.Repeat("x", MaxImportBytes) + `"}`
	huge := strings.Repeat("x", MaxImportBytes+64<<10+1)
	for name, file := range map[string]string{"file": big, "body": huge} {
		for route, h := range map[string]http.HandlerFunc{"preview": api.handleImportPreview, "confirm": api.handleImport} {
			var mp bytes.Buffer
			mw := multipart.NewWriter(&mp)
			_ = mw.WriteField("scope", "templates")
			_ = mw.WriteField("revision", store.Revision())
			_ = mw.WriteField("file_hash", hashOf(file))
			_ = mw.WriteField("params_hash", importParamsHash(importForm(file, "scope", "templates")))
			_ = mw.WriteField("file", file)
			_ = mw.Close()
			req := httptest.NewRequest(http.MethodPost, "/x", &mp)
			req.Header.Set("Content-Type", mw.FormDataContentType())
			rec := httptest.NewRecorder()
			h(rec, req)
			wantRefused(t, rec, http.StatusBadRequest, api)
			var body map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			if body["error"] != want[name] {
				t.Errorf("%s/%s: error = %v", name, route, body["error"])
			}
		}
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("an oversize multipart import changed the config")
	}
}

func TestImportRoutesArePostOnly(t *testing.T) {
	api, store := importAPI(t)
	before := store.Snapshot()
	const base = "/importui"
	api.Register(base)
	for _, path := range []string{"/api/import/preview", "/api/import"} {
		rec := httptest.NewRecorder()
		http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+path+"?scope=templates", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: code = %d, want 405", path, rec.Code)
		}
		// Registered at all: a POST reaches the handler (400 for no file).
		rec = httptest.NewRecorder()
		http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, base+path, nil))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("POST %s: code = %d, want 400", path, rec.Code)
		}
	}
	if !reflect.DeepEqual(store.Snapshot(), before) || drained(api.Trigger) {
		t.Error("a refused request changed something")
	}
}

// Settings travel with a templates import too, from a file with no template.
func TestImportSettingsOnlyFileThroughTheAPI(t *testing.T) {
	api, store := importAPI(t)
	file := `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"exported_at":"2026-12-19T10:00:00Z","scope":"all",
	 "settings":{"interval_seconds":120,"dns_servers":[],"grace_seconds":0,"unroutable_cidrs":["10.0.0.0/8"],"provider_interval_seconds":3600},
	 "templates":[],"rules":[]}`
	form := importForm(file, "scope", "templates", "with_settings", "1")
	p := importPreviewOf(t, api, form)
	if !strings.Contains(string(p.Import), `"name":"interval_seconds"`) {
		t.Errorf("the report lacks the settings: %s", p.Import)
	}
	form.Set("revision", p.Revision)
	form.Set("file_hash", p.FileHash)
	form.Set("params_hash", p.ParamsHash)
	rec, body := post(api.handleImport, form)
	wantOK(t, rec, body, api)
	if store.Snapshot().IntervalSeconds != 120 {
		t.Errorf("interval = %d, want 120", store.Snapshot().IntervalSeconds)
	}
}

func TestImportSavesTheIDsThePreviewNamed(t *testing.T) {
	api, store := importAPI(t)
	// Office's id with other content (copied) and an id not in the plugin's
	// shape (mapped).
	file := `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"exported_at":"2026-12-19T10:00:00Z","scope":"templates",
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["other.example.com"]},
	              {"id":"hand-written","name":"Hand","templates":["t_aaaaaaaaaa"]}],"rules":[]}`
	form := importForm(file, "scope", "templates")
	p := importPreviewOf(t, api, form)
	var rep struct {
		Templates []ImportedTemplate `json:"templates"`
	}
	if err := json.Unmarshal(p.Import, &rep); err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 2 || rep.Templates[0].Outcome != "copied" || rep.Templates[1].Outcome != "added" {
		t.Fatalf("preview = %+v", rep.Templates)
	}
	form.Set("revision", p.Revision)
	form.Set("file_hash", p.FileHash)
	form.Set("params_hash", p.ParamsHash)
	rec, body := post(api.handleImport, form)
	wantOK(t, rec, body, api)
	cfg := store.Snapshot()
	for _, it := range rep.Templates {
		i := templateIndex(cfg, it.ID)
		if i < 0 {
			t.Errorf("the preview named %s for %q; the saved config has no such id", it.ID, it.FileID)
			continue
		}
		if want := it.Name; it.NewName != "" {
			want = it.NewName
			if cfg.Templates[i].Name != want {
				t.Errorf("%s is named %q, the preview said %q", it.ID, cfg.Templates[i].Name, want)
			}
		}
	}
	hand := cfg.Templates[templateIndex(cfg, rep.Templates[1].ID)]
	if !reflect.DeepEqual(hand.Templates, []string{rep.Templates[0].ID}) {
		t.Errorf("Hand refs %v, want the copy %s", hand.Templates, rep.Templates[0].ID)
	}
}

// An import whose Op refuses saves nothing: neither the config nor the
// revision moves.
func TestARefusedImportLeavesTheRevision(t *testing.T) {
	api, store := importAPI(t)
	cycle := `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"exported_at":"2026-12-19T10:00:00Z","scope":"templates",
	 "templates":[{"id":"t_xxxxxxxxxx","name":"X","templates":["t_yyyyyyyyyy"]},
	              {"id":"t_yyyyyyyyyy","name":"Y","templates":["t_xxxxxxxxxx"]}],"rules":[]}`
	cases := []struct {
		name, file, want string
		kv               []string
	}{
		{"cycle", cycle, "cycle", []string{"scope", "templates"}},
		{"unknown from_rule", importText(""), `the file has no rule "nope"`, []string{"scope", "rule", "from_rule", "nope", "rule_id", "r2"}},
		{"template target", importText(""), "only be imported onto a rule", []string{"scope", "rule", "from_rule", "src", "template_id", "t_aaaaaaaaaa"}},
	}
	for _, c := range cases {
		rev := store.Revision()
		before := store.Snapshot()
		form := importForm(c.file, append(c.kv, "revision", rev, "file_hash", hashOf(c.file))...)
		form.Set("params_hash", importParamsHash(form))
		rec, body := post(api.handleImport, form)
		wantRefused(t, rec, http.StatusBadRequest, api)
		if s, _ := body["error"].(string); !strings.Contains(s, c.want) {
			t.Errorf("%s: error = %q, want containing %q", c.name, s, c.want)
		}
		if store.Revision() != rev {
			t.Errorf("%s: the revision moved", c.name)
		}
		if !reflect.DeepEqual(store.Snapshot(), before) {
			t.Errorf("%s: the config changed", c.name)
		}
	}
}

// --- picking what to import -------------------------------------------------

type importRuleReport struct {
	Rule *CopyReport `json:"rule"`
	Kept *SourceSet  `json:"kept"`
}

func TestImportRuleBringsOnlyThePickedSources(t *testing.T) {
	api, store := importAPI(t)
	file := importText("")
	pick := []string{"fqdns", `["new.example.com"]`, "providers", `[]`, "statics", `["198.51.100.4"]`}
	form := importForm(file, append([]string{"scope", "rule", "from_rule", "src", "rule_id", "r2"}, pick...)...)
	p := importPreviewOf(t, api, form)
	var rep importRuleReport
	if err := json.Unmarshal(p.Import, &rep); err != nil {
		t.Fatal(err)
	}
	want := SourceSet{Templates: []string{"t_bbbbbbbbbb"}, FQDNs: fq("new.example.com"),
		Static: []StaticEntry{{CIDR: "198.51.100.4/32", Note: "lab"}}}
	if rep.Rule == nil || string(mustJSON(t, rep.Rule.Added)) != string(mustJSON(t, want)) {
		t.Errorf("added = %+v, want %+v", rep.Rule, want)
	}
	form.Set("revision", p.Revision)
	form.Set("file_hash", p.FileHash)
	form.Set("params_hash", p.ParamsHash)
	rec, body := post(api.handleImport, form)
	wantOK(t, rec, body, api)
	r2 := store.Snapshot().Rules[1]
	if !reflect.DeepEqual(r2.FQDNs, want.FQDNs) || len(r2.Providers) != 0 || !reflect.DeepEqual(r2.Static, want.Static) ||
		!reflect.DeepEqual(r2.Templates, want.Templates) {
		t.Errorf("r2 = %+v", r2)
	}
}

func TestImportRuleRefusesAPickNotInTheFile(t *testing.T) {
	api, store := importAPI(t)
	file := importText("")
	before := store.Snapshot()
	for _, kv := range [][2]string{{"fqdns", "nope.example.com"}, {"providers", "fastly"}, {"statics", "198.51.100.5"},
		// Sanitise dropped it: the never-authorise list holds it.
		{"statics", "10.1.2.3/32"}} {
		rec, body := post(api.handleImportPreview, importForm(file, "scope", "rule", "from_rule", "src", "rule_id", "r2",
			kv[0], `["`+kv[1]+`"]`))
		wantRefused(t, rec, http.StatusBadRequest, api)
		if want := `not in the file's rule "src": ` + kv[1]; body["error"] != want {
			t.Errorf("error = %v, want %q", body["error"], want)
		}
	}
	rec, _ := post(api.handleImportPreview, importForm(file, "scope", "rule", "from_rule", "src", "rule_id", "r2", "fqdns", `[]`))
	wantRefused(t, rec, http.StatusBadRequest, api)
	// A pick names a rule's sources: never with scope templates.
	rec, _ = post(api.handleImportPreview, importForm(file, "scope", "templates", "fqdns", `["new.example.com"]`))
	wantRefused(t, rec, http.StatusBadRequest, api)
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused pick changed the config")
	}
}

func TestImportRulePickRefusesAChangedFile(t *testing.T) {
	api, store := importAPI(t)
	fileA := importText("")
	pick := []string{"scope", "rule", "from_rule", "src", "rule_id", "r2", "fqdns", `["new.example.com"]`}
	p := importPreviewOf(t, api, importForm(fileA, pick...))
	before := store.Snapshot()
	fileB := importText("late.example.com")
	rec, body := post(api.handleImport, importForm(fileB, append(pick, "revision", p.Revision, "file_hash", p.FileHash, "params_hash", p.ParamsHash)...))
	wantRefused(t, rec, http.StatusConflict, api)
	if body["error"] != fileChanged {
		t.Errorf("error = %v", body["error"])
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused import changed the config")
	}
}

// The confirmation is bound to the choices previewed, not only to the file: a
// client confirming another target, scope, source rule, settings choice or
// pick than its preview showed is refused with 409 and nothing is saved; a
// confirmation without the hash is a 400. The panel sends the preview's
// params_hash back as it sends file_hash.
func TestImportRefusesChangedChoices(t *testing.T) {
	api, store := importAPI(t)
	file := importText("")
	base := []string{"scope", "rule", "from_rule", "src", "rule_id", "r2", "fqdns", `["new.example.com"]`}
	form := importForm(file, base...)
	p := importPreviewOf(t, api, form)
	if p.ParamsHash == "" || p.ParamsHash == p.FileHash {
		t.Fatalf("params_hash = %q, want its own hash beside file_hash %q", p.ParamsHash, p.FileHash)
	}
	before := store.Snapshot()
	for name, edit := range map[string]func(url.Values){
		"another rule":   func(f url.Values) { f.Set("rule_id", "r1") },
		"another scope":  func(f url.Values) { f.Set("scope", "templates"); f.Del("from_rule"); f.Del("rule_id"); f.Del("fqdns") },
		"settings added": func(f url.Values) { f.Set("with_settings", "1") },
		"another pick":   func(f url.Values) { f.Set("fqdns", `[]`) },
		"pick dropped":   func(f url.Values) { f.Del("fqdns") },
		"a template":     func(f url.Values) { f.Del("rule_id"); f.Set("template_id", "t_aaaaaaaaaa") },
	} {
		c := confirmOf(form, p)
		edit(c)
		rec, body := post(api.handleImport, c)
		wantRefused(t, rec, http.StatusConflict, api)
		if body["error"] != choicesChanged {
			t.Errorf("%s: error = %v, want %q", name, body["error"], choicesChanged)
		}
	}
	c := confirmOf(form, p)
	c.Del("params_hash")
	rec, body := post(api.handleImport, c)
	wantRefused(t, rec, http.StatusBadRequest, api)
	if s, _ := body["error"].(string); !strings.Contains(s, "params_hash") {
		t.Errorf("no params_hash: error = %q", s)
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused import changed the config")
	}
	// The choices previewed save.
	rec, body = post(api.handleImport, confirmOf(form, p))
	wantOK(t, rec, body, api)
	if r2 := store.Snapshot().Rules[1]; !reflect.DeepEqual(r2.FQDNs, fq("new.example.com")) {
		t.Errorf("r2 = %+v", r2)
	}
}
