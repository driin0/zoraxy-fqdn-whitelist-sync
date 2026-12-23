package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

var exportAt = time.Date(2026, 12, 19, 14, 5, 0, 0, time.UTC)

func exportFixture() *Config {
	return &Config{
		Schema:                  CurrentSchema,
		IntervalSeconds:         60,
		DNSServers:              []string{"192.0.2.53"},
		GraceSeconds:            120,
		ProviderIntervalSeconds: 7200,
		UnroutableCIDRs:         []string{"198.51.100.0/24"},
		Templates: []TemplateConfig{
			{ID: "t1", Name: "One", Templates: []string{"t2"}, FQDNs: fq("a.example.com")},
			{ID: "t2", Name: "Two", Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "office"}}},
			{ID: "t3", Name: "Three", Providers: []string{"cloudflare"}},
		},
		Rules: []RuleConfig{
			{RuleID: "r1", Templates: []string{"t1"}, FQDNs: fq("r.example.com"), Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "192.0.2.1/32"}}},
			{RuleID: "r2", FQDNs: fq("x.example.com")},
		},
	}
}

func TestExportAllCarriesSettingsTemplatesAndRules(t *testing.T) {
	cfg := exportFixture()
	f, err := BuildExport(cfg, "all", "", "", map[string]string{"r1": "Office"}, exportAt)
	if err != nil {
		t.Fatal(err)
	}
	if f.Format != ExportFormat || f.Version != ExportVersion || f.Schema != CurrentSchema || f.Scope != "all" {
		t.Errorf("header = %+v", f)
	}
	if f.ExportedAt != "2026-12-19T14:05:00Z" {
		t.Errorf("exported_at = %q", f.ExportedAt)
	}
	if f.Settings == nil || f.Settings.IntervalSeconds != 60 || f.Settings.GraceSeconds != 120 ||
		f.Settings.ProviderIntervalSeconds != 7200 ||
		!reflect.DeepEqual(f.Settings.DNSServers, []string{"192.0.2.53"}) ||
		!reflect.DeepEqual(f.Settings.UnroutableCIDRs, []string{"198.51.100.0/24"}) {
		t.Errorf("settings = %+v", f.Settings)
	}
	if len(f.Templates) != 3 || len(f.Rules) != 2 {
		t.Fatalf("templates=%d rules=%d", len(f.Templates), len(f.Rules))
	}
	if f.Rules[0].Name != "Office" || f.Rules[1].Name != "" {
		t.Errorf("names = %q, %q", f.Rules[0].Name, f.Rules[1].Name)
	}
	b, _ := json.Marshal(f)
	var m map[string]json.RawMessage
	_ = json.Unmarshal(b, &m)
	for _, k := range []string{"format", "version", "schema", "exported_at", "scope", "settings", "templates", "rules"} {
		if _, ok := m[k]; !ok {
			t.Errorf("missing key %q in %s", k, b)
		}
	}
	if !strings.Contains(string(b), `"rule_id":"r1"`) || !strings.Contains(string(b), `"unroutable_cidrs"`) {
		t.Errorf("json = %s", b)
	}
}

func TestExportRuleCarriesItsTemplateClosure(t *testing.T) {
	f, err := BuildExport(exportFixture(), "rule", "r1", "", map[string]string{"r1": "Office"}, exportAt)
	if err != nil {
		t.Fatal(err)
	}
	if f.Settings != nil {
		t.Error("a rule export must carry no settings")
	}
	if len(f.Rules) != 1 || f.Rules[0].RuleID != "r1" {
		t.Fatalf("rules = %+v", f.Rules)
	}
	var ids []string
	for _, tp := range f.Templates {
		ids = append(ids, tp.ID)
	}
	if !reflect.DeepEqual(ids, []string{"t1", "t2"}) {
		t.Errorf("templates = %v, want [t1 t2] (t3 is unrelated)", ids)
	}
	if _, err := BuildExport(exportFixture(), "rule", "nope", "", nil, exportAt); err == nil {
		t.Error("an unknown rule must be refused")
	}
}

func TestExportTemplatesScopeOmitsSettingsAndRules(t *testing.T) {
	f, err := BuildExport(exportFixture(), "templates", "", "", nil, exportAt)
	if err != nil {
		t.Fatal(err)
	}
	if f.Settings != nil || len(f.Rules) != 0 || len(f.Templates) != 3 {
		t.Errorf("file = %+v", f)
	}
	b, _ := json.Marshal(f)
	if strings.Contains(string(b), `"settings"`) || !strings.Contains(string(b), `"rules":[]`) {
		t.Errorf("json = %s", b)
	}
	one, err := BuildExport(exportFixture(), "templates", "", "t1", nil, exportAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(one.Templates) != 2 || one.Templates[0].ID != "t1" || one.Templates[1].ID != "t2" {
		t.Errorf("one template = %+v", one.Templates)
	}
	if _, err := BuildExport(exportFixture(), "templates", "", "nope", nil, exportAt); err == nil {
		t.Error("an unknown template must be refused")
	}
	if _, err := BuildExport(exportFixture(), "bogus", "", "", nil, exportAt); err == nil {
		t.Error("an unknown scope must be refused")
	}
}

func TestTemplateClosureIsCycleSafeAndInConfigOrder(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "a", Templates: []string{"c"}},
		{ID: "b"},
		{ID: "c", Templates: []string{"a", "missing"}},
	}}
	got := templateClosure(cfg, []string{"c"})
	if !reflect.DeepEqual(got, []string{"a", "c"}) {
		t.Errorf("closure = %v", got)
	}
}

func TestExportFilenameIsSafe(t *testing.T) {
	got := ExportFilename("rule", `../a b"c`, exportAt)
	if got != "fqdn-sync-rule-a-b-c-2026-12-19-1405.json" {
		t.Errorf("name = %q", got)
	}
	if got := ExportFilename("all", "", exportAt); got != "fqdn-sync-all-config-2026-12-19-1405.json" {
		t.Errorf("fallback = %q", got)
	}
}

func TestExportRouteIsAnAttachment(t *testing.T) {
	cfgJSON := `{"schema":3,"interval_seconds":60,"unroutable_cidrs":[],"templates":[{"id":"t1","name":"My T","fqdns":["a.example.com"]}],"rules":[{"rule_id":"r1","fqdns":["x.example.com"]}]}`
	api, _ := newAPIServer(t, cfgJSON, &fakeLister{rules: []AccessRuleInfo{{ID: "r1", Name: `Of"fice`}}})
	rec := httptest.NewRecorder()
	api.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?scope=rule&rule_id=r1", nil))
	if rec.Code != 200 {
		t.Fatalf("code = %d %s", rec.Code, rec.Body)
	}
	if ct := rec.Header().Get("Content-Type"); ct != "application/json" {
		t.Errorf("content-type = %q", ct)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("cache-control = %q, want no-store", cc)
	}
	cd := rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="fqdn-sync-rule-of-fice-`) || !strings.HasSuffix(cd, `.json"`) {
		t.Errorf("disposition = %q", cd)
	}
	var f ExportFile
	if err := json.Unmarshal(rec.Body.Bytes(), &f); err != nil || f.Rules[0].Name != `Of"fice` {
		t.Errorf("body = %s (%v)", rec.Body, err)
	}

	// ListAccessRules failing still exports, with empty names.
	api2, _ := newAPIServer(t, cfgJSON, &fakeLister{err: http.ErrServerClosed})
	rec = httptest.NewRecorder()
	api2.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?scope=all", nil))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"name":""`) {
		t.Errorf("degraded export: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	api2.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?scope=templates&template_id=zzz", nil))
	if rec.Code != 400 {
		t.Errorf("unknown template: %d", rec.Code)
	}

	// One template: its name labels the file, and the file holds it with what it
	// needs (t1 refers to nothing here; "My T" is slugged).
	rec = httptest.NewRecorder()
	api.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?scope=templates&template_id=t1", nil))
	if rec.Code != 200 {
		t.Fatalf("one template: %d %s", rec.Code, rec.Body)
	}
	cd = rec.Header().Get("Content-Disposition")
	if !strings.HasPrefix(cd, `attachment; filename="fqdn-sync-templates-my-t-`) || !strings.HasSuffix(cd, `.json"`) {
		t.Errorf("template disposition = %q", cd)
	}
	var tf ExportFile
	if err := json.Unmarshal(rec.Body.Bytes(), &tf); err != nil || tf.Scope != "templates" || len(tf.Templates) != 1 || tf.Templates[0].ID != "t1" {
		t.Errorf("template body = %s (%v)", rec.Body, err)
	}

	// Routed through getOnly.
	api2.Register("/exportui")
	rec = httptest.NewRecorder()
	http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/exportui/api/export?scope=all", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST = %d, want 405", rec.Code)
	}
}

func TestExportIsADeepCopy(t *testing.T) {
	cfg := exportFixture()
	f, err := BuildExport(cfg, "all", "", "", nil, exportAt)
	if err != nil {
		t.Fatal(err)
	}
	f.Settings.DNSServers[0] = "X"
	f.Settings.UnroutableCIDRs[0] = "X"
	f.Templates[0].FQDNs[0].Name = "X"
	f.Templates[0].Templates[0] = "X"
	f.Templates[1].Static[0].Note = "X"
	f.Templates[2].Providers[0] = "X"
	f.Rules[0].FQDNs[0].Name = "X"
	f.Rules[0].Templates[0] = "X"
	f.Rules[0].Providers[0] = "X"
	f.Rules[0].Static[0].CIDR = "X"
	if !reflect.DeepEqual(cfg, exportFixture()) {
		t.Errorf("the export shares memory with the config: %+v", cfg)
	}
}

func TestExportLabelSurvivesAnUnknownTemplate(t *testing.T) {
	cfg := exportFixture()
	if got := exportLabel(cfg, "templates", "", "zzz", nil); got != "" {
		t.Errorf("label for an unknown template = %q, want empty", got)
	}
	if got := exportLabel(cfg, "templates", "", "t2", nil); got != "Two" {
		t.Errorf("label = %q, want Two", got)
	}
	if got := exportLabel(cfg, "rule", "r1", "", map[string]string{"r1": "Office"}); got != "Office" {
		t.Errorf("label = %q, want Office", got)
	}
	if got := exportLabel(cfg, "rule", "r2", "", nil); got != "r2" {
		t.Errorf("label = %q, want the id", got)
	}
}

func TestExportErrorsDoNotEchoALongInput(t *testing.T) {
	long := strings.Repeat("é", 5000)
	for name, call := range map[string]func() error{
		"template": func() error { _, err := BuildExport(exportFixture(), "templates", "", long, nil, exportAt); return err },
		"rule":     func() error { _, err := BuildExport(exportFixture(), "rule", long, "", nil, exportAt); return err },
		"scope":    func() error { _, err := BuildExport(exportFixture(), long, "", "", nil, exportAt); return err },
	} {
		err := call()
		if err == nil {
			t.Fatalf("%s: no error", name)
		}
		if n := len([]rune(err.Error())); n > 120 {
			t.Errorf("%s: error is %d runes, want it bounded", name, n)
		}
		if !strings.Contains(err.Error(), "…") {
			t.Errorf("%s: error %q does not show the cut", name, err)
		}
	}
	// A short id is echoed whole.
	if _, err := BuildExport(exportFixture(), "rule", "nope", "", nil, exportAt); err == nil || !strings.Contains(err.Error(), `"nope"`) {
		t.Errorf("short id error = %v", err)
	}
}

// check=1 asks whether the export would be given, without the file: the panel
// asks first, because a refusal answered to the parent document's download
// is only a failed file there. A refusal is the same 400 as the export's; an
// export that would be given answers {"ok":true}, and no attachment.
func TestExportCheckAnswersWithoutTheFile(t *testing.T) {
	cfgJSON := `{"schema":3,"interval_seconds":60,"unroutable_cidrs":[],"templates":[{"id":"t1","name":"My T","fqdns":["a.example.com"]}],"rules":[{"rule_id":"r1","fqdns":["x.example.com"]}]}`
	api, _ := newAPIServer(t, cfgJSON, &fakeLister{})
	for _, q := range []string{"scope=all", "scope=templates", "scope=templates&template_id=t1", "scope=rule&rule_id=r1"} {
		rec := httptest.NewRecorder()
		api.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?"+q+"&check=1", nil))
		if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"ok":true}` {
			t.Errorf("%s: %d %s, want 200 {\"ok\":true}", q, rec.Code, rec.Body)
		}
		if cd := rec.Header().Get("Content-Disposition"); cd != "" {
			t.Errorf("%s: a check answers an attachment: %q", q, cd)
		}
	}
	for _, q := range []string{"scope=templates&template_id=zzz", "scope=rule&rule_id=nope", "scope=bogus"} {
		plain := httptest.NewRecorder()
		api.handleExport(plain, httptest.NewRequest(http.MethodGet, "/api/export?"+q, nil))
		rec := httptest.NewRecorder()
		api.handleExport(rec, httptest.NewRequest(http.MethodGet, "/api/export?"+q+"&check=1", nil))
		if rec.Code != 400 || rec.Body.String() != plain.Body.String() {
			t.Errorf("%s: check %d %s, export %d %s; want the same 400", q, rec.Code, rec.Body, plain.Code, plain.Body)
		}
	}
}

// A config of a newer version cannot be exported whole: the file would drop
// what this version does not know and still claim to be complete.
func TestExportRefusesATooNewConfig(t *testing.T) {
	cfg := exportFixture()
	cfg.Schema = CurrentSchema + 1
	if _, err := BuildExport(cfg, "all", "", "", nil, exportAt); err == nil || !strings.Contains(err.Error(), "newer version") {
		t.Errorf("err = %v", err)
	}
}
