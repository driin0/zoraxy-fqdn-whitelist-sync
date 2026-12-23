package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

type fakeLister struct {
	rules []AccessRuleInfo
	err   error
}

func (f *fakeLister) ListAccessRules() ([]AccessRuleInfo, error) {
	return f.rules, f.err
}

func newAPIServer(t *testing.T, cfgJSON string, lister RuleLister) (*APIServer, *ConfigStore) {
	t.Helper()
	store := loadStore(t, cfgJSON)
	api := &APIServer{
		Store:   store,
		Status:  &StatusStore{},
		Rules:   lister,
		Trigger: make(chan struct{}, 1),
	}
	return api, store
}

func drained(ch chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func TestHandleStateReturnsConfigAndStatus(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":120,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`, &fakeLister{})
	api.Status.Set([]ReconcileResult{{RuleID: "default", Added: []string{"203.0.113.7"}}}, time.Unix(1700000000, 0))

	rec := httptest.NewRecorder()
	api.handleState(rec, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var body struct {
		IntervalSeconds int               `json:"interval_seconds"`
		LastRun         *string           `json:"last_run"`
		Rules           []RuleConfig      `json:"rules"`
		Results         []ReconcileResult `json:"results"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if body.IntervalSeconds != 120 || len(body.Rules) != 1 || body.Rules[0].RuleID != "default" {
		t.Errorf("state = %+v, unexpected", body)
	}
	if body.LastRun == nil || len(body.Results) != 1 || body.Results[0].RuleID != "default" {
		t.Errorf("status not surfaced: %+v", body)
	}
}

func TestHandleRulesNormalizesKeys(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{rules: []AccessRuleInfo{{ID: "default", Name: "Default", WhitelistEnabled: false}}})
	rec := httptest.NewRecorder()
	api.handleRules(rec, httptest.NewRequest(http.MethodGet, "/ui/api/rules", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var out []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if len(out) != 1 || out[0]["id"] != "default" || out[0]["name"] != "Default" || out[0]["whitelist_enabled"] != false {
		t.Errorf("rules out = %+v, unexpected keys/values", out)
	}
}

// The countries come sorted, and as an array when there are none.
func TestHandleRulesSaysWhoElseGetsIn(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{rules: []AccessRuleInfo{
		{ID: "a", Name: "A", Countries: map[string]string{"it": "home", "fr": "", "cz": ""}, AllowLocal: true,
			IPs: map[string]string{"192.0.2.1/32": "fqdn-sync:a.example.com", "192.0.2.2/32": "fqdn-sync:static", "192.0.2.3": "printer"}}, {ID: "b", Name: "B"}}})
	rec := httptest.NewRecorder()
	api.handleRules(rec, httptest.NewRequest(http.MethodGet, "/ui/api/rules", nil))
	for _, want := range []string{`"countries":["cz","fr","it"]`, `"countries":[]`, `"allow_local":true`, `"allow_local":false`, `"entries":3`, `"manual":1`, `"entries":0`} {
		if !strings.Contains(rec.Body.String(), want) {
			t.Errorf("lacks %s: %s", want, rec.Body)
		}
	}
}

// Zoraxy's own order changes at every restart: the panel's does not.
func TestHandleRulesOrder(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{rules: []AccessRuleInfo{
		{ID: "3", Name: "office"}, {ID: "2", Name: "Lab"}, {ID: "default", Name: "Zone"}, {ID: "4", Name: "Branch"}, {ID: "1", Name: "Lab"}}})
	rec := httptest.NewRecorder()
	api.handleRules(rec, httptest.NewRequest(http.MethodGet, "/ui/api/rules", nil))
	var out []struct{ ID string }
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	got := ""
	for _, r := range out {
		got += r.ID + " "
	}
	if got != "default 4 1 2 3 " {
		t.Errorf("order = %s", got)
	}
}

func TestHandleRulesUpstreamErrorReturns502(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{err: fmt.Errorf("boom")})
	rec := httptest.NewRecorder()
	api.handleRules(rec, httptest.NewRequest(http.MethodGet, "/ui/api/rules", nil))
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("code = %d, want 502", rec.Code)
	}
}

func postForm(api *APIServer, h http.HandlerFunc, form url.Values) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/ui/api/x", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	rec := httptest.NewRecorder()
	h(rec, req)
	return rec
}

func TestHandleFQDNAddValidTriggersAndPersists(t *testing.T) {
	api, store := newAPIServer(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":[]}]}`, &fakeLister{})
	rec := postForm(api, api.handleFQDNAdd, url.Values{"rule_id": {"default"}, "fqdn": {"casa.example.com"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body.String())
	}
	if len(store.Snapshot().Rules[0].FQDNs) != 1 {
		t.Errorf("fqdn not added: %+v", store.Snapshot().Rules)
	}
	if !drained(api.Trigger) {
		t.Error("expected a trigger to be sent")
	}
}

func TestHandleFQDNAddInvalidReturns400(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleFQDNAdd, url.Values{"rule_id": {"default"}, "fqdn": {"bad host"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	if drained(api.Trigger) {
		t.Error("no trigger expected on validation failure")
	}
}

func TestHandleFQDNRemoveValidTriggersAndPersists(t *testing.T) {
	api, store := newAPIServer(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`, &fakeLister{})
	rec := postForm(api, api.handleFQDNRemove, url.Values{"rule_id": {"default"}, "fqdn": {"a.example.com"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body.String())
	}
	if len(store.Snapshot().Rules[0].FQDNs) != 0 {
		t.Errorf("fqdn not removed: %+v", store.Snapshot().Rules)
	}
	if !drained(api.Trigger) {
		t.Error("expected a trigger to be sent")
	}
}

func TestHandleFQDNRemoveNotFoundReturns400(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`, &fakeLister{})
	rec := postForm(api, api.handleFQDNRemove, url.Values{"rule_id": {"default"}, "fqdn": {"missing.example.com"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	if drained(api.Trigger) {
		t.Error("no trigger expected on failure")
	}
}

func TestHandleIntervalSuccessPersistsAndTriggers(t *testing.T) {
	api, store := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleInterval, url.Values{"seconds": {"60"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body.String())
	}
	if store.Snapshot().IntervalSeconds != 60 {
		t.Errorf("interval = %d, want 60", store.Snapshot().IntervalSeconds)
	}
	if !drained(api.Trigger) {
		t.Error("expected a trigger to be sent")
	}
}

func TestHandleIntervalBelowFloorReturns400(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleInterval, url.Values{"seconds": {"5"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	rec = postForm(api, api.handleInterval, url.Values{"seconds": {"60"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, want 200", rec.Code)
	}
}

func TestHandleRefreshTriggers(t *testing.T) {
	api, _ := newAPIServer(t, `{"interval_seconds":300,"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleRefresh, url.Values{})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	if !drained(api.Trigger) {
		t.Error("expected a trigger")
	}
}

// The GET guard, tested through Register rather than around it.
//
// The previous version of this test wrapped each handler by hand —
// `postOnly(api.handleProviderAdd)` — which tests postOnly and nothing else.
// Register is where the wrapping actually happens and where it can be lost, and
// removing postOnly from six registrations left that test green. This drives
// the real mux, so a bare registration fails here.
//
// What it still cannot catch is a *new* handler added to Register without
// postOnly and without a line below. Keeping the list complete is a review
// obligation, not something the test enforces.
func TestRegisterWrapsEveryMutatingHandlerInPostOnly(t *testing.T) {
	api, store := newAPIServer(t, `{"interval_seconds":300,"rules":[{"rule_id":"default","fqdns":[]}]}`, &fakeLister{})
	// Register uses http.HandleFunc, so this may run only once per process.
	const base = "/testui"
	api.Register(base)

	mutating := []string{
		"/api/fqdn/add", "/api/fqdn/remove", "/api/interval", "/api/dns-servers",
		"/api/grace", "/api/unroutable", "/api/refresh",
		"/api/provider/add", "/api/provider/remove", "/api/provider-interval",
		"/api/static/add", "/api/static/remove",
		"/api/template/create", "/api/template/rename", "/api/template/delete",
		"/api/template/attach", "/api/template/detach",
		"/api/source/add", "/api/source/remove", "/api/source/note", "/api/preview",
		"/api/copy/sources", "/api/copy/manual", "/api/template/from-rule",
		"/api/template/unpack", "/api/template/unpack-all",
		"/api/sources/to-template", "/api/sources/remove", "/api/template/absorb",
		"/api/import/preview", "/api/import",
		"/api/adopt", "/api/adopt-manual", "/api/release", "/api/rule/forget",
	}
	for _, path := range mutating {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, base+path+"?rule_id=default&fqdn=evil.example.com&seconds=60&provider=cloudflare", nil)
		http.DefaultServeMux.ServeHTTP(rec, req)
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("GET %s: code = %d, want 405 — is it registered without postOnly?", path, rec.Code)
		}
	}

	// The two read endpoints must NOT be behind it, or the panel cannot load.
	for _, path := range []string{"/api/state", "/api/rules"} {
		rec := httptest.NewRecorder()
		http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, base+path, nil))
		if rec.Code == http.StatusMethodNotAllowed {
			t.Errorf("GET %s: 405, but this one must answer GET", path)
		}
	}

	if len(store.Snapshot().Rules[0].FQDNs) != 0 {
		t.Errorf("a rejected GET mutated the store: %+v", store.Snapshot().Rules)
	}
	if drained(api.Trigger) {
		t.Error("a rejected GET triggered a reconcile")
	}
}

func TestHandleStateIncludesDNSServersAndGrace(t *testing.T) {
	api, _ := newAPIServer(t, `{"dns_servers":["1.1.1.1","8.8.8.8"],"dns_failure_grace_seconds":900,"rules":[]}`, &fakeLister{})

	rec := httptest.NewRecorder()
	api.handleState(rec, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))

	var body struct {
		DNSServers   []string `json:"dns_servers"`
		GraceSeconds int      `json:"grace_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !reflect.DeepEqual(body.DNSServers, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("dns_servers = %v, want [1.1.1.1 8.8.8.8]", body.DNSServers)
	}
	if body.GraceSeconds != 900 {
		t.Errorf("grace_seconds = %d, want 900", body.GraceSeconds)
	}
}

func TestHandleDNSServersSetsListAndTriggers(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[]}`, &fakeLister{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ui/api/dns-servers",
		strings.NewReader(url.Values{"servers": {"1.1.1.1, 8.8.8.8"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	api.handleDNSServers(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := store.Snapshot().DNSServers; !reflect.DeepEqual(got, []string{"1.1.1.1", "8.8.8.8"}) {
		t.Errorf("dns_servers = %v, want [1.1.1.1 8.8.8.8]", got)
	}
	if !drained(api.Trigger) {
		t.Error("expected a reconcile to be triggered")
	}
}

func TestHandleDNSServersRejectsInvalid(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[]}`, &fakeLister{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ui/api/dns-servers",
		strings.NewReader(url.Values{"servers": {"1.1.1.1, http://nope"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	api.handleDNSServers(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400", rec.Code)
	}
	if len(store.Snapshot().DNSServers) != 0 {
		t.Error("an invalid list must not be partially applied")
	}
}

func TestHandleUnroutablePersistsTheList(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)
	api := &APIServer{Store: store, Status: &StatusStore{}, Trigger: make(chan struct{}, 1)}

	req := httptest.NewRequest(http.MethodPost, "/ui/api/unroutable",
		strings.NewReader("cidrs=198.18.0.0/15, 192.0.2.0/24"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	api.handleUnroutable(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", w.Code, w.Body.String())
	}
	want := []string{"198.18.0.0/15", "192.0.2.0/24"}
	if !reflect.DeepEqual(store.Snapshot().UnroutableCIDRs, want) {
		t.Errorf("stored = %v, want %v", store.Snapshot().UnroutableCIDRs, want)
	}
}

func TestHandleUnroutableRejectsMalformed(t *testing.T) {
	p := writeTempConfig(t, `{"rules": []}`)
	cfg, _ := LoadConfig(p)
	store := NewConfigStore(cfg, p)
	api := &APIServer{Store: store, Status: &StatusStore{}, Trigger: make(chan struct{}, 1)}

	req := httptest.NewRequest(http.MethodPost, "/ui/api/unroutable",
		strings.NewReader("cidrs=nonsense"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	api.handleUnroutable(w, req)

	if w.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !reflect.DeepEqual(store.Snapshot().UnroutableCIDRs, DefaultUnroutableCIDRs) {
		t.Error("a rejected list must leave the stored one untouched")
	}
}

func TestStateExposesUnroutableCIDRs(t *testing.T) {
	p := writeTempConfig(t, `{"unroutable_cidrs": ["192.0.2.0/24"], "rules": []}`)
	cfg, _ := LoadConfig(p)
	api := &APIServer{Store: NewConfigStore(cfg, p), Status: &StatusStore{}}

	w := httptest.NewRecorder()
	api.handleState(w, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))

	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	list, ok := got["unroutable_cidrs"].([]any)
	if !ok || len(list) != 1 || list[0] != "192.0.2.0/24" {
		t.Errorf("unroutable_cidrs = %v, want [192.0.2.0/24]", got["unroutable_cidrs"])
	}
}

// Clearing the list must not be a one-way door: the built-in defaults have to
// stay reachable from the UI even when the stored list is empty, or the only
// way back would be retyping ten ranges by hand.
func TestStateExposesTheBuiltInDefaultsEvenWhenTheListIsEmpty(t *testing.T) {
	p := writeTempConfig(t, `{"unroutable_cidrs": [], "rules": []}`)
	cfg, _ := LoadConfig(p)
	api := &APIServer{Store: NewConfigStore(cfg, p), Status: &StatusStore{}}

	w := httptest.NewRecorder()
	api.handleState(w, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))

	var got map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if stored, _ := got["unroutable_cidrs"].([]any); len(stored) != 0 {
		t.Errorf("unroutable_cidrs = %v, want the empty stored list", got["unroutable_cidrs"])
	}
	defaults, ok := got["unroutable_defaults"].([]any)
	if !ok || len(defaults) != len(DefaultUnroutableCIDRs) {
		t.Fatalf("unroutable_defaults = %v, want all %d built-in ranges", got["unroutable_defaults"], len(DefaultUnroutableCIDRs))
	}
	for i, want := range DefaultUnroutableCIDRs {
		if defaults[i] != want {
			t.Errorf("unroutable_defaults[%d] = %v, want %s", i, defaults[i], want)
		}
	}
}

func TestHandleGraceSetsAndRejectsNegative(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[]}`, &fakeLister{})

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/ui/api/grace",
		strings.NewReader(url.Values{"seconds": {"900"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	api.handleGrace(rec, req)
	if rec.Code != http.StatusOK || store.Snapshot().GraceSeconds != 900 {
		t.Fatalf("code = %d, grace = %d, want 200 and 900", rec.Code, store.Snapshot().GraceSeconds)
	}

	rec = httptest.NewRecorder()
	req = httptest.NewRequest(http.MethodPost, "/ui/api/grace",
		strings.NewReader(url.Values{"seconds": {"-5"}}.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	api.handleGrace(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400 for a negative window", rec.Code)
	}
}

func TestHandleProviderAddPersistsAndTriggers(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleProviderAdd, url.Values{"rule_id": {"default"}, "provider": {"cloudflare"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := store.Snapshot().Rules[0].Providers; len(got) != 1 || got[0] != "cloudflare" {
		t.Errorf("providers = %v, want [cloudflare]", got)
	}
	if !drained(api.Trigger) {
		t.Error("the write must trigger a reconcile")
	}
}

func TestHandleProviderAddRejectsUnknown(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	rec := postForm(api, api.handleProviderAdd, url.Values{"rule_id": {"default"}, "provider": {"nope"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400 for an unknown provider", rec.Code)
	}
	if drained(api.Trigger) {
		t.Error("a rejected write must not trigger a reconcile")
	}
}

func TestHandleProviderRemove(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[{"rule_id":"default","fqdns":[],"providers":["cloudflare"]}]}`, &fakeLister{})
	rec := postForm(api, api.handleProviderRemove, url.Values{"rule_id": {"default"}, "provider": {"cloudflare"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
	}
	if got := store.Snapshot().Rules[0].Providers; len(got) != 0 {
		t.Errorf("providers = %v, want empty", got)
	}
}

func TestHandleProviderRemoveNotFoundReturns400(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"default","fqdns":[]}]}`, &fakeLister{})
	rec := postForm(api, api.handleProviderRemove, url.Values{"rule_id": {"default"}, "provider": {"cloudflare"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400", rec.Code)
	}
}

func TestHandleProviderIntervalFloor(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	if rec := postForm(api, api.handleProviderInterval, url.Values{"seconds": {"60"}}); rec.Code != http.StatusBadRequest {
		t.Errorf("code = %d, want 400 below the floor", rec.Code)
	}
	if rec := postForm(api, api.handleProviderInterval, url.Values{"seconds": {"86400"}}); rec.Code != http.StatusOK {
		t.Errorf("code = %d, want 200 above the floor", rec.Code)
	}
	if got := store.Snapshot().ProviderIntervalSeconds; got != 86400 {
		t.Errorf("provider interval = %d, want 86400", got)
	}
}

// The panel must not know any provider by name of its own: the registry is the
// single source, so adding one never means editing JavaScript.
func TestStateExposesTheProviderRegistry(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})

	rec := httptest.NewRecorder()
	api.handleState(rec, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d", rec.Code)
	}
	var body struct {
		ProviderIntervalSeconds int `json:"provider_interval_seconds"`
		AvailableProviders      []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"available_providers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decoding the state: %v", err)
	}
	if body.ProviderIntervalSeconds != DefaultProviderIntervalSeconds {
		t.Errorf("provider_interval_seconds = %d, want %d", body.ProviderIntervalSeconds, DefaultProviderIntervalSeconds)
	}
	if len(body.AvailableProviders) != len(KnownProviders) {
		t.Fatalf("available_providers has %d entries, want %d", len(body.AvailableProviders), len(KnownProviders))
	}
	if body.AvailableProviders[0].ID == "" || body.AvailableProviders[0].Name == "" {
		t.Errorf("a registry entry came through incomplete: %+v", body.AvailableProviders[0])
	}
}

func TestStateReportsSchemaTooNew(t *testing.T) {
	for _, tc := range []struct {
		cfg  string
		want bool
	}{
		{`{"rules":[]}`, false},
		{tooNewConfig(), true},
	} {
		api, _ := newAPIServer(t, tc.cfg, &fakeLister{})
		rec := httptest.NewRecorder()
		api.handleState(rec, httptest.NewRequest(http.MethodGet, "/ui/api/state", nil))
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if body["schema_too_new"] != tc.want {
			t.Errorf("schema_too_new = %v, want %v", body["schema_too_new"], tc.want)
		}
	}
}

type fakeEntries struct {
	ips, countries []WhitelistEntry
	ipErr, ccErr   error
}

func (f *fakeEntries) ListWhitelistIP(string) ([]WhitelistEntry, error) { return f.ips, f.ipErr }
func (f *fakeEntries) ListWhitelistCountry(string) ([]WhitelistEntry, error) {
	return f.countries, f.ccErr
}

func getEntries(api *APIServer, method, query string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	getOnly(api.handleEntries)(rec, httptest.NewRequest(method, "/ui/api/entries"+query, nil))
	return rec
}

func TestEntriesServesTheRuleView(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1","fqdns":["a.example.com"]}]}`, &fakeLister{})
	api.Entries = &fakeEntries{
		ips:       []WhitelistEntry{{EntryType: 1, IP: "203.0.113.7", Comment: "fqdn-sync:a.example.com"}},
		countries: []WhitelistEntry{{CC: "IT", Comment: "home"}},
	}
	api.Status.Set([]ReconcileResult{{RuleID: "r1", Desired: map[string]string{"203.0.113.7": "a.example.com"}}}, time.Unix(1700000000, 0))

	rec := getEntries(api, http.MethodGet, "?rule_id=r1")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", rec.Code, rec.Body.String())
	}
	var v RuleView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if v.RuleID != "r1" || !v.Analysed || len(v.Entries) != 1 || len(v.Countries) != 1 || v.Countries[0].CC != "IT" {
		t.Errorf("view = %+v", v)
	}
}

// A static on the address an FQDN of the rule resolves to: Desired names the
// FQDN (first provenance), yet the adopt job would adopt the manual entry,
// and the view says so. Entries the job would not take are not adoptable: a
// static below the floor, a bare IPv6, an address whose canonical key is
// already marked, and an entry nothing static wants.
func TestEntriesMarksAdoptableAsTheAdoptJobDecides(t *testing.T) {
	api, _ := newAPIServer(t, `{"unroutable_cidrs":["10.99.0.0/16"],"rules":[{"rule_id":"r1","fqdns":["a.example.com"],
		"static":[{"cidr":"203.0.113.7/32"},{"cidr":"203.0.113.8/32"},{"cidr":"2001:db8::1/128"},{"cidr":"10.99.0.1/32"}]}]}`, &fakeLister{})
	api.Entries = &fakeEntries{ips: []WhitelistEntry{
		{EntryType: 1, IP: "203.0.113.7", Comment: "office"},
		{EntryType: 1, IP: "203.0.113.8", Comment: "old form"},
		{EntryType: 1, IP: "203.0.113.8/32", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "2001:db8::1", Comment: "bare"},
		{EntryType: 1, IP: "10.99.0.1/32", Comment: "unroutable"},
		{EntryType: 1, IP: "203.0.113.9/32", Comment: "nobody's"},
	}}
	api.Status.Set([]ReconcileResult{{RuleID: "r1", Desired: map[string]string{
		"203.0.113.7/32": "a.example.com", "203.0.113.8/32": ReservedOwner,
	}}}, time.Unix(1700000000, 0))

	rec := getEntries(api, http.MethodGet, "?rule_id=r1")
	var v RuleView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body)
	}
	got := map[string]bool{}
	for _, e := range v.Entries {
		got[e.IP] = e.Adoptable
	}
	want := map[string]bool{
		"203.0.113.7": true, "203.0.113.8": false, "203.0.113.8/32": false,
		"2001:db8::1": false, "10.99.0.1/32": false, "203.0.113.9/32": false,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("adoptable = %v, want %v", got, want)
	}
	if !strings.Contains(rec.Body.String(), `"adoptable":true`) {
		t.Errorf("the JSON does not carry adoptable: %s", rec.Body)
	}

	// The job agrees: it adopts exactly the entry the view offers.
	c := newFakeClient()
	c.entries["r1"] = api.Entries.(*fakeEntries).ips
	out := RunAdopt(c, api.Store.Snapshot(), adoptJob("203.0.113.7/32", "203.0.113.8/32", "2001:db8::1/128", "10.99.0.1/32", "203.0.113.9/32"))
	for _, o := range out {
		if (o.Result == OutcomeDone) != (o.CIDR == "203.0.113.7/32") {
			t.Errorf("job: %s %s (%s)", o.CIDR, o.Result, o.Detail)
		}
	}
}

func TestEntriesRequiresARuleID(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	api.Entries = &fakeEntries{}
	rec := getEntries(api, http.MethodGet, "")
	if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error"`) {
		t.Errorf("code = %d body = %s", rec.Code, rec.Body.String())
	}
}

func TestEntriesReportsZoraxyFailureAsBadGateway(t *testing.T) {
	for name, f := range map[string]*fakeEntries{
		"ip":      {ipErr: fmt.Errorf("boom")},
		"country": {ccErr: fmt.Errorf("boom")},
	} {
		api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
		api.Entries = f
		rec := getEntries(api, http.MethodGet, "?rule_id=r1")
		if rec.Code != http.StatusBadGateway || !strings.Contains(rec.Body.String(), "boom") {
			t.Errorf("%s: code = %d body = %s", name, rec.Code, rec.Body.String())
		}
	}
}

func TestEntriesIsGETOnly(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[]}`, &fakeLister{})
	api.Entries = &fakeEntries{}
	for _, m := range []string{http.MethodPost, http.MethodPut, http.MethodDelete} {
		if rec := getEntries(api, m, "?rule_id=r1"); rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: code = %d, want 405", m, rec.Code)
		}
	}
}

// Store.Snapshot never sets RuleConfig.Incomplete (only Reconciler.All does),
// so the handler must derive it from the config, as the loop does.
func TestEntriesMarksTheViewIncompleteWhenTheConfigIsTooNew(t *testing.T) {
	for _, tc := range []struct {
		cfg    string
		want   bool
		reason string
	}{
		{`{"rules":[{"rule_id":"r1"}]}`, false, ""},
		{tooNewConfig(), true, IncompleteSchemaTooNew},
		// Both apply: the newer version explains the static this one cannot read.
		{fmt.Sprintf(`{"schema":%d,"rules":[{"rule_id":"r1","static":[{"cidr":"10.0.0.x"}]}]}`, CurrentSchema+1), true, IncompleteSchemaTooNew},
	} {
		api, _ := newAPIServer(t, tc.cfg, &fakeLister{})
		api.Entries = &fakeEntries{}
		rec := getEntries(api, http.MethodGet, "?rule_id=r1")
		var v RuleView
		if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
			t.Fatalf("decode: %v", err)
		}
		if v.Incomplete != tc.want || v.IncompleteReason != tc.reason {
			t.Errorf("incomplete = %v (%q), want %v (%q)", v.Incomplete, v.IncompleteReason, tc.want, tc.reason)
		}
	}
}

// A rule with no source never gets a ReconcileResult, so before the state
// existed its view said "waiting for the first cycle" forever. Before any
// cycle has run, though, waiting is the truth for every rule.
func TestEntriesSaysWhyARuleIsNotAnalysed(t *testing.T) {
	for _, tc := range []struct {
		name, cfg string
		ran       bool
		want      string
	}{
		{"no cycle yet, sources", `{"rules":[{"rule_id":"r1","fqdns":["a.example.com"]}]}`, false, StateBeforeFirstCycle},
		{"no cycle yet, absent rule", `{"rules":[]}`, false, StateBeforeFirstCycle},
		{"cycled, absent rule", `{"rules":[]}`, true, StateNoSources},
		{"cycled, rule added since", `{"rules":[{"rule_id":"r1","fqdns":["a.example.com"]}]}`, true, StateBeforeFirstCycle},
	} {
		api, _ := newAPIServer(t, tc.cfg, &fakeLister{})
		api.Entries = &fakeEntries{ips: []WhitelistEntry{{EntryType: 1, IP: "192.0.2.1", Comment: "manual"}}}
		if tc.ran {
			api.Status.Set([]ReconcileResult{{RuleID: "other", Desired: map[string]string{}}}, time.Unix(1700000000, 0))
		}
		var v RuleView
		if err := json.Unmarshal(getEntries(api, http.MethodGet, "?rule_id=r1").Body.Bytes(), &v); err != nil {
			t.Fatalf("%s: decode: %v", tc.name, err)
		}
		if v.State != tc.want || v.Analysed || len(v.Entries) != 1 {
			t.Errorf("%s: state = %q analysed = %v entries = %d, want %q", tc.name, v.State, v.Analysed, len(v.Entries), tc.want)
		}
	}
}

func postStatic(h http.HandlerFunc, path string, form url.Values) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postOnly(h)(rec, req)
	return rec
}

func TestStaticAddReturnsTheCanonicalForm(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	rec := postStatic(api.handleStaticAdd, "/ui/api/static/add", url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.5/24"}, "note": {"office"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d, body %s", rec.Code, rec.Body)
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["ok"] != true || body["cidr"] != "10.0.0.0/24" {
		t.Errorf("body = %v", body)
	}
	if _, has := body["error"]; has {
		t.Error("a successful body must not carry an error key")
	}
	if got := store.Snapshot().Rules[0].Static; len(got) != 1 || got[0].CIDR != "10.0.0.0/24" || got[0].Note != "office" {
		t.Errorf("static = %+v", got)
	}
}

func TestStaticAddRefusalIsABadRequest(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	rec := postStatic(api.handleStaticAdd, "/ui/api/static/add", url.Values{"rule_id": {"r1"}, "cidr": {"not-an-ip"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d", rec.Code)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if s, _ := body["error"].(string); s == "" {
		t.Errorf("body = %v, want an error", body)
	}
	if drained(api.Trigger) {
		t.Error("a refused add triggered a cycle")
	}
	rec = postStatic(api.handleStaticRemove, "/ui/api/static/remove", url.Values{"rule_id": {"r1"}, "cidr": {"10.9.9.9"}})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("remove of an absent static: code = %d", rec.Code)
	}
}

func TestStaticRoutesArePOSTOnly(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	for name, h := range map[string]http.HandlerFunc{"add": api.handleStaticAdd, "remove": api.handleStaticRemove} {
		rec := httptest.NewRecorder()
		postOnly(h)(rec, httptest.NewRequest(http.MethodGet, "/x?rule_id=r1&cidr=10.0.0.1", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Errorf("%s: code = %d, want 405", name, rec.Code)
		}
	}
	if len(store.Snapshot().Rules[0].Static) != 0 || drained(api.Trigger) {
		t.Error("a rejected GET changed state")
	}
}

func TestStaticRoutesTriggerACycle(t *testing.T) {
	api, store := newAPIServer(t, `{"rules":[{"rule_id":"r1"}]}`, &fakeLister{})
	rec := postStatic(api.handleStaticAdd, "/x", url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.1"}})
	if rec.Code != http.StatusOK || !drained(api.Trigger) {
		t.Fatalf("add: code = %d", rec.Code)
	}
	rec = postStatic(api.handleStaticRemove, "/x", url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.1"}})
	if rec.Code != http.StatusOK || !drained(api.Trigger) {
		t.Fatalf("remove: code = %d, body %s", rec.Code, rec.Body)
	}
	var body map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if body["ok"] != true || len(body) != 1 {
		t.Errorf("remove body = %v", body)
	}
	if len(store.Snapshot().Rules[0].Static) != 0 {
		t.Error("static not removed")
	}
}

func TestStaticAddRefusedOnATooNewConfig(t *testing.T) {
	api, _ := newAPIServer(t, tooNewConfig(), &fakeLister{})
	rec := postStatic(api.handleStaticAdd, "/x", url.Values{"rule_id": {"r1"}, "cidr": {"10.0.0.1"}})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), ErrConfigTooNew.Error()) {
		t.Errorf("body = %s, want the too-new refusal", rec.Body)
	}
	if drained(api.Trigger) {
		t.Error("a refused add triggered a cycle")
	}
}

func TestEntriesMarksTheViewIncompleteWhenAStaticIsUnparseable(t *testing.T) {
	for _, tc := range []struct {
		static string
		want   bool
		reason string
	}{{"10.0.0.x", true, IncompleteUnparseableStatic}, {"10.0.0.1", false, ""}} {
		api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1","static":[{"cidr":"`+tc.static+`"}]}]}`, &fakeLister{})
		api.Entries = &fakeEntries{}
		var v RuleView
		if err := json.Unmarshal(getEntries(api, http.MethodGet, "?rule_id=r1").Body.Bytes(), &v); err != nil {
			t.Fatal(err)
		}
		if v.Incomplete != tc.want || v.IncompleteReason != tc.reason {
			t.Errorf("%q: incomplete = %v (%q), want %v (%q)", tc.static, v.Incomplete, v.IncompleteReason, tc.want, tc.reason)
		}
	}
}

func TestEntriesTemplateOnlyRuleIsNotWithoutSources(t *testing.T) {
	cfg := `{"templates":[{"id":"t_a","name":"A","fqdns":["a.example.com"]}],"rules":[{"rule_id":"r1","templates":["t_a"]}]}`
	api, _ := newAPIServer(t, cfg, &fakeLister{})
	api.Entries = &fakeEntries{}
	api.Status.Set([]ReconcileResult{{RuleID: "other", Desired: map[string]string{}}}, time.Unix(1700000000, 0))
	var v RuleView
	if err := json.Unmarshal(getEntries(api, http.MethodGet, "?rule_id=r1").Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if v.State != StateBeforeFirstCycle {
		t.Errorf("state = %q, want before_first_cycle", v.State)
	}
}

func TestEntriesNamesAnUnknownTemplate(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"r1","templates":["t_gone"]}]}`, &fakeLister{})
	api.Entries = &fakeEntries{}
	var v RuleView
	if err := json.Unmarshal(getEntries(api, http.MethodGet, "?rule_id=r1").Body.Bytes(), &v); err != nil {
		t.Fatal(err)
	}
	if !v.Incomplete || v.IncompleteReason != IncompleteUnknownTemplate {
		t.Errorf("incomplete = %v (%q)", v.Incomplete, v.IncompleteReason)
	}
}

// The view marks the manual entries an adopt-as-static would take: what
// manualAsStatics converts and is not yet a static of the rule, own or through
// a template. Every other manual entry carries manualAsStatics's reason; an
// entry already a static keeps today's Adopt; a managed entry has neither.
func TestEntriesViewMarksStaticCandidates(t *testing.T) {
	api, _ := newAPIServer(t, `{"unroutable_cidrs":["10.99.0.0/16"],
	 "rules":[{"rule_id":"r1","templates":["t_aaaaaaaaaa"],"static":[{"cidr":"10.40.0.8/32"}]}],
	 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","static":[{"cidr":"10.40.0.6/32"}]}]}`, &fakeLister{})
	api.Entries = &fakeEntries{ips: []WhitelistEntry{
		{EntryType: 1, IP: "10.40.0.9/32", Comment: "Mario &amp; Co"},
		{EntryType: 1, IP: "192.168.1.*", Comment: "wild"},
		{EntryType: 1, IP: "2001:db8::1", Comment: "bare"},
		{EntryType: 1, IP: "10.0.0.0/7", Comment: "too wide"},
		{EntryType: 1, IP: "10.99.0.1", Comment: "never"},
		{EntryType: 1, IP: "10.40.0.8", Comment: "own static"},
		{EntryType: 1, IP: "10.40.0.6/32", Comment: "template static"},
		{EntryType: 1, IP: "10.40.0.7/32", Comment: "fqdn-sync:static"},
		{EntryType: 1, IP: "10.40.0.12", Comment: "by hand"},
		{EntryType: 1, IP: "10.40.0.12/32", Comment: "fqdn-sync:a.example.com"},
		{EntryType: 1, IP: "10.40.0.13", Comment: "by hand too"},
		{EntryType: 1, IP: "10.40.0.13/32", Comment: "fqdn-sync:static"},
	}}

	rec := getEntries(api, http.MethodGet, "?rule_id=r1")
	if rec.Code != http.StatusOK {
		t.Fatalf("code = %d: %s", rec.Code, rec.Body)
	}
	var v RuleView
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode: %v (%s)", err, rec.Body)
	}
	type mark struct {
		candidate bool
		reason    string
		adoptable bool
	}
	got := map[string]mark{}
	for _, e := range v.Entries {
		got[e.IP] = mark{e.StaticCandidate, e.NotCandidate, e.Adoptable}
	}
	want := map[string]mark{
		"10.40.0.9/32": {candidate: true},
		"192.168.1.*":  {reason: "not an address or CIDR"},
		"2001:db8::1":  {reason: "a bare IPv6 address authorises nobody in Zoraxy: add it with a prefix (/128) to manage it"},
		"10.0.0.0/7":   {reason: "wider than /8"},
		"10.99.0.1":    {reason: "in the never-authorise list"},
		"10.40.0.8":    {adoptable: true},
		"10.40.0.6/32": {adoptable: true},
		"10.40.0.7/32": {},
		// The canonical key is another owner's: an adoption cannot take it.
		"10.40.0.12":    {reason: "already authorised by a.example.com"},
		"10.40.0.12/32": {},
		// The plugin's static marker on a key no static of the rule wants.
		"10.40.0.13":    {reason: "already the plugin's (static, pending removal)"},
		"10.40.0.13/32": {},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("marks:\n got %+v\nwant %+v", got, want)
	}
	for _, key := range []string{`"static_candidate":true`, `"not_candidate":"wider than /8"`} {
		if !strings.Contains(rec.Body.String(), key) {
			t.Errorf("the JSON does not carry %s: %s", key, rec.Body)
		}
	}
}

// Going back to v1.2.x is restoring the backup made before the config changed
// format: the job that rewrote the whitelist for it is gone, route included.
func TestPrepareRollbackIsGone(t *testing.T) {
	api, _ := newAPIServer(t, `{"rules":[{"rule_id":"default","fqdns":[]}]}`, &fakeLister{})
	const base = "/testui-rollback"
	api.Register(base)
	rec := httptest.NewRecorder()
	http.DefaultServeMux.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, base+"/api/prepare-rollback", nil))
	if rec.Code != http.StatusNotFound {
		t.Errorf("POST api/prepare-rollback: code = %d, want 404", rec.Code)
	}
}
