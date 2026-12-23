package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"testing"
)

// A rule kept in the plugin's config after it was deleted in Zoraxy can be
// forgotten: previewed and confirmed under the revision like any change,
// refused while Zoraxy still lists the rule, and it never touches Zoraxy.

const forgetCfg = `{"rules":[
  {"rule_id":"gone","fqdns":["a.example.com","b.example.com"],"providers":["cloudflare"],
   "static":[{"cidr":"10.70.0.7/32","note":"desk"}],"templates":["t_aaaaaaaaaa"]},
  {"rule_id":"r2","templates":["t_aaaaaaaaaa"]}],
 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["c.example.com"]}]}`

// noZoraxyWrites fails a test if anything lists a whitelist: forgetting reads
// only the access-rule list.
type noListing struct{ t *testing.T }

func (n noListing) ListWhitelistIP(id string) ([]WhitelistEntry, error) {
	n.t.Errorf("a whitelist was listed for %q", id)
	return nil, errors.New("not expected")
}
func (n noListing) ListWhitelistCountry(id string) ([]WhitelistEntry, error) {
	n.t.Errorf("a country list was read for %q", id)
	return nil, errors.New("not expected")
}

func forgetAPI(t *testing.T, zoraxyRules ...string) (*APIServer, *ConfigStore, *fakeLister) {
	// Zoraxy always lists its default rule; forgetAPI adds it.
	l := &fakeLister{rules: []AccessRuleInfo{{ID: "default", Name: "Default"}}}
	for _, id := range zoraxyRules {
		l.rules = append(l.rules, AccessRuleInfo{ID: id, Name: id})
	}
	api, store := newAPIServer(t, forgetCfg, l)
	api.Entries = noListing{t}
	return api, store, l
}

type forgetPreview struct {
	Revision          string        `json:"revision"`
	NoWhitelistChange bool          `json:"no_whitelist_change"`
	Rules             []RuleDiff    `json:"rules"`
	Forget            *ForgetReport `json:"forget"`
}

func TestForgetRuleMissingInZoraxy(t *testing.T) {
	api, store, _ := forgetAPI(t, "r2")
	before := store.Snapshot()
	rec, _ := post(api.handlePreview, url.Values{"op": {"rule_forget"}, "rule_id": {"gone"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	var p forgetPreview
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil {
		t.Fatal(err)
	}
	if !p.NoWhitelistChange || len(p.Rules) != 0 || p.Forget == nil {
		t.Fatalf("preview = %s", rec.Body)
	}
	want := ForgetReport{RuleID: "gone", FQDNs: fq("a.example.com", "b.example.com"), Providers: []string{"cloudflare"},
		Static: []StaticEntry{{CIDR: "10.70.0.7/32", Note: "desk"}}, Templates: []string{"t_aaaaaaaaaa"}}
	if !reflect.DeepEqual(*p.Forget, want) {
		t.Errorf("forget report = %+v, want %+v", *p.Forget, want)
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("the preview wrote the config")
	}

	rec, body := post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {p.Revision}})
	wantOK(t, rec, body, api)
	after := store.Snapshot()
	if len(after.Rules) != 1 || after.Rules[0].RuleID != "r2" {
		t.Errorf("rules after = %+v", after.Rules)
	}
	if !reflect.DeepEqual(after.Templates, before.Templates) {
		t.Errorf("templates changed: %+v", after.Templates)
	}
	// Forgetting it again: not in the config any more.
	rec, _ = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

func TestForgetRuleRefusedWhileZoraxyHasIt(t *testing.T) {
	api, store, l := forgetAPI(t, "gone", "r2")
	before := store.Snapshot()
	const msg = `rule "gone" still exists in Zoraxy`
	rec, body := post(api.handlePreview, url.Values{"op": {"rule_forget"}, "rule_id": {"gone"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if body["error"] != msg {
		t.Errorf("preview error = %v", body["error"])
	}
	rec, body = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	if body["error"] != msg {
		t.Errorf("confirm error = %v", body["error"])
	}
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused forget wrote the config")
	}
	// Previewed while gone, confirmed after it came back: still refused,
	// because the list is read again at confirm time.
	l.rules = append(l.rules[:1:1], l.rules[2:]...)
	rec, _ = post(api.handlePreview, url.Values{"op": {"rule_forget"}, "rule_id": {"gone"}})
	if rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	l.rules = append(l.rules, AccessRuleInfo{ID: "gone"})
	rec, _ = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	// Zoraxy unreadable: a bad gateway, nothing saved.
	l.err = errors.New("connection refused")
	rec, _ = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadGateway, api)
	if !reflect.DeepEqual(store.Snapshot(), before) {
		t.Error("a refused forget wrote the config")
	}
}

func TestForgetRuleNeedsAFreshRevision(t *testing.T) {
	api, store, _ := forgetAPI(t, "r2")
	rec, _ := post(api.handleRuleForget, url.Values{"rule_id": {"gone"}})
	wantRefused(t, rec, http.StatusBadRequest, api)
	stale := store.Revision()
	if err := store.Apply(OpAddFQDN(Target{Rule: "r2"}, "d.example.com", ""), ""); err != nil {
		t.Fatal(err)
	}
	rec, _ = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {stale}})
	wantRefused(t, rec, http.StatusConflict, api)
	if len(store.Snapshot().Rules) != 2 {
		t.Error("a stale forget wrote the config")
	}
	rec, _ = post(api.handleRuleForget, url.Values{"revision": {store.Revision()}})
	wantRefused(t, rec, http.StatusBadRequest, api)
}

// Save as template works for a rule Zoraxy no longer has, without listing its
// whitelist: only with_manual lists it.
func TestTemplateFromRuleMissingInZoraxy(t *testing.T) {
	api, store, _ := forgetAPI(t, "r2")
	p := previewOf(t, api, url.Values{"op": {"template_from_rule"}, "rule_id": {"gone"}, "name": {"Rescued"}})
	rec, body := post(api.handleTemplateFromRule, url.Values{"rule_id": {"gone"}, "name": {"Rescued"}, "revision": {p.Revision}})
	wantOK(t, rec, body, api)
	cfg := store.Snapshot()
	i := templateIndex(cfg, body["id"].(string))
	if i < 0 || !reflect.DeepEqual(cfg.Templates[i].FQDNs, fq("a.example.com", "b.example.com")) || len(cfg.Templates[i].Static) != 1 {
		t.Errorf("templates = %+v", cfg.Templates)
	}
}

// A list that is empty, or lacks Zoraxy's default rule, is not a list of the
// rules that exist: it cannot prove a rule gone, so it is a listing failure
// (502), never "gone".
func TestForgetRuleDistrustsAListWithoutDefault(t *testing.T) {
	for name, rules := range map[string][]AccessRuleInfo{
		"empty":      {},
		"no default": {{ID: "r2", Name: "r2"}},
	} {
		api, store, l := forgetAPI(t, "r2")
		l.rules = rules
		before := store.Snapshot()
		rec, _ := post(api.handlePreview, url.Values{"op": {"rule_forget"}, "rule_id": {"gone"}})
		wantRefusedAs(t, name+" preview", rec, http.StatusBadGateway, api)
		rec, _ = post(api.handleRuleForget, url.Values{"rule_id": {"gone"}, "revision": {store.Revision()}})
		wantRefusedAs(t, name+" confirm", rec, http.StatusBadGateway, api)
		if !reflect.DeepEqual(store.Snapshot(), before) {
			t.Errorf("%s: a refused forget wrote the config", name)
		}
	}
}

// goneListing answers as Zoraxy does for a rule it no longer has.
type goneListing struct{ gone string }

func (g goneListing) ListWhitelistIP(id string) ([]WhitelistEntry, error) {
	if id == g.gone {
		return nil, errors.New("zoraxy api error: target access rule not exists")
	}
	return []WhitelistEntry{}, nil
}
func (g goneListing) ListWhitelistCountry(string) ([]WhitelistEntry, error) { return nil, nil }

// A rule deleted in Zoraxy must not block the edits of the templates it still
// names: it is reported apart. A listing that fails for a rule Zoraxy still
// has, or cannot be asked about, stops the preview as before.
func TestAGoneRuleDoesNotBlockTemplatePreviews(t *testing.T) {
	form := url.Values{"op": {"source_add"}, "template_id": {"t_aaaaaaaaaa"}, "kind": {"static"}, "value": {"10.70.0.9"}}
	api, _, l := forgetAPI(t, "r2")
	api.Entries = goneListing{"gone"}
	rec, _ := post(api.handlePreview, form)
	var p Preview
	if err := json.Unmarshal(rec.Body.Bytes(), &p); err != nil || rec.Code != http.StatusOK {
		t.Fatalf("preview: %d %s", rec.Code, rec.Body)
	}
	if !reflect.DeepEqual(p.GoneRules, []string{"gone"}) || len(p.Rules) != 1 || p.Rules[0].RuleID != "r2" || len(p.Rules[0].Added) != 1 {
		t.Errorf("gone %v, rules %+v", p.GoneRules, p.Rules)
	}
	l.rules = append(l.rules, AccessRuleInfo{ID: "gone"})
	if rec, _ = post(api.handlePreview, form); rec.Code != http.StatusBadGateway {
		t.Errorf("listing failed for a rule Zoraxy has: %d %s", rec.Code, rec.Body)
	}
	l.rules, l.err = nil, errors.New("connection refused")
	if rec, _ = post(api.handlePreview, form); rec.Code != http.StatusBadGateway {
		t.Errorf("Zoraxy cannot be asked: %d %s", rec.Code, rec.Body)
	}
}
