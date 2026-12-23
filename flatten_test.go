package main

import (
	"fmt"
	"reflect"
	"testing"
)

func TestFlattenUnionsRuleAndTemplates(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{{
		ID: "t_office", Name: "Office",
		FQDNs:     []string{"b.example.com", "a.example.com"},
		Providers: []string{"cloudflare"},
		Static:    []StaticEntry{{CIDR: "10.20.0.8/32", Note: "printer"}},
	}}}
	rule := RuleConfig{
		RuleID:    "default",
		Templates: []string{"t_office"},
		FQDNs:     []string{"a.example.com"},
		Static:    []StaticEntry{{CIDR: "10.20.0.7/32"}},
	}

	eff, origins, problems := Flatten(cfg, rule)

	if eff.RuleID != "default" || eff.Templates != nil {
		t.Errorf("eff = %+v, want the rule id kept and no templates", eff)
	}
	if want := []string{"a.example.com", "b.example.com"}; !reflect.DeepEqual(eff.FQDNs, want) {
		t.Errorf("fqdns = %v, want %v (rule first, deduplicated)", eff.FQDNs, want)
	}
	if want := []string{"cloudflare"}; !reflect.DeepEqual(eff.Providers, want) {
		t.Errorf("providers = %v, want %v", eff.Providers, want)
	}
	wantStatic := []StaticEntry{{CIDR: "10.20.0.7/32"}, {CIDR: "10.20.0.8/32", Note: "printer"}}
	if !reflect.DeepEqual(eff.Static, wantStatic) {
		t.Errorf("static = %+v, want %+v", eff.Static, wantStatic)
	}
	office := [][]string{{"Office"}}
	wantOrigins := map[string]Origin{
		"fqdn:a.example.com":  {Own: true, Paths: office},
		"fqdn:b.example.com":  {Paths: office},
		"provider:cloudflare": {Paths: office},
		"static:10.20.0.7/32": {Own: true},
		"static:10.20.0.8/32": {Paths: office},
	}
	if !reflect.DeepEqual(origins, wantOrigins) {
		t.Errorf("origins = %+v, want %+v", origins, wantOrigins)
	}
	if !reflect.DeepEqual(problems, FlattenProblems{}) {
		t.Errorf("problems = %+v, want none", problems)
	}
}

// Lavoro and Casa both include Base: Base contributes once, and its sources
// name both paths.
func TestFlattenNestedAndDiamond(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "t_lavoro", Name: "Lavoro", Templates: []string{"t_base"}, FQDNs: []string{"l.example.com"}},
		{ID: "t_casa", Name: "Casa", Templates: []string{"t_base"}},
		{ID: "t_base", Name: "Base", FQDNs: []string{"base.example.com"}, Static: []StaticEntry{{CIDR: "10.0.0.1/32"}}},
	}}
	rule := RuleConfig{RuleID: "r", Templates: []string{"t_lavoro", "t_casa"}}

	eff, origins, problems := Flatten(cfg, rule)

	if want := []string{"l.example.com", "base.example.com"}; !reflect.DeepEqual(eff.FQDNs, want) {
		t.Errorf("fqdns = %v, want %v (depth-first, reference order)", eff.FQDNs, want)
	}
	if len(eff.Static) != 1 {
		t.Errorf("static = %+v, want Base's one static once", eff.Static)
	}
	wantPaths := [][]string{{"Lavoro", "Base"}, {"Casa", "Base"}}
	if got := origins["fqdn:base.example.com"]; got.Own || !reflect.DeepEqual(got.Paths, wantPaths) {
		t.Errorf("origin = %+v, want paths %v", got, wantPaths)
	}
	if got := origins["static:10.0.0.1/32"]; !reflect.DeepEqual(got.Paths, wantPaths) {
		t.Errorf("static origin = %+v, want paths %v", got, wantPaths)
	}
	if got := origins["fqdn:l.example.com"]; !reflect.DeepEqual(got.Paths, [][]string{{"Lavoro"}}) {
		t.Errorf("origin = %+v, want [[Lavoro]]", got)
	}
	if !reflect.DeepEqual(problems, FlattenProblems{}) {
		t.Errorf("problems = %+v, want none", problems)
	}
}

func TestFlattenTerminatesOnACycle(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "t_a", Name: "Lavoro", Templates: []string{"t_b"}, FQDNs: []string{"a.example.com"}},
		{ID: "t_b", Name: "Lavoro Amm", Templates: []string{"t_a"}, FQDNs: []string{"b.example.com"}},
	}}
	rule := RuleConfig{RuleID: "r", Templates: []string{"t_a"}}

	eff, _, problems := Flatten(cfg, rule)

	if want := []string{"a.example.com", "b.example.com"}; !reflect.DeepEqual(eff.FQDNs, want) {
		t.Errorf("fqdns = %v, want %v — a cycle is flattened fully", eff.FQDNs, want)
	}
	want := [][]string{{"Lavoro", "Lavoro Amm", "Lavoro"}}
	if !reflect.DeepEqual(problems.Cycles, want) {
		t.Errorf("cycles = %v, want %v", problems.Cycles, want)
	}
	if len(problems.UnknownIDs) != 0 {
		t.Errorf("unknown = %v, want none", problems.UnknownIDs)
	}
}

func TestFlattenReportsUnknownAndTooDeep(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "t_1", Name: "1", Templates: []string{"t_2", "t_gone"}},
		{ID: "t_2", Name: "2", Templates: []string{"t_3"}},
		{ID: "t_3", Name: "3", Templates: []string{"t_4"}},
		{ID: "t_4", Name: "4", Templates: []string{"t_5"}},
		{ID: "t_5", Name: "5", FQDNs: []string{"deep.example.com"}},
	}}
	eff, _, problems := Flatten(cfg, RuleConfig{RuleID: "r", Templates: []string{"t_1", "t_missing"}})

	if !reflect.DeepEqual(eff.FQDNs, []string{"deep.example.com"}) {
		t.Errorf("fqdns = %v, want the over-deep template flattened fully", eff.FQDNs)
	}
	if !problems.TooDeep {
		t.Error("TooDeep = false, want true for five templates down one path")
	}
	if want := []string{"t_gone", "t_missing"}; !reflect.DeepEqual(problems.UnknownIDs, want) {
		t.Errorf("unknown = %v, want %v", problems.UnknownIDs, want)
	}
}

// Statics deduplicate by canonical form; the rule's own note wins, then the
// first template's in depth-first reference order.
func TestFlattenFirstNoteWins(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{
		{ID: "t_a", Name: "A", Templates: []string{"t_c"}, Static: []StaticEntry{{CIDR: "10.0.0.2/32", Note: "from A"}}},
		{ID: "t_b", Name: "B", Static: []StaticEntry{{CIDR: "10.0.0.1/32", Note: "from B"}, {CIDR: "10.0.0.3/32", Note: "from B"}}},
		{ID: "t_c", Name: "C", Static: []StaticEntry{{CIDR: "10.0.0.3", Note: "from C"}}},
	}}
	rule := RuleConfig{RuleID: "r", Templates: []string{"t_a", "t_b"},
		Static: []StaticEntry{{CIDR: "10.0.0.1", Note: "own"}}}

	eff, origins, _ := Flatten(cfg, rule)

	want := []StaticEntry{
		{CIDR: "10.0.0.1", Note: "own"},
		{CIDR: "10.0.0.2/32", Note: "from A"},
		{CIDR: "10.0.0.3", Note: "from C"},
	}
	if !reflect.DeepEqual(eff.Static, want) {
		t.Errorf("static = %+v, want %+v", eff.Static, want)
	}
	if got := origins["static:10.0.0.1/32"]; !got.Own || !reflect.DeepEqual(got.Paths, [][]string{{"B"}}) {
		t.Errorf("origin = %+v, want own and [[B]]", got)
	}
	if got := origins["static:10.0.0.3/32"]; !reflect.DeepEqual(got.Paths, [][]string{{"A", "C"}, {"B"}}) {
		t.Errorf("origin = %+v, want [[A C] [B]]", got)
	}
}

func TestIncompleteReasonFlattens(t *testing.T) {
	bad := []StaticEntry{{CIDR: "10.0.0.x"}}
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: "t_bad", Name: "Bad", Static: bad},
		{ID: "t_dangling", Name: "Dangling", Templates: []string{"t_gone"}},
		{ID: "t_loop", Name: "Loop", Templates: []string{"t_loop"}},
	}}
	for _, tc := range []struct {
		name string
		cfg  *Config
		rule RuleConfig
		want string
	}{
		{"static in a template", cfg, RuleConfig{Templates: []string{"t_bad"}}, IncompleteUnparseableStatic},
		{"unknown on the rule", cfg, RuleConfig{Templates: []string{"t_gone"}}, IncompleteUnknownTemplate},
		{"unknown in a template", cfg, RuleConfig{Templates: []string{"t_dangling"}}, IncompleteUnknownTemplate},
		{"unknown before static", cfg, RuleConfig{Templates: []string{"t_bad", "t_gone"}}, IncompleteUnknownTemplate},
		{"too new before unknown", &Config{Schema: CurrentSchema + 1}, RuleConfig{Templates: []string{"t_gone"}}, IncompleteSchemaTooNew},
		{"a cycle does not freeze", cfg, RuleConfig{Templates: []string{"t_loop"}}, ""},
	} {
		if got := IncompleteReason(tc.cfg, tc.rule); got != tc.want {
			t.Errorf("%s: reason = %q, want %q", tc.name, got, tc.want)
		}
	}
	if IncompleteUnknownTemplate != "unknown_template" {
		t.Errorf("IncompleteUnknownTemplate = %q", IncompleteUnknownTemplate)
	}
}

// Stacked diamonds reach the bottom along 2^levels paths, past the
// maxOriginPaths cap: the cap bounds the recorded paths, never which sources
// are reached.
func TestFlattenStackedDiamondsPastThePathCapReachEverySource(t *testing.T) {
	const levels = 6 // 2^6 = 64 paths to the leaf, four times the cap
	cfg := &Config{}
	id := func(level int, side string) string { return fmt.Sprintf("t_%d%s", level, side) }
	var want []string
	for level := 0; level < levels; level++ {
		for _, side := range []string{"a", "b"} {
			tpl := TemplateConfig{ID: id(level, side), Name: id(level, side),
				FQDNs: []string{id(level, side) + ".example.com"}}
			if level+1 < levels {
				tpl.Templates = []string{id(level+1, "a"), id(level+1, "b")}
			} else {
				tpl.Templates = []string{"t_leaf"}
			}
			cfg.Templates = append(cfg.Templates, tpl)
			want = append(want, tpl.FQDNs[0])
		}
	}
	cfg.Templates = append(cfg.Templates, TemplateConfig{ID: "t_leaf", Name: "Leaf",
		FQDNs:     []string{"leaf.example.com"},
		Providers: []string{"cloudflare"},
		Static:    []StaticEntry{{CIDR: "10.20.0.7/32"}}})
	want = append(want, "leaf.example.com")

	eff, origins, _ := Flatten(cfg, RuleConfig{RuleID: "default", Templates: []string{id(0, "a"), id(0, "b")}})

	got := map[string]bool{}
	for _, f := range eff.FQDNs {
		got[f] = true
	}
	for _, f := range want {
		if !got[f] {
			t.Errorf("fqdn %s missing from the effective rule", f)
		}
	}
	if len(eff.FQDNs) != len(want) {
		t.Errorf("fqdns = %d, want %d, each once", len(eff.FQDNs), len(want))
	}
	if !reflect.DeepEqual(eff.Providers, []string{"cloudflare"}) {
		t.Errorf("providers = %v, want the leaf's [cloudflare]", eff.Providers)
	}
	if !reflect.DeepEqual(eff.Static, []StaticEntry{{CIDR: "10.20.0.7/32"}}) {
		t.Errorf("static = %+v, want the leaf's", eff.Static)
	}
	if n := len(origins["fqdn:leaf.example.com"].Paths); n != maxOriginPaths {
		t.Errorf("leaf paths recorded = %d, want the cap %d", n, maxOriginPaths)
	}
}
