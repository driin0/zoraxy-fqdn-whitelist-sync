package main

import (
	"encoding/json"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"
)

// moveCfg: rule R uses Office, which nests Nested; R also holds, as its own,
// copies of what Office brings (a.example.com, cloudflare, 198.51.100.1/32)
// and 198.51.100.2/32 under another note than Nested's. Shared is used by S1
// and S2 only; Elsewhere by nobody.
func moveCfg() *Config {
	cfg := &Config{
		UnroutableCIDRs: []string{},
		Templates: []TemplateConfig{
			{ID: "t_A", Name: "Office", Templates: []string{"t_N"}, FQDNs: fq("a.example.com"), Providers: []string{"cloudflare"}},
			{ID: "t_N", Name: "Nested", FQDNs: fq("n.example.com"),
				Static: []StaticEntry{{CIDR: "198.51.100.1/32", Note: "lab"}, {CIDR: "198.51.100.2/32", Note: "theirs"}}},
			{ID: "t_X", Name: "Elsewhere", FQDNs: fq("x.example.com")},
			{ID: "t_S", Name: "Shared", FQDNs: fq("s.example.com")},
		},
		Rules: []RuleConfig{
			{RuleID: "R", Templates: []string{"t_A"},
				FQDNs:     fq("r.example.com", "a.example.com"),
				Providers: []string{"cloudflare"},
				Static: []StaticEntry{{CIDR: "203.0.113.5/32", Note: "desk"}, {CIDR: "198.51.100.1/32", Note: "lab"},
					{CIDR: "198.51.100.2/32", Note: "mine"}}},
			{RuleID: "S1", Templates: []string{"t_S"}},
			{RuleID: "S2", Templates: []string{"t_S"}},
		},
	}
	canonicaliseStatics(cfg)
	return cfg
}

// flatOf is owner's flattened sources as sorted keys, statics with the note
// that wins, so two configs compare with a deep-equal.
func flatOf(t *testing.T, cfg *Config, owner Target) []string {
	t.Helper()
	rule := ruleOf(cfg, owner.Rule)
	if owner.Template != "" {
		tpl := templateByID(t, cfg, owner.Template)
		rule = RuleConfig{Templates: tpl.Templates, FQDNs: tpl.FQDNs, Providers: tpl.Providers, Static: tpl.Static}
	}
	eff, _, _ := Flatten(cfg, rule)
	out := []string{}
	for _, f := range fqdnNames(eff.FQDNs) {
		out = append(out, "fqdn:"+f)
	}
	for _, p := range eff.Providers {
		out = append(out, "provider:"+p)
	}
	for _, e := range eff.Static {
		out = append(out, staticOriginKey(e.CIDR)+"|"+e.Note)
	}
	sort.Strings(out)
	return out
}

func wantErr(t *testing.T, err error, msg string) {
	t.Helper()
	if err == nil || err.Error() != msg {
		t.Fatalf("err = %v, want %q", err, msg)
	}
}

func TestDuplicatesDirectNestedAndNoteDiffers(t *testing.T) {
	same, differs := Duplicates(moveCfg(), Target{Rule: "R"}, "t_A")
	wantSame := []SourceRef{
		{Kind: "fqdn", Value: "a.example.com"},
		{Kind: "provider", Value: "cloudflare"},
		{Kind: "static", Value: "198.51.100.1/32"},
		{Kind: "static", Value: "198.51.100.2/32"},
	}
	if !reflect.DeepEqual(same, wantSame) {
		t.Errorf("same = %+v, want %+v", same, wantSame)
	}
	wantDiffers := []NoteDiff{{Kind: "static", Value: "198.51.100.2/32", OwnNote: "mine", TemplateNote: "theirs"}}
	if !reflect.DeepEqual(differs, wantDiffers) {
		t.Errorf("noteDiffers = %+v, want %+v", differs, wantDiffers)
	}
	// Nothing in common: empty, not nil, so the panel gets arrays.
	same, differs = Duplicates(moveCfg(), Target{Rule: "R"}, "t_X")
	if same == nil || differs == nil || len(same)+len(differs) != 0 {
		t.Errorf("no duplicates: same %v differs %v", same, differs)
	}
}

func TestAttachWithAbsorbKeepsTheFlattenedSources(t *testing.T) {
	cfg := moveCfg()
	// R2 is not attached to Office yet, and holds two of its sources.
	cfg.Rules = append(cfg.Rules, RuleConfig{RuleID: "R2", FQDNs: fq("own.example.com", "n.example.com"),
		Static: []StaticEntry{{CIDR: "198.51.100.1/32", Note: "lab"}}})
	attachedOnly := cloneConfig(cfg)
	mustApply(t, attachedOnly, OpAttachTemplate(Target{Rule: "R2"}, "t_A"))

	refs := SourceRefs{FQDNs: []string{"n.example.com"}, Statics: []string{"198.51.100.1/32"}}
	mustApply(t, cfg, OpAttachAbsorb(Target{Rule: "R2"}, "t_A", refs))
	if got, want := flatOf(t, cfg, Target{Rule: "R2"}), flatOf(t, attachedOnly, Target{Rule: "R2"}); !reflect.DeepEqual(got, want) {
		t.Errorf("flattened = %v, want %v", got, want)
	}
	r2 := ruleOf(cfg, "R2")
	if !reflect.DeepEqual(r2.Templates, []string{"t_A"}) || !reflect.DeepEqual(r2.FQDNs, fq("own.example.com")) || len(r2.Static) != 0 {
		t.Errorf("R2 = %+v, want Office attached and only own.example.com of its own", r2)
	}
}

func TestAbsorbRefusesARefTheTemplateDoesNotBring(t *testing.T) {
	cfg := moveCfg()
	before := cloneConfig(cfg)
	err := OpAbsorb(Target{Rule: "R"}, "t_A", SourceRefs{FQDNs: []string{"a.example.com", "r.example.com"}})(cfg)
	wantErr(t, err, "not brought by Office: r.example.com")
	if !reflect.DeepEqual(cloneConfig(cfg), before) {
		t.Error("a refused absorb changed the config")
	}
	// A ref the owner does not have is refused first.
	err = OpAbsorb(Target{Rule: "R"}, "t_A", SourceRefs{FQDNs: []string{"n.example.com"}})(cloneConfig(before))
	wantErr(t, err, `not a source of rule "R": n.example.com`)

	// What it brings goes, and the owner's flattened sources stay equal.
	flat := flatOf(t, cfg, Target{Rule: "R"})
	mustApply(t, cfg, OpAbsorb(Target{Rule: "R"}, "t_A",
		SourceRefs{FQDNs: []string{"a.example.com"}, Providers: []string{"cloudflare"}, Statics: []string{"198.51.100.1/32"}}))
	if got := flatOf(t, cfg, Target{Rule: "R"}); !reflect.DeepEqual(got, flat) {
		t.Errorf("flattened = %v, want %v", got, flat)
	}
	r := ruleOf(cfg, "R")
	if !reflect.DeepEqual(r.FQDNs, fq("r.example.com")) || len(r.Providers) != 0 || len(r.Static) != 2 {
		t.Errorf("R = %+v", r)
	}
}

func TestAbsorbRefusesAnUnattachedTemplate(t *testing.T) {
	cfg := moveCfg()
	cfg.Rules[0].FQDNs = append(cfg.Rules[0].FQDNs, FQDNEntry{Name: "x.example.com"})
	err := OpAbsorb(Target{Rule: "R"}, "t_X", SourceRefs{FQDNs: []string{"x.example.com"}})(cfg)
	wantErr(t, err, `absorb needs a template rule "R" uses: Elsewhere`)
	// Nested counts as used.
	mustApply(t, cfg, OpAbsorb(Target{Rule: "R"}, "t_N", SourceRefs{Statics: []string{"198.51.100.1/32"}}))
}

func TestAddToASharedTemplate(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],
	 "templates":[{"id":"t_S","name":"Shared","fqdns":["s.example.com"]}],
	 "rules":[{"rule_id":"R","fqdns":["r.example.com"],"static":[{"cidr":"203.0.113.5/32","note":"desk"}]},
	          {"rule_id":"S1","templates":["t_S"]},{"rule_id":"S2","templates":["t_S"]}]}`)
	before := s.Snapshot()
	var report CopyReport
	op, id := OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{Statics: []string{"203.0.113.5/32"}}, "t_S", "", false, &report)
	if id != "" {
		t.Errorf("id = %q, want none for an existing template", id)
	}
	p, err := s.Preview(op, nil, func(string) ([]WhitelistEntry, error) { return nil, nil })
	if err != nil {
		t.Fatal(err)
	}
	var ruleIDs []string
	for _, d := range p.Rules {
		ruleIDs = append(ruleIDs, d.RuleID)
		if !reflect.DeepEqual(d.Added, []string{"203.0.113.5/32"}) {
			t.Errorf("%s added %v", d.RuleID, d.Added)
		}
	}
	if !reflect.DeepEqual(ruleIDs, []string{"S1", "S2"}) {
		t.Errorf("rules = %v, want S1 and S2 and not the owner", ruleIDs)
	}
	if err := s.Apply(op, p.Revision); err != nil {
		t.Fatal(err)
	}
	cfg := s.Snapshot()
	if got, want := flatOf(t, cfg, Target{Rule: "R"}), flatOf(t, before, Target{Rule: "R"}); !reflect.DeepEqual(got, want) {
		t.Errorf("owner flattened = %v, want %v", got, want)
	}
	if !reflect.DeepEqual(ruleOf(cfg, "R"), ruleOf(before, "R")) {
		t.Errorf("add changed the owner: %+v", ruleOf(cfg, "R"))
	}
	if got := templateByID(t, cfg, "t_S").Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "203.0.113.5/32", Note: "desk"}}) {
		t.Errorf("Shared statics = %+v", got)
	}
	if !reflect.DeepEqual(report.Added.Static, []StaticEntry{{CIDR: "203.0.113.5/32", Note: "desk"}}) {
		t.Errorf("report = %+v", report)
	}
}

func assertMove(t *testing.T, to string) {
	t.Helper()
	cfg := moveCfg()
	flat := flatOf(t, cfg, Target{Rule: "R"})
	var report CopyReport
	op, _ := OpSourcesToTemplate(Target{Rule: "R"},
		SourceRefs{FQDNs: []string{"r.example.com"}, Statics: []string{"203.0.113.5/32"}}, to, "", true, &report)
	mustApply(t, cfg, op)
	if got := flatOf(t, cfg, Target{Rule: "R"}); !reflect.DeepEqual(got, flat) {
		t.Errorf("flattened = %v, want %v", got, flat)
	}
	r := ruleOf(cfg, "R")
	if containsString(fqdnNames(r.FQDNs), "r.example.com") || len(r.Static) != 2 {
		t.Errorf("R still holds the moved sources: %+v", r)
	}
	tpl := templateByID(t, cfg, to)
	if !containsString(fqdnNames(tpl.FQDNs), "r.example.com") || !containsStatic(tpl.Static, StaticEntry{CIDR: "203.0.113.5/32", Note: "desk"}) {
		t.Errorf("%s = %+v, want the moved sources with their note", to, tpl)
	}
}

func containsStatic(list []StaticEntry, e StaticEntry) bool {
	for _, x := range list {
		if x == e {
			return true
		}
	}
	return false
}

func TestMoveToAnAttachedTemplate(t *testing.T) { assertMove(t, "t_A") }

func TestMoveToANestedTemplate(t *testing.T) { assertMove(t, "t_N") }

func TestMoveRefusedForATemplateTheOwnerDoesNotReach(t *testing.T) {
	cfg := moveCfg()
	before := cloneConfig(cfg)
	var report CopyReport
	op, _ := OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "t_X", "", true, &report)
	wantErr(t, op(cfg), `move needs a template rule "R" uses: Elsewhere`)
	if !reflect.DeepEqual(cloneConfig(cfg), before) {
		t.Error("a refused move changed the config")
	}
	// Add has no such limit.
	op, _ = OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "t_X", "", false, &report)
	mustApply(t, cfg, op)
}

func TestMoveToANewTemplate(t *testing.T) {
	cfg := moveCfg()
	flat := flatOf(t, cfg, Target{Rule: "R"})
	var report CopyReport
	op, id := OpSourcesToTemplate(Target{Rule: "R"},
		SourceRefs{FQDNs: []string{"r.example.com"}, Statics: []string{"203.0.113.5/32"}}, "", "  Fresh ", true, &report)
	if id == "" {
		t.Fatal("no id for the new template")
	}
	mustApply(t, cfg, op)
	tpl := templateByID(t, cfg, id)
	if tpl.Name != "Fresh" || !reflect.DeepEqual(tpl.FQDNs, fq("r.example.com")) ||
		!reflect.DeepEqual(tpl.Static, []StaticEntry{{CIDR: "203.0.113.5/32", Note: "desk"}}) {
		t.Errorf("new template = %+v", tpl)
	}
	if r := ruleOf(cfg, "R"); !reflect.DeepEqual(r.Templates, []string{"t_A", id}) {
		t.Errorf("R templates = %v, want the new one attached", r.Templates)
	}
	if got := flatOf(t, cfg, Target{Rule: "R"}); !reflect.DeepEqual(got, flat) {
		t.Errorf("flattened = %v, want %v", got, flat)
	}
	// Add to a new template creates it and attaches nothing.
	cfg = moveCfg()
	op, id = OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "", "Fresh", false, &report)
	mustApply(t, cfg, op)
	if r := ruleOf(cfg, "R"); !reflect.DeepEqual(r.Templates, []string{"t_A"}) || !containsString(fqdnNames(r.FQDNs), "r.example.com") {
		t.Errorf("R = %+v, want it unchanged by an add", r)
	}
	if templateByID(t, cfg, id).Name != "Fresh" {
		t.Error("add did not create the template")
	}
	// The name rules of OpCreateTemplate apply.
	op, _ = OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "", "office", true, &report)
	wantErr(t, op(moveCfg()), `a template named "Office" already exists`)
	op, _ = OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "", "", true, &report)
	wantErr(t, op(moveCfg()), "to or new_name is required")
	op, _ = OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com"}}, "t_A", "Fresh", true, &report)
	wantErr(t, op(moveCfg()), "give to or new_name, not both")
}

func TestMoveOfASourceTheTemplateAlreadyHas(t *testing.T) {
	cfg := moveCfg()
	flat := flatOf(t, cfg, Target{Rule: "R"})
	office := templateByID(t, cfg, "t_A")
	var report CopyReport
	op, _ := OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"a.example.com"}}, "t_A", "", true, &report)
	mustApply(t, cfg, op)
	if got := templateByID(t, cfg, "t_A"); !reflect.DeepEqual(got, office) {
		t.Errorf("Office = %+v, want it unchanged", got)
	}
	if containsString(fqdnNames(ruleOf(cfg, "R").FQDNs), "a.example.com") {
		t.Error("a.example.com still an own source of R")
	}
	if !reflect.DeepEqual(report.AlreadyPresent.FQDNs, fq("a.example.com")) || len(report.Added.FQDNs) != 0 {
		t.Errorf("report = %+v", report)
	}
	if got := flatOf(t, cfg, Target{Rule: "R"}); !reflect.DeepEqual(got, flat) {
		t.Errorf("flattened = %v, want %v", got, flat)
	}
}

func TestATemplateReachedRefIsRefused(t *testing.T) {
	cfg := moveCfg()
	var report CopyReport
	for _, refs := range []SourceRefs{
		{FQDNs: []string{"n.example.com"}},
		{Statics: []string{"198.51.100.9/32"}},
		{Providers: []string{"fastly"}},
	} {
		op, _ := OpSourcesToTemplate(Target{Rule: "R"}, refs, "t_A", "", true, &report)
		if err := op(cloneConfig(cfg)); err == nil || !strings.HasPrefix(err.Error(), `not a source of rule "R": `) {
			t.Errorf("%+v: err = %v", refs, err)
		}
		if err := OpRemoveSources(Target{Rule: "R"}, refs)(cloneConfig(cfg)); err == nil || !strings.HasPrefix(err.Error(), `not a source of rule "R": `) {
			t.Errorf("remove %+v: err = %v", refs, err)
		}
	}
	err := OpRemoveSources(Target{Template: "t_A"}, SourceRefs{FQDNs: []string{"n.example.com"}})(cloneConfig(cfg))
	wantErr(t, err, `not a source of template "Office": n.example.com`)
	err = OpRemoveSources(Target{Rule: "R"}, SourceRefs{})(cloneConfig(cfg))
	wantErr(t, err, "no source selected")
}

func TestRemoveSourcesBatch(t *testing.T) {
	cfg := moveCfg()
	mustApply(t, cfg, OpRemoveSources(Target{Rule: "R"}, SourceRefs{
		FQDNs: []string{"r.example.com", "a.example.com"}, Providers: []string{"cloudflare"},
		Statics: []string{"203.0.113.5/32", "198.51.100.2/32"}}))
	r := ruleOf(cfg, "R")
	if len(r.FQDNs) != 0 || len(r.Providers) != 0 || !reflect.DeepEqual(r.Static, []StaticEntry{{CIDR: "198.51.100.1/32", Note: "lab"}}) {
		t.Errorf("R = %+v", r)
	}
	// One unknown ref refuses the whole batch.
	cfg = moveCfg()
	before := cloneConfig(cfg)
	err := OpRemoveSources(Target{Rule: "R"}, SourceRefs{FQDNs: []string{"r.example.com", "zz.example.com"}})(cfg)
	wantErr(t, err, `not a source of rule "R": zz.example.com`)
	if !reflect.DeepEqual(cloneConfig(cfg), before) {
		t.Error("a refused batch removed something")
	}
	// On a template.
	cfg = moveCfg()
	mustApply(t, cfg, OpRemoveSources(Target{Template: "t_N"}, SourceRefs{Statics: []string{"198.51.100.1/32"}}))
	if got := templateByID(t, cfg, "t_N").Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "198.51.100.2/32", Note: "theirs"}}) {
		t.Errorf("Nested statics = %+v", got)
	}
}

func TestStaticsKeepTheirNotes(t *testing.T) {
	for _, move := range []bool{false, true} {
		cfg := moveCfg()
		var report CopyReport
		op, _ := OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{Statics: []string{"203.0.113.5/32"}}, "t_A", "", move, &report)
		mustApply(t, cfg, op)
		if got := templateByID(t, cfg, "t_A").Static; !reflect.DeepEqual(got, []StaticEntry{{CIDR: "203.0.113.5/32", Note: "desk"}}) {
			t.Errorf("move %v: Office statics = %+v", move, got)
		}
	}
	// A static the template already has under another note keeps the
	// template's, and the conflict is reported.
	cfg := moveCfg()
	var report CopyReport
	op, _ := OpSourcesToTemplate(Target{Rule: "R"}, SourceRefs{Statics: []string{"198.51.100.2/32"}}, "t_N", "", true, &report)
	mustApply(t, cfg, op)
	want := []NoteConflict{{Kind: "static", Value: "198.51.100.2/32", Kept: "theirs", Discarded: "mine"}}
	if !reflect.DeepEqual(report.NoteConflicts, want) {
		t.Errorf("conflicts = %+v, want %+v", report.NoteConflicts, want)
	}
}

func TestSelfTargetAndCycleAreRefused(t *testing.T) {
	cfg := moveCfg()
	cfg.Templates[0].FQDNs = append(cfg.Templates[0].FQDNs, FQDNEntry{Name: "o.example.com"})
	var report CopyReport
	for _, move := range []bool{false, true} {
		op, _ := OpSourcesToTemplate(Target{Template: "t_A"}, SourceRefs{FQDNs: []string{"o.example.com"}}, "t_A", "", move, &report)
		wantErr(t, op(cloneConfig(cfg)), "Office is the source's own template")
	}
	// Nested attaching Office (which already uses Nested) would be a cycle:
	// refused through the store, and nothing absorbed either.
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	s := loadStore(t, string(raw))
	before := s.Snapshot()
	err = s.Apply(OpAttachAbsorb(Target{Template: "t_N"}, "t_A", SourceRefs{FQDNs: []string{"n.example.com"}}), "")
	if err == nil || !strings.Contains(err.Error(), "cycle") {
		t.Fatalf("err = %v, want a cycle refusal", err)
	}
	if !reflect.DeepEqual(s.Snapshot(), before) {
		t.Error("a refused attach changed the config")
	}
	// A move to a new template under a template already at the depth limit
	// would nest too deep: the graph check refuses it.
	deep := &Config{UnroutableCIDRs: []string{},
		Templates: []TemplateConfig{
			{ID: "t_1", Name: "One", Templates: []string{"t_2"}},
			{ID: "t_2", Name: "Two", Templates: []string{"t_3"}},
			{ID: "t_3", Name: "Three", Templates: []string{"t_4"}},
			{ID: "t_4", Name: "Four", FQDNs: fq("d.example.com")},
		},
		Rules: []RuleConfig{{RuleID: "D", Templates: []string{"t_1"}}}}
	op, _ := OpSourcesToTemplate(Target{Template: "t_4"}, SourceRefs{FQDNs: []string{"d.example.com"}}, "", "Five", true, &report)
	if err := op(deep); err == nil || !strings.Contains(err.Error(), "nested deeper than") {
		t.Errorf("err = %v, want a depth refusal", err)
	}
}

// Selecting everything on a large rule was quadratic, under the store's lock.
func TestBulkSelectionIsNotQuadratic(t *testing.T) {
	const n = 10000
	r := RuleConfig{RuleID: "r1", Templates: []string{"t_aaaaaaaaaa"}}
	var refs SourceRefs
	for i := range n {
		cidr, name := fmt.Sprintf("10.%d.%d.%d/32", i>>16, i>>8&255, i&255), fmt.Sprintf("h%d.example.com", i)
		r.Static, r.FQDNs = append(r.Static, StaticEntry{CIDR: cidr}), append(r.FQDNs, FQDNEntry{Name: name})
		refs.Statics, refs.FQDNs = append(refs.Statics, cidr), append(refs.FQDNs, name)
	}
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{r}, Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Office"}}}
	src, _ := ownSources(cfg, Target{Rule: "r1"})
	start := time.Now()
	if got, err := pickFrom(src, &SourcePick{FQDNs: refs.FQDNs, Statics: refs.Statics}, "x"); err != nil || len(got.FQDNs) != n || len(got.Static) != n {
		t.Fatalf("picked %d and %d: %v", len(got.FQDNs), len(got.Static), err)
	}
	op, _ := OpSourcesToTemplate(Target{Rule: "r1"}, refs, "t_aaaaaaaaaa", "", true, &CopyReport{})
	if err := op(cfg); err != nil {
		t.Fatal(err)
	}
	if len(cfg.Rules[0].FQDNs)+len(cfg.Rules[0].Static) != 0 || len(cfg.Templates[0].FQDNs) != n || len(cfg.Templates[0].Static) != n {
		t.Error("the move lost or left some source")
	}
	// Tens of milliseconds; the quadratic one took over ten seconds.
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("%d FQDNs and statics took %s", n, took)
	}
}
