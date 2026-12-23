package main

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// createTemplate applies OpCreateTemplate to cfg and returns the new id.
func createTemplate(t *testing.T, cfg *Config, name string) string {
	t.Helper()
	op, id := OpCreateTemplate(name)
	if err := op(cfg); err != nil {
		t.Fatalf("create %q: %v", name, err)
	}
	return id
}

func mustApply(t *testing.T, cfg *Config, op Op) {
	t.Helper()
	if err := op(cfg); err != nil {
		t.Fatalf("op: %v", err)
	}
}

func templateByID(t *testing.T, cfg *Config, id string) TemplateConfig {
	t.Helper()
	for _, tpl := range cfg.Templates {
		if tpl.ID == id {
			return tpl
		}
	}
	t.Fatalf("template %q not found", id)
	return TemplateConfig{}
}

func TestCreateTemplateGeneratesAnID(t *testing.T) {
	cfg := &Config{}
	format := regexp.MustCompile(`^t_[a-z2-7]{10}$`)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		id := createTemplate(t, cfg, fmt.Sprintf("Set %d", i))
		if !format.MatchString(id) {
			t.Errorf("id %q does not match %s", id, format)
		}
		if seen[id] {
			t.Errorf("id %q generated twice", id)
		}
		seen[id] = true
	}
	if got := templateByID(t, cfg, cfg.Templates[0].ID); got.Name != "Set 0" {
		t.Errorf("name = %q, want %q", got.Name, "Set 0")
	}
}

func TestTemplateNamesAreUniqueCaseInsensitively(t *testing.T) {
	cfg := &Config{}
	id := createTemplate(t, cfg, "Lavoro")
	op, _ := OpCreateTemplate("  lavoro ")
	if err := op(cfg); err == nil || !strings.Contains(err.Error(), "already exists") {
		t.Errorf("duplicate create: err = %v, want an already-exists error", err)
	}
	other := createTemplate(t, cfg, "Casa")
	if err := OpRenameTemplate(other, "LAVORO")(cfg); err == nil {
		t.Error("rename onto another template's name succeeded, want an error")
	}
	// Renaming a template to a new spelling of its own name is allowed.
	mustApply(t, cfg, OpRenameTemplate(id, "LAVORO"))
	if got := templateByID(t, cfg, id).Name; got != "LAVORO" {
		t.Errorf("name = %q, want LAVORO", got)
	}
	if err := OpRenameTemplate("t_missing000", "X")(cfg); err == nil {
		t.Error("rename of an unknown template succeeded, want an error")
	}
}

func TestTemplateNameRules(t *testing.T) {
	for name, want := range map[string]string{
		"":                      "empty",
		"   ":                   "empty",
		strings.Repeat("a", 61): "limit",
		"tab\there":             "control",
		"line\nbreak":           "control",
		"\xff":                  "UTF-8",
	} {
		op, _ := OpCreateTemplate(name)
		if err := op(&Config{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("name %q: err = %v, want it to mention %q", name, err, want)
		}
	}
	cfg := &Config{}
	id := createTemplate(t, cfg, "  "+strings.Repeat("è", 60)+"  ")
	if got := templateByID(t, cfg, id).Name; got != strings.Repeat("è", 60) {
		t.Errorf("name = %q, want it trimmed and 60 characters accepted", got)
	}
}

func TestAttachRefusesAnUnknownTemplate(t *testing.T) {
	cfg := &Config{}
	if err := OpAttachTemplate(Target{Rule: "r1"}, "t_nope000000")(cfg); err == nil {
		t.Error("attach of an unknown id to a rule succeeded")
	}
	a := createTemplate(t, cfg, "A")
	if err := OpAttachTemplate(Target{Template: a}, "t_nope000000")(cfg); err == nil {
		t.Error("attach of an unknown id to a template succeeded")
	}
	// Attaching creates the rule entry, as adding an FQDN does.
	mustApply(t, cfg, OpAttachTemplate(Target{Rule: "r1"}, a))
	if len(cfg.Rules) != 1 || cfg.Rules[0].RuleID != "r1" || len(cfg.Rules[0].Templates) != 1 {
		t.Fatalf("rules = %+v, want r1 referencing %s", cfg.Rules, a)
	}
	if err := OpAttachTemplate(Target{Rule: "r1"}, a)(cfg); err == nil {
		t.Error("attaching twice succeeded, want an error")
	}
	mustApply(t, cfg, OpDetachTemplate(Target{Rule: "r1"}, a))
	if len(cfg.Rules[0].Templates) != 0 {
		t.Errorf("templates after detach = %v", cfg.Rules[0].Templates)
	}
	if err := OpDetachTemplate(Target{Rule: "r1"}, a)(cfg); err == nil {
		t.Error("detaching a template not attached succeeded, want an error")
	}
}

func TestTargetNamesExactlyOne(t *testing.T) {
	cfg := &Config{}
	a := createTemplate(t, cfg, "A")
	if err := OpAddFQDN(Target{}, "a.example.com", "")(cfg); err == nil || err.Error() != "rule_id is empty" {
		t.Errorf("no target: err = %v, want rule_id is empty", err)
	}
	if err := OpAddFQDN(Target{Rule: "r1", Template: a}, "a.example.com", "")(cfg); err == nil {
		t.Error("a target naming both a rule and a template was accepted")
	}
}

func TestAttachRefusesACycle(t *testing.T) {
	cfg := &Config{}
	lavoro := createTemplate(t, cfg, "Lavoro")
	amm := createTemplate(t, cfg, "Lavoro Amm")
	mustApply(t, cfg, OpAttachTemplate(Target{Template: lavoro}, amm))
	err := OpAttachTemplate(Target{Template: amm}, lavoro)(cfg)
	if err == nil {
		t.Fatal("closing a cycle succeeded")
	}
	if !strings.Contains(err.Error(), "Lavoro → Lavoro Amm → Lavoro") {
		t.Errorf("err = %q, want it to name the path", err)
	}
	self := &Config{}
	x := createTemplate(t, self, "X")
	if err := OpAttachTemplate(Target{Template: x}, x)(self); err == nil || !strings.Contains(err.Error(), "X → X") {
		t.Errorf("self reference: err = %v, want X → X", err)
	}
}

func TestDepthOverFourIsRefused(t *testing.T) {
	cfg := &Config{}
	var chain []string
	for i := 1; i <= 5; i++ {
		chain = append(chain, createTemplate(t, cfg, fmt.Sprintf("T%d", i)))
	}
	// T1 → T2 → T3 → T4: four templates from a rule.
	for i := 0; i < 3; i++ {
		mustApply(t, cfg, OpAttachTemplate(Target{Template: chain[i]}, chain[i+1]))
	}
	mustApply(t, cfg, OpAttachTemplate(Target{Rule: "r1"}, chain[0]))
	// A fifth level under a chain already attached is refused.
	err := OpAttachTemplate(Target{Template: chain[3]}, chain[4])(cfg)
	if err == nil || !strings.Contains(err.Error(), "T1 → T2 → T3 → T4 → T5") {
		t.Errorf("fifth level: err = %v, want a depth error naming the chain", err)
	}
	// So is attaching a five-deep chain to a rule.
	deep := &Config{}
	chain = nil
	for i := 1; i <= 5; i++ {
		chain = append(chain, createTemplate(t, deep, fmt.Sprintf("T%d", i)))
	}
	for i := 0; i < 4; i++ {
		mustApply(t, deep, OpAttachTemplate(Target{Template: chain[i]}, chain[i+1]))
	}
	if err := OpAttachTemplate(Target{Rule: "r1"}, chain[0])(deep); err == nil {
		t.Error("attaching a five-deep chain to a rule succeeded")
	}
	if err := OpAttachTemplate(Target{Rule: "r1"}, chain[1])(deep); err != nil {
		t.Errorf("attaching a four-deep chain: %v", err)
	}
}

func TestDeleteRefusesAReferencedTemplate(t *testing.T) {
	cfg := &Config{}
	amm := createTemplate(t, cfg, "Lavoro Amm")
	lavoro := createTemplate(t, cfg, "Lavoro")
	mustApply(t, cfg, OpAttachTemplate(Target{Template: lavoro}, amm))
	mustApply(t, cfg, OpAttachTemplate(Target{Rule: "office"}, amm))
	err := OpDeleteTemplate(amm)(cfg)
	if err == nil {
		t.Fatal("deleting a referenced template succeeded")
	}
	for _, want := range []string{`rule "office"`, `template "Lavoro"`} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("err = %q, want it to list %s", err, want)
		}
	}
}

func TestDeleteUnreferencedTemplate(t *testing.T) {
	cfg := &Config{}
	a := createTemplate(t, cfg, "A")
	b := createTemplate(t, cfg, "B")
	mustApply(t, cfg, OpDeleteTemplate(a))
	if len(cfg.Templates) != 1 || cfg.Templates[0].ID != b {
		t.Errorf("templates = %+v, want only B", cfg.Templates)
	}
	if err := OpDeleteTemplate(a)(cfg); err == nil {
		t.Error("deleting a missing template succeeded")
	}
}

func TestTemplateSourceOpsMirrorRuleOps(t *testing.T) {
	cfg := &Config{UnroutableCIDRs: []string{"192.168.0.0/16"}}
	id := createTemplate(t, cfg, "Lavoro")
	tg := Target{Template: id}

	mustApply(t, cfg, OpAddFQDN(tg, " ufficio.example.net ", ""))
	if err := OpAddFQDN(tg, "ufficio.example.net", "")(cfg); err == nil || !strings.Contains(err.Error(), `already present in template "Lavoro"`) {
		t.Errorf("duplicate fqdn: err = %v", err)
	}
	if err := OpAddFQDN(tg, "not a name", "")(cfg); err == nil {
		t.Error("invalid fqdn accepted")
	}
	mustApply(t, cfg, OpAddProvider(tg, "cloudflare"))
	if err := OpAddProvider(tg, "cloudflare")(cfg); err == nil {
		t.Error("duplicate provider accepted")
	}
	if err := OpAddProvider(tg, "fastly-unknown")(cfg); err == nil {
		t.Error("unknown provider accepted")
	}
	op, canonical := OpAddStatic(tg, "10.20.0.7", "linea backup")
	mustApply(t, cfg, op)
	if canonical != "10.20.0.7/32" {
		t.Errorf("canonical = %q", canonical)
	}
	if op, _ := OpAddStatic(tg, "10.20.0.7/32", ""); op(cfg) == nil {
		t.Error("duplicate static accepted")
	}
	if op, _ := OpAddStatic(tg, "192.168.1.0/24", ""); op(cfg) == nil {
		t.Error("unroutable static accepted")
	}
	if op, _ := OpAddStatic(tg, "10.0.0.0/4", ""); op(cfg) == nil {
		t.Error("static wider than the floor accepted")
	}
	got := templateByID(t, cfg, id)
	if len(got.FQDNs) != 1 || got.FQDNs[0].Name != "ufficio.example.net" ||
		len(got.Providers) != 1 || len(got.Static) != 1 || got.Static[0] != (StaticEntry{CIDR: "10.20.0.7/32", Note: "linea backup"}) {
		t.Fatalf("template = %+v", got)
	}
	if len(cfg.Rules) != 0 {
		t.Errorf("a template edit created rules: %+v", cfg.Rules)
	}

	mustApply(t, cfg, OpRemoveFQDN(tg, "ufficio.example.net"))
	mustApply(t, cfg, OpRemoveProvider(tg, "cloudflare"))
	mustApply(t, cfg, OpRemoveStatic(tg, "10.20.0.7"))
	for name, op := range map[string]Op{
		"fqdn":     OpRemoveFQDN(tg, "ufficio.example.net"),
		"provider": OpRemoveProvider(tg, "cloudflare"),
		"static":   OpRemoveStatic(tg, "10.20.0.7"),
	} {
		if err := op(cfg); err == nil || !strings.Contains(err.Error(), "not found") {
			t.Errorf("removing a missing %s: err = %v", name, err)
		}
	}
	if err := OpAddFQDN(Target{Template: "t_missing000"}, "a.example.com", "")(cfg); err == nil {
		t.Error("an edit on an unknown template succeeded")
	}
}

func TestSetStaticNoteChangesOnlyTheNote(t *testing.T) {
	cfg := &Config{}
	id := createTemplate(t, cfg, "A")
	for _, tg := range []Target{{Rule: "r1"}, {Template: id}} {
		op, _ := OpAddStatic(tg, "10.0.0.0/24", "old")
		mustApply(t, cfg, op)
		op, _ = OpAddStatic(tg, "10.1.0.1", "other")
		mustApply(t, cfg, op)
		mustApply(t, cfg, OpSetSourceNote(tg, "static", "10.0.0.5/24", "  new note "))
		refs, err := sourcesOf(cfg, tg, false)
		if err != nil {
			t.Fatal(err)
		}
		want := []StaticEntry{{CIDR: "10.0.0.0/24", Note: "new note"}, {CIDR: "10.1.0.1/32", Note: "other"}}
		if fmt.Sprint(*refs.Static) != fmt.Sprint(want) {
			t.Errorf("%+v: statics = %+v, want %+v", tg, *refs.Static, want)
		}
		if err := OpSetSourceNote(tg, "static", "10.9.0.0/24", "x")(cfg); err == nil {
			t.Errorf("%+v: note on a missing static succeeded", tg)
		}
		if err := OpSetSourceNote(tg, "static", "10.0.0.0/24", "bad\x01")(cfg); err == nil {
			t.Errorf("%+v: a control character was accepted", tg)
		}
	}
}

func TestSaveWritesTheCurrentSchemaWithTemplates(t *testing.T) {
	s := loadStore(t, noUnroutable)
	op, id := OpCreateTemplate("Lavoro")
	if err := s.applyOp(op); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Schema    int              `json:"schema"`
		Templates []TemplateConfig `json:"templates"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Schema != CurrentSchema {
		t.Errorf("saved schema = %d, want %d", raw.Schema, CurrentSchema)
	}
	if len(raw.Templates) != 1 || raw.Templates[0].ID != id || raw.Templates[0].Name != "Lavoro" {
		t.Errorf("saved templates = %+v", raw.Templates)
	}
}

// A config without templates gains no "templates" key, on the config or on a
// rule: absent and empty mean the same.
func TestTemplatesKeyIsOmittedWhenEmpty(t *testing.T) {
	s := loadStore(t, `{"rules":[{"rule_id":"default","fqdns":["a.example.com"]}]}`)
	if err := s.SetInterval(120); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(s.path)
	if strings.Contains(string(data), `"templates"`) {
		t.Errorf("saved config carries a templates key:\n%s", data)
	}
}

// Cycles, unknown ids and depth are the runtime's to report (rules frozen or
// errors listed), never a reason to refuse to start.
func TestLoadToleratesACycleAndAnUnknownID(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"rules":[{"rule_id":"r1","fqdns":[],"templates":["t_aaaaaaaaaa","t_gone000000"]}],
		"templates":[{"id":"t_aaaaaaaaaa","name":"A","templates":["t_bbbbbbbbbb"]},{"id":"t_bbbbbbbbbb","name":"B","templates":["t_aaaaaaaaaa"]}]}`))
	if err != nil {
		t.Fatalf("load: %v, want a cycle and an unknown id tolerated", err)
	}
	if err := validateTemplateGraph(cfg); err == nil {
		t.Error("validateTemplateGraph found nothing wrong")
	}
}

func TestLoadValidatesAndCanonicalisesTemplateSources(t *testing.T) {
	for name, content := range map[string]string{
		"fqdn":     `{"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","fqdns":["static"]}]}`,
		"provider": `{"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","providers":["static"]}]}`,
		"empty":    `{"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","providers":[" "]}]}`,
	} {
		if _, err := LoadConfig(writeTempConfig(t, content)); err == nil {
			t.Errorf("%s: load succeeded, want an error", name)
		}
	}
	cfg, err := LoadConfig(writeTempConfig(t, `{"unroutable_cidrs":[],"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","static":[{"cidr":"10.0.0.5/24"},{"cidr":"10.0.0.x"}]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Templates[0].Static; got[0].CIDR != "10.0.0.0/24" || got[1].CIDR != "10.0.0.x" {
		t.Errorf("statics = %+v, want canonical and unparseable kept", got)
	}
	// Too new: neither validated nor canonicalised.
	tooNew := fmt.Sprintf(`{"schema":%d,"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","fqdns":["static"],"static":[{"cidr":"10.0.0.5/24"}]}]}`, CurrentSchema+1)
	cfg, err = LoadConfig(writeTempConfig(t, tooNew))
	if err != nil {
		t.Fatalf("too new: %v", err)
	}
	if cfg.Templates[0].Static[0].CIDR != "10.0.0.5/24" {
		t.Errorf("too-new static canonicalised: %+v", cfg.Templates[0].Static)
	}
}

// A template edit on a config whose graph a hand edit already broke must still
// go through when it adds no new problem, or the operator could not repair it.
func TestATemplateEditOnABrokenGraphIsRefusedOnlyForNewProblems(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"rules":[{"rule_id":"r1","fqdns":[],"templates":["t_gone000000","t_aaaaaaaaaa"]}],
		"templates":[{"id":"t_aaaaaaaaaa","name":"A","templates":["t_bbbbbbbbbb"]},{"id":"t_bbbbbbbbbb","name":"B","templates":["t_aaaaaaaaaa"]},{"id":"t_cccccccccc","name":"C"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, cfg, OpAddFQDN(Target{Template: "t_aaaaaaaaaa"}, "a.example.com", ""))
	mustApply(t, cfg, OpDetachTemplate(Target{Rule: "r1"}, "t_gone000000"))
	mustApply(t, cfg, OpDetachTemplate(Target{Template: "t_bbbbbbbbbb"}, "t_aaaaaaaaaa"))
	if err := validateTemplateGraph(cfg); err != nil {
		t.Errorf("after the repair: %v", err)
	}
	if err := OpAttachTemplate(Target{Template: "t_cccccccccc"}, "t_cccccccccc")(cfg); err == nil {
		t.Error("a new cycle was accepted")
	}
}

func TestStoreApplyOpLeavesTheConfigOnRefusal(t *testing.T) {
	s := loadStore(t, noUnroutable)
	op, a := OpCreateTemplate("A")
	if err := s.applyOp(op); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(s.path)
	if err := s.applyOp(OpAttachTemplate(Target{Template: a}, a)); err == nil {
		t.Fatal("self reference accepted")
	}
	if after, _ := os.ReadFile(s.path); string(after) != string(before) {
		t.Error("a refused op changed the file")
	}
	if got := s.Snapshot().Templates[0].Templates; len(got) != 0 {
		t.Errorf("a refused op changed the config: %v", got)
	}
}

func TestTooNewConfigRefusesTemplateOps(t *testing.T) {
	s := loadStore(t, tooNewConfig())
	op, _ := OpCreateTemplate("A")
	if err := s.applyOp(op); err != ErrConfigTooNew {
		t.Errorf("err = %v, want ErrConfigTooNew", err)
	}
}

// s.cfg is the published config: replacing it anywhere but update would skip
// the too-new refusal and the save, and taking the write lock anywhere else
// would invite a second write path. beginJob and endJob take it to exclude a
// confirmation from a running job, and like everything else assign no config.
func TestOnlyUpdateAssignsTheConfig(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok {
				continue
			}
			where := name + ": " + fn.Name.Name
			if isStoreUpdate(fn) {
				found["update"] = true
				continue
			}
			isConstructor := fn.Recv == nil && fn.Name.Name == "NewConfigStore"
			if isConstructor {
				found["NewConfigStore"] = true
			}
			recv := storeReceiver(fn)
			holdsForJob := recv != "" && (fn.Name.Name == "beginJob" || fn.Name.Name == "endJob")
			if holdsForJob {
				found[fn.Name.Name] = true
			}
			ast.Inspect(fn, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.AssignStmt:
					for _, lhs := range n.Lhs {
						if sel, ok := lhs.(*ast.SelectorExpr); ok && sel.Sel.Name == "cfg" {
							t.Errorf("%s assigns .cfg; only update may", where)
						}
					}
				case *ast.CompositeLit:
					if id, ok := n.Type.(*ast.Ident); ok && id.Name == "ConfigStore" && !isConstructor {
						t.Errorf("%s builds a ConfigStore; only NewConfigStore may", where)
					}
				case *ast.CallExpr:
					if recv != "" && !holdsForJob && isLockCall(n, recv) {
						t.Errorf("%s takes s.mu.Lock; only update may", where)
					}
				}
				return true
			})
		}
	}
	for _, name := range []string{"update", "NewConfigStore", "beginJob", "endJob"} {
		if !found[name] {
			t.Errorf("%s not found: the exemption no longer matches the code", name)
		}
	}
}

// storeReceiver returns the receiver name of a ConfigStore method, or "".
func storeReceiver(fn *ast.FuncDecl) string {
	if fn.Recv == nil || len(fn.Recv.List) != 1 || len(fn.Recv.List[0].Names) != 1 {
		return ""
	}
	typ := fn.Recv.List[0].Type
	if star, ok := typ.(*ast.StarExpr); ok {
		typ = star.X
	}
	if id, ok := typ.(*ast.Ident); !ok || id.Name != "ConfigStore" {
		return ""
	}
	return fn.Recv.List[0].Names[0].Name
}

// isLockCall reports whether call is recv.mu.Lock().
func isLockCall(call *ast.CallExpr, recv string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != "Lock" {
		return false
	}
	mu, ok := sel.X.(*ast.SelectorExpr)
	if !ok || mu.Sel.Name != "mu" {
		return false
	}
	id, ok := mu.X.(*ast.Ident)
	return ok && id.Name == recv
}

// Each template reached too deep is its own problem: a new branch under a
// chain a hand edit already left too deep is refused, not mistaken for the old
// problem.
func TestANewTooDeepBranchIsRefusedOnAnAlreadyTooDeepConfig(t *testing.T) {
	var tpls []string
	ref := func(id, child string) string {
		if child == "" {
			return fmt.Sprintf(`{"id":%q,"name":%q}`, id, id)
		}
		return fmt.Sprintf(`{"id":%q,"name":%q,"templates":[%q]}`, id, id, child)
	}
	ids := func(prefix string) []string {
		var out []string
		for i := 1; i <= 5; i++ {
			out = append(out, fmt.Sprintf("t_%s%09d", prefix, i))
		}
		return out
	}
	for _, chain := range [][]string{ids("a"), ids("b")} {
		for i, id := range chain {
			child := ""
			if i+1 < len(chain) {
				child = chain[i+1]
			}
			tpls = append(tpls, ref(id, child))
		}
	}
	a, b := ids("a"), ids("b")
	cfg, err := LoadConfig(writeTempConfig(t, fmt.Sprintf(`{"rules":[{"rule_id":"r1","fqdns":[],"templates":[%q]}],"templates":[%s]}`,
		a[0], strings.Join(tpls, ","))))
	if err != nil {
		t.Fatal(err)
	}
	if validateTemplateGraph(cfg) == nil {
		t.Fatal("fixture is not too deep")
	}
	if err := OpAttachTemplate(Target{Template: a[0]}, b[0])(cfg); err == nil {
		t.Error("a new six-template path under an already too-deep chain was accepted")
	}
}

// A template whose only referrer is itself is not "in use": deleting it is
// also how that cycle is repaired.
func TestDeleteATemplateReferencingOnlyItself(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"rules":[],"templates":[{"id":"t_aaaaaaaaaa","name":"A","templates":["t_aaaaaaaaaa"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	mustApply(t, cfg, OpDeleteTemplate("t_aaaaaaaaaa"))
	if len(cfg.Templates) != 0 {
		t.Errorf("templates = %+v, want none", cfg.Templates)
	}
}

func TestANewCycleIsRefusedBesideAnExistingOne(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"rules":[],"templates":[
		{"id":"t_aaaaaaaaaa","name":"A","templates":["t_bbbbbbbbbb"]},{"id":"t_bbbbbbbbbb","name":"B","templates":["t_aaaaaaaaaa"]},
		{"id":"t_dddddddddd","name":"D","templates":["t_eeeeeeeeee"]},{"id":"t_eeeeeeeeee","name":"E"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	err = OpAttachTemplate(Target{Template: "t_eeeeeeeeee"}, "t_dddddddddd")(cfg)
	if err == nil || !strings.Contains(err.Error(), "D → E → D") {
		t.Errorf("err = %v, want the new cycle D → E → D refused", err)
	}
}

func TestAddStaticSeesAPaddedHandEditedTargetEntry(t *testing.T) {
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r", Static: []StaticEntry{{CIDR: " 203.0.113.7 ", Note: "hand"}}}}}
	op, canonical := OpAddStatic(Target{Rule: "r"}, "203.0.113.7", "again")
	if canonical != "203.0.113.7/32" {
		t.Fatalf("canonical = %q", canonical)
	}
	err := op(cfg)
	if err == nil || !strings.Contains(err.Error(), "already present") {
		t.Fatalf("err = %v, want already present", err)
	}
	if len(cfg.Rules[0].Static) != 1 {
		t.Errorf("statics = %+v, want the one entry", cfg.Rules[0].Static)
	}
}

func TestCreateTemplateRefusesAClaimedID(t *testing.T) {
	cfg := &Config{Templates: []TemplateConfig{{ID: "t_taken", Name: "A"}}}
	err := createTemplateAs("B", "t_taken")(cfg)
	if err == nil || !strings.Contains(err.Error(), "already in use") {
		t.Errorf("err = %v", err)
	}
	if err := claimTemplateID(cfg, "t_free"); err != nil {
		t.Errorf("free id refused: %v", err)
	}
}

// The config holds at most MaxTemplates templates: a file is capped on its own
// (MaxImportTemplates), so a series of imports, copies or new templates is
// what this bounds, and with it what every later graph check walks. A config
// already past the cap (a hand edit) keeps working: only growth is refused.
func TestTemplatesInTheConfigAreCapped(t *testing.T) {
	full := func(n int) *Config {
		cfg := &Config{Schema: CurrentSchema}
		for i := 0; i < n; i++ {
			cfg.Templates = append(cfg.Templates, TemplateConfig{ID: fmt.Sprintf("t_%010d", i), Name: fmt.Sprintf("T%d", i)})
		}
		return cfg
	}
	want := fmt.Sprintf("the config is limited to %d templates", MaxTemplates)

	cfg := full(MaxTemplates - 1)
	createTemplate(t, cfg, "Last one")
	op, _ := OpCreateTemplate("One too many")
	if err := op(cfg); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("create past the cap: err = %v", err)
	}

	// An import that would cross the cap is refused whole.
	cfg = full(MaxTemplates - 1)
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("a"), Name: "A", FQDNs: fq("a.example.com")},
		{ID: tid("b"), Name: "B", FQDNs: fq("b.example.com")},
	}
	var rep ImportReport
	if err := OpImportTemplates(file, nil, &rep)(cfg); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("import past the cap: err = %v", err)
	}

	// Past the cap already: an edit that adds no template still saves.
	cfg = full(MaxTemplates + 1)
	if err := OpRenameTemplate(cfg.Templates[0].ID, "Renamed")(cfg); err != nil {
		t.Errorf("rename on an over-cap config: %v", err)
	}
	op, _ = OpCreateTemplate("Another")
	if err := op(cfg); err == nil {
		t.Error("create on an over-cap config was accepted")
	}
}

// The graph check reads each reference a fixed number of times. It used to
// search the graph once per reference, and a 1 MiB file of nested templates
// then held the config's lock for seconds, on the import and on every later
// template edit. Counted in allocations, which do not depend on the machine.
func TestTheGraphCheckDoesNotGrowWithEveryReference(t *testing.T) {
	cfg := &Config{Rules: []RuleConfig{{RuleID: "r"}}}
	const n = 300
	for i := 0; i < n; i++ {
		tpl := TemplateConfig{ID: fmt.Sprintf("t%d", i), Name: fmt.Sprintf("T%d", i)}
		for j := i + 1; j < n && j <= i+20; j++ {
			tpl.Templates = append(tpl.Templates, fmt.Sprintf("t%d", j))
		}
		cfg.Templates = append(cfg.Templates, tpl)
	}
	allocs := testing.AllocsPerRun(3, func() {
		if problems := templateGraphProblems(cfg); len(problems) != 0 {
			t.Fatalf("problems: %v", problems[0].err)
		}
	})
	if allocs > 20*n {
		t.Errorf("%.0f allocations for %d templates with 20 references each", allocs, n)
	}
}
