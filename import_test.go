package main

import (
	"crypto/sha256"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
)

func TestParseRefusesStructuralFaults(t *testing.T) {
	good := `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"scope":"all"}`
	cases := []struct {
		name string
		body []byte
		want string
	}{
		{"too large", append([]byte(good[:len(good)-1]+`,"x":"`), append([]byte(strings.Repeat("a", MaxImportBytes)), []byte(`"}`)...)...), "larger than 1 MiB"},
		{"exactly one byte over", []byte(strings.Repeat(" ", MaxImportBytes+1)), "larger than 1 MiB"},
		{"not json", []byte(`not json`), "not valid JSON"},
		{"json but not an object", []byte(`[1,2]`), "not valid JSON"},
		{"empty", []byte(``), "not valid JSON"},
		{"missing format", []byte(`{"version":1,"schema":3}`), "not an fqdn-whitelist-sync export"},
		{"wrong format", []byte(`{"format":"other","version":1,"schema":3}`), "not an fqdn-whitelist-sync export"},
		{"missing version", []byte(`{"format":"fqdn-whitelist-sync-export","schema":3}`), "unsupported export version"},
		{"wrong version", []byte(`{"format":"fqdn-whitelist-sync-export","version":2,"schema":3}`), "unsupported export version"},
		{"newer schema", []byte(fmt.Sprintf(`{"format":"fqdn-whitelist-sync-export","version":1,"schema":%d}`, CurrentSchema+1)), "the file was written by a newer version of this plugin"},
	}
	for _, c := range cases {
		_, err := ParseImport(c.body)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
	for _, c := range []struct{ name, body, want string }{
		{"templates string", `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"templates":"x"}`, "expected structure: templates"},
		{"rules object", `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"rules":{}}`, "expected structure: rules"},
		{"version string", `{"format":"fqdn-whitelist-sync-export","version":"1","schema":3}`, "expected structure: version"},
		{"schema string", `{"format":"fqdn-whitelist-sync-export","version":1,"schema":"3"}`, "expected structure: schema"},
		{"truncated", good[:len(good)-5], "not valid JSON"},
	} {
		_, err := ParseImport([]byte(c.body))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want containing %q", c.name, err, c.want)
		}
	}
	if _, err := ParseImport([]byte("\xef\xbb\xbf" + good)); err != nil {
		t.Errorf("a BOM is refused: %v", err)
	}
	if _, err := ParseImport([]byte(good)); err != nil {
		t.Fatalf("a valid header is refused: %v", err)
	}
	// Exactly 1 MiB is accepted.
	pad := strings.Repeat(" ", MaxImportBytes-len(good))
	if _, err := ParseImport([]byte(good + pad)); err != nil {
		t.Fatalf("1 MiB exactly is refused: %v", err)
	}
}

func TestParseIgnoresUnknownFields(t *testing.T) {
	f, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"scope":"templates","future":{"a":1},
		"templates":[{"id":"t1","name":"One","extra":true,"fqdns":["a.example.com"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.Templates) != 1 || f.Templates[0].Name != "One" || f.Scope != "templates" {
		t.Fatalf("parsed = %+v", f)
	}
}

func importFile() ExportFile {
	return ExportFile{Format: ExportFormat, Version: ExportVersion, Schema: CurrentSchema, Scope: "all"}
}

func TestSanitiseSkipsEveryInvalidValue(t *testing.T) {
	long := strings.Repeat("n", MaxTemplateNameChars+1)
	f := importFile()
	f.Templates = []TemplateConfig{
		{ID: "bad1", Name: "   "},
		{ID: "bad2", Name: long},
		{ID: "bad3", Name: "ctl\x07name"},
		{ID: "bad4", Name: "bad\xffutf"},
		{ID: "t1", Name: "Good",
			FQDNs:     fq("ok.example.com", "not a host", "*.example.com", ""),
			Providers: []string{"cloudflare", "nosuch", ReservedOwner},
			Static:    []StaticEntry{{CIDR: "10.0.0.0/4"}, {CIDR: "garbage"}, {CIDR: "192.0.2.5"}, {CIDR: "198.51.100.9/32"}, {CIDR: "10.1.2.3/32", Note: "ok"}},
		},
	}
	f.Rules = []ExportRule{{RuleID: "r1", FQDNs: fq("bad_host.example.com"), Providers: []string{"x"}, Static: []StaticEntry{{CIDR: "0.0.0.0/0"}}}}
	un, err := NewUnroutableSet([]string{"198.51.100.0/24"})
	if err != nil {
		t.Fatal(err)
	}
	out, skipped, _ := f.Sanitise(un)

	if len(out.Templates) != 1 || out.Templates[0].ID != "t1" {
		t.Fatalf("templates kept = %+v", out.Templates)
	}
	got := map[string]string{}
	for _, s := range skipped {
		got[s.Entry] = s.Reason
	}
	want := map[string]string{
		`"   "`:                "template name is empty",
		quoted(long):           fmt.Sprintf("template name is %d characters, the limit is %d", MaxTemplateNameChars+1, MaxTemplateNameChars),
		quoted("bad\xffutf"):   "template name is not valid UTF-8",
		quoted("ctl\x07name"):  "template name contains a control character (U+0007)",
		"not a host":           `invalid fqdn: "not a host"`,
		"*.example.com":        `invalid fqdn: "*.example.com"`,
		"":                     "fqdn is empty",
		"nosuch":               "unknown provider",
		ReservedOwner:          "unknown provider",
		"10.0.0.0/4":           "static 0.0.0.0/4 is wider than /8: refused",
		"garbage":              `invalid static "garbage": want an IP address or a CIDR (no wildcards, no zones)`,
		"198.51.100.9/32":      "static 198.51.100.9/32 overlaps unroutable_cidrs: refused",
		"bad_host.example.com": `invalid fqdn: "bad_host.example.com"`,
		"x":                    "unknown provider",
		"0.0.0.0/0":            "static 0.0.0.0/0 is wider than /8: refused",
	}
	for e, r := range want {
		if got[e] != r {
			t.Errorf("skip %q: reason %q, want %q", e, got[e], r)
		}
	}
	if len(skipped) != len(want) {
		t.Errorf("skipped %d entries, want %d: %+v", len(skipped), len(want), skipped)
	}
	tpl := out.Templates[0]
	if !reflect.DeepEqual(tpl.FQDNs, fq("ok.example.com")) || !reflect.DeepEqual(tpl.Providers, []string{"cloudflare"}) {
		t.Errorf("kept lists = %v %v", tpl.FQDNs, tpl.Providers)
	}
	if !reflect.DeepEqual(tpl.Static, []StaticEntry{{CIDR: "192.0.2.5/32"}, {CIDR: "10.1.2.3/32", Note: "ok"}}) {
		t.Errorf("kept statics = %+v", tpl.Static)
	}
	if len(out.Rules) != 1 || len(out.Rules[0].FQDNs) != 0 || len(out.Rules[0].Static) != 0 {
		t.Errorf("rule = %+v", out.Rules)
	}
}

func quoted(s string) string { return fmt.Sprintf("%q", s) }

func TestSanitiseKeepsValidValuesCanonical(t *testing.T) {
	f := importFile()
	f.Templates = []TemplateConfig{{ID: "t1", Name: "  Spaced  ", Templates: []string{"t2", "gone"},
		FQDNs: fq(" A.Example.com "), Static: []StaticEntry{{CIDR: " 10.1.2.3 "}, {CIDR: "::ffff:10.1.2.4"}, {CIDR: "10.1.2.3/32", Note: "dup"}}}}
	f.Rules = []ExportRule{{RuleID: "r1", Name: "Of\x00fice", Templates: []string{"t1"}, FQDNs: fq("b.example.com", "b.example.com"),
		Providers: []string{"cloudflare"}, Static: []StaticEntry{{CIDR: "10.9.0.0/16", Note: " keep &amp; <b> "}}}}
	f.Settings = &ExportSettings{IntervalSeconds: 90}
	out, skipped, shortened := f.Sanitise(nil)
	if len(skipped) != 0 || len(shortened) != 0 {
		t.Fatalf("skipped=%+v shortened=%v", skipped, shortened)
	}
	tp := out.Templates[0]
	if tp.Name != "Spaced" {
		t.Errorf("name = %q", tp.Name)
	}
	if !reflect.DeepEqual(tp.Templates, []string{"t2", "gone"}) {
		t.Errorf("references must be left for the merge: %v", tp.Templates)
	}
	if !reflect.DeepEqual(tp.Static, []StaticEntry{{CIDR: "10.1.2.3/32"}, {CIDR: "10.1.2.4/32"}}) {
		t.Errorf("statics = %+v", tp.Static)
	}
	r := out.Rules[0]
	if r.Name != "Of fice" {
		t.Errorf("rule name = %q", r.Name)
	}
	if !reflect.DeepEqual(r.FQDNs, fq("b.example.com")) {
		t.Errorf("fqdns = %v", r.FQDNs)
	}
	// A JSON note is not HTML: it is kept as written.
	if r.Static[0].Note != "keep &amp; <b>" {
		t.Errorf("note = %q", r.Static[0].Note)
	}
	if out.Settings == nil || out.Settings.IntervalSeconds != 90 || out.Scope != "all" {
		t.Errorf("settings/scope lost: %+v", out)
	}
	// The receiver is untouched.
	if f.Templates[0].Name != "  Spaced  " {
		t.Error("Sanitise mutated its receiver")
	}
}

func TestSanitiseShortensLongNotes(t *testing.T) {
	f := importFile()
	f.Rules = []ExportRule{{RuleID: "r1", Static: []StaticEntry{{CIDR: "10.2.0.1", Note: strings.Repeat("é", 250) + "\x01"}}}}
	out, skipped, shortened := f.Sanitise(nil)
	if len(skipped) != 0 {
		t.Fatalf("skipped = %+v", skipped)
	}
	if !reflect.DeepEqual(shortened, []string{"10.2.0.1/32"}) {
		t.Errorf("shortened = %v", shortened)
	}
	n := out.Rules[0].Static[0].Note
	if len([]rune(n)) != MaxNoteChars || !strings.HasSuffix(n, "…") {
		t.Errorf("note has %d runes: %q", len([]rune(n)), n)
	}
}

func TestSanitiseDefaultUnroutableBlocksDocumentationRange(t *testing.T) {
	un, _ := NewUnroutableSet(DefaultUnroutableCIDRs)
	f := importFile()
	f.Rules = []ExportRule{{RuleID: "r1", Static: []StaticEntry{{CIDR: "192.0.2.1"}}}}
	out, skipped, _ := f.Sanitise(un)
	if len(out.Rules[0].Static) != 0 || len(skipped) != 1 {
		t.Fatalf("out=%+v skipped=%+v", out.Rules, skipped)
	}
}

// ---- merging templates ------------------------------------------

func tid(c string) string { return "t_" + strings.Repeat(c, 10) }

func runImport(t *testing.T, cfg *Config, file ExportFile, ids []string) (ImportReport, error) {
	t.Helper()
	var rep ImportReport
	err := OpImportTemplates(file, ids, &rep)(cfg)
	return rep, err
}

func outcomes(rep ImportReport) map[string]string {
	m := map[string]string{}
	for _, it := range rep.Templates {
		m[it.FileID] = it.Outcome
	}
	return m
}

func TestImportingTwiceIsIdempotent(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("a"), Name: "Lavoro", FQDNs: fq("a.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		// Same content as the config's, lists in another order and spelled apart.
		{ID: tid("a"), Name: "Lavoro", FQDNs: fq("a.example.com")},
		{ID: tid("b"), Name: "Casa", Templates: []string{tid("a")}, FQDNs: fq("b.example.com", "c.example.com"),
			Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "ufficio"}}},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := outcomes(rep); got[tid("a")] != "identical" || got[tid("b")] != "added" {
		t.Fatalf("first run = %v", got)
	}
	if len(cfg.Templates) != 2 {
		t.Fatalf("templates = %d", len(cfg.Templates))
	}
	// Marshalled, so an edit made in place (a slice shared with the config)
	// still shows.
	snapshot := string(mustJSON(t, cfg))

	// Reorder the file's lists: sets compare equal.
	file.Templates[1].FQDNs = fq("c.example.com", "b.example.com")
	rep, err = runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range rep.Templates {
		if it.Outcome != "identical" || it.ID != it.FileID || it.NewName != "" {
			t.Errorf("second run: %+v", it)
		}
	}
	if len(rep.Templates) != 2 {
		t.Fatalf("second run reported %+v", rep.Templates)
	}
	if got := string(mustJSON(t, cfg)); got != snapshot {
		t.Fatalf("the second import changed the config:\n got %s\nwant %s", got, snapshot)
	}
	// A different note on a static is different content.
	file.Templates[1].Static[0].Note = "altro"
	rep, _ = runImport(t, cfg, file, nil)
	if outcomes(rep)[tid("b")] != "copied" {
		t.Errorf("a changed note is not a conflict: %v", outcomes(rep))
	}
}

func TestConflictingIDBecomesARewiredCopy(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("old.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("p"), Name: "Parent", Templates: []string{tid("m")}},
		{ID: tid("m"), Name: "Middle", Templates: []string{tid("c")}, FQDNs: fq("m.example.com")},
		{ID: tid("c"), Name: "Base", FQDNs: fq("new.example.com")},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	byFile := map[string]ImportedTemplate{}
	for _, it := range rep.Templates {
		byFile[it.FileID] = it
	}
	base := byFile[tid("c")]
	if base.Outcome != "copied" || base.ID == tid("c") || base.NewName != "Base (imported)" {
		t.Fatalf("base = %+v", base)
	}
	// Middle references a copy, so it differs from nothing in the config but
	// its id is new: added, and rewired.
	mid := byFile[tid("m")]
	par := byFile[tid("p")]
	if mid.Outcome != "added" || par.Outcome != "added" {
		t.Fatalf("mid=%+v par=%+v", mid, par)
	}
	idx := func(id string) TemplateConfig { return cfg.Templates[templateIndex(cfg, id)] }
	if got := idx(mid.ID).Templates; !reflect.DeepEqual(got, []string{base.ID}) {
		t.Errorf("middle refs %v, want the copy %s", got, base.ID)
	}
	if got := idx(par.ID).Templates; !reflect.DeepEqual(got, []string{mid.ID}) {
		t.Errorf("parent refs %v", got)
	}
	// The original is untouched.
	if got := idx(tid("c")); got.Name != "Base" || !reflect.DeepEqual(got.FQDNs, fq("old.example.com")) {
		t.Errorf("original changed: %+v", got)
	}
}

func TestCopyReferencingACopyIsRewired(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("a"), Name: "A", FQDNs: fq("1.example.com")},
		{ID: tid("b"), Name: "B", Templates: []string{tid("a")}},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("b"), Name: "B", Templates: []string{tid("a")}},
		{ID: tid("a"), Name: "A", FQDNs: fq("2.example.com")},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]ImportedTemplate{}
	for _, it := range rep.Templates {
		got[it.FileID] = it
	}
	if got[tid("a")].Outcome != "copied" || got[tid("b")].Outcome != "copied" {
		t.Fatalf("outcomes = %+v", got)
	}
	b := cfg.Templates[templateIndex(cfg, got[tid("b")].ID)]
	if !reflect.DeepEqual(b.Templates, []string{got[tid("a")].ID}) || b.Name != "B (imported)" {
		t.Errorf("copied B = %+v", b)
	}
	// File order is kept in the report.
	if rep.Templates[0].FileID != tid("b") {
		t.Errorf("report order = %+v", rep.Templates)
	}
}

func TestImportedNameCollisionIsSuffixed(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("a"), Name: "Lavoro"},
		{ID: tid("b"), Name: "Lavoro (imported)"},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{{ID: tid("c"), Name: "lavoro", FQDNs: fq("x.example.com")}}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	it := rep.Templates[0]
	if it.Outcome != "added" || it.ID != tid("c") || it.NewName != "lavoro (imported 2)" {
		t.Fatalf("it = %+v", it)
	}
	// Two file templates that clash with each other get consecutive suffixes.
	file.Templates = []TemplateConfig{
		{ID: tid("d"), Name: "Nuovo", FQDNs: fq("1.example.com")},
		{ID: tid("e"), Name: "NUOVO", FQDNs: fq("2.example.com")},
	}
	rep, _ = runImport(t, cfg, file, nil)
	if rep.Templates[0].NewName != "" || rep.Templates[1].NewName != "NUOVO (imported)" {
		t.Errorf("report = %+v", rep.Templates)
	}
	// A long name is cut so the suffixed one still fits.
	long := strings.Repeat("x", MaxTemplateNameChars)
	cfg.Templates = append(cfg.Templates, TemplateConfig{ID: tid("f"), Name: long})
	file.Templates = []TemplateConfig{{ID: tid("g"), Name: long, FQDNs: fq("3.example.com")}}
	rep, _ = runImport(t, cfg, file, nil)
	if n := len([]rune(rep.Templates[0].NewName)); n > MaxTemplateNameChars || !strings.HasSuffix(rep.Templates[0].NewName, " (imported)") {
		t.Errorf("long name = %q (%d)", rep.Templates[0].NewName, n)
	}
}

// Suffixes are given in file order, whatever order the references make the
// merge process them in: the first file template of a name is "(imported)",
// the next "(imported 2)", as the report lists them.
func TestCollisionSuffixesFollowFileOrder(t *testing.T) {
	// Added under new ids: X references Y, so Y is merged first.
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("a"), Name: "Same"}}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("x"), Name: "Same", Templates: []string{tid("y")}, FQDNs: fq("x.example.com")},
		{ID: tid("y"), Name: "same", FQDNs: fq("y.example.com")},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 2 || rep.Templates[0].NewName != "Same (imported)" || rep.Templates[1].NewName != "same (imported 2)" {
		t.Errorf("added: report = %+v", rep.Templates)
	}
	for _, it := range rep.Templates {
		if got := cfg.Templates[templateIndex(cfg, it.ID)].Name; got != it.NewName {
			t.Errorf("added: %s saved as %q, report says %q", it.FileID, got, it.NewName)
		}
	}

	// Copied over conflicting ids: the same order.
	cfg = &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("x"), Name: "Same", FQDNs: fq("old-x.example.com")},
		{ID: tid("y"), Name: "Other", FQDNs: fq("old-y.example.com")},
	}}
	file.Templates = []TemplateConfig{
		{ID: tid("x"), Name: "Same", Templates: []string{tid("y")}},
		{ID: tid("y"), Name: "Same", FQDNs: fq("y.example.com")},
	}
	rep, err = runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if outcomes(rep)[tid("x")] != "copied" || outcomes(rep)[tid("y")] != "copied" {
		t.Fatalf("copied: outcomes = %v", outcomes(rep))
	}
	if rep.Templates[0].NewName != "Same (imported)" || rep.Templates[1].NewName != "Same (imported 2)" {
		t.Errorf("copied: report = %+v", rep.Templates)
	}
	x := cfg.Templates[templateIndex(cfg, rep.Templates[0].ID)]
	if x.Name != "Same (imported)" || !reflect.DeepEqual(x.Templates, []string{rep.Templates[1].ID}) {
		t.Errorf("copied X = %+v", x)
	}
}

func TestUnknownReferenceIsDroppedWithAReason(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("k"), Name: "Known"}}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("a"), Name: "A", Templates: []string{tid("z"), tid("k"), ""}},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Templates[templateIndex(cfg, tid("a"))]
	if !reflect.DeepEqual(a.Templates, []string{tid("k")}) {
		t.Errorf("refs = %v", a.Templates)
	}
	var reasons []string
	for _, s := range rep.AllSkipped() {
		if s.Reason == "unknown template" {
			reasons = append(reasons, s.Entry)
		}
	}
	if !reflect.DeepEqual(reasons, []string{tid("z"), ""}) {
		t.Errorf("skipped = %+v", rep.AllSkipped())
	}
	// Running again does not pile up the reasons.
	var rep2 ImportReport
	op := OpImportTemplates(file, nil, &rep2)
	_ = op(&Config{Schema: CurrentSchema})
	n := len(rep2.AllSkipped())
	_ = op(&Config{Schema: CurrentSchema})
	if len(rep2.AllSkipped()) != n {
		t.Errorf("skipped grew from %d to %d on a second run", n, len(rep2.AllSkipped()))
	}
}

func TestReferenceToASanitisedAwayTemplateDoesNotResolveToTheConfig(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("b"), Name: "Same id in the config", FQDNs: fq("c.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("a"), Name: "A", Templates: []string{tid("b")}},
		{ID: tid("b"), Name: "  ", FQDNs: fq("f.example.com")}, // invalid name: Sanitise drops it
	}
	clean, skipped, _ := file.Sanitise(nil)
	if len(skipped) != 1 || len(clean.Templates) != 1 {
		t.Fatalf("sanitise: %+v %+v", clean.Templates, skipped)
	}
	rep, err := runImport(t, cfg, clean, nil)
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Templates[templateIndex(cfg, tid("a"))]
	if len(a.Templates) != 0 {
		t.Errorf("the reference resolved to the config's template: %v", a.Templates)
	}
	found := false
	for _, s := range rep.AllSkipped() {
		if s.Entry == tid("b") && s.Reason == "unknown template" {
			found = true
		}
	}
	if !found {
		t.Errorf("no unknown-template reason: %+v", rep.AllSkipped())
	}
}

func TestEmptyAndDuplicateFileIDsAreSkipped(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("d"), Name: "In config"}}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: "", Name: "No id"},
		{ID: tid("d"), Name: "Dup one", FQDNs: fq("1.example.com")},
		{ID: tid("d"), Name: "Dup two", FQDNs: fq("2.example.com")},
		{ID: tid("a"), Name: "Fine", Templates: []string{tid("d"), ""}},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 1 || rep.Templates[0].FileID != tid("a") {
		t.Fatalf("templates = %+v", rep.Templates)
	}
	want := map[string]string{
		`"No id"`:   "template id is empty",
		`"Dup one"`: "duplicate template id in the file",
		`"Dup two"`: "duplicate template id in the file",
	}
	for _, s := range rep.AllSkipped() {
		if r, ok := want[s.Entry]; ok && r == s.Reason {
			delete(want, s.Entry)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing skips %v in %+v", want, rep.AllSkipped())
	}
	// The reference to the duplicated id is unknown, not the config's template.
	if got := cfg.Templates[templateIndex(cfg, tid("a"))].Templates; len(got) != 0 {
		t.Errorf("refs = %v", got)
	}
}

func TestImportMintsAnIDWhenTheFilesIsNotOurs(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: "../../etc", Name: "Odd", FQDNs: fq("1.example.com")},
		{ID: tid("a"), Name: "Child", Templates: []string{"../../etc"}},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	odd := rep.Templates[0]
	if odd.Outcome != "added" || odd.ID == "../../etc" || !templateIDPattern.MatchString(odd.ID) {
		t.Fatalf("odd = %+v", odd)
	}
	if got := cfg.Templates[templateIndex(cfg, tid("a"))].Templates; !reflect.DeepEqual(got, []string{odd.ID}) {
		t.Errorf("child refs %v", got)
	}
}

func TestImportOnlyTheNamedTemplatesAndWhatTheyReach(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("a"), Name: "A", Templates: []string{tid("b")}},
		{ID: tid("b"), Name: "B"},
		{ID: tid("c"), Name: "C"},
	}
	rep, err := runImport(t, cfg, file, []string{tid("a")})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 2 || templateIndex(cfg, tid("c")) >= 0 {
		t.Fatalf("report = %+v templates = %+v", rep.Templates, cfg.Templates)
	}
	// An empty list names nothing.
	cfg2 := &Config{Schema: CurrentSchema}
	rep, _ = runImport(t, cfg2, file, []string{})
	if len(rep.Templates) != 0 || len(cfg2.Templates) != 0 {
		t.Errorf("empty ids imported %+v", rep.Templates)
	}
}

func TestImportRefusedWhenItWouldMakeACycle(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("a"), Name: "A"}}}
	file := importFile()
	// Two templates with new ids that reference each other.
	file.Templates = []TemplateConfig{
		{ID: tid("x"), Name: "X", Templates: []string{tid("y")}},
		{ID: tid("y"), Name: "Y", Templates: []string{tid("x")}},
	}
	before := append([]TemplateConfig(nil), cfg.Templates...)
	_, err := runImport(t, cfg, file, nil)
	if err == nil || !strings.Contains(err.Error(), "the file's templates form a cycle: X → Y → X") {
		t.Fatalf("err = %v", err)
	}
	if !reflect.DeepEqual(cfg.Templates, before) {
		t.Errorf("the config changed: %+v", cfg.Templates)
	}
}

func TestCycleThroughConflictingIDsIsRefused(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("a"), Name: "A", FQDNs: fq("local-a.example.com")},
		{ID: tid("b"), Name: "B", Templates: []string{tid("a")}, FQDNs: fq("local-b.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("a"), Name: "A", Templates: []string{tid("b")}, FQDNs: fq("file-a.example.com")},
		{ID: tid("b"), Name: "B", Templates: []string{tid("a")}, FQDNs: fq("file-b.example.com")},
	}
	before := append([]TemplateConfig(nil), cfg.Templates...)
	_, err := runImport(t, cfg, file, nil)
	if err == nil || !strings.Contains(err.Error(), "the file's templates form a cycle: A → B → A") {
		t.Fatalf("err = %v", err)
	}
	if !reflect.DeepEqual(cfg.Templates, before) {
		t.Errorf("the config changed: %+v", cfg.Templates)
	}
}

func TestReimportDoesNotPileUpCopies(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("old.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("new.example.com")},
		{ID: tid("p"), Name: "Parent", Templates: []string{tid("c")}},
	}
	first, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if first.Templates[0].Outcome != "copied" {
		t.Fatalf("first = %+v", first.Templates)
	}
	n := len(cfg.Templates)
	second, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if second.Templates[0].Outcome != "identical" || second.Templates[0].ID != first.Templates[0].ID {
		t.Errorf("second = %+v, first = %+v", second.Templates, first.Templates)
	}
	if second.Templates[1].Outcome != "identical" || second.Templates[1].ID != tid("p") {
		t.Errorf("parent on the second run = %+v", second.Templates[1])
	}
	if len(cfg.Templates) != n {
		t.Errorf("templates went from %d to %d", n, len(cfg.Templates))
	}
}

func TestDuplicateIDWithADroppedHolderSkipsTheOtherToo(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("d"), Name: "Good", FQDNs: fq("1.example.com")},
		{ID: tid("d"), Name: " ", FQDNs: fq("2.example.com")},
	}
	clean, _, _ := file.Sanitise(nil)
	rep, err := runImport(t, cfg, clean, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 0 || len(cfg.Templates) != 0 {
		t.Fatalf("imported %+v", rep.Templates)
	}
	if s := rep.AllSkipped(); len(s) != 1 || s[0].Reason != "duplicate template id in the file" {
		t.Errorf("skipped = %+v", s)
	}
}

func TestCallerSkippedSurvivesTheOpsRuns(t *testing.T) {
	var rep ImportReport
	file := importFile()
	file.Templates = []TemplateConfig{{ID: tid("a"), Name: "A", Templates: []string{tid("z")}}}
	op := OpImportTemplates(file, nil, &rep)
	rep.Skipped = append(rep.Skipped, Skipped{Entry: "mine", Reason: "r"})
	for i := 0; i < 2; i++ {
		if err := op(&Config{Schema: CurrentSchema}); err != nil {
			t.Fatal(err)
		}
	}
	rep.Skipped = nil // a caller may reset it
	rep.Skipped = append(rep.Skipped, Skipped{Entry: "again", Reason: "r"})
	_ = op(&Config{Schema: CurrentSchema})
	all := rep.AllSkipped()
	if len(all) != 2 || all[0].Entry != "again" || all[1].Reason != "unknown template" {
		t.Errorf("all = %+v", all)
	}
}

func TestImportReportCapsItsSkippedList(t *testing.T) {
	rep := ImportReport{}
	for i := 0; i < 1500; i++ {
		rep.Skipped = append(rep.Skipped, Skipped{Entry: fmt.Sprintf("e%d", i), Reason: "r"})
	}
	b, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	var back struct{ Skipped []Skipped }
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.Skipped) != 1001 || back.Skipped[0].Entry != "e0" || back.Skipped[999].Entry != "e999" {
		t.Fatalf("len = %d", len(back.Skipped))
	}
	if last := back.Skipped[1000]; last.Entry != "…" || last.Reason != "500 more skipped values not listed" {
		t.Errorf("summary = %+v", last)
	}
	if len(rep.Skipped) != 1500 {
		t.Errorf("marshalling shortened the report itself")
	}
	// At the limit nothing is added.
	rep.Skipped = rep.Skipped[:1000]
	b, _ = json.Marshal(rep)
	_ = json.Unmarshal(b, &back)
	if len(back.Skipped) != 1000 {
		t.Errorf("at the cap: %d", len(back.Skipped))
	}
}

func TestImportReportEncodesEmptyListsAndKeys(t *testing.T) {
	b, _ := json.Marshal(ImportReport{})
	for _, k := range []string{`"templates":[]`, `"settings":[]`, `"skipped":[]`, `"shortened_notes":[]`, `"rule":null`, `"kept":null`} {
		if !strings.Contains(string(b), k) {
			t.Errorf("%s missing from %s", k, b)
		}
	}
	b, _ = json.Marshal(ImportedTemplate{FileID: "f", Name: "n", Outcome: "added", ID: "i"})
	if string(b) != `{"file_id":"f","name":"n","outcome":"added","id":"i","new_name":""}` {
		t.Errorf("imported template = %s", b)
	}
	b, _ = json.Marshal(SettingChange{Name: "n", Current: "1", File: "2"})
	if string(b) != `{"name":"n","current":"1","file":"2","skipped":""}` {
		t.Errorf("setting = %s", b)
	}
}

// ---- one rule, and settings -------------------------------------

func ruleFile(r ExportRule, tpls ...TemplateConfig) ExportFile {
	f := importFile()
	f.Scope = "rule"
	f.Templates = tpls
	f.Rules = []ExportRule{r}
	return f
}

func TestImportRuleIsAUnionOntoTheTarget(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{{RuleID: "mine",
		FQDNs:  fq("own.example.com", "both.example.com"),
		Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "mio"}, {CIDR: "198.51.100.9/32", Note: "solo mio"}}}}}
	file := ruleFile(ExportRule{RuleID: "theirs", FQDNs: fq("both.example.com", "new.example.com"),
		Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "loro"}, {CIDR: "192.0.2.5/32", Note: "nuovo"}}})
	var rep ImportReport
	if err := OpImportRule(file, "theirs", Target{Rule: "mine"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	r := cfg.Rules[0]
	if !reflect.DeepEqual(r.FQDNs, fq("own.example.com", "both.example.com", "new.example.com")) {
		t.Errorf("fqdns = %v", r.FQDNs)
	}
	if len(r.Static) != 3 || r.Static[0].Note != "mio" {
		t.Errorf("statics = %+v", r.Static)
	}
	if rep.Rule == nil || len(rep.Rule.NoteConflicts) != 1 || rep.Rule.NoteConflicts[0].Kept != "mio" {
		t.Fatalf("rule report = %+v", rep.Rule)
	}
	if !reflect.DeepEqual(rep.Rule.Added.FQDNs, fq("new.example.com")) {
		t.Errorf("added = %+v", rep.Rule.Added)
	}
	if rep.Kept == nil || !reflect.DeepEqual(rep.Kept.FQDNs, fq("own.example.com")) ||
		len(rep.Kept.Static) != 1 || rep.Kept.Static[0].CIDR != "198.51.100.9/32" {
		t.Errorf("kept = %+v", rep.Kept)
	}
	// Another run on a fresh clone reports on its own.
	cfg2 := &Config{Schema: CurrentSchema}
	if err := OpImportRule(file, "theirs", Target{Rule: "fresh"}, &rep)(cfg2); err != nil {
		t.Fatal(err)
	}
	if len(rep.Kept.FQDNs) != 0 || len(rep.Rule.NoteConflicts) != 0 || len(rep.Rule.Added.FQDNs) != 2 {
		t.Errorf("second run leaked: kept=%+v rule=%+v", rep.Kept, rep.Rule)
	}
}

func TestImportRuleRewiresToCopiedTemplates(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("old.example.com")},
	}}
	file := ruleFile(ExportRule{RuleID: "theirs", Templates: []string{tid("c"), tid("z")}},
		TemplateConfig{ID: tid("c"), Name: "Base", FQDNs: fq("new.example.com")},
		TemplateConfig{ID: tid("u"), Name: "Unrelated"})
	var rep ImportReport
	if err := OpImportRule(file, "theirs", Target{Rule: "mine"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if len(rep.Templates) != 1 || rep.Templates[0].Outcome != "copied" {
		t.Fatalf("templates = %+v", rep.Templates)
	}
	copyID := rep.Templates[0].ID
	if copyID == tid("c") || !reflect.DeepEqual(cfg.Rules[0].Templates, []string{copyID}) {
		t.Errorf("rule templates = %v, copy %s", cfg.Rules[0].Templates, copyID)
	}
	found := false
	for _, s := range rep.AllSkipped() {
		if s.Entry == tid("z") && s.Reason == "unknown template" {
			found = true
		}
	}
	if !found {
		t.Errorf("skipped = %+v", rep.AllSkipped())
	}
	if len(cfg.Templates) != 2 {
		t.Errorf("only the closure comes along: %+v", cfg.Templates)
	}
}

func TestImportRuleTwiceIsIdempotent(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("old.example.com")},
	}}
	file := ruleFile(ExportRule{RuleID: "theirs", Templates: []string{tid("c")}, FQDNs: fq("x.example.com"),
		Static: []StaticEntry{{CIDR: "203.0.113.7/32", Note: "n"}}},
		TemplateConfig{ID: tid("c"), Name: "Base", FQDNs: fq("new.example.com")})
	var rep ImportReport
	if err := OpImportRule(file, "theirs", Target{Rule: "mine"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	snapshot := string(mustJSON(t, cfg))
	if err := OpImportRule(file, "theirs", Target{Rule: "mine"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if got := string(mustJSON(t, cfg)); got != snapshot {
		t.Errorf("second import changed the config:\n got %s\nwant %s", got, snapshot)
	}
	if len(rep.Rule.Added.FQDNs)+len(rep.Rule.Added.Templates)+len(rep.Rule.Added.Static) != 0 {
		t.Errorf("second run added %+v", rep.Rule.Added)
	}
}

func TestImportRuleRefusals(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("a"), Name: "A"}}}
	file := ruleFile(ExportRule{RuleID: "theirs", FQDNs: fq("x.example.com")})
	var rep ImportReport
	if err := OpImportRule(file, "theirs", Target{Template: tid("a")}, &rep)(cfg); err == nil {
		t.Error("a template target must be refused")
	}
	err := OpImportRule(file, "nope", Target{Rule: "mine"}, &rep)(cfg)
	if err == nil || err.Error() != `the file has no rule "nope"` {
		t.Errorf("err = %v", err)
	}
	if len(cfg.Rules) != 0 || len(cfg.Templates[0].FQDNs) != 0 {
		t.Errorf("a refusal changed the config")
	}
}

func fileSettings() *ExportSettings {
	return &ExportSettings{IntervalSeconds: 600, DNSServers: []string{"1.1.1.1"}, GraceSeconds: 90,
		UnroutableCIDRs: []string{"10.0.0.0/8"}, ProviderIntervalSeconds: 7200}
}

func TestSettingsOnlyWhenTicked(t *testing.T) {
	mk := func() *Config {
		return &Config{Schema: CurrentSchema, IntervalSeconds: 300, GraceSeconds: 0, ProviderIntervalSeconds: 3600}
	}
	file := ruleFile(ExportRule{RuleID: "theirs", FQDNs: fq("x.example.com")})
	file.Scope = "all"
	file.Settings = fileSettings()

	cfg := mk()
	var rep ImportReport
	if err := OpImport(file, "rule", "theirs", Target{Rule: "mine"}, false, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 300 || len(rep.Settings) != 0 {
		t.Errorf("unticked: interval=%d settings=%+v", cfg.IntervalSeconds, rep.Settings)
	}

	cfg = mk()
	if err := OpImport(file, "rule", "theirs", Target{Rule: "mine"}, true, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 600 || cfg.GraceSeconds != 90 || cfg.ProviderIntervalSeconds != 7200 ||
		!reflect.DeepEqual(cfg.DNSServers, []string{"1.1.1.1"}) || !reflect.DeepEqual(cfg.UnroutableCIDRs, []string{"10.0.0.0/8"}) {
		t.Errorf("ticked: %+v", cfg)
	}
	if len(rep.Settings) != 5 || rep.Settings[0].Name != "interval_seconds" ||
		rep.Settings[0].Current != "300" || rep.Settings[0].File != "600" {
		t.Errorf("settings = %+v", rep.Settings)
	}

	// Ticked, but the file is not scope all: nothing.
	file.Scope = "rule"
	cfg = mk()
	if err := OpImport(file, "rule", "theirs", Target{Rule: "mine"}, true, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 300 || len(rep.Settings) != 0 {
		t.Errorf("scope rule file applied settings")
	}
	// Templates scope with the box clear never touches settings or rules.
	file.Scope = "all"
	cfg = mk()
	if err := OpImport(file, "templates", "", Target{}, false, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 300 || len(cfg.Rules) != 0 {
		t.Errorf("templates scope changed more than templates: %+v", cfg)
	}
	if err := OpImport(file, "bogus", "", Target{}, false, &rep)(cfg); err == nil {
		t.Error("unknown scope accepted")
	}
}

// Settings are importable without a rule: scope templates with the box ticked
// applies them from a scope-all file, even one with no template at all. From
// a file of any other scope the tick is ignored.
func TestSettingsImportWithoutARule(t *testing.T) {
	mk := func() *Config {
		return &Config{Schema: CurrentSchema, IntervalSeconds: 300, GraceSeconds: 0, ProviderIntervalSeconds: 3600}
	}
	file := ExportFile{Format: ExportFormat, Version: 1, Schema: CurrentSchema, Scope: "all", Settings: fileSettings()}

	cfg := mk()
	var rep ImportReport
	if err := OpImport(file, "templates", "", Target{}, true, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 600 || cfg.GraceSeconds != 90 || len(rep.Settings) != 5 {
		t.Errorf("settings not imported: interval=%d grace=%d report=%+v", cfg.IntervalSeconds, cfg.GraceSeconds, rep.Settings)
	}

	cfg = mk()
	if err := OpImport(file, "templates", "", Target{}, false, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 300 || len(rep.Settings) != 0 {
		t.Errorf("unticked: interval=%d settings=%+v", cfg.IntervalSeconds, rep.Settings)
	}

	for _, scope := range []string{"templates", "rule"} {
		file.Scope = scope
		cfg = mk()
		if err := OpImport(file, "templates", "", Target{}, true, &rep)(cfg); err != nil {
			t.Fatal(err)
		}
		if cfg.IntervalSeconds != 300 || len(rep.Settings) != 0 {
			t.Errorf("a scope %s file applied settings: interval=%d", scope, cfg.IntervalSeconds)
		}
	}
}

func TestInvalidSettingIsSkipped(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, IntervalSeconds: 300, GraceSeconds: 5, ProviderIntervalSeconds: 3600,
		DNSServers: []string{"9.9.9.9"}, UnroutableCIDRs: []string{"10.0.0.0/8"}}
	s := &ExportSettings{IntervalSeconds: 1, DNSServers: []string{"not a server!"}, GraceSeconds: -3,
		UnroutableCIDRs: []string{"nonsense"}, ProviderIntervalSeconds: 3600}
	var rep ImportReport
	if err := OpImportSettings(s, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.IntervalSeconds != 300 || cfg.GraceSeconds != 5 || !reflect.DeepEqual(cfg.DNSServers, []string{"9.9.9.9"}) ||
		!reflect.DeepEqual(cfg.UnroutableCIDRs, []string{"10.0.0.0/8"}) {
		t.Errorf("invalid values were applied: %+v", cfg)
	}
	if len(rep.Settings) != 5 {
		t.Fatalf("settings = %+v", rep.Settings)
	}
	for _, c := range rep.Settings[:4] {
		if c.Skipped == "" {
			t.Errorf("%s not skipped: %+v", c.Name, c)
		}
	}
	// A valid value equal to the current one still appears, current == file.
	last := rep.Settings[4]
	if last.Skipped != "" || last.Current != "3600" || last.File != "3600" {
		t.Errorf("equal value = %+v", last)
	}
	// Running again resets the list.
	if err := OpImportSettings(s, &rep)(cfg); err != nil || len(rep.Settings) != 5 {
		t.Errorf("rerun: %v %d", err, len(rep.Settings))
	}
}

func TestReimportReuseNeedsTheExactImportedName(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: tid("e"), Name: "Base Extra", FQDNs: fq("x.example.com")},
		{ID: tid("d"), Name: "Base (imported)", FQDNs: fq("same.example.com")},
	}}
	file := importFile()
	file.Templates = []TemplateConfig{{ID: tid("e"), Name: "Base Extra", FQDNs: fq("same.example.com")}}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The local "Base (imported)" has equal sources but is a copy of "Base",
	// never of "Base Extra".
	if got := outcomes(rep)[tid("e")]; got != "copied" {
		t.Errorf("outcome = %s, want copied (%+v)", got, rep.Templates)
	}
	if rep.Templates[0].NewName != "Base Extra (imported)" {
		t.Errorf("new name = %q", rep.Templates[0].NewName)
	}
}

func TestImportRuleWithNoTemplatesImportsNone(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Rules: []RuleConfig{{RuleID: "mine"}},
		Templates: []TemplateConfig{{ID: tid("a"), Name: "Lavoro", FQDNs: fq("a.example.com")}}}
	file := ruleFile(ExportRule{RuleID: "theirs", FQDNs: fq("new.example.com")},
		TemplateConfig{ID: tid("b"), Name: "Casa", FQDNs: fq("b.example.com")},
		TemplateConfig{ID: tid("a"), Name: "Lavoro", FQDNs: fq("other.example.com")})
	before := cloneConfig(cfg).Templates
	var rep ImportReport
	if err := OpImport(file, "rule", "theirs", Target{Rule: "mine"}, false, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Templates, before) {
		t.Errorf("templates = %+v, want none imported", cfg.Templates)
	}
	if len(rep.Templates) != 0 {
		t.Errorf("report templates = %+v", rep.Templates)
	}
	if !reflect.DeepEqual(cfg.Rules[0].FQDNs, fq("new.example.com")) {
		t.Errorf("rule = %+v", cfg.Rules[0])
	}
}

func TestParseRefusesTooManyTemplatesOrRules(t *testing.T) {
	head := `{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"scope":"all"`
	many := func(key, item string, n int) []byte {
		items := make([]string, n)
		for i := range items {
			items[i] = fmt.Sprintf(item, i)
		}
		return []byte(head + `,"` + key + `":[` + strings.Join(items, ",") + `]}`)
	}
	tpl := `{"id":"x%d","name":"T"}`
	rule := `{"rule_id":"r%d"}`
	if _, err := ParseImport(many("templates", tpl, MaxImportTemplates)); err != nil {
		t.Errorf("%d templates refused: %v", MaxImportTemplates, err)
	}
	if _, err := ParseImport(many("rules", rule, MaxImportRules)); err != nil {
		t.Errorf("%d rules refused: %v", MaxImportRules, err)
	}
	_, err := ParseImport(many("templates", tpl, MaxImportTemplates+1))
	if err == nil || err.Error() != "the file holds more than 500 templates" {
		t.Errorf("501 templates: err = %v", err)
	}
	_, err = ParseImport(many("rules", rule, MaxImportRules+1))
	if err == nil || err.Error() != "the file holds more than 500 rules" {
		t.Errorf("501 rules: err = %v", err)
	}
}

// A crafted file of many same-named templates once took seconds per thousand
// under the store lock: every suffix probe rescanned the config, and every
// name restarted from "(imported)". The work is counted, not timed: each name
// takes one probe, resuming where the last one stopped.
func TestManySameNamedTemplatesImportQuickly(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("a"), Name: "Same"}}}
	names := newTemplateNames(cfg)
	for i := 0; i < 1000; i++ {
		names.add(names.importedName("Same"))
	}
	if names.probes != 1000 {
		t.Errorf("1000 same-named templates took %d probes, want 1000", names.probes)
	}

	file := importFile()
	for i := 0; i < 1000; i++ {
		file.Templates = append(file.Templates, TemplateConfig{ID: fmt.Sprintf("x%d", i), Name: "Same"})
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, tc := range cfg.Templates {
		if seen[strings.ToLower(tc.Name)] {
			t.Fatalf("name %q given twice", tc.Name)
		}
		seen[strings.ToLower(tc.Name)] = true
	}
	if rep.Templates[0].NewName != "Same (imported)" || rep.Templates[999].NewName != "Same (imported 1000)" {
		t.Errorf("names = %q … %q", rep.Templates[0].NewName, rep.Templates[999].NewName)
	}
}

func TestFoldKeyAgreesWithEqualFold(t *testing.T) {
	pairs := [][2]string{{"Casa", "CASA"}, {"ſ", "S"}, {"K", "k"}, {"Straße", "STRASSE"}, {"Ω", "ω"}}
	for _, p := range pairs {
		if got, want := foldKey(p[0]) == foldKey(p[1]), strings.EqualFold(p[0], p[1]); got != want {
			t.Errorf("%q vs %q: foldKey equal %v, EqualFold %v", p[0], p[1], got, want)
		}
	}
}

// wantDerived spells the derivation out on its own, so the test pins the
// formula rather than restating the code.
func wantDerived(seed string, n int) string {
	sum := sha256.Sum256([]byte("fqdn-import\x00" + seed + "\x00" + fmt.Sprint(n)))
	enc := base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)
	return "t_" + enc.EncodeToString(sum[:])[:10]
}

func TestForeignIDIsMappedDeterministically(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: "../../etc", Name: "Odd", FQDNs: fq("1.example.com")},
		{ID: tid("a"), Name: "Child", Templates: []string{"../../etc"}},
	}
	first, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := first.Templates[0].ID, wantDerived("../../etc", 0); got != want {
		t.Fatalf("mapped id = %s, want %s", got, want)
	}
	n := len(cfg.Templates)
	second, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i, it := range second.Templates {
		if it.Outcome != "identical" || it.ID != first.Templates[i].ID {
			t.Errorf("second run %d = %+v, first %+v", i, it, first.Templates[i])
		}
	}
	if len(cfg.Templates) != n {
		t.Errorf("templates went from %d to %d", n, len(cfg.Templates))
	}
	// Changed content takes the copy path, not a fresh add.
	file.Templates[0].FQDNs = fq("2.example.com")
	third, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if third.Templates[0].Outcome != "copied" || third.Templates[0].NewName != "Odd (imported)" {
		t.Errorf("third run = %+v", third.Templates[0])
	}
}

func TestMappedIDSkipsAnotherFileTemplatesID(t *testing.T) {
	taken := wantDerived("foreign", 0)
	cfg := &Config{Schema: CurrentSchema}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: "foreign", Name: "Foreign"},
		{ID: taken, Name: "Owner of the first derived id"},
	}
	rep, err := runImport(t, cfg, file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Templates[0].ID != wantDerived("foreign", 1) || rep.Templates[1].ID != taken {
		t.Errorf("ids = %s, %s", rep.Templates[0].ID, rep.Templates[1].ID)
	}
}

// The preview runs the Op on a clone of the revision the confirmation saves
// under, so the same file on the same config must mint the same ids.
func TestPreviewAndApplyMintTheSameIDs(t *testing.T) {
	base := func() *Config {
		return &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
			{ID: tid("c"), Name: "Base", FQDNs: fq("old.example.com")},
		}}
	}
	file := importFile()
	file.Templates = []TemplateConfig{
		{ID: tid("c"), Name: "Base", FQDNs: fq("new.example.com")},
		{ID: "weird id", Name: "Weird", Templates: []string{tid("c")}},
	}
	a, err := runImport(t, base(), file, nil)
	if err != nil {
		t.Fatal(err)
	}
	b, err := runImport(t, base(), file, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Templates[0].Outcome != "copied" || a.Templates[1].Outcome != "added" {
		t.Fatalf("outcomes = %+v", a.Templates)
	}
	if !reflect.DeepEqual(a.Templates, b.Templates) {
		t.Errorf("two runs minted different ids:\n%+v\n%+v", a.Templates, b.Templates)
	}
	if got, want := a.Templates[0].ID, wantDerived(tid("c"), 0); got != want {
		t.Errorf("copy id = %s, want %s", got, want)
	}
}

// A padded value that cleans to the current one is not a change: the preview
// shows what would be saved, not the file's spelling.
func TestSettingShowsTheCleanedFileValue(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, IntervalSeconds: 300, ProviderIntervalSeconds: 3600,
		DNSServers: []string{"9.9.9.9"}, UnroutableCIDRs: []string{"10.0.0.0/8"}}
	s := &ExportSettings{IntervalSeconds: 300, DNSServers: []string{"  9.9.9.9 ", ""},
		UnroutableCIDRs: []string{" 10.0.0.0/8", "  "}, ProviderIntervalSeconds: 3600}
	var rep ImportReport
	if err := OpImportSettings(s, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	for _, c := range rep.Settings {
		if c.Current != c.File {
			t.Errorf("%s: current %q, file %q", c.Name, c.Current, c.File)
		}
	}
	// An invalid value is shown as the file wrote it.
	s.DNSServers = []string{" bad server "}
	_ = OpImportSettings(s, &rep)(cfg)
	if c := rep.Settings[1]; c.Skipped == "" || c.File != " bad server " {
		t.Errorf("invalid dns = %+v", c)
	}
}

// Kept is what the target has that the file rule lacks; a reference to a
// local template the file does not carry passes through onto the target.
func TestImportRuleKeepsTemplatesAndProvidersAndPassesALocalReference(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema,
		Templates: []TemplateConfig{{ID: tid("l"), Name: "Local"}, {ID: tid("o"), Name: "Own"}},
		Rules: []RuleConfig{{RuleID: "mine", Templates: []string{tid("o"), tid("l")},
			Providers: []string{"cloudflare", "retired-provider"}}}}
	file := ruleFile(ExportRule{RuleID: "theirs", Templates: []string{tid("l")}, Providers: []string{"cloudflare"}})
	var rep ImportReport
	if err := OpImportRule(file, "theirs", Target{Rule: "mine"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if rep.Kept == nil || !reflect.DeepEqual(rep.Kept.Templates, []string{tid("o")}) ||
		!reflect.DeepEqual(rep.Kept.Providers, []string{"retired-provider"}) {
		t.Errorf("kept = %+v", rep.Kept)
	}
	if len(rep.AllSkipped()) != 0 {
		t.Errorf("a local reference was skipped: %+v", rep.AllSkipped())
	}
	// Onto an empty rule, the local reference arrives as is.
	cfg.Rules = append(cfg.Rules, RuleConfig{RuleID: "empty"})
	if err := OpImportRule(file, "theirs", Target{Rule: "empty"}, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	if got := cfg.Rules[1].Templates; !reflect.DeepEqual(got, []string{tid("l")}) {
		t.Errorf("empty rule templates = %v", got)
	}
}

// A settings object with keys missing (an edited file, another tool) changes
// only what it carries. A key present and empty is honoured.
func TestImportLeavesAbsentSettingsAlone(t *testing.T) {
	run := func(settings string) (*Config, []SettingChange) {
		t.Helper()
		file, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"schema":4,"scope":"all","settings":` + settings + `}`))
		if err != nil {
			t.Fatal(err)
		}
		file, _, _ = file.Sanitise(nil)
		cfg := &Config{Schema: CurrentSchema, IntervalSeconds: 300, GraceSeconds: 60, ProviderIntervalSeconds: 7200,
			DNSServers: []string{"9.9.9.9"}, UnroutableCIDRs: []string{"192.0.2.0/24"}}
		var rep ImportReport
		if err := OpImport(file, "templates", "", Target{}, true, &rep)(cfg); err != nil {
			t.Fatal(err)
		}
		return cfg, rep.Settings
	}
	before, changes := run(`{}`)
	if len(changes) != 0 {
		t.Errorf("an empty settings object lists %+v", changes)
	}
	cfg, changes := run(`{"interval_seconds":120,"unroutable_cidrs":null}`)
	if len(changes) != 1 || cfg.IntervalSeconds != 120 {
		t.Errorf("interval = %d, changes %+v", cfg.IntervalSeconds, changes)
	}
	cfg.IntervalSeconds = before.IntervalSeconds
	if !reflect.DeepEqual(cfg, before) {
		t.Errorf("absent settings changed: %+v", cfg)
	}
	cfg, changes = run(`{"unroutable_cidrs":[],"grace_seconds":0}`)
	if len(cfg.UnroutableCIDRs) != 0 || cfg.GraceSeconds != 0 || len(changes) != 2 {
		t.Errorf("explicit empties not honoured: %+v, %+v", cfg, changes)
	}
	if _, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"settings":{"interval_seconds":"x"}}`)); err == nil || !strings.Contains(err.Error(), "expected structure") {
		t.Errorf("a wrong type: %v", err)
	}
}

// Two templates of one file, the first named like a copy of the second: they
// are two templates, not one copy to reuse and rename twice.
func TestImportDoesNotTakeAFileTemplateForAnEarlierCopy(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{{ID: tid("q"), Name: "Office", FQDNs: fq("old.example.com")}}}
	file := ExportFile{Scope: "templates", Templates: []TemplateConfig{
		{ID: tid("p"), Name: "Office (imported)", FQDNs: fq("new.example.com")},
		{ID: tid("q"), Name: "Office", FQDNs: fq("new.example.com")}}}
	var rep ImportReport
	if err := OpImport(file, "templates", "", Target{}, false, &rep)(cfg); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range cfg.Templates {
		names = append(names, c.Name)
	}
	if want := []string{"Office", "Office (imported)", "Office (imported 2)"}; !reflect.DeepEqual(names, want) {
		t.Errorf("templates = %q, want %q", names, want)
	}
}

// Two templates of the file hold the same and share a name, and a third uses
// the second: importing the file again finds each copy, and adds nothing.
func TestImportTwiceWithTwinTemplatesChangesNothing(t *testing.T) {
	cfg := &Config{Schema: CurrentSchema, Templates: []TemplateConfig{
		{ID: "t_aaaaaaaaaa", Name: "A", FQDNs: fq("a.example.com")},
		{ID: "t_bbbbbbbbbb", Name: "B", FQDNs: fq("b.example.com")},
	}}
	parsed, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"schema":4,"scope":"templates","templates":[
	  {"id":"t_cccccccccc","name":"Top","templates":["t_bbbbbbbbbb"]},
	  {"id":"t_aaaaaaaaaa","name":"Office","fqdns":[{"name":"x.example.com"}]},
	  {"id":"t_bbbbbbbbbb","name":"Office","fqdns":[{"name":"x.example.com"}]}],"rules":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := NewUnroutableSet(nil)
	file, _, _ := parsed.Sanitise(u)
	if err := OpImport(file, "templates", "", Target{}, false, &ImportReport{})(cfg); err != nil {
		t.Fatal(err)
	}
	first := cloneConfig(cfg)
	report := &ImportReport{}
	if err := OpImport(file, "templates", "", Target{}, false, report)(cfg); err != nil {
		t.Fatal(err)
	}
	if len(first.Templates) != 5 || !reflect.DeepEqual(cloneConfig(cfg), first) {
		t.Errorf("the second import left %d templates, the first %d: %+v", len(cfg.Templates), len(first.Templates), report.Templates)
	}
}
