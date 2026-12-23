package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// fq builds FQDN sources with no note.
func fq(names ...string) []FQDNEntry {
	out := make([]FQDNEntry, 0, len(names))
	for _, n := range names {
		out = append(out, FQDNEntry{Name: n})
	}
	return out
}

func TestFQDNEntryReadsBothShapes(t *testing.T) {
	var got []FQDNEntry
	if err := json.Unmarshal([]byte(`["a.example.com",{"name":"b.example.com","note":"lab"}]`), &got); err != nil {
		t.Fatal(err)
	}
	if want := []FQDNEntry{{Name: "a.example.com"}, {Name: "b.example.com", Note: "lab"}}; !reflect.DeepEqual(got, want) {
		t.Errorf("read %+v, want %+v", got, want)
	}
	b, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	if want := `[{"name":"a.example.com"},{"name":"b.example.com","note":"lab"}]`; string(b) != want {
		t.Errorf("wrote %s, want %s", b, want)
	}
	for _, bad := range []string{`[3]`, `[null]`, `[["a.example.com"]]`} {
		if err := json.Unmarshal([]byte(bad), &got); err == nil {
			t.Errorf("%s was read as FQDNs: %+v", bad, got)
		}
	}
}

const schema3Config = `{"schema":3,"interval_seconds":60,
 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":["tpl.example.com"]}],
 "rules":[{"rule_id":"r1","templates":["t_aaaaaaaaaa"],"fqdns":["own.example.com"]}]}`

func TestLoadSchema3Config(t *testing.T) {
	p := writeTempConfig(t, schema3Config)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cfg.Rules[0].FQDNs, fq("own.example.com")) || !reflect.DeepEqual(cfg.Templates[0].FQDNs, fq("tpl.example.com")) {
		t.Errorf("fqdns: rule %+v, template %+v", cfg.Rules[0].FQDNs, cfg.Templates[0].FQDNs)
	}
	if got, _ := os.ReadFile(p); string(got) != schema3Config {
		t.Error("loading rewrote the file")
	}
	if files, _ := os.ReadDir(filepath.Dir(p)); len(files) != 1 {
		t.Errorf("loading left other files: %v", files)
	}
}

// A name the panel would refuse, written by hand, neither stops the plugin nor
// keeps the other sources from syncing: what the resolver accepts is resolved,
// as v1.2.1 did, and the rest is an error of its own source.
func TestHandWrittenNamesDoNotStopTheOthers(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"r1","fqdns":["nas","my_host.example.com","a.example.com.","not a host",{"note":"no name"},"b.example.com"]}]}`))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	var asked []string
	client := newFakeClient()
	r := NewReconciler(client, resolverFunc(func(name string) ([]string, error) {
		asked = append(asked, name)
		return []string{fmt.Sprintf("198.18.0.%d", len(asked))}, nil
	}), time.Hour)
	res := r.All(cfg, false)[0]
	if want := []string{"nas", "my_host.example.com", "a.example.com.", "b.example.com"}; !reflect.DeepEqual(asked, want) {
		t.Errorf("looked up %q, want %q", asked, want)
	}
	if len(res.Added) != 4 || len(res.Errors) != 2 {
		t.Errorf("added %v, errors %v: want 4 and 2", res.Added, res.Errors)
	}
	view := AnalyseRule("r1", client.entries["r1"], nil, &res, cfg.Rules[0])
	for _, e := range view.Entries {
		if e.OwnerKind != "fqdn" {
			t.Errorf("%s of %q: owner kind %q", e.IP, e.Owner, e.OwnerKind)
		}
	}
}

func TestSaveBacksUpOlderSchema(t *testing.T) {
	noSchema := `{"interval_seconds":60,"rules":[{"rule_id":"r1","fqdns":["a.example.com"]}]}`
	for name, c := range map[string]struct{ body, bak string }{
		"schema 3":  {schema3Config, ".schema-3.bak"},
		"no schema": {noSchema, ".schema-1.bak"},
	} {
		t.Run(name, func(t *testing.T) {
			s := loadStore(t, c.body)
			bak := s.path + c.bak
			if err := os.WriteFile(bak, []byte("an earlier upgrade"), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := s.SetInterval(120); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(bak)
			if err != nil || string(got) != c.body {
				t.Fatalf("backup = %q, %v; want the file as it was", got, err)
			}
			if fi, _ := os.Stat(bak); fi.Mode().Perm() != 0o600 {
				t.Errorf("backup mode %v, want 0600", fi.Mode().Perm())
			}
			saved, _ := os.ReadFile(s.path)
			if !bytes.Contains(saved, []byte(`"schema": 4`)) {
				t.Errorf("saved config is not schema 4:\n%s", saved)
			}
			// The file is now this format: later saves leave the backup alone.
			if err := s.SetInterval(180); err != nil {
				t.Fatal(err)
			}
			if again, _ := os.ReadFile(bak); !bytes.Equal(again, got) {
				t.Error("a second save rewrote the backup")
			}
			if files, _ := os.ReadDir(filepath.Dir(s.path)); len(files) != 2 {
				t.Errorf("files left: %v", files)
			}
		})
	}
}

func TestSaveRefusedWhenBackupFails(t *testing.T) {
	s := loadStore(t, schema3Config)
	// A folder with something in it, where the backup should go.
	if err := os.MkdirAll(filepath.Join(s.path+".schema-3.bak", "x"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := s.Snapshot()
	err := s.SetInterval(120)
	if err == nil || !strings.Contains(err.Error(), "backup") {
		t.Fatalf("err = %v, want the failed backup", err)
	}
	if got, _ := os.ReadFile(s.path); string(got) != schema3Config {
		t.Errorf("the config file changed:\n%s", got)
	}
	if !reflect.DeepEqual(s.Snapshot(), before) {
		t.Error("the config in memory changed")
	}
}

// Upgrading a config of bare strings must not move one entry: whoever is in
// stays in, whoever is out stays out.
func TestUpgradeWritesNothing(t *testing.T) {
	s := loadStore(t, schema3Config)
	c := newFakeClient()
	c.entries["r1"] = []WhitelistEntry{
		{EntryType: 1, IP: "10.80.0.1/32", Comment: "fqdn-sync:own.example.com"},
		{EntryType: 1, IP: "10.80.0.2/32", Comment: "fqdn-sync:tpl.example.com"},
		{EntryType: 1, IP: "10.80.0.3/32", Comment: "by hand"},
	}
	r := newProviderReconciler(c, &fakeFetcher{})
	r.Resolver = &fakeResolver{m: map[string][]string{"own.example.com": {"10.80.0.1"}, "tpl.example.com": {"10.80.0.2"}}}
	cycles := func(when string) {
		t.Helper()
		for i := 0; i < 2; i++ {
			for _, res := range r.All(s.Snapshot(), false) {
				if len(res.Errors)+len(res.Added)+len(res.Removed)+len(res.Relabelled) != 0 {
					t.Errorf("%s: %+v", when, res)
				}
			}
		}
	}
	cycles("before the save")
	if err := s.SetInterval(120); err != nil {
		t.Fatal(err)
	}
	cycles("after the save")
	reloaded, err := LoadConfig(s.path)
	if err != nil {
		t.Fatal(err)
	}
	s = NewConfigStore(reloaded, s.path)
	cycles("after a restart")
	if len(c.added)+len(c.removed) != 0 {
		t.Errorf("wrote to Zoraxy: added %v, removed %v", c.added, c.removed)
	}
}

func TestFlattenKeepsFirstFQDNNote(t *testing.T) {
	cfg := &Config{
		Templates: []TemplateConfig{{ID: "t_a", Name: "A", FQDNs: []FQDNEntry{{Name: "a.example.com", Note: "theirs"}, {Name: "b.example.com", Note: "from A"}}}},
		Rules: []RuleConfig{{RuleID: "r1", Templates: []string{"t_a"},
			FQDNs: []FQDNEntry{{Name: "a.example.com", Note: "mine"}, {Name: "a.example.com", Note: "again"}}}},
	}
	eff, _, _ := Flatten(cfg, cfg.Rules[0])
	if want := []FQDNEntry{{Name: "a.example.com", Note: "mine"}, {Name: "b.example.com", Note: "from A"}}; !reflect.DeepEqual(eff.FQDNs, want) {
		t.Errorf("effective fqdns = %+v, want %+v", eff.FQDNs, want)
	}
}

func noted(name, note string) FQDNEntry { return FQDNEntry{Name: name, Note: note} }

func TestAddFQDNWithNote(t *testing.T) {
	for _, tg := range []Target{{Rule: "r1"}, {Template: "t_aaaaaaaaaa"}} {
		cfg := &Config{Rules: []RuleConfig{{RuleID: "r1"}}, Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Office"}}}
		mustApply(t, cfg, OpAddFQDN(tg, "nb.example.com", "  notebook Alice\u2028"))
		refs, _ := sourcesOf(cfg, tg, false)
		if want := []FQDNEntry{noted("nb.example.com", "notebook Alice")}; !reflect.DeepEqual(*refs.FQDNs, want) {
			t.Errorf("%+v: fqdns = %+v", tg, *refs.FQDNs)
		}
		for bad, msg := range map[string]string{strings.Repeat("x", MaxNoteChars+1): "note is 201 characters", "a\tb": "control character"} {
			if err := OpAddFQDN(tg, "other.example.com", bad)(cfg); err == nil || !strings.Contains(err.Error(), msg) {
				t.Errorf("%+v: err = %v, want %q", tg, err, msg)
			}
		}
		if len(*refs.FQDNs) != 1 {
			t.Errorf("%+v: a refused note was saved: %+v", tg, *refs.FQDNs)
		}
	}
}

func TestSetSourceNote(t *testing.T) {
	for _, tg := range []Target{{Rule: "r1"}, {Template: "t_aaaaaaaaaa"}} {
		list := []FQDNEntry{noted("a.example.com", "one"), noted("a.example.com", "two"), noted("b.example.com", "")}
		cfg := &Config{Rules: []RuleConfig{{RuleID: "r1", FQDNs: cloneFQDNs(list)}},
			Templates: []TemplateConfig{{ID: "t_aaaaaaaaaa", Name: "Office", FQDNs: cloneFQDNs(list)}}}
		refs, _ := sourcesOf(cfg, tg, false)
		mustApply(t, cfg, OpSetSourceNote(tg, "fqdn", "a.example.com", " new "))
		mustApply(t, cfg, OpSetSourceNote(tg, "fqdn", "b.example.com", "lab"))
		want := []FQDNEntry{noted("a.example.com", "new"), noted("a.example.com", "two"), noted("b.example.com", "lab")}
		if !reflect.DeepEqual(*refs.FQDNs, want) {
			t.Errorf("%+v: %+v, want %+v", tg, *refs.FQDNs, want)
		}
		mustApply(t, cfg, OpSetSourceNote(tg, "fqdn", "b.example.com", ""))
		if (*refs.FQDNs)[2].Note != "" {
			t.Errorf("an empty note did not clear: %+v", (*refs.FQDNs)[2])
		}
		for _, c := range []struct{ kind, value, note, msg string }{
			{"fqdn", "c.example.com", "x", `fqdn "c.example.com" not found in`},
			{"fqdn", "a.example.com", "a\tb", "control character"},
			{"provider", "cloudflare", "x", "kind must be fqdn or static"},
		} {
			if err := OpSetSourceNote(tg, c.kind, c.value, c.note)(cfg); err == nil || !strings.Contains(err.Error(), c.msg) {
				t.Errorf("%+v %+v: err = %v", tg, c, err)
			}
		}
	}
}

func TestSourceNoteRouteOnFQDNs(t *testing.T) {
	api, store := tplAPI(t)
	rec, body := post(api.handleFQDNAdd, url.Values{"rule_id": {"r1"}, "fqdn": {"nb.example.com"}, "note": {"notebook"}})
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Rules[0].FQDNs; !reflect.DeepEqual(got, []FQDNEntry{noted("nb.example.com", "notebook")}) {
		t.Errorf("added %+v", got)
	}
	rec, body = post(api.handleSourceNote, url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"a.example.com"}, "note": {"reception"}})
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Templates[0].FQDNs; !reflect.DeepEqual(got, []FQDNEntry{noted("a.example.com", "reception")}) {
		t.Errorf("template fqdns %+v", got)
	}
	rec, body = post(api.handleSourceChange("source_add"), url.Values{"template_id": {tplID}, "kind": {"fqdn"}, "value": {"b.example.com"},
		"note": {"desk"}, "revision": {store.Revision()}})
	wantOK(t, rec, body, api)
	if got := store.Snapshot().Templates[0].FQDNs; len(got) != 2 || got[1] != noted("b.example.com", "desk") {
		t.Errorf("template fqdns %+v", got)
	}
}

func TestCopyCarriesFQDNNotes(t *testing.T) {
	mk := func() *Config {
		return &Config{
			Templates: []TemplateConfig{{ID: "t_a", Name: "A", FQDNs: []FQDNEntry{noted("tpl.example.com", "from A"), noted("same.example.com", "x")}}},
			Rules: []RuleConfig{
				{RuleID: "src", FQDNs: []FQDNEntry{noted("new.example.com", "lab"), noted("both.example.com", "theirs"), noted("same.example.com", "x")}},
				{RuleID: "dst", Templates: []string{"t_a"}, FQDNs: []FQDNEntry{noted("both.example.com", "ours"), noted("same.example.com", "x")}},
			},
		}
	}
	has := func(what string, list []FQDNEntry, want ...FQDNEntry) {
		t.Helper()
		for _, w := range want {
			if i := fqdnIndex(list, w.Name); i < 0 || list[i] != w {
				t.Errorf("%s: %+v lacks %+v", what, list, w)
			}
		}
	}
	var report CopyReport

	cfg := mk()
	src, _ := ownSources(cfg, Target{Rule: "src"})
	mustApply(t, cfg, OpCopySources(src, Target{Rule: "dst"}, &report))
	has("copy", cfg.Rules[1].FQDNs, noted("new.example.com", "lab"), noted("both.example.com", "ours"))
	if want := []NoteConflict{{Kind: "fqdn", Value: "both.example.com", Kept: "ours", Discarded: "theirs"}}; !reflect.DeepEqual(report.NoteConflicts, want) {
		t.Errorf("conflicts = %+v, want %+v", report.NoteConflicts, want)
	}

	cfg = mk()
	op, _ := OpSourcesToTemplate(Target{Rule: "dst"}, SourceRefs{FQDNs: []string{"both.example.com"}}, "t_a", "", true, &report)
	mustApply(t, cfg, op)
	has("move", cfg.Templates[0].FQDNs, noted("both.example.com", "ours"))

	cfg = mk()
	op, id := OpTemplateFromRule("src", "Saved", nil, &report)
	mustApply(t, cfg, op)
	has("save as template", cfg.Templates[templateIndex(cfg, id)].FQDNs, cfg.Rules[0].FQDNs...)

	cfg = mk()
	mustApply(t, cfg, OpUnpackEverywhere("t_a", &report))
	has("unpack", cfg.Rules[1].FQDNs, noted("tpl.example.com", "from A"))
}

func TestDuplicatesReportFQDNNoteDiffers(t *testing.T) {
	cfg := &Config{
		Templates: []TemplateConfig{{ID: "t_a", Name: "A", FQDNs: []FQDNEntry{noted("a.example.com", "theirs"), noted("b.example.com", "same")}}},
		Rules:     []RuleConfig{{RuleID: "r1", FQDNs: []FQDNEntry{noted("a.example.com", "mine"), noted("b.example.com", "same")}}},
	}
	same, differs := Duplicates(cfg, Target{Rule: "r1"}, "t_a")
	if len(same) != 2 {
		t.Errorf("same = %+v, want both", same)
	}
	if want := []NoteDiff{{Kind: "fqdn", Value: "a.example.com", OwnNote: "mine", TemplateNote: "theirs"}}; !reflect.DeepEqual(differs, want) {
		t.Errorf("differs = %+v, want %+v", differs, want)
	}
}

func TestImportFQDNNotes(t *testing.T) {
	parse := func(fqdns string) (ExportFile, []string) {
		t.Helper()
		f, err := ParseImport([]byte(`{"format":"fqdn-whitelist-sync-export","version":1,"schema":3,"scope":"templates",
		 "templates":[{"id":"t_aaaaaaaaaa","name":"Office","fqdns":` + fqdns + `}],"rules":[]}`))
		if err != nil {
			t.Fatalf("%s: %v", fqdns, err)
		}
		out, _, shortened := f.Sanitise(nil)
		return out, shortened
	}
	f, _ := parse(`["a.example.com"]`)
	if !reflect.DeepEqual(f.Templates[0].FQDNs, fq("a.example.com")) {
		t.Errorf("bare strings: %+v", f.Templates[0].FQDNs)
	}
	f, shortened := parse(`[{"name":"a.example.com","note":"lab\tone"},{"name":"b.example.com","note":"` + strings.Repeat("y", 300) + `"}]`)
	if got := f.Templates[0].FQDNs; got[0] != noted("a.example.com", "lab one") || got[1].Note != strings.Repeat("y", MaxNoteChars-1)+"…" {
		t.Errorf("cleaned notes: %+v", got)
	}
	if !reflect.DeepEqual(shortened, []string{"b.example.com"}) {
		t.Errorf("shortened = %v", shortened)
	}

	with := TemplateConfig{ID: "t_aaaaaaaaaa", Name: "Office", FQDNs: []FQDNEntry{noted("a.example.com", "lab")}}
	if sameTemplateContent(with, TemplateConfig{Name: "Office", FQDNs: fq("a.example.com")}) {
		t.Error("templates differing only in an FQDN note are called identical")
	}

	cfg := &Config{Templates: []TemplateConfig{with}, Rules: []RuleConfig{{RuleID: "r1", FQDNs: []FQDNEntry{noted("own.example.com", "vpn")}}}}
	file, err := BuildExport(cfg, "all", "", "", nil, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(file)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ParseImport(b)
	if err != nil {
		t.Fatal(err)
	}
	back, _, _ = back.Sanitise(nil)
	if !reflect.DeepEqual(back.Templates[0].FQDNs, with.FQDNs) || !reflect.DeepEqual(back.Rules[0].FQDNs, cfg.Rules[0].FQDNs) {
		t.Errorf("round trip: %+v / %+v", back.Templates[0].FQDNs, back.Rules[0].FQDNs)
	}
}

// Editing a note while the FQDN fails to resolve is not a change of source:
// the kept addresses stay, and the window ends when it would have.
func TestNoteEditKeepsGrace(t *testing.T) {
	s := loadStore(t, `{"schema":3,"dns_failure_grace_seconds":600,"rules":[{"rule_id":"r1","fqdns":["own.example.com"]}]}`)
	c := newFakeClient()
	res := &fakeResolver{m: map[string][]string{"own.example.com": {"10.80.0.1"}}, fail: map[string]bool{}}
	r := NewReconciler(c, res, 600*time.Second)
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	r.now = func() time.Time { return now }
	r.All(s.Snapshot(), false)
	res.fail["own.example.com"] = true
	now = now.Add(time.Minute)
	r.All(s.Snapshot(), false) // the window opens here
	writes := len(c.added) + len(c.removed)

	if err := s.Apply(OpSetSourceNote(Target{Rule: "r1"}, "fqdn", "own.example.com", "vpn"), ""); err != nil {
		t.Fatal(err)
	}
	now = now.Add(599 * time.Second)
	r.All(s.Snapshot(), false)
	if n := len(c.added) + len(c.removed); n != writes {
		t.Fatalf("a cycle inside the window wrote: added %v, removed %v", c.added, c.removed)
	}
	now = now.Add(2 * time.Second)
	r.All(s.Snapshot(), false)
	if len(c.removed) != 1 {
		t.Errorf("removed %v, want the address gone when the original window ended", c.removed)
	}
}
