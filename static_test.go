package main

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// noUnroutable is a config with an explicitly empty unroutable_cidrs, so the
// documentation ranges the canonical-form tests use are not blocked by the
// default list.
const noUnroutable = `{"unroutable_cidrs":[],"rules":[]}`

func staticsOf(t *testing.T, cfg *Config, ruleID string) []StaticEntry {
	t.Helper()
	for _, r := range cfg.Rules {
		if r.RuleID == ruleID {
			return r.Static
		}
	}
	t.Fatalf("rule %q not found", ruleID)
	return nil
}

func TestAddStaticStoresTheCanonicalForm(t *testing.T) {
	cases := []struct{ raw, want string }{
		{"10.0.0.5/24", "10.0.0.0/24"},
		{"2001:DB8::/32", "2001:db8::/32"},
		{"::ffff:192.0.2.0/120", "192.0.2.0/24"},
		{"1.2.3.4", "1.2.3.4/32"},
	}
	for _, tc := range cases {
		s := loadStore(t, noUnroutable)
		got, err := s.AddStatic("default", tc.raw, "")
		if err != nil {
			t.Fatalf("AddStatic(%q): %v", tc.raw, err)
		}
		if got != tc.want {
			t.Errorf("AddStatic(%q) returned %q, want %q", tc.raw, got, tc.want)
		}
		reloaded, err := LoadConfig(s.path)
		if err != nil {
			t.Fatalf("reload: %v", err)
		}
		statics := staticsOf(t, reloaded, "default")
		if len(statics) != 1 || statics[0].CIDR != tc.want {
			t.Errorf("saved statics for %q = %+v, want [%s]", tc.raw, statics, tc.want)
		}
	}
}

func TestAddStaticRefusesBelowTheWidthFloor(t *testing.T) {
	for _, raw := range []string{"8.0.0.0/7", "2001::/31", "::ffff:8.0.0.0/101"} {
		s := loadStore(t, noUnroutable)
		if _, err := s.AddStatic("default", raw, ""); err == nil {
			t.Errorf("AddStatic(%q) accepted, want refused below the width floor", raw)
		}
	}
	for _, raw := range []string{"10.0.0.0/8", "2001:db8::/32"} {
		s := loadStore(t, noUnroutable)
		if _, err := s.AddStatic("default", raw, ""); err != nil {
			t.Errorf("AddStatic(%q): %v, want accepted at the floor", raw, err)
		}
	}
}

// The error names the canonical form, which is what the operator has to
// widen or narrow: the mapped spelling is not what was measured.
func TestNormaliseStaticNamesTheCanonicalForm(t *testing.T) {
	_, err := normaliseStatic("::ffff:8.0.0.0/101")
	if err == nil || !strings.Contains(err.Error(), "8.0.0.0/5") {
		t.Errorf("error = %v, want it to name 8.0.0.0/5", err)
	}
}

func TestAddStaticRefusesUnroutableOverlap(t *testing.T) {
	s := loadStore(t, `{"rules":[]}`)
	if _, err := s.AddStatic("default", "192.0.2.10", ""); err == nil {
		t.Error("AddStatic(192.0.2.10) accepted with the default unroutable list, want refused")
	}
}

func TestAddStaticRefusesDuplicates(t *testing.T) {
	s := loadStore(t, noUnroutable)
	if _, err := s.AddStatic("default", "1.2.3.4", ""); err != nil {
		t.Fatalf("first add: %v", err)
	}
	if _, err := s.AddStatic("default", "1.2.3.4/32", "again"); err == nil {
		t.Error("second add of the same canonical form accepted, want refused")
	}
	if n := len(staticsOf(t, s.Snapshot(), "default")); n != 1 {
		t.Errorf("statics = %d, want 1", n)
	}
}

func TestAddStaticRefusesZonesAndGarbage(t *testing.T) {
	for _, raw := range []string{"fe80::1%eth0", "10.0.0.*", ""} {
		s := loadStore(t, noUnroutable)
		if _, err := s.AddStatic("default", raw, ""); err == nil {
			t.Errorf("AddStatic(%q) accepted, want refused", raw)
		}
	}
}

func TestValidateNote(t *testing.T) {
	if got, err := validateNote(strings.Repeat("a", 200)); err != nil || len(got) != 200 {
		t.Errorf("200 chars: %q, %v; want accepted", got, err)
	}
	// Characters, not bytes: 200 two-byte runes are still 200 characters.
	if _, err := validateNote(strings.Repeat("è", 200)); err != nil {
		t.Errorf("200 runes: %v, want accepted", err)
	}
	if _, err := validateNote(strings.Repeat("a", 201)); err == nil {
		t.Error("201 chars accepted, want refused")
	}
	if _, err := validateNote("bad\x00note"); err == nil {
		t.Error("NUL accepted, want refused")
	}
	if got, err := validateNote("  linea backup \t"); err != nil || got != "linea backup" {
		t.Errorf("trim: %q, %v; want %q", got, err, "linea backup")
	}
}

func TestAddStaticStoresTheTrimmedNote(t *testing.T) {
	s := loadStore(t, noUnroutable)
	if _, err := s.AddStatic("default", "10.20.0.7", "  linea backup "); err != nil {
		t.Fatal(err)
	}
	statics := staticsOf(t, s.Snapshot(), "default")
	if len(statics) != 1 || statics[0].Note != "linea backup" {
		t.Errorf("statics = %+v, want note %q", statics, "linea backup")
	}
	if _, err := s.AddStatic("default", "10.20.0.8", "x\ny"); err == nil {
		t.Error("note with a control character accepted, want refused")
	}
}

func TestRemoveStaticMatchesByCanonicalForm(t *testing.T) {
	s := loadStore(t, `{"unroutable_cidrs":[],"rules":[{"rule_id":"default","fqdns":[],"static":[{"cidr":"10.0.0.0/24"},{"cidr":"10.1.0.0/24"}]}]}`)
	if err := s.RemoveStatic("default", "10.0.0.5/24"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	statics := staticsOf(t, s.Snapshot(), "default")
	if len(statics) != 1 || statics[0].CIDR != "10.1.0.0/24" {
		t.Errorf("statics = %+v, want only 10.1.0.0/24", statics)
	}
	if err := s.RemoveStatic("default", "10.0.0.0/24"); err == nil {
		t.Error("removing an absent static succeeded, want an error")
	}
	if err := s.RemoveStatic("nope", "10.1.0.0/24"); err == nil {
		t.Error("removing from an absent rule succeeded, want an error")
	}
}

// A static kept as written because it does not canonicalise must still be
// removable from the panel, by the same spelling.
func TestRemoveStaticRemovesAnUnparseableValueAsWritten(t *testing.T) {
	s := loadStore(t, `{"rules":[{"rule_id":"default","fqdns":[],"static":[{"cidr":"10.0.0.x"}]}]}`)
	if err := s.RemoveStatic("default", "10.0.0.x"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if n := len(staticsOf(t, s.Snapshot(), "default")); n != 0 {
		t.Errorf("statics = %d, want 0", n)
	}
}

// Load keeps an unparseable value byte for byte, surrounding spaces included;
// the panel sends it trimmed, and it must still match.
func TestRemoveStaticRemovesAnUnparseableValueWithSurroundingSpaces(t *testing.T) {
	s := loadStore(t, `{"rules":[{"rule_id":"default","fqdns":[],"static":[{"cidr":" 10.0.0.x "}]}]}`)
	if err := s.RemoveStatic("default", "10.0.0.x"); err != nil {
		t.Fatalf("remove: %v", err)
	}
	if n := len(staticsOf(t, s.Snapshot(), "default")); n != 0 {
		t.Errorf("statics = %d, want 0", n)
	}
}

func TestLoadCanonicalisesHandEditedStatics(t *testing.T) {
	content := `{"unroutable_cidrs":[],"rules":[{"rule_id":"default","fqdns":[],"static":[` +
		`{"cidr":"10.0.0.5/24","note":"lan"},{"cidr":"2001:DB8::/32"},{"cidr":" 1.2.3.4 "}]}]}`
	p := writeTempConfig(t, content)
	cfg, err := LoadConfig(p)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	want := []StaticEntry{{CIDR: "10.0.0.0/24", Note: "lan"}, {CIDR: "2001:db8::/32"}, {CIDR: "1.2.3.4/32"}}
	got := staticsOf(t, cfg, "default")
	if len(got) != len(want) {
		t.Fatalf("statics = %+v, want %+v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("static[%d] = %+v, want %+v", i, got[i], want[i])
		}
	}
	if after, _ := os.ReadFile(p); string(after) != content {
		t.Errorf("file rewritten on load:\n%s", after)
	}
}

// The Incomplete marking is the reconciler's (Reconciler.All). Here: the load
// succeeds and the value survives, as written, an unrelated save.
func TestLoadKeepsAnUnparseableStaticAsWrittenThroughASave(t *testing.T) {
	s := loadStore(t, `{"rules":[{"rule_id":"default","fqdns":[],"static":[{"cidr":"10.0.0.x","note":"typo"}]}]}`)
	statics := staticsOf(t, s.Snapshot(), "default")
	if len(statics) != 1 || statics[0].CIDR != "10.0.0.x" {
		t.Fatalf("statics = %+v, want 10.0.0.x kept as written", statics)
	}
	if err := s.SetInterval(120); err != nil {
		t.Fatal(err)
	}
	reloaded, err := LoadConfig(s.path)
	if err != nil {
		t.Fatalf("reload: %v", err)
	}
	statics = staticsOf(t, reloaded, "default")
	if len(statics) != 1 || statics[0] != (StaticEntry{CIDR: "10.0.0.x", Note: "typo"}) {
		t.Errorf("after an unrelated save statics = %+v, want 10.0.0.x/typo unchanged", statics)
	}
}

func TestV121ConfigLoadsAndGainsTheCurrentSchemaOnSave(t *testing.T) {
	s := loadStore(t, `{"interval_seconds":60,"rules":[{"rule_id":"default","fqdns":["a.example.com"],"providers":["cloudflare"]}]}`)
	if snap := s.Snapshot(); snap.Schema != 1 || snap.TooNew() {
		t.Fatalf("schema = %d, TooNew = %v; want 1, false", snap.Schema, snap.TooNew())
	}
	if err := s.SetInterval(120); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(s.path)
	if err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Schema int                          `json:"schema"`
		Rules  []map[string]json.RawMessage `json:"rules"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw.Schema != CurrentSchema {
		t.Errorf("saved schema = %d, want %d", raw.Schema, CurrentSchema)
	}
	if len(raw.Rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(raw.Rules))
	}
	if _, ok := raw.Rules[0]["static"]; ok {
		t.Error(`a rule without statics gained a "static" key, want it omitted`)
	}
	var fqdns []map[string]string
	if err := json.Unmarshal(raw.Rules[0]["fqdns"], &fqdns); err != nil || len(fqdns) != 1 || len(fqdns[0]) != 1 || fqdns[0]["name"] != "a.example.com" {
		t.Errorf("fqdns = %s, want them kept", raw.Rules[0]["fqdns"])
	}
}

// A too-new config is not normalised: its statics stay as written in memory,
// like every other value this binary may not understand.
func TestTooNewConfigLeavesStaticsAsWritten(t *testing.T) {
	cfg, err := LoadConfig(writeTempConfig(t, tooNewConfig()))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.TooNew() {
		t.Fatal("TooNew() = false, want true")
	}
	if got := staticsOf(t, cfg, "default"); len(got) != 1 || got[0].CIDR != "10.0.0.5/24" {
		t.Errorf("statics = %+v, want 10.0.0.5/24 as written", got)
	}
}

// U+2028 and U+2029 (Unicode categories Zl and Zp) break a line like a
// newline does, yet are not control characters: a note folds them to a space,
// in validateNote as in cleanNote and the panel's noteText, so one note
// renders on one line wherever it came from.
func TestNotesFoldLineAndParagraphSeparators(t *testing.T) {
	if got, err := validateNote("linea\u2028backup\u2029sede"); err != nil || got != "linea backup sede" {
		t.Errorf("validateNote: %q, %v; want %q", got, err, "linea backup sede")
	}
	// Folded before the trim: a separator at either end goes like a space.
	if got, err := validateNote("\u2029nota\u2028"); err != nil || got != "nota" {
		t.Errorf("validateNote at the ends: %q, %v; want %q", got, err, "nota")
	}
	if got, cut := cleanNote("a\u2028b\u2029c"); got != "a b c" || cut {
		t.Errorf("cleanNote: %q, cut = %v; want %q", got, cut, "a b c")
	}
	if got, _ := noteFromComment("x&#x2028;y"); got != "x y" {
		t.Errorf("noteFromComment of an escaped U+2028: %q, want %q", got, "x y")
	}
}
