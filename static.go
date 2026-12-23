package main

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// StaticEntry is an IP or CIDR the operator authorises on a rule directly,
// with no FQDN or provider behind it. CIDR is stored in canonical form; Note
// lives only in the plugin config and is never pushed into Zoraxy's comment.
type StaticEntry struct {
	CIDR string `json:"cidr"`
	Note string `json:"note,omitempty"`
}

// The width floor for statics. Refusing only /0 would be bypassed by two /1s;
// a /8 or a /32 is already far wider than any one operator's addresses.
const (
	MinStaticBitsIPv4 = 8
	MinStaticBitsIPv6 = 32
)

// MaxStaticNoteChars bounds a note, counted in characters, not bytes.
const MaxStaticNoteChars = 200

// normaliseStatic returns the canonical form of an operator-entered static
// (see canonicalPrefix), refusing what Zoraxy could not match and anything
// wider than the floor. The floor is measured after canonicalisation, so an
// IPv4-mapped spelling is held to the IPv4 floor.
func normaliseStatic(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", fmt.Errorf("static is empty")
	}
	p, ok := canonicalPrefix(trimmed)
	if !ok {
		return "", fmt.Errorf("invalid static %q: want an IP address or a CIDR (no wildcards, no zones)", raw)
	}
	canonical := p.String()
	if p.Addr().Is4() && p.Bits() < MinStaticBitsIPv4 {
		return "", fmt.Errorf("static %s is wider than /%d: refused", canonical, MinStaticBitsIPv4)
	}
	if p.Addr().Is6() && p.Bits() < MinStaticBitsIPv6 {
		return "", fmt.Errorf("static %s is wider than /%d: refused", canonical, MinStaticBitsIPv6)
	}
	return canonical, nil
}

// breaksNoteLine is a line or paragraph separator (U+2028, U+2029: Unicode
// categories Zl and Zp). Not a control character, yet it breaks a line as a
// newline does, so a note folds it to a space: here, in cleanNote, and in the
// panel's noteText.
func breaksNoteLine(r rune) bool {
	return unicode.In(r, unicode.Zl, unicode.Zp)
}

// validateNote folds line separators to a space, trims the note and refuses
// one that is too long or carries control characters, which would break the
// panel's one-line rendering.
func validateNote(note string) (string, error) {
	if !utf8.ValidString(note) {
		return "", fmt.Errorf("note is not valid UTF-8")
	}
	note = strings.TrimSpace(strings.Map(func(r rune) rune {
		if breaksNoteLine(r) {
			return ' '
		}
		return r
	}, note))
	if n := utf8.RuneCountInString(note); n > MaxStaticNoteChars {
		return "", fmt.Errorf("note is %d characters, the limit is %d", n, MaxStaticNoteChars)
	}
	for _, r := range note {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("note contains a control character (%U)", r)
		}
	}
	return note, nil
}

// canonicaliseStatics rewrites, in memory only, every static of cfg (rules
// and templates) to its
// canonical form, so a hand-edited spelling compares like a saved one. A value
// that does not canonicalise is kept as written: the reconciler reports it and
// treats the rule as incomplete, and the next save must not drop it. Width and
// unroutable_cidrs are not checked here; the static pass blocks those at
// runtime, every cycle.
func canonicaliseStatics(cfg *Config) {
	for i := range cfg.Rules {
		canonicaliseStaticList(cfg.Rules[i].Static)
	}
	for i := range cfg.Templates {
		canonicaliseStaticList(cfg.Templates[i].Static)
	}
}

func canonicaliseStaticList(statics []StaticEntry) {
	for j := range statics {
		e := &statics[j]
		if p, ok := canonicalPrefix(strings.TrimSpace(e.CIDR)); ok {
			e.CIDR = p.String()
		}
	}
}

// AddStatic adds a static to a rule, creating the rule entry if absent, and
// returns the canonical form it stored. See OpAddStatic.
func (s *ConfigStore) AddStatic(ruleID, raw, note string) (string, error) {
	op, canonical := OpAddStatic(Target{Rule: ruleID}, raw, note)
	if err := s.applyOp(op); err != nil {
		return "", err
	}
	return canonical, nil
}

// RemoveStatic removes a static from a rule. See OpRemoveStatic.
func (s *ConfigStore) RemoveStatic(ruleID, cidr string) error {
	return s.applyOp(OpRemoveStatic(Target{Rule: ruleID}, cidr))
}

// hasUnparseableStatic reports whether a rule carries a static that does not
// canonicalise — reachable only from a hand-edited config. All() marks such a
// rule incomplete, since this cycle cannot know what the operator meant.
func hasUnparseableStatic(rule RuleConfig) bool {
	for _, e := range rule.Static {
		if _, ok := canonicalPrefix(strings.TrimSpace(e.CIDR)); !ok {
			return true
		}
	}
	return false
}
