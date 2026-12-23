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

// validateNote trims a note and refuses one that is too long or carries
// control characters, which would break the panel's one-line rendering.
func validateNote(note string) (string, error) {
	note = strings.TrimSpace(note)
	if !utf8.ValidString(note) {
		return "", fmt.Errorf("note is not valid UTF-8")
	}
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

// canonicaliseStatics rewrites, in memory only, every static of cfg to its
// canonical form, so a hand-edited spelling compares like a saved one. A value
// that does not canonicalise is kept as written: the reconciler reports it and
// treats the rule as incomplete, and the next save must not drop it. Width and
// unroutable_cidrs are not checked here; the static pass blocks those at
// runtime, every cycle.
func canonicaliseStatics(cfg *Config) {
	for i := range cfg.Rules {
		for j := range cfg.Rules[i].Static {
			e := &cfg.Rules[i].Static[j]
			if p, ok := canonicalPrefix(strings.TrimSpace(e.CIDR)); ok {
				e.CIDR = p.String()
			}
		}
	}
}

// AddStatic adds a static to a rule, creating the rule entry if absent, and
// returns the canonical form it stored. It refuses a static that overlaps the
// current unroutable_cidrs, and one already present on the rule in any
// spelling.
func (s *ConfigStore) AddStatic(ruleID, raw, note string) (string, error) {
	canonical, err := normaliseStatic(raw)
	if err != nil {
		return "", err
	}
	note, err = validateNote(note)
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(ruleID) == "" {
		return "", fmt.Errorf("rule_id is empty")
	}
	err = s.update(func(next *Config) error {
		unroutable, err := NewUnroutableSet(next.UnroutableCIDRs)
		if err != nil {
			return err
		}
		if unroutable.Overlaps(canonical) {
			return fmt.Errorf("static %s overlaps unroutable_cidrs: refused", canonical)
		}
		idx := -1
		for i := range next.Rules {
			if next.Rules[i].RuleID == ruleID {
				idx = i
				break
			}
		}
		if idx == -1 {
			next.Rules = append(next.Rules, RuleConfig{RuleID: ruleID, FQDNs: []string{}})
			idx = len(next.Rules) - 1
		}
		for _, existing := range next.Rules[idx].Static {
			if canonicalEntry(existing.CIDR) == canonical {
				return fmt.Errorf("static %s already present in rule %q", canonical, ruleID)
			}
		}
		next.Rules[idx].Static = append(next.Rules[idx].Static, StaticEntry{CIDR: canonical, Note: note})
		return nil
	})
	if err != nil {
		return "", err
	}
	return canonical, nil
}

// RemoveStatic removes a static matched by canonical form, so any spelling of
// it works. A value that does not canonicalise (kept as written at load)
// matches by its exact text instead, so it can still be removed.
func (s *ConfigStore) RemoveStatic(ruleID, cidr string) error {
	key := canonicalEntry(strings.TrimSpace(cidr))
	return s.update(func(next *Config) error {
		for i := range next.Rules {
			if next.Rules[i].RuleID != ruleID {
				continue
			}
			kept := []StaticEntry{}
			found := false
			for _, e := range next.Rules[i].Static {
				if canonicalEntry(strings.TrimSpace(e.CIDR)) == key {
					found = true
					continue
				}
				kept = append(kept, e)
			}
			if !found {
				return fmt.Errorf("static %q not found in rule %q", cidr, ruleID)
			}
			next.Rules[i].Static = kept
			return nil
		}
		return fmt.Errorf("rule %q not found", ruleID)
	})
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
