package main

import (
	"errors"
	"fmt"
	"strings"
)

// SourceRefs names some of an owner's own sources: FQDNs and provider ids by
// value, statics by CIDR (any spelling of the stored one matches). It never
// names a template: moving a source between an owner and a template it
// reaches writes nothing in Zoraxy, whose markers name sources only.
type SourceRefs struct {
	FQDNs     []string `json:"fqdns"`
	Providers []string `json:"providers"`
	Statics   []string `json:"statics"`
}

func (r SourceRefs) empty() bool {
	return len(r.FQDNs)+len(r.Providers)+len(r.Statics) == 0
}

// SourceRef is one source, for a listing: Kind is "fqdn", "provider" or
// "static"; Value the FQDN, the provider id or the owner's stored CIDR.
type SourceRef struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
}

// NoteDiff is an FQDN or a static an owner shares with a template under another note.
// TemplateNote is the one the template brings (the first on its walk).
type NoteDiff struct {
	Kind         string `json:"kind"` // fqdn | static
	Value        string `json:"value"`
	OwnNote      string `json:"own_note"`
	TemplateNote string `json:"template_note"`
}

// ownerLabel names t in messages as sourcesOf does, also for a rule the
// config does not know.
func ownerLabel(cfg *Config, t Target) string {
	if t.Template != "" {
		return fmt.Sprintf("template %q", templateName(cfg, t.Template))
	}
	return fmt.Sprintf("rule %q", t.Rule)
}

// pickOwn returns the owner's own sources that refs names, as stored (a
// static with its note), each once. Every ref must be an own source of the
// owner; one that is not, even if a template brings it, refuses the call.
func pickOwn(cfg *Config, owner Target, refs SourceRefs) (SourceSet, error) {
	if refs.empty() {
		return SourceSet{}, errors.New("no source selected")
	}
	own, err := ownSources(cfg, owner)
	if err != nil {
		return SourceSet{}, err
	}
	notOwn := func(v string) error {
		return fmt.Errorf("not a source of %s: %s", ownerLabel(cfg, owner), v)
	}
	// Looked up by key: a selection of thousands is scanned once, not once per
	// source.
	fqdns := joinFQDNs(own.FQDNs)
	fqdnAt := indexBy(fqdns, fqdnKey)
	staticAt := indexBy(own.Static, func(e StaticEntry) string { return staticKey(e.CIDR) })
	var out SourceSet
	picked := map[string]bool{}
	for _, f := range refs.FQDNs {
		i, ok := fqdnAt[f]
		if !ok {
			return SourceSet{}, notOwn(f)
		}
		if !picked["fqdn:"+f] {
			picked["fqdn:"+f] = true
			out.FQDNs = append(out.FQDNs, fqdns[i])
		}
	}
	for _, p := range refs.Providers {
		if !containsString(own.Providers, p) {
			return SourceSet{}, notOwn(p)
		}
		if !containsString(out.Providers, p) {
			out.Providers = append(out.Providers, p)
		}
	}
	for _, c := range refs.Statics {
		key := staticKey(c)
		i, ok := staticAt[key]
		if !ok {
			return SourceSet{}, notOwn(c)
		}
		if !picked["static:"+key] {
			picked["static:"+key] = true
			out.Static = append(out.Static, own.Static[i])
		}
	}
	return out, nil
}

func fqdnKey(e FQDNEntry) string { return e.Name }

// joinFQDNs is list with each name once, as Flatten has it: a list written by
// hand can hold a name twice, and one entry with IPv6Network is enough.
func joinFQDNs(list []FQDNEntry) []FQDNEntry {
	out := make([]FQDNEntry, 0, len(list))
	joined := make(map[string]int, len(list))
	for _, e := range list {
		if i, ok := joined[e.Name]; ok {
			out[i].IPv6Network = out[i].IPv6Network || e.IPv6Network
			continue
		}
		joined[e.Name] = len(out)
		out = append(out, e)
	}
	return out
}

// indexBy maps each entry's key to where list first holds it.
func indexBy[T any](list []T, key func(T) string) map[string]int {
	at := make(map[string]int, len(list))
	for i, e := range list {
		if k := key(e); !hasKey(at, k) {
			at[k] = i
		}
	}
	return at
}

// removeOwn drops set (picked by pickOwn) from the owner's own lists.
func removeOwn(next *Config, owner Target, set SourceSet) error {
	refs, err := sourcesOf(next, owner, false)
	if err != nil {
		return err
	}
	fqdns := indexBy(set.FQDNs, fqdnKey)
	*refs.FQDNs, _ = without(*refs.FQDNs, func(e FQDNEntry) bool { return hasKey(fqdns, e.Name) })
	*refs.Providers, _ = without(*refs.Providers, func(v string) bool { return containsString(set.Providers, v) })
	drop := map[string]bool{}
	for _, e := range set.Static {
		drop[staticKey(e.CIDR)] = true
	}
	kept := []StaticEntry{}
	for _, e := range *refs.Static {
		if !drop[staticKey(e.CIDR)] {
			kept = append(kept, e)
		}
	}
	*refs.Static = kept
	return nil
}

// reaches reports whether owner uses template id, directly or through any
// depth of nested templates.
func reaches(cfg *Config, owner Target, id string) bool {
	own, err := ownSources(cfg, owner)
	if err != nil {
		return false
	}
	seen := map[string]bool{}
	queue := append([]string(nil), own.Templates...)
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == id {
			return true
		}
		if seen[cur] {
			continue
		}
		seen[cur] = true
		if i := templateIndex(cfg, cur); i >= 0 {
			queue = append(queue, cfg.Templates[i].Templates...)
		}
	}
	return false
}

// OpSourcesToTemplate copies the owner's own sources named by refs into a
// template, as OpCopySources does: a source already there is reported
// already present and left alone, and a static keeps its note. to is an
// existing template; with to empty, newName creates one under
// OpCreateTemplate's name rules, and its id is returned up front ("" for an
// existing one).
//
// With move set the same Op then removes the refs from the owner. The target
// must be one the owner reaches, so its effective sources do not change; a
// new template is attached to the owner for the same reason. Statics move
// verbatim, as an unpack moves them, so none is dropped or rewritten. The
// report is reset when the Op runs.
func OpSourcesToTemplate(owner Target, refs SourceRefs, to, newName string, move bool, report *CopyReport) (Op, string) {
	id := ""
	if to == "" {
		id = newTemplateID()
	}
	return graphChecked(func(next *Config) error {
		*report = CopyReport{}
		target := to
		switch {
		case to != "" && strings.TrimSpace(newName) != "":
			return errors.New("give to or new_name, not both")
		case to != "":
			if templateIndex(next, to) < 0 {
				return fmt.Errorf("unknown template %q", to)
			}
			// A template's sources into itself would report every one
			// already present and, on a move, remove them from it.
			if owner.Template == to {
				return fmt.Errorf("%s is the source's own template", templateName(next, to))
			}
		case strings.TrimSpace(newName) == "":
			return errors.New("to or new_name is required")
		}
		src, err := pickOwn(next, owner, refs)
		if err != nil {
			return err
		}
		if to != "" && move && !reaches(next, owner, to) {
			return fmt.Errorf("move needs a template %s uses: %s", ownerLabel(next, owner), templateName(next, to))
		}
		if to == "" {
			if err := createTemplateAs(newName, id)(next); err != nil {
				return err
			}
			target = id
		}
		if err := copySources(src, Target{Template: target}, report, move)(next); err != nil {
			return err
		}
		if !move {
			return nil
		}
		if to == "" {
			if err := OpAttachTemplate(owner, id)(next); err != nil {
				return err
			}
		}
		return removeOwn(next, owner, src)
	}), id
}

// OpRemoveSources removes every source refs names from the owner, in one
// change. Each must be an own source of the owner, or nothing is removed.
func OpRemoveSources(owner Target, refs SourceRefs) Op {
	return touching(owner, func(next *Config) error {
		src, err := pickOwn(next, owner, refs)
		if err != nil {
			return err
		}
		return removeOwn(next, owner, src)
	})
}

// Duplicates lists the owner's own sources that template id already brings,
// directly or through nested templates: the same FQDN, the same provider, the
// same canonical static, in the owner's order. An FQDN the owner authorises
// the IPv6 network of, and the template only the address, is not one:
// removing it here would narrow the rule. noteDiffers holds the FQDNs
// and statics among them whose notes differ. Both are empty, never nil.
func Duplicates(cfg *Config, owner Target, id string) (same []SourceRef, noteDiffers []NoteDiff) {
	same, noteDiffers = []SourceRef{}, []NoteDiff{}
	own, err := ownSources(cfg, owner)
	if err != nil || templateIndex(cfg, id) < 0 {
		return same, noteDiffers
	}
	brought, _, _ := Flatten(cfg, RuleConfig{Templates: []string{id}})
	providers := map[string]bool{}
	for _, p := range brought.Providers {
		providers[p] = true
	}
	statics := map[string]string{} // origin key -> the note the template brings
	for _, e := range brought.Static {
		statics[staticOriginKey(e.CIDR)] = e.Note
	}
	fqdnAt := indexBy(brought.FQDNs, fqdnKey)
	for _, f := range joinFQDNs(own.FQDNs) {
		i, ok := fqdnAt[f.Name]
		if !ok || (f.IPv6Network && !brought.FQDNs[i].IPv6Network) {
			continue
		}
		same = append(same, SourceRef{Kind: "fqdn", Value: f.Name})
		if note := brought.FQDNs[i].Note; note != f.Note {
			noteDiffers = append(noteDiffers, NoteDiff{Kind: "fqdn", Value: f.Name, OwnNote: f.Note, TemplateNote: note})
		}
	}
	for _, p := range own.Providers {
		if providers[p] {
			same = append(same, SourceRef{Kind: "provider", Value: p})
		}
	}
	for _, e := range own.Static {
		note, ok := statics[staticOriginKey(e.CIDR)]
		if !ok {
			continue
		}
		same = append(same, SourceRef{Kind: "static", Value: e.CIDR})
		if note != e.Note {
			noteDiffers = append(noteDiffers, NoteDiff{Kind: "static", Value: e.CIDR, OwnNote: e.Note, TemplateNote: note})
		}
	}
	return same, noteDiffers
}

// OpAbsorb removes from the owner the own sources refs names that template id
// already brings. The owner must use the template (directly or nested), and
// every ref must be one the template brings, so the owner's effective sources
// stay the same.
func OpAbsorb(owner Target, id string, refs SourceRefs) Op {
	return touching(owner, func(next *Config) error {
		if templateIndex(next, id) < 0 {
			return fmt.Errorf("template %q not found", id)
		}
		if !reaches(next, owner, id) {
			return fmt.Errorf("absorb needs a template %s uses: %s", ownerLabel(next, owner), templateName(next, id))
		}
		src, err := pickOwn(next, owner, refs)
		if err != nil {
			return err
		}
		same, _ := Duplicates(next, owner, id)
		brought := map[string]bool{}
		for _, ref := range same {
			if ref.Kind == "static" {
				brought["static:"+staticKey(ref.Value)] = true
			} else {
				brought[ref.Kind+":"+ref.Value] = true
			}
		}
		notBrought := func(v string) error {
			return fmt.Errorf("not brought by %s: %s", templateName(next, id), v)
		}
		for _, f := range fqdnNames(src.FQDNs) {
			if !brought["fqdn:"+f] {
				return notBrought(f)
			}
		}
		for _, p := range src.Providers {
			if !brought["provider:"+p] {
				return notBrought(p)
			}
		}
		for _, e := range src.Static {
			if !brought["static:"+staticKey(e.CIDR)] {
				return notBrought(e.CIDR)
			}
		}
		return removeOwn(next, owner, src)
	})
}

// OpAttachAbsorb attaches template id to the owner and, in the same change,
// absorbs refs (none is a plain attach).
func OpAttachAbsorb(owner Target, id string, refs SourceRefs) Op {
	return graphChecked(func(next *Config) error {
		if err := OpAttachTemplate(owner, id)(next); err != nil {
			return err
		}
		if refs.empty() {
			return nil
		}
		return OpAbsorb(owner, id, refs)(next)
	})
}
