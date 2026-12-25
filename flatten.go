package main

import "strings"

// Origin says where one source of an effective rule comes from: the rule
// itself, and/or each chain of template names leading to a template that
// holds it (["Lavoro", "Base"] is rule → Lavoro → Base). It is for display
// only; markers never record a path.
type Origin struct {
	Own   bool
	Paths [][]string
}

// FlattenProblems are what the walk found wrong with the template graph.
// Only UnknownIDs make a rule incomplete: a cycle or an over-deep chain is
// still walked in full by the visited-set walk, so nothing is missing.
type FlattenProblems struct {
	UnknownIDs []string   // in walk order, each once
	Cycles     [][]string // template names, the closing one repeated
	TooDeep    bool       // some path is longer than MaxTemplateDepth
}

// maxOriginPaths caps the paths recorded per template. Origins are for
// display, and a hand-edited graph of stacked diamonds has exponentially many
// paths; the cap bounds the walk without affecting which sources are reached,
// since a template's first visit already walked everything below it.
const maxOriginPaths = 16

// Flatten returns rule's effective rule: its own sources and those of every
// template reachable from it, deduplicated — FQDNs by name, providers by value,
// statics by canonical form, the first note winning and an FQDN's IPv6Network
// set when any of them sets it, the rule first and
// then templates depth-first in reference order. A template reached twice
// contributes once. The result carries no Templates, so Rule() never sees
// them. Keys of origins are "fqdn:"+name, "provider:"+id and
// "static:"+canonical (an unparseable static keys by its trimmed value).
func Flatten(cfg *Config, rule RuleConfig) (RuleConfig, map[string]Origin, FlattenProblems) {
	f := flattener{
		cfg:     cfg,
		index:   map[string]int{},
		eff:     RuleConfig{RuleID: rule.RuleID, Incomplete: rule.Incomplete},
		origins: map[string]Origin{},
		seen:    map[string]bool{},
		paths:   map[string][][]string{},
		onPath:  map[string]bool{},
		unknown: map[string]bool{},
		cycles:  map[string]bool{},
	}
	if len(rule.Templates) > 0 {
		f.index = templateIndexes(cfg)
	}
	f.add(rule.FQDNs, rule.Providers, rule.Static)
	for key := range f.origins {
		f.origins[key] = Origin{Own: true}
	}
	for _, id := range rule.Templates {
		f.visit(id, nil)
	}
	// Each template's sources name every path to it, in the order the
	// templates were first reached.
	for _, id := range f.order {
		tpl := cfg.Templates[f.index[id]]
		for _, key := range sourceKeys(tpl.FQDNs, tpl.Providers, tpl.Static) {
			o := f.origins[key]
			for _, p := range f.paths[id] {
				if !containsPath(o.Paths, p) {
					o.Paths = append(o.Paths, p)
				}
			}
			f.origins[key] = o
		}
	}
	return f.eff, f.origins, f.problems
}

type flattener struct {
	cfg      *Config
	index    map[string]int // template id -> its index in cfg.Templates
	eff      RuleConfig
	origins  map[string]Origin
	problems FlattenProblems
	seen     map[string]bool       // templates whose sources are in eff
	order    []string              // templates in first-visit order
	paths    map[string][][]string // template id -> name chains reaching it
	onPath   map[string]bool       // templates on the chain being walked
	unknown  map[string]bool
	cycles   map[string]bool
}

// visit walks template id reached along the names in path.
func (f *flattener) visit(id string, path []string) {
	i, known := f.index[id]
	if !known {
		if !f.unknown[id] {
			f.unknown[id] = true
			f.problems.UnknownIDs = append(f.problems.UnknownIDs, id)
		}
		return
	}
	tpl := f.cfg.Templates[i]
	here := append(append([]string(nil), path...), tpl.Name)
	if f.onPath[id] {
		if key := strings.Join(here, "\x00"); !f.cycles[key] {
			f.cycles[key] = true
			f.problems.Cycles = append(f.problems.Cycles, here)
		}
		return
	}
	if len(f.paths[id]) >= maxOriginPaths {
		return
	}
	f.paths[id] = append(f.paths[id], here)
	if len(here) > MaxTemplateDepth {
		f.problems.TooDeep = true
	}
	if !f.seen[id] {
		f.seen[id] = true
		f.order = append(f.order, id)
		f.add(tpl.FQDNs, tpl.Providers, tpl.Static)
	}
	f.onPath[id] = true
	for _, child := range tpl.Templates {
		f.visit(child, here)
	}
	delete(f.onPath, id)
}

// add appends to eff the sources it does not hold yet, creating their origin
// entries.
func (f *flattener) add(fqdns []FQDNEntry, providers []string, statics []StaticEntry) {
	for _, e := range fqdns {
		if _, ok := f.origins["fqdn:"+e.Name]; !ok {
			f.origins["fqdn:"+e.Name] = Origin{}
			f.eff.FQDNs = append(f.eff.FQDNs, e)
		} else if e.IPv6Network {
			f.eff.FQDNs[fqdnIndex(f.eff.FQDNs, e.Name)].IPv6Network = true
		}
	}
	for _, id := range providers {
		if _, ok := f.origins["provider:"+id]; !ok {
			f.origins["provider:"+id] = Origin{}
			f.eff.Providers = append(f.eff.Providers, id)
		}
	}
	for _, e := range statics {
		key := staticOriginKey(e.CIDR)
		if _, ok := f.origins[key]; !ok {
			f.origins[key] = Origin{}
			f.eff.Static = append(f.eff.Static, e)
		}
	}
}

func sourceKeys(fqdns []FQDNEntry, providers []string, statics []StaticEntry) []string {
	keys := make([]string, 0, len(fqdns)+len(providers)+len(statics))
	for _, name := range fqdnNames(fqdns) {
		keys = append(keys, "fqdn:"+name)
	}
	for _, id := range providers {
		keys = append(keys, "provider:"+id)
	}
	for _, e := range statics {
		keys = append(keys, staticOriginKey(e.CIDR))
	}
	return keys
}

// staticOriginKey keys a static by its canonical form, so two spellings of
// one prefix are one source; a value that does not canonicalise keys by
// itself, trimmed, and stays in eff for Rule() to report.
func staticOriginKey(cidr string) string {
	raw := strings.TrimSpace(cidr)
	if p, ok := canonicalPrefix(raw); ok {
		return "static:" + p.String()
	}
	return "static:" + raw
}

func containsPath(paths [][]string, p []string) bool {
	for _, q := range paths {
		if strings.Join(q, "\x00") == strings.Join(p, "\x00") {
			return true
		}
	}
	return false
}
