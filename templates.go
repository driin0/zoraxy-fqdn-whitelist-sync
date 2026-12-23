package main

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// TemplateConfig is a named, reusable set of sources. Rules and other
// templates reference it by ID, so a rename breaks nothing; Name is only a
// label. The reconciler flattens templates away before a cycle, and a template
// never appears in a marker: entries are still owned by the FQDN, provider or
// "static" that wants them.
type TemplateConfig struct {
	ID        string        `json:"id"`
	Name      string        `json:"name"`
	Templates []string      `json:"templates,omitempty"`
	FQDNs     []FQDNEntry   `json:"fqdns,omitempty"`
	Providers []string      `json:"providers,omitempty"`
	Static    []StaticEntry `json:"static,omitempty"`
}

// Op is one config change, applied to the deep copy update hands it. Ops
// validate their own input and are pure on next, so the same Op can be saved
// through the store or applied to a clone for a preview.
type Op func(next *Config) error

// MaxTemplateDepth bounds the templates on any path from a rule: rule → T1 →
// T2 → T3 → T4 is the deepest accepted.
const MaxTemplateDepth = 4

// MaxTemplates bounds the templates in the config. An import file is capped
// on its own (MaxImportTemplates); this bounds what a series of imports,
// copies and new templates can build, and so what every graph check walks.
const MaxTemplates = 2000

// MaxTemplateNameChars bounds a template name, counted in characters.
const MaxTemplateNameChars = 60

// templateIDAlphabet is base32's: 32 symbols, so a random byte masked to five
// bits picks one without bias.
const templateIDAlphabet = "abcdefghijklmnopqrstuvwxyz234567"

func newTemplateID() string {
	b := make([]byte, 10)
	if _, err := rand.Read(b); err != nil {
		// crypto/rand does not fail on the platforms Zoraxy runs on; if it
		// ever does, no id is better than a guessable or repeated one.
		panic(fmt.Sprintf("crypto/rand: %v", err))
	}
	for i := range b {
		b[i] = templateIDAlphabet[b[i]&31]
	}
	return "t_" + string(b)
}

// Target names what a source edit applies to: exactly one of a rule or a
// template.
type Target struct {
	Rule, Template string
}

// sourceLists points into next at the four source lists of one rule or
// template, so an Op edits either the same way. Label names it in errors
// (`rule "x"`, `template "Name"`).
type sourceLists struct {
	Templates *[]string
	FQDNs     *[]FQDNEntry
	Providers *[]string
	Static    *[]StaticEntry
	Label     string
}

// sourcesOf finds t in next. A missing rule is created when create is set, as
// adding a source to a rule Zoraxy has but the config does not yet know
// always did; a missing template is always an error.
func sourcesOf(next *Config, t Target, create bool) (*sourceLists, error) {
	if t.Rule != "" && t.Template != "" {
		return nil, fmt.Errorf("target names both a rule and a template")
	}
	if t.Template != "" {
		i := templateIndex(next, t.Template)
		if i < 0 {
			return nil, fmt.Errorf("template %q not found", t.Template)
		}
		tpl := &next.Templates[i]
		return &sourceLists{&tpl.Templates, &tpl.FQDNs, &tpl.Providers, &tpl.Static, fmt.Sprintf("template %q", tpl.Name)}, nil
	}
	if create && strings.TrimSpace(t.Rule) == "" {
		return nil, fmt.Errorf("rule_id is empty")
	}
	idx := -1
	for i := range next.Rules {
		if next.Rules[i].RuleID == t.Rule {
			idx = i
			break
		}
	}
	if idx == -1 {
		if !create {
			return nil, fmt.Errorf("rule %q not found", t.Rule)
		}
		next.Rules = append(next.Rules, RuleConfig{RuleID: t.Rule, FQDNs: []FQDNEntry{}})
		idx = len(next.Rules) - 1
	}
	r := &next.Rules[idx]
	return &sourceLists{&r.Templates, &r.FQDNs, &r.Providers, &r.Static, fmt.Sprintf("rule %q", t.Rule)}, nil
}

func templateIndex(cfg *Config, id string) int {
	for i := range cfg.Templates {
		if cfg.Templates[i].ID == id {
			return i
		}
	}
	return -1
}

// templateName is the label for id: its name, or the id itself when no
// template has it (a hand-edited dangling reference).
func templateName(cfg *Config, id string) string {
	if i := templateIndex(cfg, id); i >= 0 {
		return cfg.Templates[i].Name
	}
	return id
}

// validateTemplateNameForm trims name and refuses one empty, too long or
// carrying control characters: the checks on the name itself, with no look at
// the other templates.
func validateTemplateNameForm(name string) (string, error) {
	name = strings.TrimSpace(name)
	if !utf8.ValidString(name) {
		return "", fmt.Errorf("template name is not valid UTF-8")
	}
	if name == "" {
		return "", fmt.Errorf("template name is empty")
	}
	if n := utf8.RuneCountInString(name); n > MaxTemplateNameChars {
		return "", fmt.Errorf("template name is %d characters, the limit is %d", n, MaxTemplateNameChars)
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return "", fmt.Errorf("template name contains a control character (%U)", r)
		}
	}
	return name, nil
}

// validateTemplateName is validateTemplateNameForm plus a refusal of a name
// already used by another template in any case.
func validateTemplateName(cfg *Config, name, selfID string) (string, error) {
	name, err := validateTemplateNameForm(name)
	if err != nil {
		return "", err
	}
	for _, t := range cfg.Templates {
		if t.ID != selfID && strings.EqualFold(t.Name, name) {
			return "", fmt.Errorf("a template named %q already exists", t.Name)
		}
	}
	return name, nil
}

// graphChecked runs op, then refuses it if the template graph has a problem it
// did not have before. Problems already present (a hand edit loaded as is)
// are left to the runtime, so an edit that repairs one of several is not
// blocked by the others. It also refuses an op that leaves more templates
// than it found once the config is past MaxTemplates: every op that adds a
// template runs here. A config already past it (a hand edit) can still be
// edited, never grown.
func graphChecked(op Op) Op {
	return func(next *Config) error {
		before := map[string]bool{}
		for _, p := range templateGraphProblems(next) {
			before[p.key] = true
		}
		count := len(next.Templates)
		if err := op(next); err != nil {
			return err
		}
		if n := len(next.Templates); n > count && n > MaxTemplates {
			return fmt.Errorf("the config is limited to %d templates: delete one before adding another", MaxTemplates)
		}
		for _, p := range templateGraphProblems(next) {
			if !before[p.key] {
				return p.err
			}
		}
		return nil
	}
}

// touching wraps op in graphChecked when it edits a template.
func touching(t Target, op Op) Op {
	if t.Template == "" {
		return op
	}
	return graphChecked(op)
}

// OpCreateTemplate adds an empty template and returns its id up front, so the
// caller can name it in the response.
func OpCreateTemplate(name string) (Op, string) {
	id := newTemplateID()
	return createTemplateAs(name, id), id
}

// claimTemplateID refuses an id a template already holds: ids are chosen up
// front, so a collision means "try again".
func claimTemplateID(cfg *Config, id string) error {
	if templateIndex(cfg, id) >= 0 {
		return fmt.Errorf("template id %q already in use: try again", id)
	}
	return nil
}

// createTemplateAs is OpCreateTemplate with the id chosen by the caller, for
// an Op that creates a template as one of its steps.
func createTemplateAs(name, id string) Op {
	return graphChecked(func(next *Config) error {
		clean, err := validateTemplateName(next, name, "")
		if err != nil {
			return err
		}
		if err := claimTemplateID(next, id); err != nil {
			return err
		}
		next.Templates = append(next.Templates, TemplateConfig{ID: id, Name: clean})
		return nil
	})
}

func OpRenameTemplate(id, name string) Op {
	return graphChecked(func(next *Config) error {
		i := templateIndex(next, id)
		if i < 0 {
			return fmt.Errorf("template %q not found", id)
		}
		clean, err := validateTemplateName(next, name, id)
		if err != nil {
			return err
		}
		next.Templates[i].Name = clean
		return nil
	})
}

// OpDeleteTemplate refuses while any rule or template references id, listing
// them: deleting would silently drop sources from every one of them.
func OpDeleteTemplate(id string) Op {
	return graphChecked(deleteTemplate(id))
}

// deleteTemplate is OpDeleteTemplate without the graph check.
func deleteTemplate(id string) Op {
	return func(next *Config) error {
		i := templateIndex(next, id)
		if i < 0 {
			return fmt.Errorf("template %q not found", id)
		}
		var users []string
		for _, r := range next.Rules {
			if containsString(r.Templates, id) {
				users = append(users, fmt.Sprintf("rule %q", r.RuleID))
			}
		}
		for _, t := range next.Templates {
			if t.ID != id && containsString(t.Templates, id) {
				users = append(users, fmt.Sprintf("template %q", t.Name))
			}
		}
		if len(users) > 0 {
			return fmt.Errorf("template %q is still used by %s: detach it first", next.Templates[i].Name, strings.Join(users, ", "))
		}
		next.Templates = append(next.Templates[:i:i], next.Templates[i+1:]...)
		return nil
	}
}

func OpAttachTemplate(t Target, id string) Op {
	return graphChecked(func(next *Config) error {
		if templateIndex(next, id) < 0 {
			return fmt.Errorf("unknown template %q", id)
		}
		refs, err := sourcesOf(next, t, true)
		if err != nil {
			return err
		}
		if containsString(*refs.Templates, id) {
			return fmt.Errorf("template %q already attached to %s", templateName(next, id), refs.Label)
		}
		*refs.Templates = append(*refs.Templates, id)
		return nil
	})
}

// OpDetachTemplate also removes a reference to an id no template has, which
// is how a hand-edited dangling reference is repaired.
func OpDetachTemplate(t Target, id string) Op {
	return graphChecked(detachTemplate(t, id))
}

// detachTemplate is OpDetachTemplate without the graph check.
func detachTemplate(t Target, id string) Op {
	return func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		kept, found := without(*refs.Templates, func(v string) bool { return v == id })
		if !found {
			return fmt.Errorf("template %q not attached to %s", templateName(next, id), refs.Label)
		}
		*refs.Templates = kept
		return nil
	}
}

func OpAddFQDN(t Target, fqdn, note string) Op {
	fqdn = strings.TrimSpace(fqdn)
	return touching(t, func(next *Config) error {
		if err := validateFQDN(fqdn); err != nil {
			return err
		}
		note, err := validateNote(note)
		if err != nil {
			return err
		}
		refs, err := sourcesOf(next, t, true)
		if err != nil {
			return err
		}
		if fqdnIndex(*refs.FQDNs, fqdn) >= 0 {
			return fmt.Errorf("fqdn %q already present in %s", fqdn, refs.Label)
		}
		*refs.FQDNs = append(*refs.FQDNs, FQDNEntry{Name: fqdn, Note: note})
		return nil
	})
}

func OpRemoveFQDN(t Target, fqdn string) Op {
	return touching(t, func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		kept, found := without(*refs.FQDNs, func(e FQDNEntry) bool { return e.Name == fqdn })
		if !found {
			return fmt.Errorf("fqdn %q not found in %s", fqdn, refs.Label)
		}
		*refs.FQDNs = kept
		return nil
	})
}

// OpAddProvider validates against the registry rather than accepting free
// text. An unknown id would be harmless at runtime — it is reported like a
// failed fetch — but refusing it here means the operator learns immediately.
func OpAddProvider(t Target, provider string) Op {
	provider = strings.TrimSpace(provider)
	return touching(t, func(next *Config) error {
		if _, known := LookupProvider(provider); !known {
			return fmt.Errorf("unknown provider %q", provider)
		}
		refs, err := sourcesOf(next, t, true)
		if err != nil {
			return err
		}
		if containsString(*refs.Providers, provider) {
			return fmt.Errorf("provider %q already present in %s", provider, refs.Label)
		}
		*refs.Providers = append(*refs.Providers, provider)
		return nil
	})
}

func OpRemoveProvider(t Target, provider string) Op {
	return touching(t, func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		kept, found := without(*refs.Providers, func(v string) bool { return v == provider })
		if !found {
			return fmt.Errorf("provider %q not found in %s", provider, refs.Label)
		}
		*refs.Providers = kept
		return nil
	})
}

// OpAddStatic adds a static and returns the canonical form it will store
// ("" when raw does not normalise, and the Op then refuses). It refuses a
// static that overlaps the current unroutable_cidrs, and one already present
// on the target in any spelling.
func OpAddStatic(t Target, raw, note string) (Op, string) {
	canonical, normErr := normaliseStatic(raw)
	return touching(t, func(next *Config) error {
		if normErr != nil {
			return normErr
		}
		note, err := validateNote(note)
		if err != nil {
			return err
		}
		refs, err := sourcesOf(next, t, true)
		if err != nil {
			return err
		}
		unroutable, err := NewUnroutableSet(next.UnroutableCIDRs)
		if err != nil {
			return err
		}
		if unroutable.Overlaps(canonical) {
			return fmt.Errorf("static %s overlaps unroutable_cidrs: refused", canonical)
		}
		for _, existing := range *refs.Static {
			if staticKey(existing.CIDR) == canonical {
				return fmt.Errorf("static %s already present in %s", canonical, refs.Label)
			}
		}
		*refs.Static = append(*refs.Static, StaticEntry{CIDR: canonical, Note: note})
		return nil
	}), canonical
}

// staticKey matches a static by canonical form, so any spelling of it works.
// A value that does not canonicalise (kept as written at load) matches by its
// exact trimmed text instead, so it can still be removed.
func staticKey(cidr string) string {
	return canonicalEntry(strings.TrimSpace(cidr))
}

func OpRemoveStatic(t Target, cidr string) Op {
	key := staticKey(cidr)
	return touching(t, func(next *Config) error {
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		kept := []StaticEntry{}
		found := false
		for _, e := range *refs.Static {
			if staticKey(e.CIDR) == key {
				found = true
				continue
			}
			kept = append(kept, e)
		}
		if !found {
			return fmt.Errorf("static %q not found in %s", cidr, refs.Label)
		}
		*refs.Static = kept
		return nil
	})
}

// OpSetSourceNote replaces the note of one own source: an FQDN by name, a
// static matched like OpRemoveStatic. What the source authorises is untouched,
// so the whitelist does not change. A provider has no note.
func OpSetSourceNote(t Target, kind, value, note string) Op {
	return touching(t, func(next *Config) error {
		note, err := validateNote(note)
		if err != nil {
			return err
		}
		refs, err := sourcesOf(next, t, false)
		if err != nil {
			return err
		}
		switch kind {
		case "fqdn":
			if i := fqdnIndex(*refs.FQDNs, value); i >= 0 {
				(*refs.FQDNs)[i].Note = note
				return nil
			}
		case "static":
			for i := range *refs.Static {
				if staticKey((*refs.Static)[i].CIDR) == staticKey(value) {
					(*refs.Static)[i].Note = note
					return nil
				}
			}
		default:
			return errors.New("kind must be fqdn or static")
		}
		return fmt.Errorf("%s %q not found in %s", kind, value, refs.Label)
	})
}

func containsString(list []string, v string) bool {
	for _, x := range list {
		if x == v {
			return true
		}
	}
	return false
}

// without returns list minus the values drop matches (never nil, so a rule
// emptied of its last FQDN still saves "fqdns": []), and whether any matched.
func without[T any](list []T, drop func(T) bool) ([]T, bool) {
	kept := []T{}
	found := false
	for _, v := range list {
		if drop(v) {
			found = true
			continue
		}
		kept = append(kept, v)
	}
	return kept, found
}

// graphProblem is one defect of the template graph. key identifies it by ids,
// so a rename does not make an old problem look new; err names it for the
// operator.
type graphProblem struct {
	key string
	err error
}

// validateTemplateGraph returns the first problem of the template graph:
// a reference to an unknown id, a cycle (named as a path, Lavoro → Lavoro Amm
// → Lavoro), or a rule reaching more than MaxTemplateDepth templates down one
// path.
func validateTemplateGraph(cfg *Config) error {
	if problems := templateGraphProblems(cfg); len(problems) > 0 {
		return problems[0].err
	}
	return nil
}

// templateGraphProblems lists every problem in a deterministic order: config
// order of rules and templates, then reference order.
func templateGraphProblems(cfg *Config) []graphProblem {
	var problems []graphProblem
	index := templateIndexes(cfg)
	name := func(id string) string {
		if i, ok := index[id]; ok {
			return cfg.Templates[i].Name
		}
		return id
	}

	for _, r := range cfg.Rules {
		for _, id := range r.Templates {
			if _, known := index[id]; !known {
				problems = append(problems, graphProblem{"unknown:rule:" + r.RuleID + ">" + id,
					fmt.Errorf("rule %q references unknown template %q", r.RuleID, id)})
			}
		}
	}
	// refs holds each template's known references, as indexes into
	// cfg.Templates. An id used twice (hand-edited) means its first template.
	refs := make([][]int, len(cfg.Templates))
	for i, t := range cfg.Templates {
		for _, id := range t.Templates {
			if v, known := index[id]; known {
				refs[i] = append(refs[i], v)
				continue
			}
			problems = append(problems, graphProblem{"unknown:template:" + t.ID + ">" + id,
				fmt.Errorf("template %q references unknown template %q", t.Name, id)})
		}
	}

	// An edge u → v lies on a cycle exactly when v reaches u, that is when
	// both are in one strongly connected component. Naming every such edge,
	// rather than whichever cycle a walk happens to hit, keeps the set stable
	// when an unrelated edge changes. The path is searched for those edges
	// alone: a search per edge took seconds on a dense graph.
	component, postorder := components(refs)
	children := func(id string) []string {
		if i, ok := index[id]; ok {
			return cfg.Templates[i].Templates
		}
		return nil
	}
	for i, t := range cfg.Templates {
		u := index[t.ID]
		for _, v := range refs[i] {
			if component[u] != component[v] {
				continue
			}
			vid := cfg.Templates[v].ID
			names := []string{name(t.ID)}
			for _, id := range shortestPath(vid, t.ID, children) {
				names = append(names, name(id))
			}
			problems = append(problems, graphProblem{"cycle:" + t.ID + ">" + vid,
				fmt.Errorf("templates would form a cycle: %s", strings.Join(names, " → "))})
		}
	}

	// Depth over the graph minus its cycle edges, which is acyclic. Each
	// template a rule reaches beyond MaxTemplateDepth is its own problem, so a
	// new branch under an already over-deep chain is a new problem, not the
	// old one again. postorder read backwards has parents before children.
	dist := make([]int, len(cfg.Templates))
	pred := make([]int, len(cfg.Templates))
	for _, r := range cfg.Rules {
		if len(r.Templates) == 0 {
			continue
		}
		// dist is the most templates on any path from the rule to a template,
		// itself included; pred rebuilds that path for the message.
		for i := range dist {
			dist[i], pred[i] = 0, -1
		}
		for _, id := range r.Templates {
			if i, known := index[id]; known {
				dist[i] = 1
			}
		}
		for o := len(postorder) - 1; o >= 0; o-- {
			u := postorder[o]
			if dist[u] == 0 {
				continue
			}
			for _, v := range refs[u] {
				if component[u] != component[v] && dist[u]+1 > dist[v] {
					dist[v], pred[v] = dist[u]+1, u
				}
			}
		}
		for o := len(postorder) - 1; o >= 0; o-- {
			i := postorder[o]
			if dist[i] <= MaxTemplateDepth {
				continue
			}
			names := make([]string, dist[i])
			for n, at := i, len(names)-1; n >= 0; n, at = pred[n], at-1 {
				names[at] = cfg.Templates[n].Name
			}
			id := cfg.Templates[i].ID
			problems = append(problems, graphProblem{"depth:" + r.RuleID + ">" + id,
				fmt.Errorf("rule %q: templates nested deeper than %d: %s", r.RuleID, MaxTemplateDepth, strings.Join(names, " → "))})
		}
	}
	return problems
}

// templateIndexes maps each template id to its index in cfg.Templates, the
// first one for an id used twice, as templateIndex answers.
func templateIndexes(cfg *Config) map[string]int {
	index := make(map[string]int, len(cfg.Templates))
	for i, t := range cfg.Templates {
		if !hasKey(index, t.ID) {
			index[t.ID] = i
		}
	}
	return index
}

// components numbers the strongly connected component of every node of a
// graph given as adjacency lists (Tarjan), and returns the nodes in the
// postorder of a depth-first walk taken in index order.
func components(refs [][]int) (component, postorder []int) {
	n := len(refs)
	component = make([]int, n)
	seen, low := make([]int, n), make([]int, n) // seen is the visit number, 0 before
	var open []int
	visits, done := 0, 0
	var visit func(u int)
	visit = func(u int) {
		visits++
		seen[u], low[u] = visits, visits
		open = append(open, u)
		for _, v := range refs[u] {
			if seen[v] == 0 {
				visit(v)
				low[u] = min(low[u], low[v])
			} else if component[v] == 0 { // still open
				low[u] = min(low[u], seen[v])
			}
		}
		postorder = append(postorder, u)
		if low[u] != seen[u] {
			return
		}
		done++
		for {
			v := open[len(open)-1]
			open = open[:len(open)-1]
			component[v] = done
			if v == u {
				return
			}
		}
	}
	for u := range refs {
		if seen[u] == 0 {
			visit(u)
		}
	}
	return component, postorder
}

// shortestPath returns the ids from "from" to "to" (both included) along the
// fewest edges, or nil when "to" is unreachable.
func shortestPath(from, to string, children func(string) []string) []string {
	prev := map[string]string{from: ""}
	queue := []string{from}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur == to {
			var path []string
			for n := to; n != ""; n = prev[n] {
				path = append([]string{n}, path...)
				if n == from {
					break
				}
			}
			return path
		}
		for _, v := range children(cur) {
			if _, seen := prev[v]; !seen {
				prev[v] = cur
				queue = append(queue, v)
			}
		}
	}
	return nil
}
