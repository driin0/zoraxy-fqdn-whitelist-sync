package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

// ExportFormat and ExportVersion identify the file; import refuses anything
// else.
const (
	ExportFormat  = "fqdn-whitelist-sync-export"
	ExportVersion = 1
)

// ExportSettings are the global settings a scope "all" file carries.
type ExportSettings struct {
	IntervalSeconds         int      `json:"interval_seconds"`
	DNSServers              []string `json:"dns_servers"`
	GraceSeconds            int      `json:"grace_seconds"`
	UnroutableCIDRs         []string `json:"unroutable_cidrs"`
	ProviderIntervalSeconds int      `json:"provider_interval_seconds"`

	// absent names the keys a file did not carry, or carried as null. An
	// import leaves those settings alone: read as their zero value, a file
	// without unroutable_cidrs would empty the never-authorise list.
	absent map[string]bool
}

// UnmarshalJSON reads the settings of a file and records the absent keys.
func (s *ExportSettings) UnmarshalJSON(b []byte) error {
	var f struct {
		IntervalSeconds         *int      `json:"interval_seconds"`
		DNSServers              *[]string `json:"dns_servers"`
		GraceSeconds            *int      `json:"grace_seconds"`
		UnroutableCIDRs         *[]string `json:"unroutable_cidrs"`
		ProviderIntervalSeconds *int      `json:"provider_interval_seconds"`
	}
	if err := json.Unmarshal(b, &f); err != nil {
		return err
	}
	*s = ExportSettings{absent: map[string]bool{}}
	number := func(key string, from, to *int) {
		if from == nil {
			s.absent[key] = true
			return
		}
		*to = *from
	}
	list := func(key string, from, to *[]string) {
		if from == nil {
			s.absent[key] = true
			return
		}
		*to = *from
	}
	number("interval_seconds", f.IntervalSeconds, &s.IntervalSeconds)
	list("dns_servers", f.DNSServers, &s.DNSServers)
	number("grace_seconds", f.GraceSeconds, &s.GraceSeconds)
	list("unroutable_cidrs", f.UnroutableCIDRs, &s.UnroutableCIDRs)
	number("provider_interval_seconds", f.ProviderIntervalSeconds, &s.ProviderIntervalSeconds)
	return nil
}

// ExportRule is one rule's own sources. Name is the Zoraxy rule name at
// export time, "" when unknown; it is informational and never matched on.
type ExportRule struct {
	RuleID    string        `json:"rule_id"`
	Name      string        `json:"name"`
	Templates []string      `json:"templates"`
	FQDNs     []FQDNEntry   `json:"fqdns"`
	Providers []string      `json:"providers"`
	Static    []StaticEntry `json:"static"`
}

// ExportFile is the whole export document.
type ExportFile struct {
	Format     string           `json:"format"`
	Version    int              `json:"version"`
	Schema     int              `json:"schema"`
	ExportedAt string           `json:"exported_at"`
	Scope      string           `json:"scope"`
	Settings   *ExportSettings  `json:"settings,omitempty"`
	Templates  []TemplateConfig `json:"templates"`
	Rules      []ExportRule     `json:"rules"`

	// DroppedTemplateIDs lists the ids of file templates Sanitise refused, so
	// the merge can tell a reference to one of them from a reference to an id
	// the file never had. Never read from or written to the file.
	DroppedTemplateIDs []string `json:"-"`
}

func cloneStrings(s []string) []string {
	return append([]string{}, s...)
}

func cloneStatics(s []StaticEntry) []StaticEntry {
	return append([]StaticEntry{}, s...)
}

func cloneTemplate(t TemplateConfig) TemplateConfig {
	return TemplateConfig{
		ID:        t.ID,
		Name:      t.Name,
		Templates: cloneStrings(t.Templates),
		FQDNs:     cloneFQDNs(t.FQDNs),
		Providers: cloneStrings(t.Providers),
		Static:    cloneStatics(t.Static),
	}
}

// templateClosure returns every template reachable from ids, in config order.
// A visited set makes a hand-edited cycle harmless; ids that name no template
// are skipped.
func templateClosure(cfg *Config, ids []string) []string {
	seen := map[string]bool{}
	var walk func(id string)
	walk = func(id string) {
		if seen[id] {
			return
		}
		i := templateIndex(cfg, id)
		if i < 0 {
			return
		}
		seen[id] = true
		for _, c := range cfg.Templates[i].Templates {
			walk(c)
		}
	}
	for _, id := range ids {
		walk(id)
	}
	out := []string{}
	for _, t := range cfg.Templates {
		if seen[t.ID] {
			out = append(out, t.ID)
		}
	}
	return out
}

func exportTemplates(cfg *Config, ids []string) []TemplateConfig {
	out := []TemplateConfig{}
	for _, id := range ids {
		out = append(out, cloneTemplate(cfg.Templates[templateIndex(cfg, id)]))
	}
	return out
}

func exportRule(r RuleConfig, name string) ExportRule {
	return ExportRule{
		RuleID:    r.RuleID,
		Name:      name,
		Templates: cloneStrings(r.Templates),
		FQDNs:     cloneFQDNs(r.FQDNs),
		Providers: cloneStrings(r.Providers),
		Static:    cloneStatics(r.Static),
	}
}

var errExportTooNew = errors.New("the configuration was written by a newer version of this plugin: export it from that version")

// maxEchoedRunes bounds how much of a request value an error message repeats.
const maxEchoedRunes = 64

// clipID cuts s to maxEchoedRunes runes, ending in "…" when it was cut, so an
// error never echoes an unbounded request value back.
func clipID(s string) string {
	if utf8.RuneCountInString(s) <= maxEchoedRunes {
		return s
	}
	return string([]rune(s)[:maxEchoedRunes-1]) + "…"
}

// BuildExport assembles the file for scope "all", "templates" or "rule" from a
// config snapshot. Every slice in the result is a copy. names maps a rule id to
// its Zoraxy name and may be nil.
func BuildExport(cfg *Config, scope, ruleID, templateID string, names map[string]string, now time.Time) (ExportFile, error) {
	// What a newer version wrote may hold fields this one does not know, and
	// the file would claim to be a complete export of an older schema.
	if cfg.TooNew() {
		return ExportFile{}, errExportTooNew
	}
	f := ExportFile{
		Format:     ExportFormat,
		Version:    ExportVersion,
		Schema:     CurrentSchema,
		ExportedAt: now.Format(time.RFC3339),
		Scope:      scope,
		Templates:  []TemplateConfig{},
		Rules:      []ExportRule{},
	}
	switch scope {
	case "all":
		f.Settings = &ExportSettings{
			IntervalSeconds:         cfg.IntervalSeconds,
			DNSServers:              cloneStrings(cfg.DNSServers),
			GraceSeconds:            cfg.GraceSeconds,
			UnroutableCIDRs:         cloneStrings(cfg.UnroutableCIDRs),
			ProviderIntervalSeconds: cfg.ProviderIntervalSeconds,
		}
		all := make([]string, 0, len(cfg.Templates))
		for _, t := range cfg.Templates {
			all = append(all, t.ID)
		}
		f.Templates = exportTemplates(cfg, all)
		for _, r := range cfg.Rules {
			f.Rules = append(f.Rules, exportRule(r, names[r.RuleID]))
		}
	case "templates":
		var ids []string
		if templateID == "" {
			for _, t := range cfg.Templates {
				ids = append(ids, t.ID)
			}
		} else {
			if templateIndex(cfg, templateID) < 0 {
				return ExportFile{}, fmt.Errorf("unknown template %q", clipID(templateID))
			}
			ids = []string{templateID}
		}
		f.Templates = exportTemplates(cfg, templateClosure(cfg, ids))
	case "rule":
		for _, r := range cfg.Rules {
			if r.RuleID != ruleID {
				continue
			}
			f.Rules = append(f.Rules, exportRule(r, names[r.RuleID]))
			f.Templates = exportTemplates(cfg, templateClosure(cfg, r.Templates))
			return f, nil
		}
		return ExportFile{}, fmt.Errorf("unknown rule %q", clipID(ruleID))
	default:
		return ExportFile{}, fmt.Errorf("unknown scope %q", clipID(scope))
	}
	return f, nil
}

var unsafeFilename = regexp.MustCompile(`[^a-z0-9]+`)

// ExportFilename builds the download name. label is a rule or template name,
// which is user input headed for a Content-Disposition header, so everything
// outside [a-z0-9] collapses to a hyphen. scope is one of three words the
// handler chose; it is filtered anyway, for the same reason.
func ExportFilename(scope, label string, at time.Time) string {
	scope = unsafeFilename.ReplaceAllString(strings.ToLower(scope), "")
	if scope == "" {
		scope = "config"
	}
	slug := strings.Trim(unsafeFilename.ReplaceAllString(strings.ToLower(label), "-"), "-")
	if slug == "" {
		slug = "config"
	}
	return fmt.Sprintf("fqdn-sync-%s-%s-%s.json", scope, slug, at.Format("2006-01-02-1504"))
}

// exportLabel is the name the download is filed under: a rule's name (its id
// when Zoraxy gave none) or the one template's name; "" otherwise, and for a
// template that is not there.
func exportLabel(cfg *Config, scope, ruleID, templateID string, names map[string]string) string {
	switch scope {
	case "rule":
		if names[ruleID] != "" {
			return names[ruleID]
		}
		return ruleID
	case "templates":
		if i := templateIndex(cfg, templateID); templateID != "" && i >= 0 {
			return cfg.Templates[i].Name
		}
	}
	return ""
}

func (a *APIServer) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope, ruleID, templateID := q.Get("scope"), q.Get("rule_id"), q.Get("template_id")
	cfg := a.Store.Snapshot()
	names := map[string]string{}
	if rules, err := a.Rules.ListAccessRules(); err == nil {
		for _, ru := range rules {
			names[ru.ID] = ru.Name
		}
	}
	now := time.Now()
	f, err := BuildExport(cfg, scope, ruleID, templateID, names, now)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// check=1: the panel asks before it downloads through the parent
	// document, where a refusal would only show as a failed file.
	if q.Get("check") == "1" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	label := exportLabel(cfg, scope, ruleID, templateID, names)
	// The file holds the whole configuration: no browser or proxy keeps it.
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, ExportFilename(scope, label, now)))
	writeJSON(w, http.StatusOK, f)
}
