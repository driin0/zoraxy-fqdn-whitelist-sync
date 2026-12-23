package main

import (
	"encoding/json"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// RuleLister is the subset of the Zoraxy client the UI needs (ISP-narrow).
type RuleLister interface {
	ListAccessRules() ([]AccessRuleInfo, error)
}

// EntryLister is what the rule view reads from Zoraxy.
type EntryLister interface {
	ListWhitelistIP(ruleID string) ([]WhitelistEntry, error)
	ListWhitelistCountry(ruleID string) ([]WhitelistEntry, error)
}

type APIServer struct {
	Store   *ConfigStore
	Status  *StatusStore
	Rules   RuleLister
	Entries EntryLister
	Trigger chan struct{}
	// ForceProviders is raised by the Refresh button and lowered by the
	// reconcile loop, which is the only reader.
	ForceProviders *atomic.Bool
	Jobs           *JobQueue
}

func (a *APIServer) trigger() {
	select {
	case a.Trigger <- struct{}{}:
	default:
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (a *APIServer) handleState(w http.ResponseWriter, r *http.Request) {
	// Revision first: a save between the two reads then leaves the revision
	// older than the data, which a confirmation answers with a 409, never the
	// other way round.
	revision := a.Store.Revision()
	cfg := a.Store.Snapshot()
	lastRun, results := a.Status.Snapshot()
	var lr *string
	if !lastRun.IsZero() {
		s := lastRun.Format(time.RFC3339)
		lr = &s
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"interval_seconds": cfg.IntervalSeconds,
		"dns_servers":      cfg.DNSServers,
		"grace_seconds":    cfg.GraceSeconds,
		"unroutable_cidrs": cfg.UnroutableCIDRs,
		// The built-in list is exposed separately so the UI can offer a way
		// back after the operator has cleared the configured one. Without it
		// an empty list is a one-way door: the stored value is [] and the
		// defaults would have to be retyped by hand.
		"unroutable_defaults":       append([]string(nil), DefaultUnroutableCIDRs...),
		"last_run":                  lr,
		"rules":                     cfg.Rules,
		"templates":                 templatesOrEmpty(cfg.Templates),
		"revision":                  revision,
		"results":                   results,
		"provider_interval_seconds": cfg.ProviderIntervalSeconds,
		"available_providers":       availableProviders(),
		// The panel is read-only and removals are suspended while this is
		// true; every write answers ErrConfigTooNew.
		"schema_too_new": cfg.TooNew(),
	})
}

func (a *APIServer) handleRules(w http.ResponseWriter, r *http.Request) {
	rules, err := a.Rules.ListAccessRules()
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	// Zoraxy lists its rules from a map, in an order that changes when it
	// restarts: the default rule first, then by name.
	sort.SliceStable(rules, func(i, j int) bool {
		a, b := rules[i], rules[j]
		if (a.ID == "default") != (b.ID == "default") {
			return a.ID == "default"
		}
		if x, y := strings.ToLower(a.Name), strings.ToLower(b.Name); x != y {
			return x < y
		}
		return a.ID < b.ID
	})
	out := make([]map[string]any, 0, len(rules))
	for _, ru := range rules {
		countries := make([]string, 0, len(ru.Countries))
		for cc := range ru.Countries {
			countries = append(countries, cc)
		}
		sort.Strings(countries)
		manual := 0
		for _, comment := range ru.IPs {
			if _, _, marked := parseMarker(comment); !marked {
				manual++
			}
		}
		out = append(out, map[string]any{
			"id":                ru.ID,
			"name":              ru.Name,
			"whitelist_enabled": ru.WhitelistEnabled,
			"countries":         countries,
			"allow_local":       ru.AllowLocal,
			// Every IP entry Zoraxy holds, and how many are not the plugin's.
			"entries": len(ru.IPs),
			"manual":  manual,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// handleEntries serves the read-only view of one rule: Zoraxy's live listing
// analysed against the reconciler's last result.
func (a *APIServer) handleEntries(w http.ResponseWriter, r *http.Request) {
	ruleID := r.URL.Query().Get("rule_id")
	if ruleID == "" {
		writeErr(w, http.StatusBadRequest, "rule_id is required")
		return
	}
	ips, err := a.Entries.ListWhitelistIP(ruleID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	countries, err := a.Entries.ListWhitelistCountry(ruleID)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	cfg := a.Store.Snapshot()
	var rule RuleConfig // a rule absent from the config analyses as empty
	for _, rc := range cfg.Rules {
		if rc.RuleID == ruleID {
			rule = rc
			break
		}
	}
	// Snapshot never sets Incomplete (only Reconciler.All does); derive it the
	// same way so the view agrees with what the loop does, and say why.
	reason := IncompleteReason(cfg, rule)
	rule.Incomplete = reason != ""
	var res *ReconcileResult
	lastRun, results := a.Status.Snapshot()
	for i := range results {
		if results[i].RuleID == ruleID {
			res = &results[i]
			break
		}
	}
	// The view reads the effective rule: sources that come from templates
	// count, both for "no sources" and for who wants an entry.
	eff, origins, _ := Flatten(cfg, rule)
	view := AnalyseRuleVia(ruleID, ips, countries, res, eff, origins)
	view.IncompleteReason = reason
	// The adopt button follows the job's own test; with an invalid
	// unroutable_cidrs the job adopts nothing, and nothing is offered.
	if statics, err := adoptableStatics(cfg, ruleID); err == nil {
		MarkAdoptable(&view, statics)
	}
	// Adopt-as-static follows the same conversion as copying manual entries;
	// with an invalid unroutable_cidrs nothing is offered either.
	if u, err := NewUnroutableSet(cfg.UnroutableCIDRs); err == nil {
		MarkStaticCandidates(&view, ips, u, effectiveStaticKeys(cfg, ruleID))
	}
	// Before any cycle a rule without sources is not yet "never analysed": an
	// empty rule in the config is reconciled like any other.
	if lastRun.IsZero() && view.State == StateNoSources {
		view.State = StateBeforeFirstCycle
	}
	writeJSON(w, http.StatusOK, view)
}

func (a *APIServer) handleFQDNAdd(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.AddFQDN(r.FormValue("rule_id"), r.FormValue("fqdn"), r.FormValue("note")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleFQDNRemove(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.RemoveFQDN(r.FormValue("rule_id"), r.FormValue("fqdn")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleStaticAdd(w http.ResponseWriter, r *http.Request) {
	canonical, err := a.Store.AddStatic(r.FormValue("rule_id"), r.FormValue("cidr"), r.FormValue("note"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cidr": canonical})
}

func (a *APIServer) handleStaticRemove(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.RemoveStatic(r.FormValue("rule_id"), r.FormValue("cidr")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleInterval(w http.ResponseWriter, r *http.Request) {
	seconds, err := strconv.Atoi(r.FormValue("seconds"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "seconds must be an integer")
		return
	}
	if err := a.Store.SetInterval(seconds); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleDNSServers(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.SetDNSServers(ParseDNSServers(r.FormValue("servers"))); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleGrace(w http.ResponseWriter, r *http.Request) {
	seconds, err := strconv.Atoi(r.FormValue("seconds"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "seconds must be an integer")
		return
	}
	if err := a.Store.SetGraceSeconds(seconds); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleUnroutable(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.SetUnroutableCIDRs(ParseCIDRList(r.FormValue("cidrs"))); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleRefresh(w http.ResponseWriter, r *http.Request) {
	if a.ForceProviders != nil {
		a.ForceProviders.Store(true)
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleProviderAdd(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.AddProvider(r.FormValue("rule_id"), r.FormValue("provider")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleProviderRemove(w http.ResponseWriter, r *http.Request) {
	if err := a.Store.RemoveProvider(r.FormValue("rule_id"), r.FormValue("provider")); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

func (a *APIServer) handleProviderInterval(w http.ResponseWriter, r *http.Request) {
	seconds, err := strconv.Atoi(r.FormValue("seconds"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "seconds must be an integer")
		return
	}
	if err := a.Store.SetProviderInterval(seconds); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]bool{"ok": true})
}

// availableProviders is the registry as the UI needs it. Serving it means the
// panel knows no provider by name of its own, so adding one to KnownProviders
// is the whole change.
func availableProviders() []map[string]string {
	out := make([]map[string]string, 0, len(KnownProviders))
	for _, p := range KnownProviders {
		out = append(out, map[string]string{"id": p.ID, "name": p.Name})
	}
	return out
}

// postOnly rejects any request whose method is not POST, preventing
// state-changing handlers from being reachable via a lured GET navigation
// (which bypasses gorilla/csrf and the SameSite=Lax admin cookie).
func postOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h(w, r)
	}
}

// getOnly is postOnly's counterpart for read-only routes: any other method
// answers 405, so a read route never has the shape of a write.
func getOnly(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writeErr(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		h(w, r)
	}
}

// Register wires the API handlers under uiPath+"/api/..." on the default mux.
func (a *APIServer) Register(uiPath string) {
	http.HandleFunc(uiPath+"/api/state", a.handleState)
	http.HandleFunc(uiPath+"/api/rules", a.handleRules)
	http.HandleFunc(uiPath+"/api/entries", getOnly(a.handleEntries))
	http.HandleFunc(uiPath+"/api/fqdn/add", postOnly(a.handleFQDNAdd))
	http.HandleFunc(uiPath+"/api/fqdn/remove", postOnly(a.handleFQDNRemove))
	http.HandleFunc(uiPath+"/api/interval", postOnly(a.handleInterval))
	http.HandleFunc(uiPath+"/api/dns-servers", postOnly(a.handleDNSServers))
	http.HandleFunc(uiPath+"/api/grace", postOnly(a.handleGrace))
	http.HandleFunc(uiPath+"/api/unroutable", postOnly(a.handleUnroutable))
	http.HandleFunc(uiPath+"/api/refresh", postOnly(a.handleRefresh))
	http.HandleFunc(uiPath+"/api/provider/add", postOnly(a.handleProviderAdd))
	http.HandleFunc(uiPath+"/api/provider/remove", postOnly(a.handleProviderRemove))
	http.HandleFunc(uiPath+"/api/static/add", postOnly(a.handleStaticAdd))
	http.HandleFunc(uiPath+"/api/static/remove", postOnly(a.handleStaticRemove))
	http.HandleFunc(uiPath+"/api/provider-interval", postOnly(a.handleProviderInterval))
	http.HandleFunc(uiPath+"/api/adopt", postOnly(a.handleAdopt))
	http.HandleFunc(uiPath+"/api/release", postOnly(a.handleRelease))
	http.HandleFunc(uiPath+"/api/job", getOnly(a.handleJob))
	http.HandleFunc(uiPath+"/api/export", getOnly(a.handleExport))
	a.registerTemplates(uiPath)
}

// templatesOrEmpty keeps "templates" an array for the panel when none exist.
func templatesOrEmpty(t []TemplateConfig) []TemplateConfig {
	if t == nil {
		return []TemplateConfig{}
	}
	return t
}
