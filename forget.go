package main

import (
	"errors"
	"fmt"
	"net/http"
)

// Forgetting a rule Zoraxy no longer has (rule_forget). An access rule
// deleted in Zoraxy stays in the plugin's config: its page says it was not
// found, and every cycle reports "target access rule not exists" for it.
// Forgetting drops the rule's entry from the plugin's config -- its own
// sources, statics and template attachments -- and nothing else: Zoraxy is
// never written, and the templates stay. It is refused while Zoraxy's
// access-rule list, read again at confirm time, still holds the id.

// ForgetReport is what forgetting a rule drops from the plugin's config.
type ForgetReport struct {
	RuleID    string        `json:"rule_id"`
	FQDNs     []string      `json:"fqdns"`
	Providers []string      `json:"providers"`
	Static    []StaticEntry `json:"static"`
	Templates []string      `json:"templates"`
}

// OpForgetRule removes rule id from the config, filling report with what it
// held. A rule the config does not hold is refused.
func OpForgetRule(id string, report *ForgetReport) Op {
	return func(next *Config) error {
		for i, r := range next.Rules {
			if r.RuleID != id {
				continue
			}
			*report = ForgetReport{RuleID: id,
				FQDNs:     append([]string{}, r.FQDNs...),
				Providers: append([]string{}, r.Providers...),
				Static:    append([]StaticEntry{}, r.Static...),
				Templates: append([]string{}, r.Templates...)}
			next.Rules = append(next.Rules[:i:i], next.Rules[i+1:]...)
			return nil
		}
		return fmt.Errorf("rule %q is not in the plugin's config", id)
	}
}

// ruleStillInZoraxy is refused, not a listing failure: the operator can
// act on it (the rule is not gone).
type ruleStillInZoraxy string

func (e ruleStillInZoraxy) Error() string {
	return fmt.Sprintf("rule %q still exists in Zoraxy", string(e))
}

// ruleGoneFromZoraxy reads Zoraxy's access-rule list now: nil when id is not
// in it, a ruleStillInZoraxy when it is, a listFailure when it cannot be read
// or lacks the default rule.
func (a *APIServer) ruleGoneFromZoraxy(id string) error {
	rules, err := a.Rules.ListAccessRules()
	if err != nil {
		return listFailure{fmt.Errorf("list access rules: %w", err)}
	}
	// Zoraxy always has its default rule: a list without it (empty, or cut
	// short) does not say which rules exist, so it proves nothing gone.
	hasDefault := false
	for _, r := range rules {
		if r.ID == id {
			return ruleStillInZoraxy(id)
		}
		hasDefault = hasDefault || r.ID == "default"
	}
	if !hasDefault {
		return listFailure{errors.New("list access rules: Zoraxy's answer lacks its default rule, so it cannot show the rule is gone")}
	}
	return nil
}

// forgetOf builds rule_forget, after checking Zoraxy no longer lists the rule.
func (a *APIServer) forgetOf(r *http.Request, c change) (change, error) {
	id := r.FormValue("rule_id")
	if id == "" {
		return c, errors.New("rule_id is required")
	}
	if err := a.ruleGoneFromZoraxy(id); err != nil {
		return c, err
	}
	report := &ForgetReport{}
	c.Forget = report
	c.Op = OpForgetRule(id, report)
	c.Required = true
	return c, nil
}

// previewForget answers rule_forget's preview without listing any whitelist:
// the rule is gone from Zoraxy, so no address can move. The Op runs on a
// copy, which fills the report.
func (a *APIServer) previewForget(w http.ResponseWriter, c change) {
	revision := a.Store.Revision()
	if err := c.Op(a.Store.Snapshot()); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, Preview{Revision: revision, Rules: []RuleDiff{}, NoWhitelistChange: true, Forget: c.Forget})
}

func (a *APIServer) handleRuleForget(w http.ResponseWriter, r *http.Request) {
	c, err := a.changeOf(r, "rule_forget")
	if err != nil {
		writeChangeErr(w, err)
		return
	}
	if !a.saveChange(w, c) {
		return
	}
	// The cycle that follows no longer reports the rule; until it runs, the
	// last result still names it, so it is dropped here.
	a.Status.Forget(c.Forget.RuleID)
	a.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}
