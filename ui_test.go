package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Zoraxy's plugin proxy answers **200** with {"error": "..."} when it cannot
// reach the plugin process, so an HTTP success is not proof that the request
// arrived. Reading only the status code makes the panel report "FQDN added"
// when nothing was added, and repaint itself from an error body as though the
// configuration were empty. apiError is the single place that decides, so it
// is tested for real — run through node — rather than asserted by matching
// strings in the source.
//
// node is available wherever this runs: the workflow's actions/checkout is
// itself a JavaScript action, so a runner without node could not check the
// repository out to begin with.
// What apiError must say when the body did not come from the plugin's API at
// all. Kept here so the test and www/api.js cannot drift apart silently.
const sessionGone = "the session has expired — reload the page"

func TestAPIErrorDetectsAnErrorBody(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string // "" means apiError must return null
	}{
		{"proxy cannot reach the plugin", `{"error":"dial tcp 127.0.0.1:5808: connect: connection refused"}`,
			"dial tcp 127.0.0.1:5808: connect: connection refused"},
		{"a write that succeeded", `{"ok":true}`, ""},
		{"the rules array", `[{"id":"default","name":"Default"}]`, ""},
		{"a state object", `{"interval_seconds":30,"rules":[]}`, ""},
		{"an empty error string reports nothing", `{"error":""}`, ""},

		// An expired session is answered on the wire with a 307 to /login.html, which the XHR follows transparently, so the callback sees 200, text/html and the
		// login page, so jQuery hands the callback a string. Reading only the
		// status, or only an `error` field, reports "Interval saved" for a
		// write that never happened.
		{"the login page instead of JSON", `"<!DOCTYPE HTML><html><body>login</body></html>"`, sessionGone},
		{"an empty body", `""`, sessionGone},
		{"no body at all", `null`, sessionGone},
	}

	bodies := make([]json.RawMessage, len(cases))
	for i, c := range cases {
		bodies[i] = json.RawMessage(c.body)
	}
	encoded, err := json.Marshal(bodies)
	if err != nil {
		t.Fatalf("encoding the cases: %v", err)
	}

	script := fmt.Sprintf(`const { apiError } = require("./www/api.js");
console.log(JSON.stringify(%s.map(apiError)));`, encoded)

	if _, err := exec.LookPath("node"); err != nil {
		// CI always has node — actions/checkout is itself a JavaScript action,
		// so a runner without it could not check the repository out. Anywhere
		// else a missing node is the environment's business, not a failure of
		// this code.
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}

	// Only stdout carries the result: node writes deprecation and experimental
	// warnings to stderr, and merging the two would fail the parse below over
	// a notice that says nothing about apiError.
	cmd := exec.Command("node", "-e", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}

	var got []*string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("parsing node output %q: %v", out, err)
	}
	if len(got) != len(cases) {
		t.Fatalf("got %d results for %d cases", len(got), len(cases))
	}
	for i, c := range cases {
		switch {
		case c.want == "" && got[i] != nil:
			t.Errorf("%s: apiError returned %q, want null", c.name, *got[i])
		case c.want != "" && got[i] == nil:
			t.Errorf("%s: apiError returned null, want %q", c.name, c.want)
		case c.want != "" && *got[i] != c.want:
			t.Errorf("%s: apiError returned %q, want %q", c.name, *got[i], c.want)
		}
	}
}

// The same question on the failure side. jQuery reports "parsererror" when a
// 2xx body will not parse as JSON, which for this panel means Zoraxy served
// the login page: the plugin is fine and saying "cannot reach the plugin"
// sends the operator after the wrong thing.
func TestAPIErrorFromXHRNamesTheRightFailure(t *testing.T) {
	cases := []struct {
		name       string
		xhr        string
		textStatus string
		want       string
	}{
		{"a 2xx body that will not parse", `{}`, "parsererror", sessionGone},
		{"the plugin's own error", `{"responseJSON":{"error":"dial tcp: connection refused"}}`, "error",
			"dial tcp: connection refused"},
		{"an error with no body", `{}`, "error", "no answer from the plugin"},
	}

	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}

	calls := make([]string, len(cases))
	for i, c := range cases {
		calls[i] = fmt.Sprintf("apiErrorFromXHR(%s, %q)", c.xhr, c.textStatus)
	}
	script := fmt.Sprintf(`const { apiErrorFromXHR } = require("./www/api.js");
console.log(JSON.stringify([%s]));`, strings.Join(calls, ","))

	cmd := exec.Command("node", "-e", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}

	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("parsing node output %q: %v", out, err)
	}
	for i, c := range cases {
		if got[i] != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got[i], c.want)
		}
	}
}

// index.html loading a script that is not in the embed produces a panel that
// dies on its first line, with a binary that built and started perfectly. The
// files are embedded by a wildcard, so nothing else notices one going missing.
func TestPanelScriptsAreEmbedded(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}

	// Only the plugin's own assets: paths starting with / are served by Zoraxy.
	srcs := regexp.MustCompile(`src="\./([^"]+)"`).FindAllStringSubmatch(string(b), -1)
	if len(srcs) == 0 {
		t.Fatal("index.html loads none of its own scripts — the pattern no longer matches anything")
	}
	for _, s := range srcs {
		if _, err := content.ReadFile("www/" + s[1]); err != nil {
			t.Errorf("index.html loads ./%s, which is not in the embedded www/: %v", s[1], err)
		}
	}

	// entries.js and app.js use esc from html.js at load time, so order matters.
	html := string(b)
	pos := func(name string) int { return strings.Index(html, `src="./`+name+`"`) }
	for _, name := range []string{"html.js", "entries.js", "statics.js", "templates.js", "preview.js", "nav.js", "router.js", "dialog.js", "sources.js", "rulepage.js"} {
		if pos(name) < 0 {
			t.Errorf("index.html does not load ./%s", name)
		} else if pos(name) > pos("app.js") {
			t.Errorf("./%s must load before ./app.js", name)
		}
	}
	if pos("html.js") > pos("entries.js") {
		t.Error("./html.js must load before ./entries.js")
	}
	if pos("html.js") > pos("statics.js") {
		t.Error("./html.js must load before ./statics.js")
	}
	if pos("html.js") > pos("preview.js") {
		t.Error("./html.js must load before ./preview.js")
	}
	if pos("html.js") > pos("templates.js") {
		t.Error("./html.js must load before ./templates.js")
	}
	if pos("html.js") > pos("nav.js") {
		t.Error("./html.js must load before ./nav.js")
	}
	// rulepage.js uses esc and nav.js's severity order at call time, and
	// app.js calls it.
	if pos("html.js") > pos("rulepage.js") || pos("nav.js") > pos("rulepage.js") {
		t.Error("./html.js and ./nav.js must load before ./rulepage.js")
	}
	// sources.js uses statics.js, templates.js and nav.js; rulepage.js's
	// header counts the effective sources through it.
	for _, dep := range []string{"statics.js", "templates.js", "nav.js"} {
		if pos(dep) > pos("sources.js") {
			t.Errorf("./%s must load before ./sources.js", dep)
		}
	}
	if pos("sources.js") > pos("rulepage.js") {
		t.Error("./sources.js must load before ./rulepage.js")
	}
	// router.js calls nav.js's functions when the panel boots.
	if pos("nav.js") > pos("router.js") {
		t.Error("./nav.js must load before ./router.js")
	}
}

// Every call to the plugin's API must go through the two helpers that consult
// apiError, so a new endpoint added through these two cannot reintroduce the "200 means it
// worked" assumption. One $.cjax and one $.getJSON in the whole panel is what
// that looks like from here.
func TestPanelHasOneWayToCallTheAPI(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)

	for _, call := range []string{"$.cjax(", "$.getJSON("} {
		if n := strings.Count(src, call); n != 1 {
			t.Errorf("%s appears %d times, want 1 — route it through the apiGet/apiPost helpers", call, n)
		}
	}
}

// Zoraxy's $.cjax (script/utils.js) fires the request but does not return the
// jqXHR, so anything chained onto it throws a TypeError before the callbacks
// are ever registered. The request still reaches the server and a 5s poll
// repaints the panel, so the success path looks fine — what is silently lost
// is .fail(), leaving a rejected write with no report to the operator at all.
// Callbacks must therefore be passed inside the payload, not chained.
func TestPanelDoesNotChainOnCjax(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)

	const call = "$.cjax("
	calls := 0
	for i := 0; ; {
		start := strings.Index(src[i:], call)
		if start < 0 {
			break
		}
		start += i
		calls++

		// Walk to the parenthesis closing this call. The payloads in this file
		// hold no parenthesis inside a string literal, so counting depth is
		// enough; if that ever changes this test fails loudly, which is the
		// safe direction for a guard.
		depth, end := 0, -1
		for j := start + len(call) - 1; j < len(src); j++ {
			switch src[j] {
			case '(':
				depth++
			case ')':
				if depth--; depth == 0 {
					end = j
					break
				}
			}
			if end >= 0 {
				break
			}
		}
		if end < 0 {
			t.Fatalf("unbalanced parentheses in the $.cjax call at offset %d", start)
		}

		rest := strings.TrimLeft(src[end+1:], " \t\r\n")
		if strings.HasPrefix(rest, ".done") || strings.HasPrefix(rest, ".fail") {
			t.Errorf("line %d: callback chained onto $.cjax, which returns undefined — "+
				"pass success/error inside the payload instead",
				strings.Count(src[:start], "\n")+1)
		}
		i = end + 1
	}

	if calls == 0 {
		t.Fatal("no $.cjax call found in app.js — the panel's write path was renamed and this guard no longer guards anything")
	}
}

func TestStatusStoreRoundTrip(t *testing.T) {
	s := &StatusStore{}
	when := time.Unix(1_700_000_000, 0)
	s.Set([]ReconcileResult{{RuleID: "default", Added: []string{"203.0.113.7"}}}, when)

	got, results := s.Snapshot()
	if !got.Equal(when) {
		t.Errorf("lastRun = %v, want %v", got, when)
	}
	if len(results) != 1 || results[0].RuleID != "default" {
		t.Errorf("results = %+v, unexpected", results)
	}
}

// The revocation state added with the per-cycle unroutable re-test renders in
// renderProviderRow, where the fetch-failure branch was until then the only one
// that could hold prefixes and an error at once. Borrowing that copy tells the
// operator the list could not be refreshed and the ranges were kept, while the
// list is fresh and a range has just been revoked — the panel contradicting
// what the plugin did, at the exact moment the operator is checking whether
// their blocklist edit took effect.
func TestPanelDescribesARevocationAsARevocationNotAFailedRefresh(t *testing.T) {
	b, err := content.ReadFile("www/sources.js")
	if err != nil {
		t.Fatalf("reading embedded sources.js: %v", err)
	}
	src := string(b)

	start := strings.Index(src, "status.blocked")
	if start < 0 {
		t.Fatal("sources.js no longer branches on status.blocked — a revoked range renders as a failed refresh again")
	}
	// The branch that keeps prefixes and an error together. Reaching it after
	// that test is reaching it never, for the case that has ranges left.
	stale := strings.Index(src, "} else if (prefixes.length > 0)")
	if stale < 0 {
		t.Fatal("the fetch-failure branch was renamed; this guard no longer guards anything")
	}
	if start > stale {
		t.Error("the status.blocked branch comes after the prefixes-held branch, so a revocation with ranges left still renders as a failed refresh")
	}

	end := strings.Index(src[start:], "} else")
	if end < 0 {
		t.Fatal("could not find the end of the status.blocked branch")
	}
	// Only the copy the operator reads: the comments in this branch discuss the
	// state they must not describe, and matching on those would fail the guard
	// for explaining itself.
	kept := []string{}
	for _, line := range strings.Split(src[start:start+end], "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "//") {
			kept = append(kept, line)
		}
	}
	branch := strings.Join(kept, "\n")

	if !strings.Contains(branch, "revoked") {
		t.Errorf("the status.blocked branch never says anything was revoked:\n%s", branch)
	}
	for _, borrowed := range []string{"Cannot refresh", "stale"} {
		if strings.Contains(branch, borrowed) {
			t.Errorf("the status.blocked branch uses the fetch-failure word %q, which is false on this path:\n%s", borrowed, branch)
		}
	}
}

// Zoraxy sizes the plugin iframe from the viewport and rewrites that height on
// every window resize (components/plugincontext.html). Writing `height` from
// the panel means two writers on one property, settled by whoever ran last —
// a race this side loses on a phone, where main.css hides .toolbar below 748px,
// so #mainmenu measures 0 and the formula degenerates to innerHeight - 198.
// That number changes every time the mobile browser's toolbar hides or
// reappears, which is every time the scroll direction changes. Measured at
// 390x844 with this panel needing 2781px: the frame was rewritten to 586px, the
// document fell from 2862px to 844px, and the browser clamped the scroll offset
// to 0 — the operator thrown back to the top of the panel, twice per scroll.
//
// A floor cannot lose that race. min-height is a property Zoraxy never writes,
// and the layout engine takes the maximum of the two in the same pass that
// applies Zoraxy's own, so there is no window to be caught in. What this guards
// is the one line that would quietly put the panel back in the race.
func TestPanelFloorsTheFrameInsteadOfSettingItsHeight(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)

	// Assignments, not the word: the comment above this code discusses
	// iframe.style.height at length, and a guard matching the substring would
	// fail the build over a sentence while letting setProperty("height", ...)
	// through — guarding the vocabulary instead of the behaviour.
	for _, form := range []string{
		`\.style\.height\s*=`,
		`\.style\s*\[\s*["']height["']\s*\]\s*=`,
		`setProperty\(\s*["']height["']`,
	} {
		if regexp.MustCompile(form).MatchString(src) {
			t.Errorf("app.js assigns the frame's height again (matched %s) — that is a race with Zoraxy's resizeIframe(), and on a phone it collapses the panel and loses the scroll position on every change of scroll direction", form)
		}
	}
	// Assigned a measurement, not merely mentioned: releaseFrameHeight clears the
	// same property with "", which would satisfy a test that only looked for the
	// name and leave the floor never written at all.
	if !regexp.MustCompile(`\.style\.minHeight\s*=\s*[^;]*\+\s*"px"`).MatchString(src) {
		t.Error("app.js no longer floors the frame with a measured height — a panel taller than Zoraxy's viewport formula is back to scrolling inside the tab instead of extending it")
	}
}

// Zoraxy swaps the iframe's src and nothing else: #pluginContextLoader is one
// element shared by every plugin. A floor left on it outlives this document and
// is inherited by whatever the operator opens next, which then sits in a frame
// sized for a panel that is no longer there. The floor is ours only for as long
// as we are loaded, and giving it back is not optional.
//
// The half that is easy to get wrong is *when*. pagehide does not only mean "on
// my way out": it fires with persisted set for a document entering the
// back/forward cache, and on iOS for one whose app is being backgrounded — both
// of which come back with this same panel in them. Releasing the floor there
// leaves the frame at Zoraxy's viewport height until the next timer tick, which
// is the collapse this whole mechanism exists to remove, reached by switching
// apps rather than by scrolling. So the lifecycle is four things, not one, and
// each is matched as code rather than as a word: the prose above them names
// every one of these events, and a substring test would pass on the comment
// alone while the listeners were gone.
func TestPanelReleasesTheSharedFrameWhenItGoesAway(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)

	for _, required := range []struct{ pattern, missing string }{
		{`addEventListener\(\s*["']pagehide["']`,
			"app.js no longer listens for pagehide — the min-height it wrote stays on the shared frame and the next plugin opened inherits it"},
		{`\.style\.minHeight\s*=\s*""`,
			"nothing clears the frame's min-height — a listener that does not release the floor leaves it on the shared frame just the same"},
		{`e\.persisted`,
			"the release no longer spares a document that is coming back — entering the back/forward cache, or backgrounding the app on iOS, now collapses the frame until the next timer tick"},
		{`addEventListener\(\s*["']pageshow["']`,
			"nothing re-floors the frame when a put-away document is shown again — the recovery is back to waiting for the timer"},
	} {
		if !regexp.MustCompile(required.pattern).MatchString(src) {
			t.Error(required.missing)
		}
	}
}

// renderEntries and renderEntriesError build HTML strings from data that
// ultimately came from Zoraxy comments and rule owners, so they are pure
// functions in their own file and tested through node, like apiError.
func runEntriesScript(t *testing.T, body string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}
	script := `const { renderEntries, renderEntriesError, renderEntriesLoading, comesFrom } = require("./www/entries.js");
` + body
	cmd := exec.Command("node", "-e", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}
	return string(out)
}

func TestEntriesViewEscapesEverythingItDraws(t *testing.T) {
	out := runEntriesScript(t, `
const view = {rule_id:"r", analysed:true, incomplete:false,
  entries:[{ip:"1.2.3.4", canonical:"1.2.3.4", comment:"<img src=x onerror=1>", managed:true,
            owner:'a"b\'<c>', owner_kind:"fqdn", findings:[{code:"<b>x</b>", detail:""}]}],
  countries:[{cc:"IT", comment:"<script>alert(1)</script>"}]};
console.log(renderEntries(view));`)
	for _, bad := range []string{"<img", "<script", "<b>x", `a"b`, "<c>"} {
		if strings.Contains(out, bad) {
			t.Errorf("output contains unescaped %q:\n%s", bad, out)
		}
	}
	for _, good := range []string{"&lt;img src=x onerror=1&gt;", "a&quot;b&#39;&lt;c&gt;", "&lt;b&gt;x&lt;/b&gt;"} {
		if !strings.Contains(out, good) {
			t.Errorf("output lacks escaped %q:\n%s", good, out)
		}
	}
}

func TestEntriesViewLabelsEveryFindingCode(t *testing.T) {
	out := runEntriesScript(t, `
const codes = ["manual_duplicate","restored","contained","pending_removal","not_analysed","bare_ipv6"];
const view = {rule_id:"r", analysed:true, incomplete:false, countries:[],
  entries: codes.map(c => ({ip:"1.1.1.1", canonical:"1.1.1.1", comment:"", managed:true, owner:"o", owner_kind:"fqdn", findings:[{code:c, detail:""}]}))};
console.log(renderEntries(view));`)
	for _, want := range []string{
		"also added by hand — removing it from the plugin will not revoke it",
		"deleted outside the plugin and restored",
		"already covered by",
		"no longer wanted — being removed",
		"not analysed",
		"Zoraxy does not match a bare IPv6 address — it needs /128",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing label %q:\n%s", want, out)
		}
	}
}

func TestEntriesViewRendersUnknownFindingCodeEscaped(t *testing.T) {
	out := runEntriesScript(t, `
const view = {rule_id:"r", analysed:true, incomplete:false, countries:[],
  entries:[{ip:"1.1.1.1", canonical:"1.1.1.1", comment:"", managed:false, owner:"", owner_kind:"", findings:[{code:"future<code>", detail:""}]}]};
console.log(renderEntries(view));`)
	if !strings.Contains(out, "future&lt;code&gt;") || strings.Contains(out, "future<code>") {
		t.Errorf("unknown code not rendered escaped:\n%s", out)
	}
}

// Every state draws the table: owners, comments and the findings that need no
// cycle are true either way. Before the state existed a rule with no source
// said "waiting for the first cycle" forever and showed nothing.
func TestEntriesViewRendersEveryStateWithTheTable(t *testing.T) {
	for state, note := range map[string]string{
		"before_first_cycle": "No sync cycle has run yet",
		"no_sources":         "The plugin has no source on this rule",
		"list_failed":        "could not read this rule&#39;s whitelist",
		"analysed":           "",
	} {
		out := runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", state:"`+state+`", analysed:`+fmt.Sprint(state == "analysed")+`, incomplete:false, countries:[],
  entries:[{ip:"10.0.0.5/32", canonical:"10.0.0.5/32", comment:"", managed:false, owner:"", owner_kind:"", findings:[{code:"contained", detail:"10.0.0.0/24"}]}]}));`)
		if !strings.Contains(out, "<table") || !strings.Contains(out, "already covered by 10.0.0.0/24") {
			t.Errorf("%s: no table:\n%s", state, out)
		}
		if note != "" && !strings.Contains(out, note) {
			t.Errorf("%s: note %q missing:\n%s", state, note, out)
		}
		if state == "analysed" && strings.Contains(out, "muted\">No sync") {
			t.Errorf("analysed view carries a state note:\n%s", out)
		}
	}
	// A server from before "state": analysed:false reads as before the first cycle.
	out := runEntriesScript(t, `console.log(renderEntries({rule_id:"r", analysed:false, incomplete:false, entries:[], countries:[]}));`)
	if !strings.Contains(out, "No sync cycle has run yet") {
		t.Errorf("stateless not-analysed view:\n%s", out)
	}
}

// On a frozen rule removals are suspended (but for the never-authorise list),
// so "being removed" and "could not be read" were both false. Why it is frozen
// decides what the operator must do: a rule frozen by an unreadable static
// must not send them to reinstall a newer version.
func TestEntriesViewOnAFrozenRuleSaysRemovalIsSuspended(t *testing.T) {
	render := func(incomplete bool, reason string) string {
		return runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", state:"analysed", analysed:true, incomplete:`+fmt.Sprint(incomplete)+`, incomplete_reason:"`+reason+`", countries:[],
  entries:[{ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true, owner:"x.example.com", owner_kind:"fqdn", findings:[{code:"pending_removal", detail:""}]}]}));`)
	}
	for _, tc := range []struct {
		reason    string
		want, bad []string
	}{
		{"schema_too_new",
			[]string{"not wanted by what this version can read — removal suspended", "written by a newer version", "removals are suspended"},
			[]string{"static address cannot be read", "unreadable static"}},
		// A server without incomplete_reason predates it: too-new was the only reason.
		{"",
			[]string{"not wanted by what this version can read — removal suspended", "written by a newer version"},
			[]string{"unreadable static"}},
		{"unparseable_static",
			[]string{"Removals are suspended on this rule because a static address cannot be read: remove or fix it.",
				"not wanted — removal suspended until the unreadable static is fixed"},
			[]string{"newer version", "what this version can read"}},
		// An unknown reason (a newer server) claims no cause it cannot know.
		{"something_else",
			[]string{"Removals are suspended on this rule", "not wanted — removal suspended"},
			[]string{"newer version", "unreadable static"}},
	} {
		out := render(true, tc.reason)
		for _, want := range tc.want {
			if !strings.Contains(out, want) {
				t.Errorf("%q: frozen view lacks %q:\n%s", tc.reason, want, out)
			}
		}
		for _, bad := range append(tc.bad, "being removed", "could not be read") {
			if strings.Contains(out, bad) {
				t.Errorf("%q: frozen view says %q:\n%s", tc.reason, bad, out)
			}
		}
	}
	if out := render(false, ""); !strings.Contains(out, "no longer wanted — being removed") || strings.Contains(out, "suspended") {
		t.Errorf("readable view:\n%s", out)
	}
}

// Each finding's detail is worked into its sentence, not appended to the label:
// "…will not revoke it home.example.com" and a raw RFC3339 stamp read as noise.
func TestEntriesViewFormatsFindingDetails(t *testing.T) {
	out := runEntriesScript(t, `
const at = "2026-12-19T10:00:00Z";
const f = (code, detail) => ({ip:"1.1.1.1", canonical:"1.1.1.1", comment:"", managed:false, owner:"", owner_kind:"", findings:[{code, detail}]});
console.log(renderEntries({rule_id:"r", state:"analysed", analysed:true, incomplete:false, countries:[], entries:[
  f("manual_duplicate", "home.example.com"), f("restored", at), f("contained", "10.0.0.0/24"),
  f("bare_ipv6", "2001:db8::1/128"), f("manual_duplicate", "<b>")]}));
console.log("LOCAL=" + new Date(at).toLocaleString());`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	local := strings.TrimPrefix(lines[len(lines)-1], "LOCAL=")
	for _, want := range []string{
		"will not revoke it (wanted by home.example.com)",
		"deleted outside the plugin and restored on " + html.EscapeString(local),
		"already covered by 10.0.0.0/24",
		"Zoraxy does not match a bare IPv6 address — it needs 2001:db8::1/128",
		"(wanted by &lt;b&gt;)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(lines[0], "2026-12-19T10:00:00Z") {
		t.Errorf("restored shows the raw stamp:\n%s", out)
	}
}

// Switching rule must not leave the previous rule's entries under the new
// rule's title while the fetch is in flight.
func TestPanelClearsTheEntriesOnARuleSwitch(t *testing.T) {
	if out := runEntriesScript(t, `console.log(renderEntriesLoading());`); !strings.Contains(out, "Loading") {
		t.Errorf("placeholder = %s", out)
	}
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	body := funcBody(t, string(b), "loadEntries")
	clear := strings.Index(body, "renderEntriesLoading()")
	fetch := strings.Index(body, "apiGet(")
	if clear < 0 || fetch < 0 || clear > fetch {
		t.Errorf("loadEntries does not replace the old rule's entries before fetching the new one's:\n%s", body)
	}
}

func TestEntriesViewRendersFailureAsUnknownNotEmpty(t *testing.T) {
	out := runEntriesScript(t, `console.log(renderEntriesError("boom <x>"));`)
	if !strings.Contains(out, "boom &lt;x&gt;") || strings.Contains(out, "<x>") {
		t.Errorf("failure message missing or unescaped:\n%s", out)
	}
	if strings.Contains(strings.ToLower(out), "no entries") {
		t.Errorf("a failure must not read as an empty list:\n%s", out)
	}
}

func TestEntriesViewOnlyUnmanagedIsAddedByHand(t *testing.T) {
	render := func(managed string) string {
		return runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", analysed:true, incomplete:false, countries:[],
  entries:[{ip:"1.1.1.1", canonical:"1.1.1.1", comment:"", managed:`+managed+`, owner:"", owner_kind:"", findings:[]}]}));`)
	}
	if out := render("true"); strings.Contains(out, ">manual<") || !strings.Contains(out, "(no owner)") {
		t.Errorf("managed entry with empty owner must not read as manual:\n%s", out)
	}
	if out := render("false"); !strings.Contains(out, `<span class="ui basic mini label">manual</span>`) {
		t.Errorf("unmanaged entry must be tagged manual:\n%s", out)
	}
}

func TestRenderCountriesFlags(t *testing.T) {
	out := runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", analysed:true, incomplete:false, entries:[],
  countries:[{cc:"it", comment:"<b>"}, {cc:"DE", comment:""}]}));`)
	for _, want := range []string{
		"Also allowed",
		`<i class="it flag"></i>`,
		`<i class="de flag"></i>`,
		`<strong class="countryCode">IT</strong>`,
		`<strong class="countryCode">DE</strong>`,
		"Italy",
		"Germany",
		"&lt;b&gt;",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("countries block lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<b>") || strings.Contains(out, "Countries:") {
		t.Errorf("comment not escaped, or the old muted line is still drawn:\n%s", out)
	}
	// Countries do not count as IP entries: the rule still says it has none,
	// below the countries.
	c, none := strings.Index(out, "Also allowed"), strings.Index(out, "No IP entries on this rule.")
	if none < 0 || c > none {
		t.Errorf("no IP entries not said below the countries (countries %d, none %d):\n%s", c, none, out)
	}
}

func TestRenderCountriesRefusesAClassFromAnOddCode(t *testing.T) {
	out := runEntriesScript(t, `
for (const cc of ['x" onmouseover', "ITA", "", null]) {
  console.log("ROW " + renderEntries({rule_id:"r", analysed:true, incomplete:false, entries:[],
    countries:[{cc, comment:"c"}]}));
}`)
	if strings.Contains(out, " flag") || strings.Contains(out, "onmouseover=") || strings.Contains(out, `" onmouseover`) {
		t.Errorf("an odd code reached a class attribute:\n%s", out)
	}
	if !strings.Contains(out, "X&quot; ONMOUSEOVER") || !strings.Contains(out, "ITA") {
		t.Errorf("odd code text not shown escaped:\n%s", out)
	}
}

func TestRenderEntriesPutsCountriesAboveTheTable(t *testing.T) {
	out := runEntriesScript(t, `
const e = {ip:"198.51.100.1/32", canonical:"198.51.100.1/32", managed:false};
console.log("WITH " + renderEntries({rule_id:"r", analysed:true, incomplete:false, entries:[e],
  countries:[{cc:"it", comment:""}]}));
console.log("NONE " + renderEntries({rule_id:"r", analysed:true, incomplete:false, entries:[e], countries:[]}));`)
	with := out[strings.Index(out, "WITH "):strings.Index(out, "NONE ")]
	none := out[strings.Index(out, "NONE "):]
	c, bar, tbl := strings.Index(with, "Also allowed"), strings.Index(with, `class="entriesBar"`), strings.Index(with, "<table")
	if c < 0 || bar < 0 || tbl < 0 || !(c < bar && bar < tbl) {
		t.Errorf("order wrong (countries %d, bar %d, table %d):\n%s", c, bar, tbl, with)
	}
	if strings.Contains(none, "Also allowed") || strings.Contains(none, " flag") {
		t.Errorf("a block without countries:\n%s", none)
	}
}

// funcBody returns the source of a top-level `function name(` in app.js, up to
// the next top-level function. Source-level because app.js needs jQuery and a
// DOM, which node does not have.
func funcBody(t *testing.T, src, name string) string {
	t.Helper()
	start := strings.Index(src, "\nfunction "+name+"(")
	if start < 0 {
		t.Fatalf("app.js has no function %s", name)
	}
	end := strings.Index(src[start+1:], "\nfunction ")
	if end < 0 {
		return src[start:]
	}
	return src[start : start+1+end]
}

// The panel's first paint comes from loadRules, before /api/state has
// answered, and renderStatusMsg was only reached through renderCurrent. So the
// banner that depends on the state — the configuration is newer than this
// build, every change is refused — was never drawn when the panel opened.
// And while it holds, it outranks Zoraxy's access-rule warning, which leaves
// syncing unaffected.
func TestPanelDrawsTheSchemaBannerFromTheState(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)
	if !regexp.MustCompile(`renderStatusMsg\(\)`).MatchString(funcBody(t, src, "loadState")) {
		t.Error("loadState no longer calls renderStatusMsg — the schema-too-new banner is not drawn when the panel opens")
	}
	// The priority now lives in rulepage.js statusMessage (changed
	// after a review): asked with both, it answers the schema banner.
	if !strings.Contains(funcBody(t, src, "renderStatusMsg"), "schemaTooNew: !!(stateCache && stateCache.schema_too_new)") {
		t.Fatal("renderStatusMsg no longer hands the schema flag to statusMessage; this guard no longer guards anything")
	}
	out := runSourcesScript(t, `console.log(JSON.stringify(R.statusMessage({schemaTooNew: true, rulesUnavailable: "502", onRulePage: true})));`)
	if !strings.Contains(out, "newer version of this plugin") || strings.Contains(out, "access rules") {
		t.Errorf("the access-rule warning outranks the schema-too-new banner:\n%s", out)
	}
}

// "How the sync works" is read once and then never again, so it is no longer
// a <details> taking a line under every table: it is a help button in the
// rule's header that opens the same text in the one dialog. The <details>
// and its auto-open are gone; the text lives in rulepage.js, where node reads it.
func TestHowtoOpensInTheDialog(t *testing.T) {
	page, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	if strings.Contains(string(page), `id="howto"`) {
		t.Error(`index.html still has the id="howto" <details>`)
	}
	if !regexp.MustCompile(`<button[^>]*id="howtoBtn"[^>]*aria-label="How the sync works"`).MatchString(string(page)) {
		t.Error("index.html has no labelled help button for How the sync works")
	}
	if strings.Contains(appJS(t), "applyHowtoDefault") {
		t.Error("app.js still opens the how-to on its own")
	}
	h := funcBodyOfHandler(t, appJS(t), `"#howtoBtn"`)
	if !strings.Contains(h, "openDialog(") || !strings.Contains(h, "renderHowto()") {
		t.Errorf("the help button does not open the how-to in the dialog:\n%s", h)
	}
	out := runRulePageScript(t, `console.log(R.renderHowto());`)
	for _, want := range []string{
		"tagged <code>fqdn-sync:&lt;fqdn&gt;</code>",
		"Manually-added whitelist entries are never touched.",
		"tagged <code>fqdn-sync:static</code>",
		"a fetch failure never revokes access",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the how-to lost %q:\n%s", want, out)
		}
	}
}

// The static rows are built by pure functions in statics.js, like the entries
// view: the note is operator text and the error is server text, so both are
// drawn through esc() and tested through node.
func runStaticsScript(t *testing.T, body string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}
	script := `const { staticStatus } = require("./www/statics.js");
const { renderStaticRow } = require("./www/sources.js");
` + body
	cmd := exec.Command("node", "-e", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}
	return string(out)
}

func TestRendersAStaticRowEscaped(t *testing.T) {
	out := runStaticsScript(t, `
console.log(renderStaticRow({cidr:"203.0.113.0/24", note:"<b>x</b>"}, {Statics:[{cidr:"203.0.113.0/24", note:"<b>x</b>"}]}));`)
	if strings.Contains(out, "<b>x") {
		t.Errorf("note is not escaped:\n%s", out)
	}
	// The note sits on its own line under the address, not inline beside it.
	for _, want := range []string{`203.0.113.0/24<div class="graceNote">Static · &lt;b&gt;x&lt;/b&gt;</div>`, "map pin icon", "rowMenu", `data-value="203.0.113.0/24"`, "status-ok"} {
		if !strings.Contains(out, want) {
			t.Errorf("row lacks %q:\n%s", want, out)
		}
	}
}

func TestRendersEachStaticStatus(t *testing.T) {
	cases := []struct{ name, res, cls, text string }{
		{"ok", `{Statics:[{cidr:"10.0.0.1/32"}]}`, "status-ok", "ok"},
		{"pending, no result", `undefined`, "status-pending", "pending"},
		{"pending, not in result yet", `{Statics:[]}`, "status-pending", "pending"},
		{"blocked", `{Statics:[{cidr:"10.0.0.1/32", blocked:true, error:"static 10.0.0.1/32 overlaps <unroutable>"}]}`, "status-blocked", "overlaps &lt;unroutable&gt;"},
		{"blocked without text", `{Statics:[{cidr:"10.0.0.1/32", blocked:true}]}`, "status-blocked", "never-authorise list or is wider than the floor"},
		{"error", `{Statics:[{cidr:"10.0.0.1/32", error:"bad <x>"}]}`, "status-error", "cannot be read"},
	}
	for _, c := range cases {
		out := runStaticsScript(t, `console.log(renderStaticRow({cidr:"10.0.0.1/32", note:""}, `+c.res+`));`)
		if !strings.Contains(out, c.cls) || !strings.Contains(out, c.text) {
			t.Errorf("%s: want class %q and text %q:\n%s", c.name, c.cls, c.text, out)
		}
		if strings.Contains(out, "<unroutable>") || strings.Contains(out, "<x>") {
			t.Errorf("%s: server text not escaped:\n%s", c.name, out)
		}
	}
}

// The server's message for an unreadable static already says the removals are
// suspended; the row used to wrap it in the same words, so it said it twice.
// The label says what the operator must know first, in the words of the rule
// view: the address cannot be read.
func TestAnUnreadableStaticSaysItOnce(t *testing.T) {
	msg := `static \"10.0.0.x\" is not an IP address or a CIDR: not authorised, removals suspended on this rule until it is fixed or removed`
	out := runStaticsScript(t, `console.log(renderStaticRow({cidr:"10.0.0.x", note:""}, {Statics:[{cidr:"10.0.0.x", error:"`+msg+`"}]}));`)
	if n := strings.Count(out, "removals suspended"); n != 1 {
		t.Errorf("\"removals suspended\" appears %d times, want 1:\n%s", n, out)
	}
	if !strings.Contains(out, "is not an IP address or a CIDR") || !strings.Contains(out, "cannot be read") {
		t.Errorf("row lacks the server's text or the label:\n%s", out)
	}
	if strings.Contains(out, "failed") {
		t.Errorf("row still says failed:\n%s", out)
	}
}

// When the whitelist could not be listed the static pass never ran and
// Statics is empty: that is "unknown", not "nothing wrong".
func TestStaticsOfAFailedListingAreNotOk(t *testing.T) {
	out := runStaticsScript(t, `
console.log(JSON.stringify([
  staticStatus("10.0.0.1/32", {ListFailed:true, Statics:[]}),
  staticStatus("10.0.0.1/32", {ListFailed:true, Statics:[{cidr:"10.0.0.1/32"}]}),
]));`)
	if strings.Contains(out, `"ok"`) || strings.Count(out, "pending") != 2 {
		t.Errorf("a failed listing must read as pending, got %s", out)
	}
}

func TestEntriesViewNamesTheStaticOwner(t *testing.T) {
	out := runEntriesScript(t, `
const view = {rule_id:"r", analysed:true, incomplete:false,
  entries:[{ip:"203.0.113.0/24", canonical:"203.0.113.0/24", comment:"fqdn-sync:static", managed:true,
            owner:"static", owner_kind:"static", findings:[]}], countries:[]};
console.log(renderEntries(view));`)
	if !strings.Contains(out, "static address") {
		t.Errorf("owner not labelled as a static address:\n%s", out)
	}
}

// A hand-edited config can carry a CIDR that does not parse, and the row still
// draws it: a quote in it must not close the row menu's data-value attribute
// and smuggle markup into the menu.
func TestStaticRemoveButtonEscapesAQuoteInTheCIDR(t *testing.T) {
	out := runStaticsScript(t, `
console.log(renderStaticRow({cidr:'a"b onmouseover=x', note:""}, {Statics:[{cidr:'a"b onmouseover=x', error:"bad"}]}));`)
	if !strings.Contains(out, `data-value="a&quot;b onmouseover=x"`) {
		t.Errorf("data-value does not carry the escaped value:\n%s", out)
	}
	if strings.Contains(out, `a"b`) {
		t.Errorf("the raw quote reached the markup:\n%s", out)
	}
}

func TestEntriesViewRendersWantedByAndVia(t *testing.T) {
	out := runEntriesScript(t, `
const mk = (owner, wanted, via) => ({ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true,
  owner:owner, owner_kind:"fqdn", wanted_by:wanted, via:via, findings:[]});
const base = {rule_id:"r", analysed:true, incomplete:false, countries:[]};
console.log("A:" + renderEntries({...base, entries:[mk("old.example.com", "home.example.com", ["rule", "Lavoro → Lavoro Amm"])]}));
console.log("B:" + renderEntries({...base, entries:[mk("home.example.com", "home.example.com", ["rule"])]}));
console.log("C:" + renderEntries({...base, entries:[mk("x<b>.example.com", "<i>y</i>", ["<u>t</u>"])]}));`)
	parts := strings.Split(out, "A:")[1]
	a, rest, _ := strings.Cut(parts, "B:")
	b, c, _ := strings.Cut(rest, "C:")
	// The owner differs but still wants the address (no relabel_to): the
	// old cryptic line is gone and nothing replaces it.
	for _, bad := range []string{"not the one that now wants it", "wanted by", "Added for", "marker is updated"} {
		if strings.Contains(a, bad) {
			t.Errorf("owner still wanting it must draw no line, found %q:\n%s", bad, a)
		}
	}
	// Same owner, reached only as the rule's own source: the line says
	// nothing the Owner column does not, and is left out.
	if strings.Contains(b, "wanted by") || strings.Contains(b, "Added for") {
		t.Errorf("same owner via the rule itself must not repeat who wants it:\n%s", b)
	}
	for _, bad := range []string{"<i>", "<u>", "<b>"} {
		if strings.Contains(c, bad) {
			t.Errorf("unescaped %q:\n%s", bad, c)
		}
	}
}

// relabel_to is the loop's own verdict that the marker's source no longer
// wants the entry: the line says for whom it was added, for whom it is
// kept now, and that the marker follows on the next cycle. Escaped.
func TestEntriesViewRendersTheRelabelLine(t *testing.T) {
	out := runEntriesScript(t, `
const mk = (owner, kind, to, via) => ({ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true,
  owner:owner, owner_kind:kind, wanted_by:to, relabel_to:to, via:via, findings:[]});
const base = {rule_id:"r", analysed:true, incomplete:false, countries:[]};
console.log("A:" + renderEntries({...base, entries:[mk("nb.example.com", "fqdn", "in.example.com", ["Lavoro → Lavoro Amm"])]}));
console.log("B:" + renderEntries({...base, entries:[mk("gone.example.com", "fqdn", "static", ["rule"])]}));
console.log("C:" + renderEntries({...base, entries:[mk("x<b>.example.com", "fqdn", "<i>y</i>", ["<u>t</u>"])]}));
console.log("D:" + renderEntries({...base, entries:[mk("", "unknown", "in.example.com", ["rule"])]}));`)
	parts := strings.Split(out, "A:")[1]
	a, rest, _ := strings.Cut(parts, "B:")
	b, rest, _ := strings.Cut(rest, "C:")
	c, d, _ := strings.Cut(rest, "D:")
	want := "Added for nb.example.com; now kept for in.example.com via Lavoro → Lavoro Amm. The marker is updated on the next cycle."
	if !strings.Contains(a, want) {
		t.Errorf("relabel line missing, want %q:\n%s", want, a)
	}
	if strings.Contains(a, "not the one that now wants it") {
		t.Errorf("the old line is still drawn:\n%s", a)
	}
	if !strings.Contains(b, "Added for gone.example.com; now kept for a static address via rule. The marker is updated on the next cycle.") {
		t.Errorf("relabel to static reads wrong:\n%s", b)
	}
	for _, bad := range []string{"<i>", "<u>", "<b>"} {
		if strings.Contains(c, bad) {
			t.Errorf("unescaped %q:\n%s", bad, c)
		}
	}
	if !strings.Contains(c, "&lt;i&gt;y&lt;/i&gt;") {
		t.Errorf("escaped target missing:\n%s", c)
	}
	if !strings.Contains(d, "Added without a named source; now kept for in.example.com") {
		t.Errorf("empty owner reads wrong:\n%s", d)
	}
}

func TestEntriesViewRendersUnknownTemplateReason(t *testing.T) {
	out := runEntriesScript(t, `
const view = {rule_id:"r", analysed:true, incomplete:true, incomplete_reason:"unknown_template",
  entries:[{ip:"1.2.3.4", canonical:"1.2.3.4", comment:"", managed:true, owner:"a.example.com", owner_kind:"fqdn",
            findings:[{code:"pending_removal", detail:""}]}], countries:[]};
console.log(renderEntries(view));`)
	if n := strings.Count(out, "a template this rule uses no longer exists"); n != 2 {
		t.Errorf("reason text appears %d times, want 2 (header and pending note):\n%s", n, out)
	}
	if strings.Contains(out, "newer version") {
		t.Errorf("fell back to the schema text:\n%s", out)
	}
}

func TestABlockedStaticSaysNotAuthorisedOnce(t *testing.T) {
	for _, errText := range []string{"static 10.0.0.1/32 overlaps unroutable_cidrs: not authorised", "", "static is wider than the floor"} {
		out := runStaticsScript(t, `console.log(renderStaticRow({cidr:"10.0.0.1/32", note:""}, {Statics:[{cidr:"10.0.0.1/32", blocked:true, error:"`+errText+`"}]}));`)
		if n := strings.Count(out, "not authorised"); n != 1 {
			t.Errorf("%q: \"not authorised\" appears %d times, want 1:\n%s", errText, n, out)
		}
		if !strings.Contains(out, "revoked if it was") {
			t.Errorf("%q: lost the revocation note:\n%s", errText, out)
		}
	}
}

// runNodeScript runs body under node from the repository root and returns its
// stdout; the www/ files it requires are the ones embedded in the binary.
func runNodeScript(t *testing.T, body string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}
	cmd := exec.Command("node", "-e", body)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}
	return string(out)
}

func runTemplatesScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const T = require("./www/templates.js");
`+body)
}

// The attach control offers what is not attached yet: templates (never the
// one being edited) and providers, from one list.
func TestAttachChoicesOfferTemplatesAndProviders(t *testing.T) {
	out := runTemplatesScript(t, `
const templates = [{id:"a", name:"A"}, {id:"b", name:"B"}, {id:"c", name:"C"}];
const available = [{id:"cloudflare", name:"Cloudflare"}, {id:"aws", name:"AWS"}];
console.log(JSON.stringify(T.attachChoices({templates:["a"], providers:["aws"]}, templates, available, "c").map(c => c.value)));`)
	if strings.TrimSpace(out) != `["template:b","provider:cloudflare"]` {
		t.Errorf("choices = %s", out)
	}
}

// A previewed change is confirmed with the revision of that preview, so what
// is saved is what the operator read; a save without it is refused, and a
// save on a newer config answers 409.
func TestPanelConfirmsWithThePreviewRevision(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)
	if !strings.Contains(funcBody(t, src, "previewChange"), `"./api/preview"`) {
		t.Error("previewChange does not ask api/preview")
	}
	if !strings.Contains(funcBody(t, src, "confirmOrReview"), "revision: revision") {
		t.Error("confirmOrReview does not send the preview's revision")
	}
	// The sandbox has no allow-modals: confirm() answers false without asking.
	if regexp.MustCompile(`[^.\w]confirm\(`).MatchString(funcBody(t, src, "openDialog")) {
		t.Error("openDialog uses window.confirm, which the sandboxed frame blocks")
	}
}

// The wanted-by line is drawn when it says something: the owner differs, or
// the source arrives through a template.
func TestEntriesViewShowsWantedByThroughATemplate(t *testing.T) {
	out := runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", analysed:true, incomplete:false, countries:[],
  entries:[{ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true, owner:"static", owner_kind:"static",
            wanted_by:"static", via:["Lavoro → Lavoro Amm"], findings:[]}]}));`)
	// The owner wants it, so the path sits beside it in Comes from.
	want := `<span class="srcStep"><i class="map pin icon" aria-hidden="true"></i>static address</span> <span class="muted">via ` +
		`<span class="srcStep">` + templateStepIcon + `Lavoro</span> → <span class="srcStep">` + templateStepIcon + `Lavoro Amm</span></span>`
	if !strings.Contains(out, want) {
		t.Errorf("template path not shown:\n%s", out)
	}
	if strings.Contains(out, "wanted by") {
		t.Errorf("the owner wants it: no separate wanted-by line:\n%s", out)
	}
}

func runPreviewScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const P = require("./www/preview.js");
const names = {r1:"Rule <one>", r2:"Two"};
const ruleName = id => names[id];
`+body)
}

func TestPreviewRendersEveryRuleAndTheAdoptionGroup(t *testing.T) {
	out := runPreviewScript(t, `
const p = {revision:"x-3", no_whitelist_change:false, rules:[
  {rule_id:"r1", added:["10.0.0.1/32","10.0.0.2/32"], removed:["192.0.2.9"], entries_after:7, removals_suspended:false,
   unresolved_fqdns:["new.example.com"], unpredictable:["provider:cloudflare","fqdn:dyn.example.com"], pending_removals:["198.51.100.1/32"],
   held_by_grace:["198.51.100.2/32"], adoptable:[{cidr:"10.40.0.1/32", stored:"10.40.0.1", comment:"Mario & Co"}]},
  {rule_id:"r_unknown", added:[], removed:[], entries_after:0, removals_suspended:true, unresolved_fqdns:[], unpredictable:[],
   pending_removals:[], held_by_grace:[], adoptable:[]}]};
console.log(P.renderPreview(p, {ruleName, adoption:{templateName:"Whitelist Lavoro"}}));`)
	for _, want := range []string{
		"Rule &lt;one&gt;", "r_unknown",
		"10.0.0.1/32", "10.0.0.2/32", "192.0.2.9", "<b>1 of 2 rules changes</b> on the next cycle.", "Rule &lt;one&gt; gains:", "Rule &lt;one&gt; loses:",
		"Removals suspended on r_unknown",
		"new.example.com", "looked up on the next cycle",
		"cloudflare", "dyn.example.com",
		"198.51.100.1/32", "already due, not caused by this change",
		"198.51.100.2/32", "grace",
		"Already present as manual entries (1)", "once adopted they belong to the plugin",
		"if you remove them from Whitelist Lavoro or detach it, they are revoked",
		`class="adoptCidr" data-cidr="10.40.0.1/32" checked`, "Mario &amp; Co",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("preview lacks %q:\n%s", want, out)
		}
	}
	// Without an adoption context (a template-target change), no group.
	out = runPreviewScript(t, `
console.log(P.renderPreview({revision:"x", no_whitelist_change:false, rules:[{rule_id:"r1", added:["10.0.0.1/32"], removed:[], entries_after:1,
  adoptable:[{cidr:"10.40.0.1/32", stored:"10.40.0.1", comment:""}]}]}, {ruleName}));`)
	if strings.Contains(out, "adoptCidr") {
		t.Errorf("adoption offered without an attach to a rule:\n%s", out)
	}
}

// The whitelist stays as it is, but removals already due on an affected rule:
// they are shown beside that sentence, so it does not read as "nothing will
// go". The sentence is the positive one.
func TestPreviewSaysNoWhitelistChanges(t *testing.T) {
	out := runPreviewScript(t, `
console.log(P.renderPreview({revision:"x", no_whitelist_change:true, rules:[
  {rule_id:"r1", added:[], removed:[], entries_after:3, pending_removals:["203.0.113.9/32"], held_by_grace:[], unpredictable:[], unresolved_fqdns:[], adoptable:[]}]},
  {ruleName}));`)
	no := strings.Index(out, "<b>The whitelist stays the same.</b>")
	pend := strings.Index(out, "203.0.113.9/32")
	if no < 0 || pend < 0 {
		t.Fatalf("sentence or pending removal missing:\n%s", out)
	}
	if !strings.Contains(out, "already due, not caused by this change") {
		t.Errorf("pending removal not qualified:\n%s", out)
	}
	if pend < no || strings.Count(out, "203.0.113.9/32") != 1 {
		t.Errorf("pending removal must follow the sentence, once:\n%s", out)
	}
	out = runPreviewScript(t, `console.log(P.renderPreview({revision:"x", no_whitelist_change:true, rules:[]}, {ruleName}));`)
	if !strings.Contains(out, "<b>The whitelist stays the same.</b> This reaches no rule yet") {
		t.Errorf("empty preview:\n%s", out)
	}
}

func TestPreviewEscapesEverything(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<i>x</i>";
console.log(P.renderPreview({revision:"r", no_whitelist_change:false, rules:[{rule_id:"<b>r</b>", added:[x], removed:[x], entries_after:1,
  removals_suspended:true, unresolved_fqdns:[x], unpredictable:["fqdn:"+x], pending_removals:[x], held_by_grace:[x],
  adoptable:[{cidr:'1.1.1.1/32" onclick="y', stored:"1.1.1.1", comment:x}]}]}, {ruleName:()=>undefined, adoption:{templateName:x}}));`)
	for _, bad := range []string{"<i>x", "<b>r", `/32" onclick`} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "&lt;b&gt;r&lt;/b&gt;") || !strings.Contains(out, `data-cidr="1.1.1.1/32&quot; onclick=&quot;y"`) {
		t.Errorf("escaped values missing:\n%s", out)
	}
}

func TestJobOutcomesRender(t *testing.T) {
	out := runPreviewScript(t, `
console.log(P.renderJobOutcomes({id:"j", kind:"release", state:"done", outcomes:[
  {cidr:"10.40.0.1/32", result:"done", detail:"released"},
  {cidr:"10.0.0.8/32", result:"failed", detail:"the entry is no longer listed"},
  {cidr:"10.0.0.9/32", result:"skipped", detail:"<not> wanted"}]}, {ruleName}));
console.log("---");
console.log(P.renderJobOutcomes({id:"j", kind:"adopt", state:"running", outcomes:[]}, {ruleName}));
console.log("---");
console.log(P.renderJobOutcomes({id:"j", kind:"adopt", state:"done", outcomes:[{cidr:"10.40.0.1/32", result:"done", detail:"adopted"}]},
  {ruleName, asked:["10.40.0.1/32", "10.40.0.2/32"]}));`)
	parts := strings.Split(out, "---")
	for _, want := range []string{"10.40.0.1/32", "released",
		"the entry is no longer listed",
		"&lt;not&gt; wanted", "1 done, 1 skipped, 1 failed"} {
		if !strings.Contains(parts[0], want) {
			t.Errorf("outcomes lack %q:\n%s", want, parts[0])
		}
	}
	if !strings.Contains(parts[1], "Waiting for the sync loop") {
		t.Errorf("running job:\n%s", parts[1])
	}
	// Outcomes name canonical forms, and so does what the panel asked for: an
	// asked CIDR with no outcome is said, not dropped.
	if !strings.Contains(parts[2], "10.40.0.2/32") || !strings.Contains(parts[2], "no outcome reported") {
		t.Errorf("missing outcome not reported:\n%s", parts[2])
	}
	if strings.Count(parts[2], "10.40.0.1/32") != 1 {
		t.Errorf("an answered CIDR is reported as missing too:\n%s", parts[2])
	}
}

// Adopt only what the server marks adoptable, whoever Desired names (an FQDN
// on the same address hides the static); Release only a managed static.
func TestAdoptAndReleaseOfferedOnlyWhereAllowed(t *testing.T) {
	out := runNodeScript(t, `const { entryActions, renderEntries } = require("./www/entries.js");
const dup = (wanted) => ({findings:[{code:"manual_duplicate", detail:wanted}]});
const cases = [
  {ip:"10.0.0.1", canonical:"10.0.0.1/32", managed:false, wanted_by:"static", adoptable:true, ...dup("static")},
  {ip:"10.0.0.2", canonical:"10.0.0.2/32", managed:false, wanted_by:"home.example.com", adoptable:false, ...dup("home.example.com")},
  {ip:"10.0.0.3/32", canonical:"10.0.0.3/32", managed:true, owner:"static", owner_kind:"static", findings:[]},
  {ip:"10.0.0.4/32", canonical:"10.0.0.4/32", managed:true, owner:"a.example.com", owner_kind:"fqdn", findings:[]},
  {ip:"10.0.0.5", canonical:"10.0.0.5/32", managed:false, wanted_by:"", findings:[]},
  {ip:"10.0.*", canonical:"", managed:false, wanted_by:"static", adoptable:true, findings:[{code:"not_analysed", detail:""}]},
  {ip:"10.0.0.6", canonical:"10.0.0.6/32", managed:false, wanted_by:"home.example.com", adoptable:true, ...dup("home.example.com")},
  {ip:"10.0.0.7", canonical:"10.0.0.7/32", managed:false, wanted_by:"static", ...dup("static")},
];
console.log(JSON.stringify(cases.map(entryActions)));
console.log(renderEntries({rule_id:"r", state:"analysed", analysed:true, incomplete:false, countries:[], entries:cases.map(e => ({comment:"", owner:"", owner_kind:"", ...e}))}));`)
	lines := strings.SplitN(out, "\n", 2)
	want := `[{"adopt":true,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":true},{"adopt":false,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":false},{"adopt":true,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":false}]`
	if strings.TrimSpace(lines[0]) != want {
		t.Errorf("actions = %s\nwant     %s", lines[0], want)
	}
	view := lines[1]
	if strings.Count(view, "adoptBtn") != 2 || !strings.Contains(view, `adoptBtn" data-cidr="10.0.0.1/32"`) ||
		!strings.Contains(view, `adoptBtn" data-cidr="10.0.0.6/32"`) {
		t.Errorf("adopt button wrong:\n%s", view)
	}
	if strings.Count(view, "releaseBtn") != 1 || !strings.Contains(view, `releaseBtn" data-cidr="10.0.0.3/32"`) {
		t.Errorf("release button wrong:\n%s", view)
	}
}

func appJS(t *testing.T) string {
	t.Helper()
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	return string(b)
}

// Zoraxy's msgbox writes its message with .html() into the parent admin page,
// which is not sandboxed. A refused template name reaches notify inside the
// server's error text, so notify itself must escape it. Run for real: the
// function is lifted out of app.js and called with a fake parent.
func TestNotifyEscapesWhatReachesTheParentPage(t *testing.T) {
	out := runNodeScript(t, `const { esc } = require("./www/html.js");
let got = null;
const window = { parent: { msgbox: (m, ok) => { got = [m, ok]; } } };
`+funcBody(t, appJS(t), "notify")+`
notify('template "<img src=x onerror=alert(1)>" is still used by r1: detach it first', false);
console.log(JSON.stringify(got));`)
	if strings.Contains(out, "<img") || !strings.Contains(out, "&lt;img src=x onerror=alert(1)&gt;") {
		t.Errorf("msgbox received unescaped text: %s", out)
	}
	if !strings.Contains(out, ",false]") {
		t.Errorf("the ok flag was lost: %s", out)
	}
}

// One failed read of api/job must not end the follow of a running job: it is
// retried JOB_READ_RETRIES times, and only then reported. followJob is lifted
// out of app.js and driven with stubs for the DOM, the timer and the API.
func TestFollowJobRetriesAFailedRead(t *testing.T) {
	src := appJS(t)
	consts := regexp.MustCompile(`(?m)^const JOB_(POLL_MS|POLL_LIMIT|READ_RETRIES) = \d+;$`).FindAllString(src, -1)
	if len(consts) != 3 {
		t.Fatalf("job constants not found: %v", consts)
	}
	run := func(answers string) string {
		return runNodeScript(t, `const { esc } = require("./www/html.js");
let dialogSeq = 0, shown = "";
const $ = () => ({ html: h => { shown = h; }, append: h => { shown += h; } });
function openDialog() { dialogSeq++; }
function renderJobOutcomes(st) { return "STATE:" + (st ? st.state : "none"); }
function loadState() {} function loadEntries() {}
const answers = `+answers+`; let calls = 0;
function apiGet(url, ok, fail) { const a = answers[calls++]; if (a === "fail") { fail("boom"); } else { fail(null); ok(a); } }
const queue = []; const setTimeout = f => queue.push(f);
`+strings.Join(consts, "\n")+"\n"+funcBody(t, src, "followJob")+`
followJob("j", "t", {});
while (queue.length) queue.shift()();
console.log(JSON.stringify({ shown, calls }));`)
	}
	out := run(`["fail", "fail", "fail", {state:"done", outcomes:[]}]`)
	if !strings.Contains(out, `"shown":"STATE:done"`) || !strings.Contains(out, `"calls":4`) {
		t.Errorf("three failed reads then done: %s", out)
	}
	out = run(`["fail", "fail", "fail", "fail", {state:"done"}]`)
	if !strings.Contains(out, "Cannot read the job (boom)") || !strings.Contains(out, `"calls":4`) {
		t.Errorf("a fourth failure must be reported and end the follow: %s", out)
	}
	// A success in between resets the count.
	out = run(`["fail", "fail", {state:"running"}, "fail", "fail", "fail", {state:"done"}]`)
	if !strings.Contains(out, `"shown":"STATE:done"`) {
		t.Errorf("failures were not reset by a successful read: %s", out)
	}
}

// A refused adopt or release must leave its button usable, and close the
// dialog Adopt asked in when it removes a duplicate spelling.
func TestAdoptAndReleaseButtonsComeBackAfterAFailure(t *testing.T) {
	src := appJS(t)
	start := strings.Index(src, `".adoptBtn, .releaseBtn"`)
	if start < 0 {
		t.Fatal("the adopt/release handler was renamed; this guard no longer guards anything")
	}
	end := strings.Index(src[start:], "\n    });")
	handler := src[start : start+end]
	if !regexp.MustCompile(`"Release failed",\s*\(\) => \{ \$btn\.prop\("disabled", false\); if \(ask && seq === dialogSeq\) closeDialog\(\); \}\)`).MatchString(handler) {
		t.Errorf("the failure path does not re-enable the button:\n%s", handler)
	}
}

// Clicking the text of an adoption choice toggles its box: the box sits
// inside its label, with no Semantic checkbox (which needs JS to toggle).
func TestAdoptionChoicesToggleFromTheirLabel(t *testing.T) {
	out := runPreviewScript(t, `
console.log(P.renderPreview({revision:"x", no_whitelist_change:false, rules:[{rule_id:"r1", added:[], removed:[], entries_after:1,
  adoptable:[{cidr:"10.40.0.1/32", stored:"10.40.0.1", comment:"Mario"}]}]}, {ruleName, adoption:{templateName:"T"}}));`)
	if !regexp.MustCompile(`<label[^>]*><input type="checkbox"[^>]* class="adoptCidr"[^>]*> 10\.40\.0\.1/32 <span class="muted">Mario</span></label>`).MatchString(out) {
		t.Errorf("the checkbox is not inside its label:\n%s", out)
	}
	if strings.Contains(out, "ui checkbox") {
		t.Errorf("a Semantic checkbox needs its JS to toggle from the label:\n%s", out)
	}
}

// Zoraxy's iframe is sandboxed without allow-modals: confirm() answers false
// without asking, and alert()/prompt() do nothing. The never-authorise list
// could not be cleared for that reason. Comments may name them; code may not.
func TestPanelUsesNoBrowserDialogs(t *testing.T) {
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatalf("reading www/: %v", err)
	}
	call := regexp.MustCompile(`(^|[^.\w$])(window\.)?(confirm|alert|prompt)\s*\(`)
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".js") && !strings.HasSuffix(e.Name(), ".html") {
			continue
		}
		b, err := content.ReadFile("www/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "//") {
				continue
			}
			if call.MatchString(line) || strings.Contains(line, "window.confirm") {
				t.Errorf("%s:%d calls a browser dialog the sandbox blocks: %s", e.Name(), i+1, strings.TrimSpace(line))
			}
		}
	}
	if !strings.Contains(funcBodyOfHandler(t, appJS(t), `"#saveSettingsBtn"`), "openDialog(") {
		t.Error("clearing the never-authorise list is no longer confirmed in the page")
	}
}

// funcBodyOfHandler returns the source of the jQuery handler registered on sel.
func funcBodyOfHandler(t *testing.T, src, sel string) string {
	t.Helper()
	start := strings.Index(src, "$("+sel+").on(")
	if start < 0 {
		t.Fatalf("no handler on %s", sel)
	}
	end := strings.Index(src[start:], "\n    });")
	if end < 0 {
		t.Fatalf("handler on %s does not end", sel)
	}
	return src[start : start+end]
}

// --- navigation sidebar and routing (www/nav.js) ----------------

// The legend: a "?" beside the sidebar's Rules heading, in the full sidebar
// and the compact switcher alike (both draw renderRuleItems), opens the
// panel's dialog with what every dot means: the five rule states through
// dotHTML, so they look exactly like the sidebar's, and the effective
// whitelist's owner marks through entries.js ownerDotHTML. Only Close.
func TestDotLegend(t *testing.T) {
	out := runNavScript(t, `
const E = require("./www/entries.js");
const model = {rules:[{id:"r", name:"R", dot:"green", count:1}], idle:[], templates:[]};
console.log("ITEMS " + N.renderRuleItems(model, {kind:"rule", id:"r"}, false));
console.log("EMPTY " + N.renderRuleItems({rules:[], idle:[], templates:[]}, null, false));
console.log("LEGEND " + N.renderDotLegend());
console.log("DOTS " + ["green", "amber", "red", "offline", "pending"].map(N.dotHTML).join("|"));
console.log("OWNER " + [E.ownerDotHTML({managed:true}), E.ownerDotHTML({managed:false, canonical:"192.0.2.1", static_candidate:true}), E.ownerDotHTML({managed:false})].join("|"));`)
	line := func(tag string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, tag+" ") {
				return strings.TrimPrefix(l, tag+" ")
			}
		}
		t.Fatalf("no %s line:\n%s", tag, out)
		return ""
	}
	btn := `<button type="button" class="ui basic icon button navLegendBtn" aria-label="What the dots mean" title="What the dots mean" data-focus="nav:legend"><i class="question circle outline icon"></i></button>`
	for _, tag := range []string{"ITEMS", "EMPTY"} {
		if !strings.Contains(line(tag), `<div class="header item navRulesHeader"><span class="navName">Rules</span>`+btn+"</div>") {
			t.Errorf("%s: the Rules heading has no legend button:\n%s", tag, line(tag))
		}
	}
	legend := line("LEGEND")
	// The five rule states, in this order, each with the sidebar's own dot.
	dots := strings.Split(line("DOTS"), "|")
	words := []string{
		"green — ok", "every source ok, or some only offline",
		"amber — degraded, still authorised", "an FQDN in its DNS grace window, a provider on its previous ranges, a static or range on the never-authorise list, removals suspended",
		"red — error", "the rule&#39;s whitelist could not be read, an FQDN failing outside its grace, a provider failed with no ranges to fall back on, a static that cannot be read",
		"hollow grey — offline", "every source is offline (devices switched off; an expected state)",
		"filled grey — pending", "no cycle has checked the rule&#39;s sources yet, or the rule has no sources",
	}
	at := 0
	for i, d := range dots {
		j := strings.Index(legend[at:], d)
		if j < 0 {
			t.Fatalf("the legend lacks dot %d (%s) in order:\n%s", i, d, legend)
		}
		at += j
		for _, w := range words[2*i : 2*i+2] {
			k := strings.Index(legend[at:], w)
			if k < 0 {
				t.Errorf("the legend lacks %q after its dot:\n%s", w, legend)
				continue
			}
			at += k
		}
	}
	for _, w := range []string{
		"Rules", "The state of a rule&#39;s sources only", "manual entries and duplicates never colour it",
		"the worst state wins: red, amber, green, pending; an offline device leaves it green, and only a rule whose every source is offline is grey", "Effective whitelist",
	} {
		if !strings.Contains(legend, w) {
			t.Errorf("the legend lacks %q:\n%s", w, legend)
		}
	}
	// The owner marks, drawn exactly as the entries draw them.
	owner := strings.Split(line("OWNER"), "|")
	for i, w := range []string{"managed by the plugin", "a manual entry that can be adopted", "a manual entry the plugin leaves alone"} {
		j := strings.Index(legend, owner[i])
		if j < 0 || !strings.Contains(legend[j:], w) {
			t.Errorf("the legend lacks owner mark %s with %q:\n%s", owner[i], w, legend)
		}
	}
	// Wiring: the button opens the dialog with the legend, Close only.
	r, _ := content.ReadFile("www/router.js")
	if !strings.Contains(string(r), `$("#navRules").on("click", ".navLegendBtn", function () {
        openDialog("What the dots mean", renderDotLegend(), null, null);`) {
		t.Error("router.js does not open the legend in the dialog from .navLegendBtn")
	}
	// A 32 x 32 px target, and the owner marks painted in the dialog too.
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, want := range []string{
		".fqdnSidebar .ui.menu .header.item > .navLegendBtn.ui.button { min-width: 32px; height: 32px; ",
		`html body .ui.segment.fqdnDialog[role="dialog"] .ownerDot.ownerManaged`,
		`html body .ui.segment.fqdnDialog[role="dialog"] .ownerDot.ownerAdoptable`,
	} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html CSS lacks %q", want)
		}
	}
}

func runNavScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const N = require("./www/nav.js");
`+body)
}

// A rule opens on the tab last used for it, remembered in the browser
// (localStorage "fqdnSync.ruleTab", rule id -> "sources" | "whitelist"). An
// explicit tab in the route always wins and is remembered; a route without
// one takes the remembered tab, Sources the first time. A storage that is
// missing, throws or holds garbage falls back to Sources and never breaks
// the page. Rules that no longer exist are pruned. Nothing here switches tab
// on its own because of state.
func TestRuleTabRemembered(t *testing.T) {
	out := runNavScript(t, `
const mem = () => { const d = {}; return { d, getItem: k => (k in d ? d[k] : null), setItem: (k, v) => { d[k] = String(v); } }; };
const s = mem();
const show = (tag, v) => console.log(tag + " " + JSON.stringify(v));
show("first", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, s));
show("explicit-wl", N.ruleRouteWithTab({kind:"rule", id:"a", tab:"whitelist"}, s));
show("stored", s.d["fqdnSync.ruleTab"]);
show("implicit-after-wl", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, s));
show("other-rule", N.ruleRouteWithTab({kind:"rule", id:"b", tab:null}, s));
show("explicit-src", N.ruleRouteWithTab({kind:"rule", id:"a", tab:"sources"}, s));
show("implicit-after-src", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, s));
show("explicit-wins", N.ruleRouteWithTab({kind:"rule", id:"a", tab:"sources"}, s));
show("tpl", N.ruleRouteWithTab({kind:"template", id:"t"}, s));
show("empty", N.ruleRouteWithTab({kind:"rule", id:null, tab:null}, s));
N.ruleRouteWithTab({kind:"rule", id:"__proto__", tab:"whitelist"}, s);
show("proto", [N.ruleRouteWithTab({kind:"rule", id:"__proto__", tab:null}, s), N.rememberedRuleTab(s, "constructor")]);
N.ruleRouteWithTab({kind:"rule", id:"gone", tab:"whitelist"}, s);
N.ruleRouteWithTab({kind:"rule", id:"b", tab:"whitelist"}, s);
N.pruneRuleTabs(s, ["a", "b"]);
show("pruned", JSON.parse(s.d["fqdnSync.ruleTab"]));
const thrower = { getItem: () => { throw new Error("denied"); }, setItem: () => { throw new Error("denied"); } };
show("throwing", N.ruleRouteWithTab({kind:"rule", id:"a", tab:"whitelist"}, thrower));
show("throwing-implicit", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, thrower));
N.pruneRuleTabs(thrower, ["a"]);
show("missing", [N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, null), N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, undefined)]);
const junk = mem(); junk.d["fqdnSync.ruleTab"] = "{not json";
show("junk", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, junk));
junk.d["fqdnSync.ruleTab"] = JSON.stringify({a:"evil"});
show("junk-value", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, junk));
junk.d["fqdnSync.ruleTab"] = "[1,2]";
show("junk-array", N.ruleRouteWithTab({kind:"rule", id:"a", tab:null}, junk));
console.log("parse " + JSON.stringify(N.parseRoute("#rule/a/sources")) + " " + N.routeHref({kind:"rule", id:"a", tab:"sources"}));`)
	for _, want := range []string{
		`first {"kind":"rule","id":"a","tab":"sources"}`,
		`explicit-wl {"kind":"rule","id":"a","tab":"whitelist"}`,
		`stored "{\"a\":\"whitelist\"}"`,
		`implicit-after-wl {"kind":"rule","id":"a","tab":"whitelist"}`,
		`other-rule {"kind":"rule","id":"b","tab":"sources"}`,
		`explicit-src {"kind":"rule","id":"a","tab":"sources"}`,
		`implicit-after-src {"kind":"rule","id":"a","tab":"sources"}`,
		`explicit-wins {"kind":"rule","id":"a","tab":"sources"}`,
		`tpl {"kind":"template","id":"t"}`,
		`empty {"kind":"rule","id":null,"tab":null}`,
		`proto [{"kind":"rule","id":"__proto__","tab":"whitelist"},"sources"]`,
		`pruned {"a":"sources","b":"whitelist"}`,
		`throwing {"kind":"rule","id":"a","tab":"whitelist"}`,
		`throwing-implicit {"kind":"rule","id":"a","tab":"sources"}`,
		`missing [{"kind":"rule","id":"a","tab":"sources"},{"kind":"rule","id":"a","tab":"sources"}]`,
		`junk {"kind":"rule","id":"a","tab":"sources"}`,
		`junk-value {"kind":"rule","id":"a","tab":"sources"}`,
		`junk-array {"kind":"rule","id":"a","tab":"sources"}`,
		`parse {"kind":"rule","id":"a","tab":"sources"} #rule/a/sources`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("remembered tab lacks %q:\n%s", want, out)
		}
	}
	// Wiring: syncRoute applies the remembered tab (and rewrites the hash to
	// match, without a history entry), the nav prunes once the rules are
	// known, and the browser's storage is reached through a guard.
	r, _ := content.ReadFile("www/router.js")
	router := string(r)
	sync := funcBody(t, router, "syncRoute")
	if !strings.Contains(sync, "ruleRouteWithTab(route, panelStorage())") {
		t.Errorf("syncRoute does not apply the remembered tab:\n%s", sync)
	}
	if strings.Index(sync, "ruleRouteWithTab(") > strings.Index(sync, "history.replaceState") {
		t.Errorf("syncRoute rewrites the hash before the remembered tab is applied:\n%s", sync)
	}
	if !strings.Contains(funcBody(t, router, "renderNav"), "if (stateCache && rulesLoaded && !rulesUnavailable && rulesCache.length) pruneRuleTabs(panelStorage(), ") {
		t.Error("renderNav does not prune the remembered tabs once the rules are known, and only then")
	}
	if !strings.Contains(funcBody(t, router, "panelStorage"), "try {") {
		t.Error("panelStorage reaches localStorage without a guard")
	}
}

// The route lives in location.hash so a reload stays in place. Ids are
// URI-encoded; anything the grammar does not know is null, and resolveRoute
// turns null or an id that no longer exists into the fallback: the first
// rule with sources, else the first rule, else settings.
func TestNavParsesRoutes(t *testing.T) {
	out := runNavScript(t, `
const cases = ["#rule/a%2Fb", "#rule/x/whitelist", "#template/t%201", "#settings", "rule/bare",
  "", "#", "#bogus", "#rule/", "#rule/x/nope", "#rule/%E0%A4%A", "#template/", "#settings/x"];
cases.forEach(h => console.log(h + " => " + JSON.stringify(N.parseRoute(h))));
console.log("href " + N.routeHref({kind:"rule", id:"a/b c"}) + " " + N.routeHref({kind:"rule", id:"r", tab:"whitelist"}) +
  " " + N.routeHref({kind:"template", id:"t&1"}) + " " + N.routeHref({kind:"settings"}));
console.log("round " + JSON.stringify(N.parseRoute(N.routeHref({kind:"rule", id:"x/y?z#w"}))));
const model = {rules:[{id:"b"}, {id:"c"}], idle:[{id:"a"}], templates:[{id:"t1"}]};
const r = (route, m) => JSON.stringify(N.resolveRoute(route, m || model));
console.log("fb-null " + r(null));
console.log("fb-unknown-rule " + r({kind:"rule", id:"zzz", tab:null}));
console.log("fb-unknown-tpl " + r({kind:"template", id:"gone"}));
console.log("keep-idle " + r({kind:"rule", id:"a", tab:"whitelist"}));
console.log("keep-tpl " + r({kind:"template", id:"t1"}));
console.log("keep-settings " + r({kind:"settings"}));
console.log("fb-no-sources " + r(null, {rules:[], idle:[{id:"a"}, {id:"z"}], templates:[]}));
console.log("fb-nothing " + r(null, {rules:[], idle:[], templates:[]}));`)
	for _, want := range []string{
		`#rule/a%2Fb => {"kind":"rule","id":"a/b","tab":null}`,
		`#rule/x/whitelist => {"kind":"rule","id":"x","tab":"whitelist"}`,
		`#template/t%201 => {"kind":"template","id":"t 1"}`,
		`#settings => {"kind":"settings"}`,
		`rule/bare => {"kind":"rule","id":"bare","tab":null}`,
		` => null`, `# => null`, `#bogus => null`, `#rule/ => null`, `#rule/x/nope => null`,
		`#rule/%E0%A4%A => null`, `#template/ => null`, `#settings/x => null`,
		"href #rule/a%2Fb%20c #rule/r/whitelist #template/t%261 #settings",
		`round {"kind":"rule","id":"x/y?z#w","tab":null}`,
		`fb-null {"kind":"rule","id":"b","tab":null}`,
		`fb-unknown-rule {"kind":"rule","id":"b","tab":null}`,
		`fb-unknown-tpl {"kind":"rule","id":"b","tab":null}`,
		`keep-idle {"kind":"rule","id":"a","tab":"whitelist"}`,
		`keep-tpl {"kind":"template","id":"t1"}`,
		`keep-settings {"kind":"settings"}`,
		`fb-no-sources {"kind":"rule","id":"a","tab":null}`,
		`fb-nothing {"kind":"settings"}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("routes lack %q:\n%s", want, out)
		}
	}
}

// The sidebar dot is the state of a rule's sources, worst first: red, amber,
// green, grey (no result yet). A device its DDNS reports offline is an
// expected state, not a fault: it leaves the dot green beside any source
// that is ok, and the dot is a hollow grey ring only when every source of
// the rule, its own and its templates', is offline. One case per row, then
// precedence when several apply.
func TestNavRuleDotFromResult(t *testing.T) {
	out := runNavScript(t, `
const cfg = {rule_id:"r", fqdns:[{name:"a.example"}]};
const ok = {RuleID:"r", Desired:{"1.2.3.4/32":"a.example"}};
const cases = {
  "pending": [null, cfg],
  "no-sources": [ok, {rule_id:"r", fqdns:[]}],
  "green": [ok, cfg],
  "listfailed": [{RuleID:"r", ListFailed:true}, cfg],
  "errors": [{RuleID:"r", ErrorDetails:[{text:"boom"}]}, cfg],
  "provider-failed": [{RuleID:"r", Providers:[{id:"cf", error:"timeout", prefixes:[]}]}, cfg],
  "incomplete": [{RuleID:"r", IncompleteReason:"unknown_template"}, cfg],
  "grace": [{RuleID:"r", Grace:{"a.example":"4m"}}, cfg],
  "provider-stale": [{RuleID:"r", Providers:[{id:"cf", error:"timeout", prefixes:["1.0.0.0/24"]}]}, cfg],
  "provider-blocked": [{RuleID:"r", Providers:[{id:"cf", error:"overlaps", blocked:true, prefixes:[]}]}, cfg],
  "static-blocked": [{RuleID:"r", Statics:[{cidr:"192.0.2.0/24", blocked:true, error:"x"}]}, {rule_id:"r", static:[{cidr:"192.0.2.0/24"}]}],
  "offline": [{RuleID:"r", Offline:{"a.example":["192.0.2.1"]}}, cfg],
  "empty-maps": [{RuleID:"r", Grace:{}, Offline:{"a.example":[]}, ErrorDetails:[], Statics:[{cidr:"10.0.0.1/32"}]}, cfg],
  "template-only": [ok, {rule_id:"r", templates:["t1"]}],
  "red-over-amber-offline": [{RuleID:"r", ListFailed:true, IncompleteReason:"x", Grace:{"a":"1m"}, Offline:{"b":["192.0.2.1"]}}, cfg],
  "provider-failed-over-grace": [{RuleID:"r", Grace:{"a":"1m"}, Providers:[{id:"cf", error:"e"}]}, cfg],
  "amber-over-offline": [{RuleID:"r", IncompleteReason:"x", Offline:{"b":["192.0.2.1"]}}, cfg],
  "stale-over-offline": [{RuleID:"r", Offline:{"b":["192.0.2.1"]}, Providers:[{id:"cf", error:"e", prefixes:["1.0.0.0/24"]}]}, cfg],
  "offline-beside-ok": [{RuleID:"r", Resolved:{"a.example":["1.2.3.4"], "b.example":[]}, Offline:{"b.example":["192.0.2.1"]}}, {rule_id:"r", fqdns:[{name:"a.example"}, {name:"b.example"}]}],
  "all-fqdns-offline": [{RuleID:"r", Resolved:{"a.example":[], "b.example":[]}, Offline:{"a.example":["192.0.2.1"], "b.example":["0.0.0.0"]}}, {rule_id:"r", fqdns:[{name:"a.example"}, {name:"b.example"}]}],
  "offline-and-error": [{RuleID:"r", Resolved:{"a.example":[]}, Offline:{"a.example":["192.0.2.1"]}, ErrorDetails:[{text:"boom"}]}, cfg],
  "offline-and-grace": [{RuleID:"r", Resolved:{"a.example":[], "g.example":["5.5.5.5"]}, Offline:{"a.example":["192.0.2.1"]}, Grace:{"g.example":"4m"}}, cfg],
  "tpl-offline-beside-own-static": [{RuleID:"r", Resolved:{"t.example":[]}, Offline:{"t.example":["192.0.2.1"]}, Statics:[{cidr:"10.0.0.1/32"}]}, {rule_id:"r", templates:["t1"], static:[{cidr:"10.0.0.1/32"}]}],
  "offline-beside-provider": [{RuleID:"r", Resolved:{"a.example":[]}, Offline:{"a.example":["192.0.2.1"]}, Providers:[{id:"cf", prefixes:["1.0.0.0/24"]}]}, cfg],
};
Object.keys(cases).forEach(k => console.log(k + "=" + N.ruleDotFromResult(cases[k][0], cases[k][1])));
console.log("severity=" + JSON.stringify(N.SEVERITY));
console.log("worst-words=" + N.worstState(["ok", "offline", "stale", "pending"]));
console.log("worst-red=" + N.worstState(["grace", "failed", "ok"]));
console.log("worst-dots=" + N.worstState(["green", "amber"]));
console.log("worst-empty=" + N.worstState([]));
[["ok", "offline"], ["offline", "offline"], ["offline", "stale"], ["offline", "failed"], ["offline", "pending"], ["ok", "pending"], ["green", "pending", "offline"], ["grace", "pending"], ["green", "offline"], []]
  .forEach(l => console.log("agg " + l.join("+") + "=" + N.aggregateState(l)));`)
	for _, want := range []string{
		"pending=pending", "no-sources=pending", "green=green",
		"listfailed=red", "errors=red", "provider-failed=red",
		"incomplete=amber", "grace=amber", "provider-stale=amber", "provider-blocked=amber", "static-blocked=amber",
		"offline=offline", "empty-maps=green", "template-only=green",
		"red-over-amber-offline=red", "provider-failed-over-grace=red", "amber-over-offline=amber", "stale-over-offline=amber",
		"offline-beside-ok=green", "all-fqdns-offline=offline", "offline-and-error=red", "offline-and-grace=amber",
		"tpl-offline-beside-own-static=green", "offline-beside-provider=green",
		"agg ok+offline=ok", "agg offline+offline=offline", "agg offline+stale=stale", "agg offline+failed=failed",
		"agg offline+pending=pending", "agg ok+pending=pending", "agg green+pending+offline=pending", "agg grace+pending=grace", "agg green+offline=green", "agg =null",
		`severity=["red","amber","offline","green","pending"]`,
		"worst-words=stale", "worst-red=failed", "worst-dots=amber", "worst-empty=null",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("dots lack %q:\n%s", want, out)
		}
	}
}

// Rules with any source of their own or a template come first, in Zoraxy's
// order; the others go under "Rules without sources (N)". A rule known only
// to the configuration (Zoraxy's rule API down, or the rule deleted there)
// is still listed, by its id. The count is the size of the last Desired set,
// blank when there is no result or the whitelist could not be listed.
func TestNavSidebarSplitsRulesWithoutSources(t *testing.T) {
	out := runNavScript(t, `
const lastRun = new Date(2026, 11, 19, 14, 32, 10);
const state = {
  interval_seconds: 30, last_run: lastRun.toISOString(),
  rules: [
    {rule_id:"r2", fqdns:[{name:"a.example"}]},
    {rule_id:"r1", templates:["t1"], fqdns:[]},
    {rule_id:"r4", fqdns:[], providers:[], static:[]},
    {rule_id:"orphan", static:[{cidr:"10.0.0.1/32"}]},
    {rule_id:"r5", providers:["cloudflare"]},
  ],
  results: [
    {RuleID:"r2", Desired:{"1.2.3.4/32":"a.example", "5.6.7.8/32":"a.example"}},
    {RuleID:"r1", Desired:{}},
    {RuleID:"r5", ListFailed:true, Desired:{}},
  ],
  templates: [{id:"t1", name:"T"}],
};
const rules = [{id:"r1", name:"One", entries:0}, {id:"r2", name:"Two", entries:2}, {id:"r3", name:"Three"}, {id:"r4", name:"Four"}, {id:"r5", name:"Five", entries:3}];
const m = N.sidebarModel(state, rules, lastRun.getTime() + 12000);
console.log(JSON.stringify(m.rules.map(({id, name, dot, count}) => ({id, name, dot, count}))));
console.log(JSON.stringify(m.idle.map(r => r.id)));
console.log(JSON.stringify(m.templates));
console.log(m.lastRun + " " + m.nextIn);
console.log(N.footerText(m));
console.log(N.footerText(N.sidebarModel({interval_seconds:30, rules:[], results:[], templates:[]}, [], 0)));
const late = N.sidebarModel(state, rules, lastRun.getTime() + 95000);
console.log("late " + late.nextIn);
const none = N.sidebarModel(null, null, 0);
console.log("none " + JSON.stringify(none));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 8 {
		t.Fatalf("unexpected output:\n%s", out)
	}
	want := []string{
		`[{"id":"r1","name":"One","dot":"green","count":0},{"id":"r2","name":"Two","dot":"green","count":2},{"id":"r5","name":"Five","dot":"red","count":""},{"id":"orphan","name":"orphan","dot":"pending","count":""}]`,
		`["r3","r4"]`,
		`[{"id":"t1","name":"T","usage":"1 rule"}]`,
		"14:32 18",
		"Synced 14:32 · next in 18s",
		"No sync yet",
		"late 0",
		`none {"rules":[],"idle":[],"templates":[],"lastRun":null,"nextIn":null}`,
	}
	for i, w := range want {
		if strings.TrimSpace(lines[i]) != w {
			t.Errorf("line %d = %s\nwant      %s", i, lines[i], w)
		}
	}
}

// A template's usage: "N rules" for rules that reference it directly, else
// "in N" for templates that only nest it, else "unused".
func TestNavTemplateUsageLabels(t *testing.T) {
	out := runNavScript(t, `
const templates = [{id:"a", name:"A"}, {id:"b", name:"B", templates:["a", "c"]}, {id:"c", name:"C"}, {id:"d", name:"D", templates:["c"]}, {id:"e", name:"E"}];
const rules = [{rule_id:"r1", templates:["a"]}, {rule_id:"r2", templates:["a", "b"]}, {rule_id:"r3"}];
const m = N.sidebarModel({rules, results:[], templates}, [], 0);
console.log(m.templates.map(t => t.id + "=" + t.usage).join(","));`)
	if got := strings.TrimSpace(out); got != "a=2 rules,b=1 rule,c=in 2,d=unused,e=unused" {
		t.Errorf("usage labels = %s", got)
	}
}

// Rule and template names are operator text; ids are anything Zoraxy or a
// hand-edited file holds. Every one is escaped, and an id reaches its href
// URI-encoded.
func TestNavSidebarEscapesNames(t *testing.T) {
	out := runNavScript(t, `
const evil = "<img src=x onerror=alert(1)>";
const model = {
  rules: [{id:'r"1', name:evil, dot:"green", count:3}],
  idle: [{id:"i<1>", name:evil + "idle", dot:"pending", count:""}],
  templates: [{id:"t'1", name:evil + "tpl", usage:"unused"}],
  lastRun: null, nextIn: null,
};
console.log(N.renderRuleItems(model, {kind:"rule", id:'r"1', tab:null}, true));
console.log("----");
console.log(N.renderTemplateItems(model, {kind:"template", id:"t'1"}));`)
	if strings.Contains(out, "<img") {
		t.Errorf("an unescaped name reached the sidebar:\n%s", out)
	}
	for _, want := range []string{
		"&lt;img src=x onerror=alert(1)&gt;", "&lt;img src=x onerror=alert(1)&gt;idle", "&lt;img src=x onerror=alert(1)&gt;tpl",
		`href="#rule/r%221"`, `href="#rule/i%3C1%3E"`, `href="#template/t&#39;1"`,
		`class="item navRule active"`, `class="item navTemplate active"`, `aria-current="page"`,
		"Rules without sources (1)", `aria-expanded="true"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("sidebar lacks %q:\n%s", want, out)
		}
	}
	// Collapsed by default, unless the page shown is one of them.
	closed := runNavScript(t, `
const model = {rules:[{id:"r", name:"R", dot:"green", count:1}], idle:[{id:"i", name:"Idle", dot:"pending", count:""}], templates:[]};
console.log(N.renderRuleItems(model, {kind:"rule", id:"r", tab:null}, false));
console.log("----");
console.log(N.renderRuleItems(model, {kind:"rule", id:"i", tab:null}, false));`)
	parts := strings.Split(closed, "----")
	if strings.Contains(parts[0], ">Idle<") || !strings.Contains(parts[0], `aria-expanded="false"`) {
		t.Errorf("idle rules shown while collapsed:\n%s", parts[0])
	}
	if !strings.Contains(parts[1], ">Idle<") {
		t.Errorf("the idle rule being shown is hidden in the collapsed group:\n%s", parts[1])
	}
}

// The left column is navigation now: a Semantic secondary vertical menu,
// which Zoraxy styles in both themes, with every item a link to a route.
// The settings it used to hold moved, unchanged, to the #settings page, and
// must stay reachable from the sidebar on every commit.
func TestSidebarIsAMenuAndSettingsStayReachable(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	for _, want := range []string{
		`<div class="ui vertical secondary fluid menu" id="navRules"></div>`,
		`<div class="ui vertical secondary fluid menu" id="navTemplates"></div>`,
		`href="#settings"`,
		`id="refreshBtn" aria-label="Refresh now"`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	if strings.Contains(page, `id="ruleSelector"`) || strings.Contains(page, "five wide column") {
		t.Error("the rule dropdown or the five-wide settings column is still there")
	}
	start := strings.Index(page, `id="pageSettings"`)
	if start < 0 {
		t.Fatal(`index.html has no id="pageSettings"`)
	}
	for _, id := range []string{
		"intervalInput", "dnsServersInput", "graceInput", "unroutableInput", "restoreUnroutableBtn",
		"providerIntervalInput", "saveSettingsBtn", "discardSettingsBtn",
	} {
		at := strings.Index(page, `id="`+id+`"`)
		if at < 0 {
			t.Errorf("index.html lost id=%q", id)
		} else if at < start {
			t.Errorf("id=%q is not on the settings page", id)
		}
	}
}

// --- one dialog, always in view (www/dialog.js) -----------------

func runDialogScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const D = require("./www/dialog.js");
`+body)
}

// The frame is floored to the panel's height, so it is often far taller than
// the parent's window and the parent scrolls. A dialog centred in the frame
// lands where nobody is looking: it is centred in the band of the frame that
// is inside the parent's viewport, measured through frameElement, and kept
// inside the document so it never makes the frame scroll on its own.
func TestDialogPlacedInVisibleBand(t *testing.T) {
	out := runDialogScript(t, `
const doc = 3000, m = D.DIALOG_MARGIN;
// The frame starts 120px down the parent's window, which is 920px tall.
const geo = frameTop => ({ fromParent: true, frameTop: frameTop, parentHeight: 920, viewHeight: doc, scrollY: 0 });
const atTop = D.visibleBand(geo(120));     // parent not scrolled: 0..800 of the frame
const middle = D.visibleBand(geo(-1100));  // scrolled 1220px: 1100..2020
const bottom = D.visibleBand(geo(-2200));  // scrolled to the end: 2200..3000
console.log(JSON.stringify({
  atTop, middle, bottom, m,
  topCentred: D.dialogTop(atTop, 300, doc),
  midCentred: D.dialogTop(middle, 300, doc),
  bottomCentred: D.dialogTop(bottom, 300, doc),
  tallMiddle: D.dialogTop(middle, 1500, doc),
  tallBottom: D.dialogTop(bottom, 1200, doc),
}));`)
	var got struct {
		AtTop, Middle, Bottom                 struct{ Top, Bottom, Height float64 }
		M                                     float64
		TopCentred, MidCentred, BottomCentred float64
		TallMiddle, TallBottom                float64
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decoding %q: %v", out, err)
	}
	band := func(name string, b struct{ Top, Bottom, Height float64 }, top, bottom float64) {
		if b.Top != top || b.Bottom != bottom || b.Height != bottom-top {
			t.Errorf("%s band = %+v, want %v..%v", name, b, top, bottom)
		}
	}
	band("top", got.AtTop, 0, 800)
	band("middle", got.Middle, 1100, 2020)
	band("bottom", got.Bottom, 2200, 3000)
	for _, c := range []struct {
		name      string
		got, want float64
	}{
		{"centred in the band at the top", got.TopCentred, 250},
		{"centred in the band in the middle", got.MidCentred, 1410},
		{"centred in the band at the bottom", got.BottomCentred, 2450},
		// Taller than the band: its top where the band starts, so the title and
		// the start of the preview are what the operator sees.
		{"taller than the band", got.TallMiddle, 1100 + got.M},
		// ...but never past the document's end: it would grow the frame's own
		// scroll area, which the floor does not follow.
		{"taller than the band, at the bottom", got.TallBottom, 3000 - 1200 - got.M},
	} {
		if c.got != c.want {
			t.Errorf("%s: top = %v, want %v", c.name, c.got, c.want)
		}
	}
}

// Embedded in a stricter sandbox, or opened on its own, the parent cannot be
// measured: the dialog is centred in the frame's own viewport instead.
func TestDialogFallsBackWithoutParent(t *testing.T) {
	out := runDialogScript(t, `
const throwing = { innerHeight: 700, scrollY: 50, get frameElement() { throw new Error("cross-origin"); } };
const topLevel = { innerHeight: 700, scrollY: 50, frameElement: null };
const embedded = { innerHeight: 3000, scrollY: 0, parent: { innerHeight: 920 },
  frameElement: { getBoundingClientRect: () => ({ top: -1100 }) } };
const res = {};
for (const [k, w] of Object.entries({ throwing, topLevel, embedded })) {
  const g = D.frameGeometry(w);
  const b = D.visibleBand(g);
  res[k] = { from: g.fromParent, top: b.top, bottom: b.bottom, dialog: D.dialogTop(b, 300, 3000) };
}
console.log(JSON.stringify(res));`)
	for _, want := range []string{
		`"throwing":{"from":false,"top":50,"bottom":750,"dialog":250}`,
		`"topLevel":{"from":false,"top":50,"bottom":750,"dialog":250}`,
		`"embedded":{"from":true,"top":1100,"bottom":2020,"dialog":1410}`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("geometry lacks %s:\n%s", want, out)
		}
	}
}

// Tab and Shift+Tab cycle inside the open dialog. The decision is pure:
// nextFocusIndex(count, current, shift) answers which of the dialog's
// focusable elements gets focus, or -1 when there is none to move to.
// current is -1 when focus is on the box itself or outside it.
func TestDialogFocusTrapCycles(t *testing.T) {
	out := runDialogScript(t, `
const f = D.nextFocusIndex;
console.log(JSON.stringify({
  fwd: f(3, 0, false), fwdWrap: f(3, 2, false),
  back: f(3, 2, true), backWrap: f(3, 0, true),
  fromBoxFwd: f(3, -1, false), fromBoxBack: f(3, -1, true),
  single: f(1, 0, false), singleBack: f(1, 0, true),
  none: f(0, -1, false),
}));`)
	want := `{"fwd":1,"fwdWrap":0,"back":1,"backWrap":2,"fromBoxFwd":0,"fromBoxBack":2,"single":0,"singleBack":0,"none":-1}`
	if strings.TrimSpace(out) != want {
		t.Errorf("nextFocusIndex:\n got %s\nwant %s", out, want)
	}
	d, err := content.ReadFile("www/dialog.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(d), "nextFocusIndex(") || !strings.Contains(string(d), `ev.key === "Tab"`) {
		t.Error("dialog.js does not wire the Tab key to nextFocusIndex")
	}
}

// Wiring check only: every confirmation goes through the one dialog, the
// in-page panel it replaces is gone, and the DOM handlers hand their events to
// the controller. What the controller decides is tested behaviourally in
// TestDialogControllerDismissAndFocus; these greps only prove it is wired in.
func TestDialogReplacesTheInPagePanel(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	if strings.Contains(page, `id="dialogPanel"`) {
		t.Error(`index.html still has the in-page #dialogPanel`)
	}
	for _, id := range []string{"dialogOverlay", "dialogBox", "dialogTitle", "dialogBody", "dialogConfirmBtn", "dialogCancelBtn"} {
		if !strings.Contains(page, `id="`+id+`"`) {
			t.Errorf("index.html lacks id=%q", id)
		}
	}
	// Outside the container the frame floor measures: an open dialog must not
	// grow the frame.
	if box, end := strings.Index(page, `id="dialogBox"`), strings.Index(page, "</div><!-- /standardContainer -->"); box < 0 || end < 0 || box < end {
		t.Error("the dialog must sit after the closing of .standardContainer, which the frame floor measures")
	}
	src := appJS(t)
	if !strings.Contains(funcBody(t, src, "openDialog"), "showDialog(") || !strings.Contains(funcBody(t, src, "closeDialog"), "hideDialog(") {
		t.Error("openDialog/closeDialog do not go through dialog.js")
	}
	d, err := content.ReadFile("www/dialog.js")
	if err != nil {
		t.Fatalf("reading embedded dialog.js: %v", err)
	}
	for _, want := range []string{
		`dialogState.dismisses({ type: "keydown", key: ev.key, composing: keyComposing(ev) })`,
		`dialogState.dismisses({ type: "click", onOverlay: ev.target === ev.currentTarget })`,
		"dialogState.show(", "dialogState.hide(", "contentHeight(", "dialogMaxHeight(",
	} {
		if !strings.Contains(string(d), want) {
			t.Errorf("wiring: dialog.js no longer calls %s", want)
		}
	}
	if regexp.MustCompile(`(?m)^[^/]*\.scrollHeight`).MatchString(string(d)) {
		t.Error("dialog.js measures scrollHeight again, which counts the dialog itself")
	}
}

// The document the dialog is clamped to is the one the frame floor sizes:
// .standardContainer and the frame's own viewport. Measuring the whole
// document would count the absolutely positioned dialog itself, and a long
// preview on a short page would then overhang the real end and give the
// frame a scroll area of its own.
func TestDialogClampsToTheContentNotToItself(t *testing.T) {
	out := runDialogScript(t, `
const m = D.DIALOG_MARGIN;
// A short page: 600px of content in a frame whose viewport is 700px.
const doc = D.contentHeight(600, 700);
const band = D.visibleBand({ fromParent: true, frameTop: 120, parentHeight: 920, viewHeight: 700, scrollY: 0 });
console.log(JSON.stringify({
  doc,
  tall: D.contentHeight(2400, 900),
  maxH: D.dialogMaxHeight(doc, band.height),
  low: D.dialogMaxHeight(3000, 420),
  sliver: D.dialogMaxHeight(3000, 200),
  top: D.dialogTop(band, D.dialogMaxHeight(doc, band.height), doc),
  m,
}));`)
	var got struct{ Doc, Tall, MaxH, Low, Sliver, Top, M float64 }
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decoding %q: %v", out, err)
	}
	if got.Doc != 700 || got.Tall != 2400 {
		t.Errorf("content height = %v / %v, want the larger of container and viewport (700 / 2400)", got.Doc, got.Tall)
	}
	if got.MaxH != 700-2*got.M {
		t.Errorf("max height = %v, want %v", got.MaxH, 700-2*got.M)
	}
	// In a low window it is the band that limits it, down to a usable minimum.
	if got.Low != 420-2*got.M || got.Sliver != 240 {
		t.Errorf("max height in a band of 420 / 200 = %v / %v, want %v / 240", got.Low, got.Sliver, 420-2*got.M)
	}
	// The tallest dialog fits inside the content: from margin to end - margin.
	if got.Top != got.M || got.Top+got.MaxH > got.Doc-got.M {
		t.Errorf("tall dialog on a short page: top %v, height %v, document %v", got.Top, got.MaxH, got.Doc)
	}
}

// The browser half's decisions, driven through the controller dialog.js
// wires to the DOM: who gets focus back, and what dismisses the dialog. An
// Escape that ends an IME composition drops the composed text: it does not
// also close the dialog.
func TestDialogControllerDismissAndFocus(t *testing.T) {
	out := runDialogScript(t, `
const body = { name: "body" }, btn = { name: "btn" }, inside = { name: "inside" }, gone = { name: "gone" };
const ctx = (active, inBox) => ({ active, body, inBox: el => el === inside || !!inBox });
const inDoc = el => el !== gone;
const r = {};
let c = D.dialogController();
r.closedEscape = c.dismisses({ type: "keydown", key: "Escape" });
c.show(ctx(btn));
r.open = c.isOpen();
r.escape = c.dismisses({ type: "keydown", key: "Escape" });
r.imeEscape = c.dismisses({ type: "keydown", key: "Escape", composing: true });
r.enter = c.dismisses({ type: "keydown", key: "Enter" });
r.overlay = c.dismisses({ type: "click", onOverlay: true });
r.insideBox = c.dismisses({ type: "click", onOverlay: false });
// Opened over itself (preview -> job): focus is inside the box now, and the
// opener stays the button first pressed.
c.show(ctx(inside));
r.nestedReturn = (c.hide(inDoc) || {}).name || null;
r.closedAfterHide = !c.isOpen();
r.hideTwice = c.hide(inDoc);
// An opener a repaint removed gets nothing back.
c.show(ctx(gone));
r.goneReturn = c.hide(inDoc);
// Opened from nowhere (body focused): nothing to return to.
c.show(ctx(body));
r.bodyReturn = c.hide(inDoc);
console.log(JSON.stringify(r));`)
	want := `{"closedEscape":false,"open":true,"escape":true,"imeEscape":false,"enter":false,"overlay":true,"insideBox":false,` +
		`"nestedReturn":"btn","closedAfterHide":true,"hideTwice":null,"goneReturn":null,"bodyReturn":null}`
	if strings.TrimSpace(out) != want {
		t.Errorf("controller:\n got %s\nwant %s", strings.TrimSpace(out), want)
	}
}

// --- the rule page (www/rulepage.js) ----------------------------

func runRulePageScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const R = require("./www/rulepage.js");
`+body)
}

// One add field for FQDNs and static addresses: a dotted quad, with or
// without a prefix length, or anything with a colon (IPv6) is a static
// address; everything else is an FQDN. Garbage is not caught here: it goes to
// the route it looks like, and the server refuses it with its own message.
func TestRulePageClassifiesSourceInput(t *testing.T) {
	out := runRulePageScript(t, `
const cases = ["1.2.3.4", "10.0.0.0/8", "2001:db8::1", "1password.com", "host-10.example.net",
  " 10.0.0.1 ", "::ffff:1.2.3.4", "exa mple", "1.2.3", "10.0.0.0/", ""];
cases.forEach(c => console.log(JSON.stringify(c) + " => " + R.classifySource(c)));`)
	for _, want := range []string{
		`"1.2.3.4" => static`, `"10.0.0.0/8" => static`, `"2001:db8::1" => static`,
		`"1password.com" => fqdn`, `"host-10.example.net" => fqdn`,
		`" 10.0.0.1 " => static`, `"::ffff:1.2.3.4" => static`, `"exa mple" => fqdn`,
		`"1.2.3" => fqdn`, `"10.0.0.0/" => fqdn`, `"" => fqdn`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("classification lacks %q:\n%s", want, out)
		}
	}
}

// The header's summary line: sources (own, providers and attached templates),
// every entry Zoraxy holds, then one item per non-ok state,
// worst first by nav.js's order, and the entries to review once known.
func TestRulePageHeaderSummary(t *testing.T) {
	out := runRulePageScript(t, `
const cfg = {rule_id:"r", fqdns:[{name:"ok.example"}, {name:"off.example"}, {name:"grace.example"}, {name:"gone.example"}],
  providers:["p_stale", "p_failed", "p_blocked"], static:[{cidr:"10.0.0.0/24"}, {cidr:"192.0.2.0/24"}], templates:["t1"]};
const res = {RuleID:"r",
  Resolved:{"ok.example":["1.2.3.4"], "grace.example":["5.6.7.8"]},
  Grace:{"grace.example":"4m left"}, Offline:{"off.example":["192.0.2.1"]},
  Providers:[{id:"p_stale", error:"timeout", prefixes:["8.8.8.0/24"]}, {id:"p_failed", error:"404"},
             {id:"p_blocked", blocked:true, error:"overlaps"}],
  Statics:[{cidr:"10.0.0.0/24"}, {cidr:"192.0.2.0/24", blocked:true}],
  Desired:{"1.2.3.4/32":"ok.example", "5.6.7.8/32":"grace.example", "8.8.8.0/24":"p_stale", "10.0.0.0/24":"static"},
  IncompleteReason:"unparseable_static"};
const show = (label, s) => console.log(label + " " + JSON.stringify(s));
show("full", R.ruleHeaderSummary(cfg, res, null));
show("review", R.ruleHeaderSummary(cfg, res, 2).toReview);
show("one", R.ruleHeaderSummary({rule_id:"r", fqdns:[{name:"ok.example"}]}, {Resolved:{"ok.example":["1.2.3.4"]}, Desired:{"1.2.3.4/32":"ok.example"}}, 1));
show("pending", R.ruleHeaderSummary({rule_id:"r", fqdns:[{name:"a.example"}]}, null, undefined));
show("listfailed", R.ruleHeaderSummary({rule_id:"r", fqdns:[{name:"a.example"}]}, {ListFailed:true, ErrorDetails:[{text:"list r: 502"}]}, null));
show("empty", R.ruleHeaderSummary(null, null, null));
console.log("html " + R.renderRuleHeading("Office", "r/1", R.ruleHeaderSummary(cfg, res, 2), null, {entries:6, manual:2, whitelist_enabled:true, countries:["it"], allow_local:true}));
console.log("html-noreview " + R.renderRuleHeading("Office", "r", R.ruleHeaderSummary(cfg, res, 0)));`)
	for _, want := range []string{
		// own 4 FQDNs + 3 providers + 2 statics; t1 is not among the templates
		// given, so it reaches nothing; 4 addresses.
		// failed: one provider and one FQDN that resolved to nothing.
		`full {"sources":9,"items":[` +
			`{"state":"failed","text":"2 failed"},{"state":"grace","text":"1 grace"},{"state":"stale","text":"1 stale"},` +
			`{"state":"blocked","text":"2 blocked"},{"state":"suspended","text":"removals suspended"},` +
			`{"state":"offline","text":"1 offline"}],"toReview":null}`,
		`review 2`,
		`one {"sources":1,"items":[],"toReview":1}`,
		`pending {"sources":1,"items":[],"toReview":null}`,
		`listfailed {"sources":1,"items":[{"state":"error","text":"whitelist unreadable"}],"toReview":null}`,
		`empty {"sources":0,"items":[],"toReview":null}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("summary lacks %q:\n%s", want, out)
		}
	}
	var heading, noReview string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "html ") {
			heading = line
		}
		if strings.HasPrefix(line, "html-noreview ") {
			noReview = line
		}
	}
	for _, want := range []string{
		">Access rule<", ">Office<", "9 sources", "<span>6 addresses, 2 manual</span>", `<span class="navMark"><i class="it flag"></i>IT</span><span class="navMark"><i class="sitemap icon navLocal"></i>LAN</span>`, "1 offline", "removals suspended",
		`href="#rule/r%2F1/whitelist"`, "2 entries to review",
	} {
		if !strings.Contains(heading, want) {
			t.Errorf("heading lacks %q:\n%s", want, heading)
		}
	}
	// Worst first on screen too: failed before offline.
	if strings.Index(heading, "2 failed") > strings.Index(heading, "1 offline") {
		t.Errorf("heading does not put the worst state first:\n%s", heading)
	}
	if strings.Contains(noReview, "address") || strings.Contains(noReview, "navAllowed") {
		t.Errorf("counts of a whitelist that is not known:\n%s", noReview)
	}
	if strings.Contains(noReview, "to review") {
		t.Errorf("nothing to review, still announced:\n%s", noReview)
	}
}

// The rule name is Zoraxy's, the id anything: escaped, and URI-encoded in hrefs.
func TestRulePageHeaderEscapesRuleName(t *testing.T) {
	out := runRulePageScript(t, `
const evil = "<img src=x onerror=alert(1)>";
console.log(R.renderRuleHeading(evil, 'r"<1>', R.ruleHeaderSummary({rule_id:"r", fqdns:[{name:"a"}]}, {Resolved:{a:["1.1.1.1"]}, Desired:{x:"a"}}, 3)));
console.log(R.renderRuleTabs('r"<1>', "whitelist", 1, 3));
console.log(R.renderPageHeading("Template", evil, ""));`)
	if strings.Contains(out, "<img") {
		t.Errorf("an unescaped name reached the header:\n%s", out)
	}
	for _, want := range []string{"&lt;img src=x onerror=alert(1)&gt;", `href="#rule/r%22%3C1%3E/whitelist"`, `href="#rule/r%22%3C1%3E/sources"`} {
		if !strings.Contains(out, want) {
			t.Errorf("header lacks %q:\n%s", want, out)
		}
	}
}

// Two tabs, Sources and Effective whitelist, as a Semantic secondary pointing
// menu; the tab is part of the route, and the whitelist's count is the number
// of entries to review, shown once the entries view has said.
func TestRulePageTabsFollowTheRoute(t *testing.T) {
	out := runRulePageScript(t, `
console.log("src " + R.renderRuleTabs("r", null, 5, null));
console.log("wl " + R.renderRuleTabs("r", "whitelist", 5, 2));
console.log("explicit " + R.renderRuleTabs("r", "sources", 5, null));`)
	lines := strings.Split(out, "\n")
	src, wl := lines[0], lines[1]
	// An explicit Sources route draws what the implicit one draws.
	if strings.TrimPrefix(lines[2], "explicit ") != strings.TrimPrefix(src, "src ") {
		t.Errorf("#rule/r/sources draws differently from #rule/r:\n%s\n%s", lines[2], src)
	}
	for _, want := range []string{
		`class="ui secondary pointing menu ruleTabs"`, `role="tablist"`,
		`class="item active" role="tab" aria-selected="true" href="#rule/r/sources" data-focus="tab:sources">Sources`,
		`class="item" role="tab" aria-selected="false" href="#rule/r/whitelist" data-focus="tab:whitelist">Effective whitelist`,
		`>5<`,
	} {
		if !strings.Contains(src, want) {
			t.Errorf("sources tab lacks %q:\n%s", want, src)
		}
	}
	if strings.Count(src, "ui mini label") != 1 {
		t.Errorf("the whitelist tab shows a count before it is known:\n%s", src)
	}
	for _, want := range []string{
		`class="item" role="tab" aria-selected="false" href="#rule/r/sources" data-focus="tab:sources">Sources`,
		`class="item active" role="tab" aria-selected="true" href="#rule/r/whitelist" data-focus="tab:whitelist">Effective whitelist`,
		`>2<`,
	} {
		if !strings.Contains(wl, want) {
			t.Errorf("whitelist tab lacks %q:\n%s", want, wl)
		}
	}
}

// What Add sends, decided by a pure function: a static address on a rule goes
// to api/static/add with its note, an FQDN on a rule to api/fqdn/add with
// its own, and on a template either is previewed as a source_add of the right kind.
func TestRulePageAddRequest(t *testing.T) {
	out := runRulePageScript(t, `
const show = (label, r) => console.log(label + " " + JSON.stringify(r));
show("static-rule", R.addRequest(" 10.0.0.0/8 ", " office ", {rule_id:"r1"}));
show("fqdn-rule", R.addRequest("host.example.net", "", {rule_id:"r1"}));
show("fqdn-note", R.addRequest("host.example.net", " notebook ", {rule_id:"r1"}));
show("v6-rule", R.addRequest("2001:db8::1", "", {rule_id:"r1"}));
show("static-tpl", R.addRequest("10.1.1.1", "x", {template_id:"t1"}));
show("fqdn-tpl", R.addRequest("a.example", "x", {template_id:"t1"}));
show("empty", R.addRequest("  ", "x", {rule_id:"r1"}));
show("no-target", R.addRequest("a.example", "", {}));`)
	for _, want := range []string{
		`static-rule {"preview":false,"endpoint":"./api/static/add","params":{"rule_id":"r1","cidr":"10.0.0.0/8","note":"office"}}`,
		`fqdn-rule {"preview":false,"endpoint":"./api/fqdn/add","params":{"rule_id":"r1","fqdn":"host.example.net","note":""}}`,
		`fqdn-note {"preview":false,"endpoint":"./api/fqdn/add","params":{"rule_id":"r1","fqdn":"host.example.net","note":"notebook"}}`,
		`v6-rule {"preview":false,"endpoint":"./api/static/add","params":{"rule_id":"r1","cidr":"2001:db8::1","note":""}}`,
		`static-tpl {"preview":true,"op":"source_add","endpoint":"./api/source/add","params":{"template_id":"t1","kind":"static","value":"10.1.1.1","note":"x"}}`,
		`fqdn-tpl {"preview":true,"op":"source_add","endpoint":"./api/source/add","params":{"template_id":"t1","kind":"fqdn","value":"a.example","note":"x"}}`,
		`empty null`,
		`no-target null`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("add request lacks %q:\n%s", want, out)
		}
	}
}

// Wiring only: the single add box replaces the FQDN form and the static form
// (one input, a note, Add, the attach control as a secondary button), and the
// handlers call the pure decisions TestRulePageAddRequest covers.
func TestRulePageHasOneAddField(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	for _, gone := range []string{`id="fqdnInput"`, `id="addFqdnBtn"`, `id="staticCidrInput"`, `id="addStaticBtn"`, `id="attachBtn"`} {
		if strings.Contains(page, gone) {
			t.Errorf("index.html still has %s", gone)
		}
	}
	for _, want := range []string{
		`id="sourceInput"`, `id="sourceNoteInput"`, `class="ui green button" id="addSourceBtn"`,
		`class="ui basic floating dropdown button fqdnPicker" id="attachSelect"`, "Attach template or provider",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	h := funcBodyOfHandler(t, appJS(t), `"#addSourceBtn"`)
	if !strings.Contains(h, "addRequest(") {
		t.Errorf("wiring: the Add handler does not ask addRequest:\n%s", h)
	}
}

// The add row: the input, the note and Add are one joined group, so Add reads
// as the field's own button; then a muted "or" and the attach picker, the
// alternative. The ids, and so the handlers and focus, are unchanged.
func TestAddRowGroupsTheFieldAndOffersThePickerAsAnAlternative(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	// Markup order: the group wraps the three, then "or", then the picker.
	start := strings.Index(page, `<div class="addLine">`)
	if start < 0 {
		t.Fatal("index.html has no .addLine")
	}
	line := page[start:]
	line = line[:strings.Index(line, `<p class="muted addHint">`)]
	re := regexp.MustCompile(`(?s)<div class="addGroup">\s*<input [^>]*id="sourceInput"[^>]*>\s*<input [^>]*id="sourceNoteInput"[^>]*>\s*<button [^>]*id="addSourceBtn"[^>]*>Add</button>\s*</div>\s*(?:<!--.*?-->\s*)*<div class="addAlt">\s*<div class="addOr muted">or</div>\s*(?:<!--.*?-->\s*)*<div [^>]*id="attachSelect"`)
	if !re.MatchString(line) {
		t.Errorf("the add row is not group(sourceInput, sourceNoteInput, addSourceBtn), or, attachSelect:\n%s", line)
	}
	css := page[:strings.Index(page, "</style>")]
	for _, want := range []string{
		// the borders meet: inner corners square, the middle field and the
		// button pulled over the neighbour's border
		"html body .ui.form .addGroup > #sourceInput { border-top-right-radius: 0; border-bottom-right-radius: 0; }",
		"html body .ui.form .addGroup > #sourceNoteInput { border-radius: 0; margin-left: -1px; }",
		"html body .ui.form .addGroup > #addSourceBtn { border-top-left-radius: 0; border-bottom-left-radius: 0; margin-left: -1px; }",
		".addLine > .addGroup { display: flex; gap: 0; ",
		".addGroup > #sourceInput { flex: 3 1 14em; min-width: 0; }",
		".addGroup > #sourceNoteInput { flex: 2 1 9em; min-width: 0; }",
		// "or" and the picker wrap together, level with the group's start
		".addLine > .addAlt { display: flex; gap: 1em; align-items: center; flex: 0 0 auto; }",
		// a narrow frame: the group takes the line
		"@media (max-width: 700px) { .addLine > .addGroup { flex-basis: 100%; } }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html CSS lacks %q", want)
		}
	}
	// Ids, and so the handlers, unchanged.
	app := appJS(t)
	for _, h := range []string{`"#addSourceBtn"`, `"#sourceInput, #sourceNoteInput"`} {
		if funcBodyOfHandler(t, app, h) == "" {
			t.Errorf("no handler on %s", h)
		}
	}
}

// A button in a table row adds no height to a one-line row and sits on its
// first text line. Measured on v3.3.5: Semantic's mini button drew 28.3 px
// (30.3 dark) in a 20 px line, growing a one-line whitelist row from 41 to
// 43.3 px (45.3 dark) with Adopt or Release, and the ⋯, held at 32 x 32 px
// by negative margins, drew a box a line and a half tall. Now every mini
// button in a table cell draws 22 px, border included, with -1 px margins:
// a 20 px margin box, the line's. The target stays at least 32 x 32 px as an
// ::after outside the flow (6 px over and under, 2 px either side of the
// padding box: 34 light, 32 dark, where darktheme.css adds a border).
func TestRowButtonsKeepRowsCompact(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	css := string(b)
	css = css[:strings.Index(css, "</style>")]
	const cell = "html body .ui.table > tbody > tr > td .ui.mini"
	for _, want := range []string{
		cell + ".button { display: inline-flex; align-items: center; justify-content: center; gap: 0.4em; box-sizing: border-box; " +
			"height: 22px; min-height: 0; padding: 0 8px; margin-top: -1px; margin-bottom: -1px; line-height: 1; vertical-align: top; position: relative; }",
		cell + ".icon.button { min-width: 30px; padding: 0 6px; }",
		cell + ".button > .icon { margin: 0; height: auto; line-height: 1; }",
		// The hit area: out of flow, so it moves nothing.
		cell + `.button:not(.loading)::after { content: ""; position: absolute; top: -6px; right: -2px; bottom: -6px; left: -2px; }`,
		// The rules that pinned a vertical margin or padding of their own
		// leave it to the one above.
		"body .ui.table .entryNotes > .entryActions > .ui.button { margin-left: 0; margin-right: 0; }",
		"body .ui.table .tplToggle.ui.button { margin-left: 0; margin-right: 0.4em; box-shadow: none; }",
		// The compact whitelist pads its cells 7 px: its box drops less,
		// centred on the first line (17 px down) like the rows' buttons.
		".ui.compact.table .selHit, .ui.compact.table .selCell > .selOff { padding-top: 9px; }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html CSS lacks %q", want)
		}
	}
	for _, gone := range []string{"height: 32px; padding: 0 0.6em; margin: -6px 0;", "box-shadow: none; padding: 0.3em;", "padding: 0.3em; box-shadow: none;"} {
		if strings.Contains(css, gone) {
			t.Errorf("index.html CSS still carries the old row-button sizing %q", gone)
		}
	}
	// Every button the tables draw in a row is a mini one, the rule's scope:
	// the ⋯, Adopt and Release, a note's Save and Cancel, the caret.
	for file, marks := range map[string][]string{
		"www/sources.js": {`"ui icon basic mini floating dropdown button rowMenu"`, `"ui mini basic button noteSave"`, `"ui mini basic button noteCancel"`, `"ui mini basic icon button tplToggle"`},
		"www/entries.js": {`"ui basic mini button adoptBtn"`, `"ui basic mini button releaseBtn"`, `"ui basic mini button adoptNewBtn"`},
	} {
		src, _ := content.ReadFile(file)
		for _, m := range marks {
			if !strings.Contains(string(src), m) {
				t.Errorf("%s no longer draws %s as a mini button", file, m)
			}
		}
	}
}

// --- the sources table ---------------------------------------

func runSourcesScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const S = require("./www/sources.js");
const T = require("./www/templates.js");
const N = require("./www/nav.js");
const R = require("./www/rulepage.js");
`+body)
}

// Templates used by the table tests: A nests B, B nests C, and C nests A back
// (a cycle only a hand-edited file can hold, which must end the walk). a.example
// is reached twice (A and B), b.example twice (B and C).
const sourcesFixtureTemplates = `
const templates = [
  {id:"A", name:"<i>Alpha</i>", fqdns:[{name:"a.example"}], templates:["B"]},
  {id:"B", name:"Beta", fqdns:[{name:"b.example"}, {name:"a.example"}], static:[{cidr:"10.0.0.0/24", note:"lan"}], templates:["C"]},
  {id:"C", name:"Gamma", providers:["cloudflare"], fqdns:[{name:"b.example"}], templates:["A"]},
  {id:"E", name:"Empty"},
];
`

func TestTemplateRowExpandsReachableSources(t *testing.T) {
	out := runSourcesScript(t, sourcesFixtureTemplates+`
console.log("reach " + JSON.stringify(T.reachableSources(["A"], templates)));
console.log("reachC " + JSON.stringify(T.reachableSources(["C"], templates).map(s => s.kind + ":" + s.value)));
console.log("none " + JSON.stringify(T.reachableSources(["E", "gone"], templates)));
const res = {RuleID:"r", Resolved:{"a.example":["1.1.1.1"], "b.example":["2.2.2.2", "1.1.1.1"]},
  Providers:[{id:"cloudflare", name:"Cloudflare", prefixes:["173.245.48.0/20"]}], Statics:[{cidr:"10.0.0.0/24"}],
  Desired:{}};
const m = S.templateRowModel("A", templates, res, [], 0);
console.log("model " + JSON.stringify({name:m.name, n:m.sources.length, addresses:m.addresses, state:m.state}));
const model = S.sourcesTableModel({rule_id:"r", templates:["A"], fqdns:[{name:"own.example"}]}, res, templates, [], 0);
const closed = S.renderSourcesTable(model, {ruleId:"r"});
const open = S.renderSourcesTable(model, {ruleId:"r", expandedTemplates:new Set(["A"])});
console.log("closedChildren " + (closed.match(/srcChild/g) || []).length);
console.log("openChildren " + (open.match(/class="srcRow srcChild/g) || []).length);
console.log("open " + open);`)
	for _, want := range []string{
		`reach [{"kind":"fqdn","value":"a.example","note":"","via":"A"},{"kind":"fqdn","value":"b.example","note":"","via":"B"},` +
			`{"kind":"provider","value":"cloudflare","note":"","via":"C"},{"kind":"static","value":"10.0.0.0/24","note":"lan","via":"B"}]`,
		`reachC ["fqdn:b.example","fqdn:a.example","provider:cloudflare","static:10.0.0.0/24"]`,
		`none []`,
		// Four sources; four distinct addresses (1.1.1.1 reached twice counts once).
		`model {"name":"<i>Alpha</i>","n":4,"addresses":4,"state":"ok"}`,
		`closedChildren 0`,
		`openChildren 4`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	var open string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "open ") {
			open = line
		}
	}
	for _, want := range []string{
		"&lt;i&gt;Alpha&lt;/i&gt;", `href="#template/A"`, "violet clone outline icon", "Template · 4 sources",
		`aria-expanded="true"`, "via Beta", "via Gamma", "4 addresses",
	} {
		if !strings.Contains(open, want) {
			t.Errorf("expanded table lacks %q:\n%s", want, open)
		}
	}
	if strings.Contains(open, "<i>Alpha") {
		t.Errorf("template name not escaped:\n%s", open)
	}
	// Templates first, then the rule's own sources.
	if strings.Index(open, "Alpha") > strings.Index(open, "own.example") {
		t.Errorf("template row does not come first:\n%s", open)
	}
	// A child row is the template's: it carries no menu of its own.
	if n := strings.Count(open, "rowMenu"); n != 2 {
		t.Errorf("%d row menus, want 2 (the template and own.example):\n%s", n, open)
	}
}

func TestTemplateRowAggregatesStatus(t *testing.T) {
	out := runSourcesScript(t, `
const templates = [
  {id:"ok", name:"Ok", fqdns:[{name:"ok.example"}]},
  {id:"grace", name:"Grace", fqdns:[{name:"ok.example"}, {name:"grace.example"}]},
  {id:"off", name:"Off", fqdns:[{name:"ok.example"}, {name:"off.example"}]},
  {id:"alloff", name:"All off", fqdns:[{name:"off.example"}]},
  {id:"red", name:"Red", fqdns:[{name:"off.example"}, {name:"grace.example"}], providers:["p_failed"]},
  {id:"stale", name:"Stale", providers:["p_stale"], fqdns:[{name:"off.example"}]},
  {id:"nested", name:"Nested", templates:["red"]},
  {id:"empty", name:"Empty"},
];
const res = {RuleID:"r", Resolved:{"ok.example":["1.1.1.1"], "grace.example":["5.5.5.5"]},
  Grace:{"grace.example":"4m"}, Offline:{"off.example":["192.0.2.1"]},
  Providers:[{id:"p_failed", error:"404"}, {id:"p_stale", error:"timeout", prefixes:["8.8.8.0/24"]}], Desired:{}};
["ok", "grace", "off", "alloff", "red", "stale", "nested", "empty", "gone"].forEach(id =>
  console.log(id + "=" + S.templateRowModel(id, templates, res, [], 0).state));
console.log("pending=" + S.templateRowModel("ok", templates, null, [], 0).state);
console.log("html " + S.renderSourcesTable(S.sourcesTableModel({rule_id:"r", templates:["gone", "red"]}, res, templates, [], 0), {ruleId:"r"}));`)
	for _, want := range []string{
		"ok=ok", "grace=grace", "off=ok", "alloff=offline", "red=failed", "stale=stale", "nested=failed", "empty=null", "gone=error", "pending=pending",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{"unknown template gone", "status-error", "not found", "Template · 3 sources"} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

func TestIPv6Shortened(t *testing.T) {
	out := runSourcesScript(t, `
["2001:db8:8001:41e0:61ad:37c9:96ae:dac3", "2001:db8:8001:41e0:61ad:37c9:96ae:dac3/128", "203.0.113.7", "2001:db8::1", "2001:db8::/32", "2001:db8:aaaa:bbbb::1234:5678:def0", "2001:db8:aaaa:bbbb:cccc:dddd:eeee::"]
  .forEach(a => console.log(a + " => " + JSON.stringify(S.shortenAddress(a))));
console.log("html " + S.addressListHTML("k", ["2001:db8:8001:41e0:61ad:37c9:96ae:dac3", "<b>", "203.0.113.7"], "addresses", new Set()));
console.log("empty " + S.addressListHTML("k", [], "addresses", new Set()));`)
	for _, want := range []string{
		`2001:db8:8001:41e0:61ad:37c9:96ae:dac3 => {"text":"2001:db8:8001:41e0:…:dac3","title":"2001:db8:8001:41e0:61ad:37c9:96ae:dac3"}`,
		`2001:db8:8001:41e0:61ad:37c9:96ae:dac3/128 => {"text":"2001:db8:8001:41e0:…:dac3/128","title":"2001:db8:8001:41e0:61ad:37c9:96ae:dac3/128"}`,
		`203.0.113.7 => {"text":"203.0.113.7","title":""}`,
		`2001:db8::1 => {"text":"2001:db8::1","title":""}`,
		`2001:db8::/32 => {"text":"2001:db8::/32","title":""}`,
		// A compressed address is never cut: "::" and "…" together, or a
		// trailing "…:", would each read as a different address.
		`2001:db8:aaaa:bbbb::1234:5678:def0 => {"text":"2001:db8:aaaa:bbbb::1234:5678:def0","title":""}`,
		`2001:db8:aaaa:bbbb:cccc:dddd:eeee:: => {"text":"2001:db8:aaaa:bbbb:cccc:dddd:eeee::","title":""}`,
		`empty <span class="muted">—</span>`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{
		`title="2001:db8:8001:41e0:61ad:37c9:96ae:dac3">2001:db8:8001:41e0:…:dac3</span>`, "&lt;b&gt;", `class="ipList mono"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("address list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<b>") {
		t.Errorf("an address reached the markup unescaped:\n%s", out)
	}
}

func TestRowMenusOfferTheRightActions(t *testing.T) {
	out := runSourcesScript(t, `
const acts = (k, missing) => S.rowActions(k, missing).map(a => a.value).join(",");
["fqdn", "provider", "static", "template"].forEach(k => console.log(k + "=" + acts(k, false)));
console.log("missing=" + acts("template", true));
console.log("menu " + S.rowMenuHTML({kind:"static", value:'a"b onmouseover=x', name:'a"b onmouseover=x'}));
console.log("tmenu " + S.rowMenuHTML({kind:"template", value:"t1", name:"<b>Prova</b>"}));
const picks = ["remove", "detach", "open", "confirm", "bogus"];
picks.forEach(p => console.log("pick " + p + " " + JSON.stringify(S.rowMenuPick(p))));`)
	// Remove and Detach ask in the dialog (TestRowMenuConfirmationsAreDialogs);
	// a single Remove goes through the multi-row removal, previewed.
	for _, want := range []string{
		"fqdn=add_to_template,move_to_template,edit_note,ipv6_network_on,remove", "provider=add_to_template,move_to_template,remove",
		"static=add_to_template,move_to_template,edit_note,remove", "template=open,detach,unpack", "missing=detach",
		`pick remove {"dialog":"remove"}`, `pick detach {"dialog":"detach"}`, `pick open {"run":"open"}`,
		`pick confirm {"close":true}`, `pick bogus {"close":true}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{
		`data-value="a&quot;b onmouseover=x"`, `aria-label="Actions for a&quot;b onmouseover=x"`, `tabindex="0"`, "ellipsis horizontal icon",
		`aria-label="Actions for template &lt;b&gt;Prova&lt;/b&gt;"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("menus lack %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{`a"b`, "<b>Prova"} {
		if strings.Contains(out, bad) {
			t.Errorf("menus carry %q unescaped:\n%s", bad, out)
		}
	}
}

func TestOfflineRowWording(t *testing.T) {
	out := runSourcesScript(t, `
console.log("note " + S.offlineNote(["192.0.2.1"]));
console.log("note2 " + S.offlineNote(["192.0.2.1", "192.0.2.2"]));
const res = {RuleID:"r", Offline:{"phone.example":["192.0.2.1"]}, Desired:{}};
console.log("row " + S.renderSourcesTable(S.sourcesTableModel({rule_id:"r", fqdns:[{name:"phone.example"}]}, res, [], [], 0), {ruleId:"r"}));`)
	for _, want := range []string{
		"note The DDNS reports the device offline (192.0.2.1). Nothing authorised until it comes back.",
		"note2 The DDNS reports the device offline (192.0.2.1, 192.0.2.2). Nothing authorised until it comes back.",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{"status-offline", "power off icon", "The DDNS reports the device offline (192.0.2.1)."} {
		if !strings.Contains(out, want) {
			t.Errorf("row lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "Resolved only into") {
		t.Errorf("row keeps the old wording:\n%s", out)
	}
}

// One fixture, three consumers. The reconciler writes an Errors
// entry for an FQDN in its grace window, for a stale provider and for a
// blocked static; each of those has a state of its own (amber), so none of
// them may turn the sidebar dot red while the header and the rows say amber.
// A failed FQDN and an error no source accounts for are red in all of them.
func TestRuleDotHeaderAndRowsAgree(t *testing.T) {
	out := runSourcesScript(t, `
const templates = [{id:"t1", name:"Home", fqdns:[{name:"phone.example"}, {name:"grace.example"}]}];
const cfg = {rule_id:"r", fqdns:[{name:"ok.example"}], providers:["p_stale"], static:[{cidr:"192.0.2.0/24"}], templates:["t1"]};
const base = {RuleID:"r",
  Resolved:{"ok.example":["1.1.1.1"], "grace.example":["5.5.5.5"]},
  Grace:{"grace.example":"4m"}, Offline:{"phone.example":["192.0.2.1"]},
  Providers:[{id:"p_stale", error:"timeout", prefixes:["8.8.8.0/24"]}],
  Statics:[{cidr:"192.0.2.0/24", blocked:true, error:"static 192.0.2.0/24 overlaps unroutable_cidrs: not authorised"}],
  ErrorDetails:[{text:"resolve grace.example: i/o timeout (keeping last known IPs, 4m of grace left)", kind:"fqdn", owner:"grace.example"},
          {text:"provider p_stale: timeout", kind:"provider", owner:"p_stale"},
          {text:"static 192.0.2.0/24 overlaps unroutable_cidrs: not authorised", kind:"static", owner:"192.0.2.0/24"}],
  Desired:{"1.1.1.1/32":"ok.example", "5.5.5.5/32":"grace.example", "8.8.8.0/24":"p_stale"}};
const failed = Object.assign({}, base, {ErrorDetails: base.ErrorDetails.concat([{text:"resolve gone.example: NXDOMAIN", kind:"fqdn", owner:"gone.example", reason:"NXDOMAIN"}])});
const failedCfg = Object.assign({}, cfg, {fqdns: [{name:"ok.example"}, {name:"gone.example"}]});
const stray = Object.assign({}, base, {ErrorDetails: base.ErrorDetails.concat([{text:"add 9.9.9.9: 502 bad gateway"}])});
const three = (c, res) => {
  const dot = N.ruleDotFromResult(res, c);
  const header = N.worstState(R.ruleHeaderSummary(c, res, null, templates).items.map(i => N.stateLevel(i.state))) || "green";
  const model = S.sourcesTableModel(c, res, templates, [], 0);
  const rows = N.worstState(model.rows.map(r => r.state).filter(s => s).map(s => N.stateLevel(s))) || "green";
  return dot + "," + header + "," + rows;
};
console.log("amber " + three(cfg, base));
console.log("red " + three(failedCfg, failed));
console.log("stray " + three(cfg, stray).split(",").slice(0, 2).join(","));
console.log("items " + JSON.stringify(R.ruleHeaderSummary(cfg, stray, null, templates).items));`)
	for _, want := range []string{
		"amber amber,amber,amber",
		"red red,red,red",
		"stray red,red",
		`items [{"state":"error","text":"1 sync error"},{"state":"grace","text":"1 grace"},{"state":"stale","text":"1 stale"},{"state":"blocked","text":"1 blocked"},{"state":"offline","text":"1 offline"}]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The header counts the effective sources, those its templates
// reach included, each once.
func TestRuleHeaderCountsTemplateReachedSources(t *testing.T) {
	out := runSourcesScript(t, `
const templates = [{id:"t1", name:"Home", fqdns:[{name:"gone.example"}, {name:"ok.example"}], templates:["t2"]},
                   {id:"t2", name:"Deep", static:[{cidr:"10.0.0.0/24"}]}];
const cfg = {rule_id:"r", fqdns:[{name:"ok.example"}], templates:["t1"]};
const res = {RuleID:"r", Resolved:{"ok.example":["1.1.1.1"]}, Statics:[{cidr:"10.0.0.0/24"}],
  ErrorDetails:[{text:"resolve gone.example: NXDOMAIN", kind:"fqdn", owner:"gone.example", reason:"NXDOMAIN"}], Desired:{"1.1.1.1/32":"ok.example", "10.0.0.0/24":"static"}};
console.log("summary " + JSON.stringify(R.ruleHeaderSummary(cfg, res, null, templates)));
console.log("effective " + JSON.stringify(S.effectiveSources(cfg, templates).map(s => s.kind + ":" + s.value)));`)
	for _, want := range []string{
		`summary {"sources":3,"items":[{"state":"failed","text":"1 failed"}],"toReview":null}`,
		`effective ["fqdn:ok.example","fqdn:gone.example","static:10.0.0.0/24"]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// An Errors entry no source owns — Zoraxy refusing an add or a remove, a
// template cycle, a chain nested too deep — is listed under the header,
// escaped, so the red dot and "N sync errors" can be explained. The depth
// note says the rule was applied in full: it is listed but is no fault, so it
// neither counts as a sync error nor turns the dot red. An unresolved FQDN's
// row says why, from its own "resolve <fqdn>: …" entry.
func TestUnownedSyncErrorsAreShown(t *testing.T) {
	out := runSourcesScript(t, `
const hostile = "<img src=x onerror=alert(1)>";
const cfg = {rule_id:"r", fqdns:[{name:"ok.example"}, {name:"gone.example"}]};
const res = {RuleID:"r", Resolved:{"ok.example":["192.0.2.10"]}, Desired:{"192.0.2.10/32":"ok.example"},
  ErrorDetails:[{text:"resolve gone.example: lookup gone.example: no such host " + hostile, kind:"fqdn", owner:"gone.example", reason:"lookup gone.example: no such host " + hostile},
          {text:"add 198.51.100.7/32: 502 bad gateway " + hostile},
          {text:"templates form a cycle: A → B " + hostile + " → A (each template applied once)", cycle:["A", "B " + hostile, "A"]}]};
const okCfg = {rule_id:"r", fqdns:[{name:"ok.example"}]};
const deep = {RuleID:"r", Resolved:{"ok.example":["192.0.2.10"]}, Desired:{"192.0.2.10/32":"ok.example"},
  ErrorDetails:[{text:"templates nested deeper than 8 (applied in full)", note:true}]};
console.log("msgs " + JSON.stringify(R.ruleSyncMessages(res)));
console.log("items " + JSON.stringify(R.ruleHeaderSummary(cfg, res, null, []).items));
console.log("dot " + N.ruleDotFromResult(res, cfg));
console.log("html " + R.renderRuleHeading("Office", "r", R.ruleHeaderSummary(cfg, res, null, []), R.ruleSyncMessages(res)));
console.log("deep-dot " + N.ruleDotFromResult(deep, okCfg));
console.log("deep-items " + JSON.stringify(R.ruleHeaderSummary(okCfg, deep, null, []).items));
console.log("deep-msgs " + JSON.stringify(R.ruleSyncMessages(deep)));
console.log("deep-html " + R.renderRuleHeading("Office", "r", R.ruleHeaderSummary(okCfg, deep, null, []), R.ruleSyncMessages(deep)));
console.log("none " + JSON.stringify(R.ruleSyncMessages(null)));
console.log("row " + S.renderSourcesTable(S.sourcesTableModel(cfg, res, [], [], 0), {ruleId:"r"}));`)
	lines := map[string]string{}
	for _, line := range strings.Split(out, "\n") {
		if i := strings.Index(line, " "); i > 0 {
			lines[line[:i]] = line[i+1:]
		}
	}
	for key, want := range map[string]string{
		"msgs": `[{"text":"add 198.51.100.7/32: 502 bad gateway <img src=x onerror=alert(1)>","fault":true},` +
			`{"text":"templates form a cycle: A → B <img src=x onerror=alert(1)> → A (each template applied once)","fault":true}]`,
		"items":      `[{"state":"failed","text":"1 failed"},{"state":"error","text":"2 sync errors"}]`,
		"dot":        "red",
		"deep-dot":   "green",
		"deep-items": "[]",
		"deep-msgs":  `[{"text":"templates nested deeper than 8 (applied in full)","fault":false}]`,
		"none":       "[]",
	} {
		if lines[key] != want {
			t.Errorf("%s = %s\nwant %s", key, lines[key], want)
		}
	}
	for key, wants := range map[string][]string{
		"html": {"2 sync errors", "add 198.51.100.7/32: 502 bad gateway &lt;img src=x onerror=alert(1)&gt;",
			"templates form a cycle: A → B &lt;img src=x onerror=alert(1)&gt; → A (each template applied once)"},
		"deep-html": {"templates nested deeper than 8 (applied in full)"},
		"row":       {"status-error", "lookup gone.example: no such host &lt;img src=x onerror=alert(1)&gt;"},
	} {
		for _, want := range wants {
			if !strings.Contains(lines[key], want) {
				t.Errorf("%s lacks %q:\n%s", key, want, lines[key])
			}
		}
	}
	for _, key := range []string{"html", "deep-html", "row"} {
		if strings.Contains(lines[key], "<img") {
			t.Errorf("%s draws a message unescaped:\n%s", key, lines[key])
		}
	}
	if strings.Contains(lines["deep-html"], "sync error") || strings.Contains(lines["deep-html"], `aria-label="error"`) {
		t.Errorf("the depth note reads as a fault:\n%s", lines["deep-html"])
	}
	// The rule page draws the messages, through the same pure function.
	if !strings.Contains(funcBody(t, appJS(t), "renderRulePage"), "ruleSyncMessages(") {
		t.Error("wiring: renderRulePage does not draw the sync messages")
	}
}

// The rule's header and tabs are redrawn by the poll whenever their counts
// change; the focus is put back through data-focus, so every focusable
// element they draw needs one, and they are drawn through drawKeepingFocus,
// the one focus-keeping helper the sidebar uses too.
func TestEveryFocusableInTheRuleHeaderAndTabsHasAFocusKey(t *testing.T) {
	out := runRulePageScript(t, `
const sum = R.ruleHeaderSummary({rule_id:"r", fqdns:[{name:"a.example"}]}, {Resolved:{"a.example":["192.0.2.1"]}, Desired:{"192.0.2.1/32":"a.example"}, ErrorDetails:[{text:"add 198.51.100.1/32: 502"}]}, 3, []);
console.log(R.renderRuleHeading("Office", "r", sum, [{text:"add 198.51.100.1/32: 502", fault:true}]));
console.log(R.renderRuleTabs("r", null, 1, 3));
console.log(R.renderRuleTabs("r", "whitelist", 1, 3));`)
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	if len(tags) < 5 {
		t.Fatalf("found only %d focusable elements; the fixture no longer draws what it should:\n%s", len(tags), out)
	}
	for _, tag := range tags {
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	app := appJS(t)
	body := funcBody(t, app, "renderRulePage")
	for _, want := range []string{`drawKeepingFocus($("#pageHeading")`, `drawKeepingFocus($("#ruleTabs")`} {
		if !strings.Contains(body, want) {
			t.Errorf("wiring: renderRulePage lacks %s:\n%s", want, body)
		}
	}
	b, _ := content.ReadFile("www/router.js")
	router := string(b)
	if strings.Contains(router, "function drawNavPart") || strings.Contains(router, `getAttribute("data-focus")`) {
		t.Error("router.js keeps its own copy of the focus-preserving redraw")
	}
	if strings.Count(funcBody(t, router, "renderNav"), "drawKeepingFocus(") != 2 {
		t.Errorf("renderNav does not draw its two parts through drawKeepingFocus:\n%s", funcBody(t, router, "renderNav"))
	}
}

// Wiring only: the Applied sets chips are gone, the table is drawn through
// the pure renderer only when its HTML changes, and the row menus act through
// rowMenuPick and rowRemoveRequest.
func TestSourcesTableWiring(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	for _, gone := range []string{`id="appliedSets"`, "Applied sets"} {
		if strings.Contains(page, gone) {
			t.Errorf("index.html still has %s", gone)
		}
	}
	app := appJS(t)
	for _, gone := range []string{"renderAppliedSets", ".detachSet", ".removeBtn", ".removeStaticBtn", ".removeProviderBtn"} {
		if strings.Contains(app, gone) {
			t.Errorf("app.js still uses %s", gone)
		}
	}
	body := funcBody(t, app, "renderTable")
	for _, want := range []string{"sourcesTableModel(", "renderSourcesTable(", "drawKeepingFocus("} {
		if !strings.Contains(body, want) {
			t.Errorf("wiring: renderTable lacks %s:\n%s", want, body)
		}
	}
	if !strings.Contains(app, "rowMenuPick(") || !strings.Contains(app, "openRemove(table, [sourceSelKey(kind, id)])") {
		t.Error("wiring: the row menu does not act through rowMenuPick and the previewed removal")
	}
	if !strings.Contains(funcBody(t, app, "renderRulePage"), "stateTemplates()") {
		t.Error("wiring: the header is not given the templates")
	}
}

// The poll redraws the table whenever its HTML changes (a grace countdown, a
// stale age), and renderTable puts the focus back through data-focus. Every
// focusable element the table draws must therefore carry one, or a redraw
// drops the operator's focus to <body>.
func TestEveryFocusableInTheSourcesTableHasAFocusKey(t *testing.T) {
	out := runSourcesScript(t, sourcesFixtureTemplates+`
const res = {RuleID:"r", Resolved:{"a.example":["1.1.1.1"], "many.example":["1.0.0.1","1.0.0.2","1.0.0.3","1.0.0.4","1.0.0.5","1.0.0.6","1.0.0.7","1.0.0.8","1.0.0.9"]},
  Providers:[{id:"cloudflare", name:"Cloudflare", error:"t", prefixes:["173.245.48.0/20"]}], Statics:[{cidr:"10.0.0.0/24"}], Desired:{}};
const cfg = {rule_id:"r", templates:["A", "E", "gone"], fqdns:[{name:"many.example"}], providers:["cloudflare"], static:[{cidr:"10.0.0.0/24"}]};
console.log(S.renderSourcesTable(S.sourcesTableModel(cfg, res, templates, [], 0),
  {expandedTemplates:new Set(["A"]), expanded:new Set(["fqdn:many.example"])}));`)
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	if len(tags) < 8 {
		t.Fatalf("found only %d focusable elements; the fixture no longer draws what it should:\n%s", len(tags), out)
	}
	kinds := map[string]bool{}
	for _, tag := range tags {
		kinds[strings.Fields(strings.TrimPrefix(tag, "<"))[0]] = true
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	for _, k := range []string{"a", "button", "summary", "div"} {
		if !kinds[k] {
			t.Errorf("the fixture draws no <%s>; this guard no longer covers it", k)
		}
	}
}

// --- the effective whitelist tab ------------------------------

func runEntriesModule(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const E = require("./www/entries.js");
const mk = (ip, o) => ({ip:ip, canonical:ip, comment:"", managed:false, owner:"", owner_kind:"", findings:[], via:[], wanted_by:"", ...o});
const fnd = (...codes) => ({findings: codes.map(c => ({code:c, detail:""}))});
const fixture = {rule_id:"r", state:"analysed", analysed:true, incomplete:false, countries:[{cc:"it", comment:""}], entries:[
  mk("198.51.100.1/32", {...fnd("manual_duplicate"), wanted_by:"static", adoptable:true, comment:"LAN"}),
  mk("198.51.100.2/32", {managed:true, owner:"old.example.com", owner_kind:"fqdn", ...fnd("pending_removal")}),
  mk("198.51.100.3/32", {managed:true, owner:"a.example.com", owner_kind:"fqdn", ...fnd("restored")}),
  mk("2001:db8::1", {managed:true, owner:"a.example.com", owner_kind:"fqdn", ...fnd("bare_ipv6")}),
  mk("203.0.113.0/24", {managed:true, owner:"static", owner_kind:"static", wanted_by:"static", via:["Prova"]}),
  mk("203.0.113.*", {canonical:"", ...fnd("not_analysed")}),
  mk("192.0.2.5/32", {comment:"NAS backup"}),
]};
`+body)
}

// To review is exactly an entry carrying one of four findings: a manual
// duplicate, a pending removal, a bare IPv6 or an entry that cannot be read.
// Restored and contained are facts, not questions. Before the view has
// loaded the count is unknown (null), never zero.
func TestToReviewDefinition(t *testing.T) {
	out := runEntriesModule(t, `
const codes = ["manual_duplicate", "pending_removal", "bare_ipv6", "not_analysed", "restored", "contained", "future"];
console.log(codes.map(c => c + "=" + E.entryToReview(mk("192.0.2.1", fnd(c)))).join(","));
console.log("none=" + E.entryToReview(mk("192.0.2.1", {})) + ",two=" + E.entryToReview(mk("192.0.2.1", fnd("restored", "pending_removal"))));
console.log("count=" + E.entriesToReviewCount(fixture) + ",null=" + E.entriesToReviewCount(null) + ",empty=" + E.entriesToReviewCount({entries:[]}));`)
	for _, want := range []string{
		"manual_duplicate=true,pending_removal=true,bare_ipv6=true,not_analysed=true,restored=false,contained=false,future=false",
		"none=false,two=true",
		"count=4,null=null,empty=0",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("to review lacks %q:\n%s", want, out)
		}
	}
}

// The filter's counts and membership, client-side over the loaded view; an
// unknown filter shows everything rather than nothing.
func TestEntriesFilterCounts(t *testing.T) {
	out := runEntriesModule(t, `
console.log(JSON.stringify(E.entriesFilterCounts(fixture)));
for (const f of ["all", "review", "managed", "manual", "bogus"]) {
  console.log(f + ":" + E.filterEntries(fixture, f).map(e => e.ip).join(" "));
}
console.log("BAR " + E.renderEntries(fixture, {filter:"review"}));`)
	lines := strings.Split(out, "\n")
	if lines[0] != `{"all":7,"review":4,"managed":4,"manual":3}` {
		t.Errorf("counts = %s", lines[0])
	}
	for _, want := range []string{
		"all:198.51.100.1/32 198.51.100.2/32 198.51.100.3/32 2001:db8::1 203.0.113.0/24 203.0.113.* 192.0.2.5/32",
		"review:198.51.100.1/32 198.51.100.2/32 2001:db8::1 203.0.113.*",
		"managed:198.51.100.2/32 198.51.100.3/32 2001:db8::1 203.0.113.0/24",
		"manual:198.51.100.1/32 203.0.113.* 192.0.2.5/32",
		"bogus:198.51.100.1/32 198.51.100.2/32 198.51.100.3/32 2001:db8::1 203.0.113.0/24 203.0.113.* 192.0.2.5/32",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("filter lacks %q:\n%s", want, out)
		}
	}
	bar := out[strings.Index(out, "BAR "):]
	for _, want := range []string{
		`role="group" aria-label="Filter the entries"`,
		`data-filter="all" data-focus="filter:all" aria-pressed="false">All <span class="filterCount">7</span>`,
		`class="ui blue button" data-filter="review" data-focus="filter:review" aria-pressed="true">To review <span class="filterCount">4</span>`,
		`>Managed <span class="filterCount">4</span>`,
		`>Manual <span class="filterCount">3</span>`,
		"Also allowed",
		`<strong class="countryCode">IT</strong>`,
	} {
		if !strings.Contains(bar, want) {
			t.Errorf("filtered view lacks %q:\n%s", want, bar)
		}
	}
	// Only the four rows to review are drawn, each on the amber ground.
	if n := strings.Count(bar, "<tr class=\"toReview\">"); n != 4 || strings.Contains(bar, "198.51.100.3/32") || strings.Contains(bar, "192.0.2.5/32") {
		t.Errorf("review filter drew %d rows to review, or a row it should not:\n%s", n, bar)
	}
	// A filter that matches nothing says so, instead of an empty table.
	none := runEntriesModule(t, `console.log(E.renderEntries({...fixture, entries:[fixture.entries[2]]}, {filter:"manual"}));`)
	if !strings.Contains(none, "No entries match this filter.") || strings.Contains(none, "<table") {
		t.Errorf("empty filter result:\n%s", none)
	}
}

// Columns Entry / Comes from / Notes. A manual entry is tagged manual with its
// comment; a template path sits beside the source that wants the entry;
// Adopt and Release stay where entryActions puts them, at the end of the
// notes cell, on rows to review drawn on the amber ground.
func TestEntriesKeepAdoptAndRelease(t *testing.T) {
	out := runEntriesModule(t, `console.log(E.renderEntries(fixture));`)
	for _, want := range []string{
		"<th>Entry</th><th>Comes from</th><th>Notes</th>",
		`<tr class="toReview"><td class="selCell"></td><td class="mono"><span class="ownerDot ownerAdoptable" aria-hidden="true"></span>198.51.100.1/32<span class="srOnly"> (can be adopted)</span></td><td><span class="ui basic mini label">manual</span> <span class="muted">“LAN”</span></td>`,
		`<div class="entryActions"><button class="ui basic mini button adoptBtn" data-cidr="198.51.100.1/32" data-ip="198.51.100.1/32" data-focus="adopt:198.51.100.1/32"`,
		`<tr><td class="selCell"></td><td class="mono"><span class="ownerDot ownerManaged" aria-hidden="true"></span>203.0.113.0/24<span class="srOnly"> (managed by the plugin)</span></td><td><span class="srcStep"><i class="map pin icon" aria-hidden="true"></i>static address</span> <span class="muted">via <span class="srcStep">` + templateStepIcon + `Prova</span></span></td>`,
		`<div class="entryActions"><button class="ui basic mini button releaseBtn" data-cidr="203.0.113.0/24" data-focus="release:203.0.113.0/24"`,
		"Not managed by the plugin, left untouched.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("view lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<th>Owner</th>") || strings.Contains(out, "<th>Comment</th>") {
		t.Errorf("old columns still drawn:\n%s", out)
	}
	// The actions come after the findings, inside the notes cell.
	row := out[strings.Index(out, "198.51.100.1/32"):]
	row = row[:strings.Index(row, "</tr>")]
	finding, adopt := strings.Index(row, "also added by hand"), strings.Index(row, "adoptBtn")
	if finding < 0 || adopt < 0 || finding > adopt {
		t.Errorf("Adopt is not at the end of the notes (finding at %d, Adopt at %d):\n%s", finding, adopt, row)
	}
}

// The owner dot before each address: filled for an entry the plugin manages,
// a dashed ring for a manual entry that can be adopted as a static (the rows
// the selection column can select) or by plain Adopt (a manual entry whose
// address is already a static), an empty 9 px spacer for every other
// manual entry, so the addresses line up. The dot is decorative; visually
// hidden text says the same, and Comes from already names the owner in words.
// A row to review keeps its amber ground and shows its dot.
func TestEntriesDrawTheOwnerDot(t *testing.T) {
	out := runEntriesModule(t, `
fixture.entries.push(mk("192.0.2.7", {static_candidate:true, comment:"NAS"}), mk("192.0.2.8<b>", {static_candidate:true, ...fnd("not_analysed")}));
console.log(E.renderEntries(fixture));`)
	cell := func(ip string) string {
		i := strings.Index(out, `<td class="mono">`+"<span class=\"ownerDot")
		for i >= 0 {
			end := strings.Index(out[i:], "</td>")
			c := out[i : i+end]
			if strings.Contains(c, ip) {
				return c
			}
			next := strings.Index(out[i+1:], `<td class="mono">`)
			if next < 0 {
				break
			}
			i = i + 1 + next
		}
		t.Fatalf("no entry cell with an owner dot for %s:\n%s", ip, out)
		return ""
	}
	managed := `<td class="mono"><span class="ownerDot ownerManaged" aria-hidden="true"></span>`
	ring := `<td class="mono"><span class="ownerDot ownerAdoptable" aria-hidden="true"></span>`
	spacer := `<td class="mono"><span class="ownerDot" aria-hidden="true"></span>`
	for _, c := range []struct{ ip, prefix, sr string }{
		{"198.51.100.2/32", managed, "managed by the plugin"},
		{"2001:db8::1", managed, "managed by the plugin"},
		{"203.0.113.0/24", managed, "managed by the plugin"},
		{"192.0.2.7", ring, "can be adopted"},
		{"192.0.2.8&lt;b&gt;", ring, "can be adopted"},
		// plain Adopt: a manual entry whose address is already a static
		{"198.51.100.1/32", ring, "can be adopted"},
		{"203.0.113.*", spacer, ""},
		{"192.0.2.5/32", spacer, ""},
	} {
		got := cell(c.ip)
		if !strings.HasPrefix(got, c.prefix) {
			t.Errorf("%s: cell is %q, want it to start %q", c.ip, got, c.prefix)
		}
		if c.sr != "" && !strings.Contains(got, `<span class="srOnly"> (`+c.sr+`)</span>`) {
			t.Errorf("%s: no visually hidden %q in %q", c.ip, c.sr, got)
		}
		if c.sr == "" && strings.Contains(got, "srOnly") {
			t.Errorf("%s: a plain manual entry says more than its spacer: %q", c.ip, got)
		}
	}
	// Escaping unchanged: the stored entry is drawn escaped after the dot.
	if strings.Contains(out, "192.0.2.8<b>") {
		t.Errorf("unescaped entry:\n%s", out)
	}
	// A row to review keeps its amber ground and shows its dot.
	if !strings.Contains(out, `<tr class="toReview"><td class="selCell">`) || !strings.Contains(out, `<tr class="toReview"><td class="selCell"></td>`+managed+"198.51.100.2/32") {
		t.Errorf("a managed row to review lost its ground or its dot:\n%s", out)
	}
	// The dot's CSS: 9 px, filled in --fqdn-owner, a 1.5 px dashed ring in
	// --fqdn-owner-ring, and the empty spacer the same size.
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, want := range []string{
		"body .ui.table td .ownerDot { display: inline-block; width: 9px; height: 9px; box-sizing: border-box; border-radius: 50%; margin-right: 0.5em; vertical-align: 0.05em; }",
		"body .ui.table td .ownerDot.ownerManaged { background-color: var(--fqdn-owner, #0f7b8a); }",
		// the dot never wraps away from its address in a narrow column
		"body .ui.table.entriesTable td.mono { white-space: nowrap; }",
		"body .ui.table td .ownerDot.ownerAdoptable { border: 1.5px dashed var(--fqdn-owner-ring, ",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html CSS lacks %q", want)
		}
	}
}

// The poll redraws the entries when their HTML changes, and the focus is put
// back through data-focus: every focusable element the view draws needs one.
func TestEveryFocusableInTheEntriesViewHasAFocusKey(t *testing.T) {
	out := runEntriesModule(t, `
fixture.entries.push(mk("192.0.2.7", {static_candidate:true, comment:"NAS"}), mk("192.0.2.8", {static_candidate:true}));
console.log(E.renderEntries(fixture, {filter:"all", selected:["192.0.2.7"]}));`)
	for _, want := range []string{`class="selHit"`, "selAll", `class="selBar"`, "adoptNewBtn"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the fixture no longer draws %s, so its focus key goes unchecked:\n%s", want, out)
		}
	}
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	if len(tags) < 13 {
		t.Fatalf("found only %d focusable elements; the fixture no longer draws what it should:\n%s", len(tags), out)
	}
	for _, tag := range tags {
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
}

// A manual entry the server marks static_candidate can be adopted in one
// step, as a new static: it gets Adopt (adoptNewBtn, keyed by the stored
// entry) and a box to pick it for Adopt selected. A managed entry never does,
// whatever the flag says, and today's Adopt keeps its own button.
func TestEntryActionsOfferAdoptOnCandidates(t *testing.T) {
	out := runEntriesModule(t, `
const cases = [
  mk("192.0.2.7", {static_candidate:true}),
  mk("192.0.2.8/32", {managed:true, owner:"static", owner_kind:"static", static_candidate:true}),
  mk("192.0.2.9", {}),
  mk("192.0.2.10", {static_candidate:"true"}),
  mk("198.51.100.1/32", {adoptable:true, wanted_by:"static", ...fnd("manual_duplicate")}),
];
console.log(JSON.stringify(cases.map(E.entryActions)));
console.log(E.renderEntries({rule_id:"r", state:"analysed", analysed:true, entries:cases}));`)
	lines := strings.SplitN(out, "\n", 2)
	want := `[{"adopt":false,"adoptNew":true,"release":false},{"adopt":false,"adoptNew":false,"release":true},{"adopt":false,"adoptNew":false,"release":false},{"adopt":false,"adoptNew":false,"release":false},{"adopt":true,"adoptNew":false,"release":false}]`
	if strings.TrimSpace(lines[0]) != want {
		t.Errorf("actions = %s\nwant     %s", lines[0], want)
	}
	view := lines[1]
	if strings.Count(view, "adoptNewBtn") != 1 || !strings.Contains(view, `adoptNewBtn" data-ip="192.0.2.7" data-focus="adoptnew:192.0.2.7"`) {
		t.Errorf("Adopt on the candidate wrong:\n%s", view)
	}
	if !regexp.MustCompile(`adoptNewBtn"[^>]*>.*Adopt</button>`).MatchString(view) {
		t.Errorf("the candidate's button is not labelled Adopt:\n%s", view)
	}
	if strings.Count(view, `class="selHit"`) != 1 ||
		!regexp.MustCompile(`<label class="selHit" data-sel="entries" data-key="192\.0\.2\.7"><input type="checkbox" class="selBox" data-focus="sel:entries:192\.0\.2\.7"[^>]*>`).MatchString(view) {
		t.Errorf("the candidate's box is wrong:\n%s", view)
	}
	if strings.Count(view, "adoptBtn") != 1 || !strings.Contains(view, `adoptBtn" data-cidr="198.51.100.1/32"`) {
		t.Errorf("today's Adopt changed:\n%s", view)
	}
	if strings.Contains(view, `class="selBar"`) || strings.Contains(view, " checked") {
		t.Errorf("nothing is selected, yet Adopt selected or a ticked box is drawn:\n%s", view)
	}
}

// A manual entry that cannot become a static says why, in place of "Not
// managed by the plugin, left untouched", escaped; it offers no Adopt.
func TestNotCandidateShowsTheReason(t *testing.T) {
	out := runEntriesModule(t, `
console.log(E.renderEntries({rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("2001:db8::1", {not_candidate:"bare IPv6 authorises nobody <b>x</b>"}),
]}));`)
	if !strings.Contains(out, "Cannot be managed by the plugin: bare IPv6 authorises nobody &lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("reason missing or unescaped:\n%s", out)
	}
	if strings.Contains(out, "<b>x") || strings.Contains(out, "Not managed by the plugin, left untouched.") ||
		strings.Contains(out, "adoptNewBtn") || strings.Contains(out, `class="selHit"`) {
		t.Errorf("a non-candidate row is drawn as a candidate or with the generic line:\n%s", out)
	}
}

// The selection is keyed by the stored entry and survives the poll: a new
// view keeps the entries still candidates, ticked, in the view's order, and
// drops those gone or no longer candidates. Adopt selected counts it.
// app.js prunes it on every answer and clears it on a rule switch.
func TestSelectionSurvivesAPoll(t *testing.T) {
	out := runEntriesModule(t, `
const v1 = {rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("192.0.2.7", {static_candidate:true}), mk("192.0.2.8", {static_candidate:true}), mk("192.0.2.9", {static_candidate:true})]};
const v2 = {rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("192.0.2.9", {static_candidate:true}), mk("192.0.2.8/32", {managed:true, owner:"static", owner_kind:"static"}),
  mk("192.0.2.10", {static_candidate:true})]};
console.log("one " + E.renderEntries(v1, {selected:["192.0.2.7", "192.0.2.9"]}));
const kept = E.adoptSelection(v2, new Set(["192.0.2.7", "192.0.2.8", "192.0.2.9", "x"]));
console.log("kept " + JSON.stringify(kept));
console.log("two " + E.renderEntries(v2, {selected:kept}));
console.log("stale " + E.renderEntries(v2, {selected:["192.0.2.7", "192.0.2.8"]}));
console.log("none " + JSON.stringify(E.adoptSelection(null, ["192.0.2.7"])));`)
	lines := strings.Split(out, "\n")
	ticked := func(l, ip string) bool {
		return regexp.MustCompile(`data-sel="entries" data-key="` + regexp.QuoteMeta(ip) + `"><input type="checkbox" class="selBox"[^>]*\bchecked\b`).MatchString(l)
	}
	if !ticked(lines[0], "192.0.2.7") || !ticked(lines[0], "192.0.2.9") || ticked(lines[0], "192.0.2.8") ||
		!strings.Contains(lines[0], ">2 selected<") {
		t.Errorf("first view:\n%s", lines[0])
	}
	if strings.TrimSpace(lines[1]) != `kept ["192.0.2.9"]` {
		t.Errorf("selection after the poll = %s", lines[1])
	}
	if !ticked(lines[2], "192.0.2.9") || ticked(lines[2], "192.0.2.10") || !strings.Contains(lines[2], ">1 selected<") {
		t.Errorf("second view:\n%s", lines[2])
	}
	if strings.Contains(lines[3], `class="selBar"`) {
		t.Errorf("the bar counts entries that are no longer candidates:\n%s", lines[3])
	}
	if strings.TrimSpace(lines[4]) != "none []" {
		t.Errorf("no view keeps nothing: %s", lines[4])
	}
	app := appJS(t)
	load := funcBody(t, app, "loadEntries")
	if !strings.Contains(load, `selPrune(selOf("entries", rule), entriesSelKeys(view))`) {
		t.Errorf("loadEntries does not prune the selection with the new view:\n%s", load)
	}
	switchAt := strings.Index(load, "if (entriesShownFor !== rule)")
	if switchAt < 0 || !strings.Contains(load[switchAt:switchAt+400], `selOf("entries", rule)`) {
		t.Errorf("a rule switch does not clear the selection:\n%s", load)
	}
	if !strings.Contains(funcBody(t, app, "drawEntries"), `selected: selOf("entries", entriesShownFor).keys`) {
		t.Error("drawEntries does not draw the selection")
	}
}

// The adoption's dialog: the headline names how many and the rule, then the
// outcome (nothing changes on the whitelist), then the statics to add with
// their notes. Every value is escaped, and so is a job's outcome naming a
// duplicate spelling it removed.
func TestAdoptDialogEscapes(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<img src=x onerror=y>";
console.log("title " + P.adoptManualTitle(2, "R"));
console.log("one " + P.adoptManualTitle(1, "R"));
console.log("body " + P.renderAdoptManual({revision:"v", entries:"f", no_whitelist_change:true,
  rules:[{rule_id:"r1", added:[], removed:[], pending_removals:[x], entries_after:3}],
  copy:{added:{static:[{cidr:"192.0.2.7/32", note:x}, {cidr:x, note:"NAS"}]}}}, {ruleName}));
console.log("change " + P.renderAdoptManual({revision:"v", no_whitelist_change:false,
  rules:[{rule_id:"r1", added:[x], removed:[], entries_after:3}], copy:{added:{static:[{cidr:"192.0.2.7/32", note:""}]}}}, {ruleName}));
console.log("job " + P.renderJobOutcomes({state:"done", outcomes:[
  {cidr:"192.0.2.7/32", result:"done", detail:"adopted"},
  {cidr:"192.0.2.7/32", result:"done", detail:"removed duplicate spelling " + x},
  {cidr:x, result:"skipped", detail:x + " is still listed"}]}, {asked:["192.0.2.7/32"]}));`)
	lines := strings.Split(out, "\n")
	if strings.TrimSpace(lines[0]) != "title Adopt 2 entries as statics of «R»" || strings.TrimSpace(lines[1]) != "one Adopt 1 entry as a static of «R»" {
		t.Errorf("headline:\n%s\n%s", lines[0], lines[1])
	}
	body := lines[2]
	for _, want := range []string{"Statics to add (2)", "192.0.2.7/32", "&lt;img src=x onerror=y&gt;",
		"<b>The whitelist stays the same.</b> The addresses are already authorised; from now on they belong to the plugin."} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Index(body, "Statics to add") < strings.Index(body, "The whitelist stays the same.") {
		t.Errorf("the outcome must come before the statics:\n%s", body)
	}
	if !strings.Contains(lines[3], "Rule &lt;one&gt;") || strings.Contains(lines[3], "The whitelist stays the same.") {
		t.Errorf("a preview that changes the whitelist must say what changes:\n%s", lines[3])
	}
	if !strings.Contains(lines[4], "removed duplicate spelling &lt;img") || !strings.Contains(lines[4], "is still listed") {
		t.Errorf("job outcomes:\n%s", lines[4])
	}
	for i, l := range lines {
		if strings.Contains(l, "<img") || strings.Contains(l, "<one>") {
			t.Errorf("line %d unescaped:\n%s", i, l)
		}
	}
}

// The wiring of the adoption: Adopt on a candidate and Adopt selected both
// preview adopt_manual with the stored entries, confirm with Adopt through
// api/adopt-manual with the preview's revision and entries, follow the job,
// and close the dialog on a 409 (the entries changed); other refusals keep it
// (TestAdoptRefusalKeepsTheDialogUnlessStale).
func TestAdoptManualWiring(t *testing.T) {
	app := appJS(t)
	f := funcBody(t, app, "adoptManual")
	for _, want := range []string{
		`apiPost("./api/preview", { op: "adopt_manual", rule_id: rule, cidrs: ips.join(",") }`,
		"adoptManualTitle(", "renderAdoptManual(", `"Adopt", function`,
		`apiPost("./api/adopt-manual", { rule_id: rule, cidrs: ips.join(","), revision: preview.revision, entries: preview.entries, notes: adoptNotesJSON(),`,
		"followJobFrom(seq, resp.job", `"Adopt failed", function (err, status)`,
	} {
		if !strings.Contains(f, want) {
			t.Errorf("adoptManual lacks %s:\n%s", want, f)
		}
	}
	if !strings.Contains(app, `$("#entriesBody").on("click", ".adoptNewBtn"`) {
		t.Error("no handler for .adoptNewBtn")
	}
	if !strings.Contains(funcBody(t, app, "selAction"), "adoptManual(") {
		t.Error("the bar's Adopt does not run the adoption")
	}
	h := app[strings.Index(app, `"click", ".adoptNewBtn"`):]
	h = h[:strings.Index(h, "\n    });")]
	if !strings.Contains(h, "adoptManual(") {
		t.Errorf("Adopt on a candidate does not run the adoption:\n%s", h)
	}
}

// While an adopt-as-static preview is in flight, Adopt and Adopt selected are
// drawn disabled: the flag lives in app.js, per rule, and every redraw passes it, so the
// poll cannot make them clickable again; a second call returns at once, and
// the flag drops (with a redraw) whether the preview is accepted or refused.
func TestAdoptButtonsStayDisabledWhileThePreviewIsInFlight(t *testing.T) {
	out := runEntriesModule(t, `
const v = {rule_id:"r", state:"analysed", analysed:true, entries:[mk("192.0.2.7", {static_candidate:true}), mk("192.0.2.8", {static_candidate:true})]};
console.log("busy " + E.renderEntries(v, {selected:["192.0.2.7"], busy:true}));
console.log("idle " + E.renderEntries(v, {selected:["192.0.2.7"]}));`)
	lines := strings.Split(out, "\n")
	busyBtn := regexp.MustCompile(`<button[^>]*\bdisabled\b[^>]*>`)
	if n := len(busyBtn.FindAllString(lines[0], -1)); n != 3 {
		t.Errorf("busy: %d disabled buttons, want 3 (two Adopt, the bar's Adopt):\n%s", n, lines[0])
	}
	if busyBtn.MatchString(lines[1]) {
		t.Errorf("idle: a button is disabled:\n%s", lines[1])
	}
	app := appJS(t)
	// The flag is per rule (TestAdoptPreviewBusyIsPerRule).
	if !strings.Contains(funcBody(t, app, "drawEntries"), "busy: adoptPreviewBusy(adoptPreviewsInFlight, entriesShownFor)") {
		t.Error("drawEntries does not pass the in-flight flag")
	}
	f := funcBody(t, app, "adoptManual")
	guard, set, post := strings.Index(f, "if (adoptPreviewsInFlight.has(rule)) return;"), strings.Index(f, "adoptPreviewsInFlight.add(rule);"), strings.Index(f, `apiPost("./api/preview"`)
	if guard < 0 || set < 0 || post < 0 || !(guard < set && set < post) {
		t.Errorf("adoptManual does not guard and set the flag before the preview:\n%s", f)
	}
	if !strings.Contains(f, "adoptPreviewsInFlight.delete(rule);") || !strings.Contains(f, `"Preview failed", settled)`) {
		t.Errorf("the flag is not dropped on both answers:\n%s", f)
	}
}

// adoptNew and today's Adopt exclude each other: a row never shows both.
func TestAdoptNewExcludesAdopt(t *testing.T) {
	out := runEntriesModule(t, `
const e = mk("198.51.100.1/32", {adoptable:true, static_candidate:true, wanted_by:"static", ...fnd("manual_duplicate")});
console.log(JSON.stringify(E.entryActions(e)));
console.log(E.renderEntries({rule_id:"r", state:"analysed", analysed:true, entries:[e]}));`)
	lines := strings.SplitN(out, "\n", 2)
	if strings.TrimSpace(lines[0]) != `{"adopt":true,"adoptNew":false,"release":false}` {
		t.Errorf("actions = %s", lines[0])
	}
	if strings.Contains(lines[1], "adoptNewBtn") || strings.Contains(lines[1], `class="selHit"`) || !strings.Contains(lines[1], "adoptBtn") {
		t.Errorf("the row shows both adoptions or neither:\n%s", lines[1])
	}
}

// On a row to review, the reason an entry cannot be managed is drawn in the
// row's ink, not the secondary grey (3.82:1 on the dark amber tint); on a
// plain row it stays secondary.
func TestNotCandidateReasonOnARowToReviewIsNotMuted(t *testing.T) {
	out := runEntriesModule(t, `
console.log(E.renderEntries({rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("2001:db8::1", {not_candidate:"bare IPv6", ...fnd("bare_ipv6")}),
  mk("198.51.100.5", {not_candidate:"in the never-authorise list"}),
]}));`)
	if !strings.Contains(out, "<div>Cannot be managed by the plugin: bare IPv6</div>") {
		t.Errorf("the reason on a row to review is muted:\n%s", out)
	}
	if !strings.Contains(out, `<div class="muted">Cannot be managed by the plugin: in the never-authorise list</div>`) {
		t.Errorf("the reason on a plain row is not secondary:\n%s", out)
	}
}

// The duplicate spellings the adopt job removes: for each address chosen,
// every other candidate spelling but the one kept (the canonical key when
// listed, else the first chosen). A non-candidate spelling is kept.
func TestAdoptDuplicateSpellings(t *testing.T) {
	out := runEntriesModule(t, `
const v = {entries:[
  mk("10.40.0.7", {canonical:"10.40.0.7/32", static_candidate:true, comment:"front"}),
  mk("10.40.0.7/32", {canonical:"10.40.0.7/32", static_candidate:true, comment:"back"}),
  mk("10.40.0.9", {canonical:"10.40.0.9/32", static_candidate:true}),
  mk(" 10.40.0.9", {canonical:"10.40.0.9/32", static_candidate:true}),
  mk("10.40.0.30", {canonical:"10.40.0.30/32", static_candidate:true}),
  mk("2001:db8::1", {canonical:"2001:db8::1/128", not_candidate:"bare IPv6"}),
  mk("2001:db8::1/128", {canonical:"2001:db8::1/128", static_candidate:true}),
]};
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.7"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.7/32"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.7", "10.40.0.7/32"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, [" 10.40.0.9"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.30", "2001:db8::1/128"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(null, ["10.40.0.7"])));`)
	want := []string{
		`[{"ip":"10.40.0.7","comment":"front"}]`,
		`[{"ip":"10.40.0.7","comment":"front"}]`,
		`[{"ip":"10.40.0.7","comment":"front"}]`,
		`[{"ip":"10.40.0.9","comment":""}]`,
		`[]`,
		`[]`,
	}
	got := strings.Split(strings.TrimSpace(out), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("duplicates =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// The dialog names the duplicate spellings the job removes, escaped, and then
// does not claim "Already authorised" alone; with all the chosen entries already
// statics it says so, not that none can become one.
func TestAdoptDialogNamesDuplicatesAndAlreadyStatics(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<img src=x onerror=y>";
console.log("dup " + P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[],
  copy:{added:{static:[{cidr:"10.40.0.7/32", note:"front"}]}}}, {ruleName, duplicates:[{ip:"10.40.0.7/32", comment:x}]}));
console.log("present " + P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[],
  copy:{added:{}, already_present:{static:[{cidr:"10.40.0.7/32", note:""}]}}}, {ruleName}));
console.log("none " + P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[], copy:{added:{}}}, {ruleName}));`)
	lines := strings.Split(out, "\n")
	for _, want := range []string{"Duplicate spellings removed once the adopted entry is listed as the plugin's (1):",
		"<li>10.40.0.7/32 <span class=\"muted\">“&lt;img src=x onerror=y&gt;”</span></li>", "Every address keeps its authorisation"} {
		if !strings.Contains(lines[0], want) {
			t.Errorf("dup lacks %q:\n%s", want, lines[0])
		}
	}
	if strings.Contains(lines[0], "<img") || strings.Contains(lines[0], "The addresses are already authorised") {
		t.Errorf("dup unescaped or claims no change:\n%s", lines[0])
	}
	if !strings.Contains(lines[1], "already statics of this rule: adopt them with Adopt") || strings.Contains(lines[1], "None of the chosen entries can become a static") {
		t.Errorf("already statics:\n%s", lines[1])
	}
	if !strings.Contains(lines[2], "None of the chosen entries can become a static") {
		t.Errorf("nothing added:\n%s", lines[2])
	}
}

// The entries are fetched for the rule in the route, and only while a rule
// page is shown: never on a template or the settings page.
func TestEntriesFetchedOnlyForTheRuleInTheRoute(t *testing.T) {
	out := runEntriesModule(t, `
const routes = [null, {kind:"rule", id:"r1", tab:null}, {kind:"rule", id:"r2", tab:"whitelist"}, {kind:"template", id:"t"}, {kind:"settings"}, {kind:"rule", id:""}];
console.log(routes.map(r => JSON.stringify(E.entriesRuleFor(r))).join(","));`)
	if strings.TrimSpace(out) != `null,"r1","r2",null,null,null` {
		t.Errorf("entries rule per route = %s", strings.TrimSpace(out))
	}
}

// The whitelist tab counts its entries like Sources does; the number to review
// is a second badge, amber, and only when there is something to review.
func TestRuleTabsBadgeCountsEntriesToReview(t *testing.T) {
	out := runRulePageScript(t, `
console.log("two " + R.renderRuleTabs("r", null, 5, 2, {entries:8}));
console.log("zero " + R.renderRuleTabs("r", null, 5, 0, {entries:0}));
console.log("unknown " + R.renderRuleTabs("r", null, 5, null, {entries:null}));`)
	lines := strings.Split(out, "\n")
	if !strings.Contains(lines[0], `Effective whitelist <span class="ui mini label">8</span> <span class="ui mini orange label" title="2 to review">2<span class="srOnly"> to review</span></span>`) {
		t.Errorf("badge missing or not amber:\n%s", lines[0])
	}
	if strings.Contains(lines[1], "orange") || !strings.Contains(lines[1], `Effective whitelist <span class="ui mini label">0</span></a>`) || strings.Count(lines[2], "ui mini label") != 1 {
		t.Errorf("nothing to review, still a badge, or a count while it is unknown:\n%s\n%s", lines[1], lines[2])
	}
}

// Wiring only: the entries view is the whitelist tab's content, no longer a
// <details>; it is fetched for the rule in the route; the poll redraws it only
// when its HTML changes and puts the focus back; the filter, the count in the
// header and the tab badge go through the functions tested above.
func TestEffectiveWhitelistTabWiring(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	for _, gone := range []string{`id="entriesView"`, "details.howto", "All entries on this rule"} {
		if strings.Contains(page, gone) {
			t.Errorf("index.html still has %s", gone)
		}
	}
	if !regexp.MustCompile(`<div id="tabWhitelist"[^>]*>\s*<div id="entriesBody"[^>]*></div>`).MatchString(page) {
		t.Error("#entriesBody is not the whitelist tab's content")
	}
	app := appJS(t)
	for _, gone := range []string{"#entriesView", "entriesOpenOnRoute", "entriesRouteApplied"} {
		if strings.Contains(app, gone) {
			t.Errorf("app.js still uses %s", gone)
		}
	}
	load := funcBody(t, app, "loadEntries")
	for _, want := range []string{"entriesRuleFor(currentRoute)", "renderEntriesLoading()", "apiGet("} {
		if !strings.Contains(load, want) {
			t.Errorf("wiring: loadEntries lacks %s:\n%s", want, load)
		}
	}
	draw := funcBody(t, app, "drawEntries")
	for _, want := range []string{"renderEntries(", "entriesFilterChoice", "drawKeepingFocus("} {
		if !strings.Contains(draw, want) {
			t.Errorf("wiring: drawEntries lacks %s:\n%s", want, draw)
		}
	}
	keep := funcBody(t, app, "drawKeepingFocus")
	for _, want := range []string{`data("drawn") === html`, "data-focus", "drawIfChanged("} {
		if !strings.Contains(keep, want) {
			t.Errorf("wiring: drawKeepingFocus lacks %s:\n%s", want, keep)
		}
	}
	page2 := funcBody(t, app, "renderRulePage")
	if !strings.Contains(page2, "entriesToReviewCount(") || strings.Contains(page2, "stateTemplates()), null") {
		t.Errorf("wiring: renderRulePage does not give the header and tabs the count to review:\n%s", page2)
	}
	if !regexp.MustCompile(`\$\("#entriesBody"\)\.on\("click", "\[data-filter\]", function \(\) \{\s*entriesFilterChoice = \$\(this\)\.attr\("data-filter"\);\s*drawEntries\(\);`).MatchString(app) {
		t.Error("wiring: no handler sets the filter from the buttons and redraws")
	}
}

// --- the template page -----------------------------------------

func runTemplatePageScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const P = require("./www/templatepage.js");
const T = require("./www/templates.js");
const S = require("./www/sources.js");
const N = require("./www/nav.js");
`+body)
}

// L (Lavoro) nests LA and LT; P (Partner) nests L; X nests P. C1 and C2 nest
// each other, as do C3 and C4, and C3 also nests L: cycles only a hand-edited
// file can hold, which must end the walk. ufficio.example.net is reached twice.
const templatePageFixture = `
const templates = [
  {id:"L", name:"Lavoro", fqdns:[{name:"ufficio.example.net"}], providers:["cloudflare"], static:[{cidr:"192.0.2.7/32", note:"linea backup"}], templates:["LA", "LT", "gone"]},
  {id:"LA", name:"Lavoro Amm", fqdns:[{name:"amm.example.net"}]},
  {id:"LT", name:"Lavoro Tec", fqdns:[{name:"ufficio.example.net"}]},
  {id:"P", name:"Partner", templates:["L"]},
  {id:"X", name:"Extra", templates:["P"]},
  {id:"C1", name:"Cyc1", templates:["C2"]},
  {id:"C2", name:"Cyc2", templates:["C1"]},
  {id:"C3", name:"Cyc3", templates:["C4", "L"]},
  {id:"C4", name:"Cyc4", templates:["C3"]},
  {id:"Z", name:"Alone", fqdns:[{name:"z.example.net"}]},
];
const cfgRules = [
  {rule_id:"r1", templates:["L"]},
  {rule_id:"r2", templates:["P"]},
  {rule_id:"r3", templates:["X"]},
  {rule_id:"r4", fqdns:[{name:"amm.example.net"}]},
  {rule_id:"r5", templates:["C1"]},
  {rule_id:"r6", templates:["P", "L"]},
  {rule_id:"r7", templates:["C4"]},
];
const available = [{id:"cloudflare", name:"Cloudflare"}];
const results = [
  {RuleID:"r1", Resolved:{"ufficio.example.net":["198.51.100.7"], "amm.example.net":["198.51.100.8"]},
   Providers:[{id:"cloudflare", name:"Cloudflare", prefixes:["203.0.113.0/24"]}], Statics:[{cidr:"192.0.2.7/32"}], Desired:{}},
  {RuleID:"r2", Resolved:{"ufficio.example.net":["198.51.100.7", "198.51.100.9"]}, ErrorDetails:[{text:"zoraxy refused an add"}], Desired:{}},
  {RuleID:"r3", ListFailed:true, Resolved:{"ufficio.example.net":["198.51.100.66"]}},
  {RuleID:"r4", Resolved:{"amm.example.net":["198.51.100.99"]}, Desired:{}},
];
const rules = [{id:"r1", name:"Ufficio"}, {id:"r2", name:"Fornitori"}];
`

// Every rule that reaches the template, directly or through the template it
// applies, through any depth of nesting; a direct use wins over a nested one,
// and a cycle ends the walk.
func TestReachesIsTransitive(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
const show = id => console.log(id + " " + T.templateReaches(id, cfgRules, templates).map(r => r.ruleId + (r.via ? "<" + r.via : "")).join(","));
["L", "P", "LA", "C1", "C2", "Z", "missing"].forEach(show);
const chips = P.templateReachChips("L", cfgRules, templates, results, rules);
console.log("chips " + JSON.stringify(chips.map(c => [c.id, c.name, c.viaName, c.dot])));
console.log("dots " + [N.ruleDotFromResult(results[0], cfgRules[0]), N.ruleDotFromResult(results[1], cfgRules[1])].join(","));`)
	for _, want := range []string{
		"L r1,r2<P,r3<X,r6,r7<C4", // direct, via one, via two, direct wins, through a cycle
		"P r2,r3<X,r6",
		"LA r1<L,r2<P,r3<X,r6<P,r7<C4",
		"C1 r5",
		"C2 r5<C1",
		"Z ",
		"missing ",
		`chips [["r1","Ufficio",null,"green"],["r2","Fornitori","Partner","red"],["r3","r3","Extra","red"],["r6","r6",null,"pending"],["r7","r7","Cyc4","pending"]]`,
		"dots green,red",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The summary counts what the template reaches: its sources through any depth
// of nesting, each once; the distinct addresses they hold in the results of
// the rules that reach it (a rule whose whitelist could not be read, or one
// that does not reach the template, says nothing); and those rules.
func TestTemplateSummaryCounts(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
console.log("L " + JSON.stringify(P.templateSummary("L", templates, cfgRules, results, available)));
console.log("LA " + JSON.stringify(P.templateSummary("LA", templates, cfgRules, results, available)));
console.log("Z " + JSON.stringify(P.templateSummary("Z", templates, cfgRules, results, available)));
console.log("hL " + P.renderTemplateHeading({id:"L", name:"Lavoro"}, P.templateSummary("L", templates, cfgRules, results, available), {}));
console.log("hZ " + P.renderTemplateHeading({id:"Z", name:"Alone"}, P.templateSummary("Z", templates, cfgRules, results, available), {}));
console.log("one " + P.renderTemplateHeading({id:"C2", name:"Cyc2"}, P.templateSummary("C2", templates, cfgRules, results, available), {}));`)
	for _, want := range []string{
		`L {"sources":4,"addresses":5,"reaches":5}`,
		`LA {"sources":1,"addresses":1,"reaches":5}`,
		`Z {"sources":1,"addresses":null,"reaches":0}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	lines := strings.Split(out, "\n")
	find := func(prefix string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix) {
				return l
			}
		}
		t.Fatalf("no line %q:\n%s", prefix, out)
		return ""
	}
	hL, hZ, one := find("hL "), find("hZ "), find("one ")
	for _, want := range []string{">Template<", ">Lavoro<", "4 sources", "5 addresses", "reaches 5 rules"} {
		if !strings.Contains(hL, want) {
			t.Errorf("heading lacks %q:\n%s", want, hL)
		}
	}
	if !strings.Contains(hZ, "1 source<") || strings.Contains(hZ, "address") || !strings.Contains(hZ, "reaches no rule") {
		t.Errorf("an unreached template has no addresses to count:\n%s", hZ)
	}
	if !strings.Contains(one, "reaches 1 rule<") {
		t.Errorf("singular:\n%s", one)
	}
}

// The sources table of the template page: nested templates first, linking to
// their page, then FQDNs, providers and statics; Source / Kind / Addresses /
// ⋯. A reference to a template that no longer exists can only be detached.
func TestTemplatePageTable(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
const tpl = templates[0];
const model = P.templatePageModel(tpl, templates, available, P.reachedResults("L", cfgRules, templates, results));
console.log("rows " + JSON.stringify(model.rows.map(r => [r.kind, r.value, r.addrs.length])));
console.log(P.renderTemplateSourcesTable(model, {}));
console.log("empty " + P.renderTemplateSourcesTable(P.templatePageModel({id:"E", name:"E"}, templates, available, []), {}));`)
	for _, want := range []string{
		`rows [["template","LA",1],["template","LT",2],["template","gone",0],["fqdn","ufficio.example.net",2],["provider","cloudflare",1],["static","192.0.2.7/32",1]]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, want := range []string{
		`href="#template/LA"`, "Template · 1 source", "1 address", "unknown template gone",
		`data-kind="template" data-value="gone" data-name="unknown template gone" data-missing="true"`,
		">FQDN<", ">Provider<", ">Static<", "Cloudflare", "linea backup", "198.51.100.9", "203.0.113.0/24",
		"empty <tr><td colspan=\"5\">", "This template is empty",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("table lacks %q:\n%s", want, out)
		}
	}
}

// Every value the template page draws is operator text or server text: the
// heading (both its modes), the Reaches chips, the table and the refusal of a
// delete all go through esc(); and every focusable element carries a
// data-focus key, so a redraw by the poll puts the focus back.
func TestTemplatePageEscapes(t *testing.T) {
	out := runTemplatePageScript(t, `
const templates = [
  {id:"t\"1", name:"<b>Tpl</b>", fqdns:[{name:"x<b>.example.net"}], providers:["evil"], static:[{cidr:"192.0.2.1/32\" onclick=x", note:"<img src=x>"}], templates:["n<1>"]},
  {id:"n<1>", name:"<u>Nested</u>", fqdns:[{name:"n.example.net"}]},
  {id:"via", name:"<s>Via</s>", templates:["t\"1"]},
];
const cfgRules = [{rule_id:"r<1>", templates:["t\"1"]}, {rule_id:"r2", templates:["via"]}];
const rules = [{id:"r<1>", name:"<i>Rule</i>"}];
const available = [{id:"evil", name:"<em>Evil</em>"}];
const results = [{RuleID:"r<1>", Resolved:{"x<b>.example.net":["198.51.100.1"]}, Desired:{}}];
const tpl = templates[0];
const summary = P.templateSummary(tpl.id, templates, cfgRules, results, available);
console.log(P.renderTemplateHeading(tpl, summary, {}));
console.log(P.renderTemplateHeading(tpl, summary, {renaming: true}));
console.log(P.renderReaches(P.templateReachChips(tpl.id, cfgRules, templates, results, rules)));
console.log(P.renderReaches([]));
console.log(P.renderTemplateSourcesTable(P.templatePageModel(tpl, templates, available, P.reachedResults(tpl.id, cfgRules, templates, results)), {}));
console.log(P.renderDeleteRefusal('template "<b>Tpl</b>" is still used by rule "r<1>": detach it first <script>', P.templateReferrerItems(tpl.id, cfgRules, templates, rules)));
console.log(P.renderDeleteRefusal('Zoraxy answered <script>', P.templateReferrerItems(tpl.id, cfgRules, templates, rules)));`)
	for _, bad := range []string{"<b>Tpl", "<u>", "<i>Rule", "<s>", "<em>", "<img", `/32" onclick`, "x<b>.", "<script>", `"t"1"`, "r<1>"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		"&lt;b&gt;Tpl&lt;/b&gt;", `value="&lt;b&gt;Tpl&lt;/b&gt;"`, "&lt;i&gt;Rule&lt;/i&gt;", "via &lt;s&gt;Via&lt;/s&gt;",
		`href="#rule/r%3C1%3E"`, `href="#template/n%3C1%3E"`, `href="#template/via"`, "&lt;u&gt;Nested&lt;/u&gt;",
		"&lt;em&gt;Evil&lt;/em&gt;", "&lt;img src=x&gt;", "&lt;script&gt;", "No rule reaches this template",
		"Every change here is previewed against these rules before it is saved.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	kinds := map[string]bool{}
	for _, tag := range tags {
		kinds[strings.Fields(strings.TrimPrefix(tag, "<"))[0]] = true
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	for _, k := range []string{"a", "button", "input", "div"} {
		if !kinds[k] {
			t.Errorf("the fixture draws no <%s>; this guard no longer covers it", k)
		}
	}
}

// The template's ⋯ holds Rename and Delete; a row's Remove and Detach on the
// template page ask in the dialog, over their preview, like a rule's, and
// name what the preview asks the server for.
func TestTemplatePageMenus(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
console.log("page=" + S.rowActions("templatePage", false).map(a => a.value).join(","));
console.log("menu " + S.rowMenuHTML({kind:"templatePage", value:"L", name:"Lavoro"}));
const picks = [["rename", null, false], ["delete", null, false], ["remove", null, true], ["detach", null, true], ["remove", null, false], ["open", null, true]];
picks.forEach(p => console.log("pick " + p.join("/") + " " + JSON.stringify(S.rowMenuPick(p[0], p[1], p[2]))));
const tpl = templates[0];
console.log("req " + JSON.stringify([P.templateRowRequest("template", "LA", tpl, templates, available),
  P.templateRowRequest("provider", "cloudflare", tpl, templates, available)]));
console.log("refs " + JSON.stringify(P.templateReferrerItems("L", cfgRules, templates, rules)));`)
	for _, want := range []string{
		"page=rename,export,unpack_all,delete",
		`pick rename//false {"run":"rename"}`, `pick delete//false {"run":"delete"}`,
		`pick remove//true {"dialog":"remove"}`, `pick detach//true {"dialog":"detach"}`,
		`pick remove//false {"dialog":"remove"}`, `pick open//true {"run":"open"}`,
		// A source's removal goes through openRemove (sources_remove): the
		// request names a detach only.
		`req [{"op":"detach","params":{"template_id":"L","id":"LA"},"endpoint":"./api/template/detach","title":"Detach Lavoro Amm from Lavoro"},null]`,
		`refs [{"kind":"rule","id":"r1","name":"Ufficio"},{"kind":"rule","id":"r6","name":"r6"},{"kind":"template","id":"P","name":"Partner"},{"kind":"template","id":"C3","name":"Cyc3"}]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, `aria-label="Actions for template Lavoro"`) {
		t.Errorf("the page menu does not name the template:\n%s", out)
	}
}

// The add box is shared: its secondary button attaches to a rule and includes
// into a template.
func TestAddBoxSecondaryLabel(t *testing.T) {
	out := runNodeScript(t, `const R = require("./www/rulepage.js");
console.log(R.attachLabel("rule") + "|" + R.attachLabel("template"));`)
	if strings.TrimSpace(out) != "Attach template or provider|Include template or provider" {
		t.Errorf("labels = %s", out)
	}
}

// One fetch of the entries per poll cycle: a render fetches only when the
// page's rule changed since the entries were last drawn, and an answer is
// drawn only for the rule on screen and only when it is newer than the one
// already drawn.
func TestEntriesFetchedOncePerCycle(t *testing.T) {
	out := runEntriesModule(t, `
const rule = id => ({kind:"rule", id:id, tab:null});
console.log("render " + [E.entriesFetchOnRender(rule("a"), null), E.entriesFetchOnRender(rule("a"), "a"),
  E.entriesFetchOnRender(rule("b"), "a"), E.entriesFetchOnRender({kind:"template", id:"t"}, "a"),
  E.entriesFetchOnRender({kind:"settings"}, null), E.entriesFetchOnRender(null, null)].join(","));
console.log("apply " + [E.entriesAnswerApplies("a", 3, "a", 2), E.entriesAnswerApplies("a", 2, "a", 3),
  E.entriesAnswerApplies("a", 3, "a", 3), E.entriesAnswerApplies("a", 4, "b", 0), E.entriesAnswerApplies("a", 1, "a", 0)].join(","));`)
	for _, want := range []string{"render true,false,true,false,false,false", "apply true,false,false,false,true"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	app := appJS(t)
	if strings.Contains(app, "setInterval(loadEntries") {
		t.Error("wiring: the entries still have a poll of their own besides the state's")
	}
	if n := len(regexp.MustCompile(`setInterval\(`).FindAllString(app, -1)); n != 2 {
		t.Errorf("wiring: app.js has %d setInterval calls, want 2 (the poll and the frame resync)", n)
	}
	if !strings.Contains(funcBody(t, app, "pollTick"), "loadEntries()") || !strings.Contains(app, "setInterval(pollTick, 5000)") {
		t.Error("wiring: the poll does not fetch the entries")
	}
	if !strings.Contains(funcBody(t, app, "renderCurrent"), "entriesFetchOnRender(") {
		t.Error("wiring: renderCurrent fetches the entries without asking entriesFetchOnRender")
	}
	if !strings.Contains(funcBody(t, app, "loadEntries"), "entriesAnswerApplies(") {
		t.Error("wiring: loadEntries draws an answer without asking entriesAnswerApplies")
	}
}

// Wiring only: the template editor's form and its Back to the rule button are
// gone, the page is drawn by templatepage.js, renderMode is gone (the router
// chooses the page), and the template list's dead code is removed.
func TestTemplatePageWiring(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	for _, gone := range []string{`id="templateNameInput"`, `id="renameTemplateBtn"`, `id="deleteTemplateBtn"`, `id="closeTemplateBtn"`, "Back to the rule", "<th>Remove</th>"} {
		if strings.Contains(page, gone) {
			t.Errorf("index.html still has %s", gone)
		}
	}
	for _, want := range []string{`id="templateReaches"`, `<th>Source</th><th>Kind</th><th>Addresses</th>`, `src="./templatepage.js"`} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %s", want)
		}
	}
	if strings.Index(page, `src="./templatepage.js"`) > strings.Index(page, `src="./app.js"`) {
		t.Error("./templatepage.js must load before ./app.js")
	}
	app := appJS(t)
	for _, gone := range []string{"renderMode", "renderTemplateEditorRows", "#closeTemplateBtn", "#renameTemplateBtn", "#deleteTemplateBtn", "tplRemoveBtn"} {
		if strings.Contains(app, gone) {
			t.Errorf("app.js still uses %s", gone)
		}
	}
	tb, err := content.ReadFile("www/templates.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, gone := range []string{"renderTemplateList", "templateUsage", "usageText", "#templateList", "renderTemplateEditorRows"} {
		if strings.Contains(string(tb), gone) {
			t.Errorf("templates.js still has %s", gone)
		}
	}
	body := funcBody(t, app, "renderTemplatePage")
	for _, want := range []string{"renderTemplateHeading(", "templateSummary(", "renderReaches(", "templateReachChips(", "drawKeepingFocus("} {
		if !strings.Contains(body, want) {
			t.Errorf("wiring: renderTemplatePage lacks %s:\n%s", want, body)
		}
	}
	if !strings.Contains(funcBody(t, app, "deleteTemplate"), "renderDeleteRefusal(") {
		t.Error("wiring: a refused delete is not shown in the dialog")
	}
	// The dialog gives focus back to the ⋯ that opened it: a menu that opens
	// on focus reopened then and froze the heading (seen in a browser).
	menus := funcBody(t, app, "initRowMenus")
	if !strings.Contains(menus, "showOnFocus: false") || !strings.Contains(menus, "stopImmediatePropagation()") {
		t.Errorf("wiring: row menus open on focus, or not on Enter/Space:\n%s", menus)
	}
	if !strings.Contains(funcBody(t, app, "renderPage"), "attachLabel(") {
		t.Error("wiring: the add box's secondary button is not labelled per page")
	}
}

// --- one settings page with one Save (www/settings.js) ----------

func runSettingsScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const S = require("./www/settings.js");
`+body)
}

const settingsFixture = `
const initial = {interval: "30", dns_servers: "192.0.2.53, 198.51.100.53", grace: "3600",
  provider_interval: "43200", unroutable: "192.0.2.0/24, 2001:db8::/32"};
`

// Only what changed is saved: a list typed with other spacing, or a number
// with a stray blank, is the same value and is not sent again.
func TestSettingsSavePlanOnlyChangedFields(t *testing.T) {
	out := runSettingsScript(t, settingsFixture+`
const edited = Object.assign({}, initial, {
  dns_servers: "192.0.2.53,198.51.100.53",
  interval: " 30 ",
  grace: "600",
  unroutable: "192.0.2.0/24,\n2001:db8::/32, 203.0.113.0/24",
});
console.log(JSON.stringify(S.savePlan(initial, edited)));
console.log(JSON.stringify(S.dirtyFields(initial, edited)));
console.log(JSON.stringify(S.savePlan(initial, Object.assign({}, initial))));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	want := `[{"field":"grace","endpoint":"./api/grace","payload":{"seconds":"600"}},` +
		`{"field":"unroutable","endpoint":"./api/unroutable","payload":{"cidrs":"192.0.2.0/24,2001:db8::/32,203.0.113.0/24"}}]`
	if lines[0] != want {
		t.Errorf("save plan:\n got %s\nwant %s", lines[0], want)
	}
	if lines[1] != `["grace","unroutable"]` {
		t.Errorf("dirty fields: %s", lines[1])
	}
	if lines[2] != `[]` {
		t.Errorf("an untouched form plans a save: %s", lines[2])
	}
}

// The order is fixed, the page's: whatever order the operator edited in,
// a failure always leaves the same fields saved.
func TestSettingsSavePlanOrder(t *testing.T) {
	out := runSettingsScript(t, settingsFixture+`
const edited = {unroutable: "192.0.2.0/24", provider_interval: "7200", grace: "0", dns_servers: "", interval: "60"};
console.log(JSON.stringify(S.savePlan(initial, edited).map(s => s.field + " " + s.endpoint + " " + JSON.stringify(s.payload))));`)
	want := `["interval ./api/interval {\"seconds\":\"60\"}",` +
		`"dns_servers ./api/dns-servers {\"servers\":\"\"}",` +
		`"grace ./api/grace {\"seconds\":\"0\"}",` +
		`"provider_interval ./api/provider-interval {\"seconds\":\"7200\"}",` +
		`"unroutable ./api/unroutable {\"cidrs\":\"192.0.2.0/24\"}"]`
	if strings.TrimSpace(out) != want {
		t.Errorf("save order:\n got %s\nwant %s", strings.TrimSpace(out), want)
	}
}

// Save runs the existing routes one after the other. The first refusal
// stops the run: what came before is saved and says so, the refused field
// carries the server's error, and what follows was never sent.
func TestSettingsSaveStopsAtFirstFailure(t *testing.T) {
	out := runSettingsScript(t, `
const plan = ["interval", "dns_servers", "grace", "provider_interval", "unroutable"]
  .map(f => ({field: f, endpoint: "./api/" + f, payload: {}}));
const sent = [];
let inFlight = 0, overlapped = false;
const run = (step, cb) => {
  sent.push(step.field);
  if (++inFlight > 1) overlapped = true;
  setTimeout(() => { inFlight--; cb(step.field === "grace" ? "grace must be >= 0" : null); }, 5);
};
S.runSavePlan(plan, run, results => {
  console.log(JSON.stringify(sent));
  console.log(JSON.stringify(results));
  console.log(overlapped);
});`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 {
		t.Fatalf("unexpected output:\n%s", out)
	}
	if lines[0] != `["interval","dns_servers","grace"]` {
		t.Errorf("sent after a failure, or not in order: %s", lines[0])
	}
	want := `[{"field":"interval","status":"saved"},{"field":"dns_servers","status":"saved"},` +
		`{"field":"grace","status":"failed","error":"grace must be >= 0"},` +
		`{"field":"provider_interval","status":"unsaved"},{"field":"unroutable","status":"unsaved"}]`
	if lines[1] != want {
		t.Errorf("results:\n got %s\nwant %s", lines[1], want)
	}
	if lines[2] != "false" {
		t.Error("two saves were in flight at once")
	}
	empty := runSettingsScript(t, `S.runSavePlan([], () => { throw new Error("ran"); }, r => console.log(JSON.stringify(r)));`)
	if strings.TrimSpace(empty) != "[]" {
		t.Errorf("an empty plan: %s", empty)
	}
}

// Clearing a non-empty never-authorise list turns an access-control
// protection off: it is confirmed. Separator-only input is empty too (the
// server's ParseCIDRList drops blanks); an empty list staying empty is not.
func TestSettingsClearingUnroutableNeedsConfirmation(t *testing.T) {
	out := runSettingsScript(t, `
const stored = ["192.0.2.0/24"];
console.log(JSON.stringify([
  S.clearingUnroutableNeedsConfirmation(stored, ""),
  S.clearingUnroutableNeedsConfirmation(stored, " , "),
  S.clearingUnroutableNeedsConfirmation(stored, "\n,\n"),
  S.clearingUnroutableNeedsConfirmation(stored, "192.0.2.0/24"),
  S.clearingUnroutableNeedsConfirmation([], ""),
  S.clearingUnroutableNeedsConfirmation(undefined, ""),
]));`)
	if strings.TrimSpace(out) != `[true,true,true,false,false,false]` {
		t.Errorf("confirmation decisions: %s", out)
	}
}

// Leaving the settings page with unsaved changes asks first; staying on it,
// arriving at it, or leaving a clean page does not.
func TestSettingsLeavingWithUnsavedChangesAsks(t *testing.T) {
	out := runSettingsScript(t, `
const st = {kind: "settings"}, rule = {kind: "rule", id: "a", tab: null}, tpl = {kind: "template", id: "t"};
console.log(JSON.stringify([
  S.leavingWithUnsavedChangesAsks(st, rule, 2),
  S.leavingWithUnsavedChangesAsks(st, tpl, 1),
  S.leavingWithUnsavedChangesAsks(st, null, 1),
  S.leavingWithUnsavedChangesAsks(st, rule, 0),
  S.leavingWithUnsavedChangesAsks(st, st, 3),
  S.leavingWithUnsavedChangesAsks(rule, st, 3),
  S.leavingWithUnsavedChangesAsks(null, rule, 3),
]));`)
	if strings.TrimSpace(out) != `[true,true,true,false,false,false,false]` {
		t.Errorf("leave decisions: %s", out)
	}
}

// What a route change away from the settings page does: go, ask about the
// unsaved changes, or wait while a save is in flight (its remaining steps
// would still send values a Discard had reverted on screen). The poll's
// syncRoute holds the settings page on the same decision, so a state answer
// landing between a link click and its hashchange never switches page
// without asking; Discard does nothing while a save runs.
func TestSettingsLeaveDecisionWaitsForASave(t *testing.T) {
	out := runSettingsScript(t, `
const st = {kind: "settings"}, rule = {kind: "rule", id: "a", tab: null};
console.log(JSON.stringify([
  S.leaveSettingsDecision(st, rule, 0, false),
  S.leaveSettingsDecision(st, rule, 2, false),
  S.leaveSettingsDecision(st, rule, 2, true),
  S.leaveSettingsDecision(st, rule, 0, true),
  S.leaveSettingsDecision(st, null, 1, false),
  S.leaveSettingsDecision(st, st, 2, true),
  S.leaveSettingsDecision(rule, st, 2, true),
  S.leaveSettingsDecision(null, rule, 2, true),
]));`)
	if strings.TrimSpace(out) != `["go","ask","wait","wait","ask","go","go","go"]` {
		t.Errorf("leave decisions: %s", out)
	}
	app := appJS(t)
	allowed := funcBody(t, app, "routeChangeAllowed")
	for _, want := range []string{"leaveSettingsDecision(", "settingsSaving", `"wait"`} {
		if !strings.Contains(allowed, want) {
			t.Errorf("wiring: routeChangeAllowed lacks %s:\n%s", want, allowed)
		}
	}
	if !strings.Contains(funcBody(t, app, "discardSettings"), "settingsSaving") {
		t.Error("wiring: discardSettings does not refuse while a save runs")
	}
	if !strings.Contains(funcBody(t, app, "runSettingsSave"), "settingsLeaveAfterSave") {
		t.Error("wiring: a leave that waited for the save is not followed once it ends")
	}
	b, _ := content.ReadFile("www/router.js")
	sync := funcBody(t, string(b), "syncRoute")
	for _, want := range []string{"leaveSettingsDecision(", "settingsDirtyCount()", "settingsSaving"} {
		if !strings.Contains(sync, want) {
			t.Errorf("wiring: syncRoute does not hold the settings page (%s):\n%s", want, sync)
		}
	}
}

// A rename in progress belongs to its template's page: leaving the page
// ends it, so coming back shows the heading, not a stale rename field.
func TestRenameEndsWhenTheRouteLeavesTheTemplate(t *testing.T) {
	out := runTemplatePageScript(t, `
console.log(JSON.stringify([
  P.renamingAfterRoute("t1", {kind: "template", id: "t1"}),
  P.renamingAfterRoute("t1", {kind: "template", id: "t2"}),
  P.renamingAfterRoute("t1", {kind: "rule", id: "t1", tab: null}),
  P.renamingAfterRoute("t1", {kind: "settings"}),
  P.renamingAfterRoute("t1", null),
  P.renamingAfterRoute(null, {kind: "template", id: "t1"}),
]));`)
	if strings.TrimSpace(out) != `["t1",null,null,null,"t1",null]` {
		t.Errorf("rename after route: %s", out)
	}
	b, _ := content.ReadFile("www/router.js")
	if !strings.Contains(funcBody(t, string(b), "syncRoute"), "renamingTemplate = renamingAfterRoute(") {
		t.Error("wiring: syncRoute does not end a rename when the route leaves its template")
	}
}

// The 5s poll refreshes what the operator has not touched and never what
// they changed or are typing in. The new state becomes the baseline, so an
// edit that the server now holds anyway stops counting as unsaved.
func TestSettingsPollKeepsEditedFields(t *testing.T) {
	out := runSettingsScript(t, settingsFixture+`
const edited = Object.assign({}, initial, {grace: "600", dns_servers: "192.0.2.1"});
const fresh = {interval: "45", dns_servers: "192.0.2.1", grace: "7200", provider_interval: "7200", unroutable: "192.0.2.0/24"};
const r = S.settingsAfterPoll(initial, edited, fresh, "provider_interval");
console.log(JSON.stringify(r.edited));
console.log(JSON.stringify(r.initial === fresh));
console.log(JSON.stringify(S.dirtyFields(r.initial, r.edited)));
console.log(JSON.stringify(S.settingsFromState({interval_seconds: 30, dns_servers: null, grace_seconds: 0,
  provider_interval_seconds: 43200, unroutable_cidrs: ["192.0.2.0/24", "2001:db8::/32"]})));
console.log(JSON.stringify([S.unsavedLabel(0), S.unsavedLabel(1), S.unsavedLabel(3)]));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if lines[0] != `{"interval":"45","dns_servers":"192.0.2.1","grace":"600","provider_interval":"43200","unroutable":"192.0.2.0/24"}` {
		t.Errorf("after the poll: %s", lines[0])
	}
	if lines[1] != "true" {
		t.Error("the polled state is not the new baseline")
	}
	if lines[2] != `["grace","provider_interval"]` {
		t.Errorf("dirty after the poll: %s", lines[2])
	}
	if lines[3] != `{"interval":"30","dns_servers":"","grace":"0","provider_interval":"43200","unroutable":"192.0.2.0/24, 2001:db8::/32"}` {
		t.Errorf("values from the state: %s", lines[3])
	}
	if lines[4] != `["","1 unsaved change","3 unsaved changes"]` {
		t.Errorf("unsaved labels: %s", lines[4])
	}
}

// Restore built-in ranges fills the field without saving, keeping what the
// operator typed; the per-field result escapes the server's text.
func TestSettingsBuiltInRangesAndResults(t *testing.T) {
	out := runSettingsScript(t, `
console.log(JSON.stringify(S.withBuiltInRanges("203.0.113.0/24, 192.0.2.0/24", ["192.0.2.0/24", "2001:db8::/32"])));
console.log(JSON.stringify(S.withBuiltInRanges("192.0.2.0/24", ["192.0.2.0/24"])));
console.log(S.settingResultHTML({status: "failed", error: "bad <cidr>"}));
console.log("----");
console.log(S.settingResultHTML({status: "saved"}));
console.log("----");
console.log(S.settingResultHTML({status: "unsaved"}));
console.log("----");
console.log(S.settingResultHTML(null));`)
	parts := strings.Split(out, "----")
	lines := strings.Split(strings.TrimSpace(parts[0]), "\n")
	if lines[0] != `{"value":"203.0.113.0/24, 192.0.2.0/24, 2001:db8::/32","added":1}` {
		t.Errorf("built-in ranges merged: %s", lines[0])
	}
	if lines[1] != `{"value":"192.0.2.0/24","added":0}` {
		t.Errorf("built-in ranges already there: %s", lines[1])
	}
	if !strings.Contains(lines[2], "bad &lt;cidr&gt;") || strings.Contains(lines[2], "<cidr>") {
		t.Errorf("the server's error is not escaped: %s", lines[2])
	}
	if !strings.Contains(parts[1], "Saved") || !strings.Contains(parts[2], "Not saved") || strings.TrimSpace(parts[3]) != "" {
		t.Errorf("result texts: %q", parts[1:])
	}
}

// Carried from the template page: while a template's name is being renamed
// its heading is not redrawn by the poll, wherever the focus is (on Save or
// Cancel the typed name used to be replaced by the stored one).
func TestTemplateHeadingBusyWhileRenaming(t *testing.T) {
	out := runTemplatePageScript(t, `
console.log(JSON.stringify([
  P.templateHeadingBusy({menuOpen: false, renamingId: "t1", tplId: "t1"}),
  P.templateHeadingBusy({menuOpen: true, renamingId: null, tplId: "t1"}),
  P.templateHeadingBusy({menuOpen: false, renamingId: null, tplId: "t1"}),
  P.templateHeadingBusy({menuOpen: false, renamingId: "t2", tplId: "t1"}),
]));`)
	if strings.TrimSpace(out) != `[true,true,false,false]` {
		t.Errorf("heading busy decisions: %s", out)
	}
	src := appJS(t)
	if !strings.Contains(src, "templateHeadingBusy(") || strings.Contains(src, `$h.find(".tplRenameInput").is(":focus")`) {
		t.Error("renderTemplatePage does not decide through templateHeadingBusy")
	}
}

// Wiring only: the settings page is four groups with one Save and Discard,
// no per-field Save; settings.js loads before app.js; Save goes through the
// tested plan and runner; the leave guard sits on the hash change; and the
// page never prompts through the browser on unload.
func TestSettingsPageWiring(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	start := strings.Index(page, `id="pageSettings"`)
	if start < 0 {
		t.Fatal("no settings page")
	}
	settings := page[start:]
	if end := strings.Index(settings, "<!-- /pageSettings -->"); end > 0 {
		settings = settings[:end]
	} else {
		t.Fatal("the settings page has no end marker <!-- /pageSettings -->")
	}
	for _, want := range []string{
		">Name resolution<", ">Providers<", ">Safety<",
		`id="saveSettingsBtn"`, `id="discardSettingsBtn"`, `id="settingsUnsaved"`,
		`<textarea id="unroutableInput"`, `id="restoreUnroutableBtn"`,
		">Restore built-in ranges<", `data-help="grace"`,
	} {
		if !strings.Contains(settings, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	for _, gone := range []string{"prepareRollbackBtn", "saveIntervalBtn", "saveDnsServersBtn", "saveGraceBtn", "saveUnroutableBtn", "saveProviderIntervalBtn"} {
		if strings.Contains(page, gone) {
			t.Errorf("a per-field Save is still there: %s", gone)
		}
	}
	// Every focusable control on the page carries data-focus.
	for _, m := range regexp.MustCompile(`<(input|textarea|button|a)\b[^>]*>`).FindAllString(settings, -1) {
		if !strings.Contains(m, "data-focus=") {
			t.Errorf("focusable without data-focus: %s", m)
		}
	}
	if !strings.Contains(page, `src="./settings.js"`) || strings.Index(page, `src="./settings.js"`) > strings.Index(page, `src="./app.js"`) {
		t.Error("./settings.js must load before ./app.js")
	}
	src := appJS(t)
	save := funcBodyOfHandler(t, src, `"#saveSettingsBtn"`)
	for _, want := range []string{"savePlan(", "runSettingsSave(", "clearingUnroutableNeedsConfirmation(", "openDialog("} {
		if !strings.Contains(save, want) {
			t.Errorf("the Save handler does not call %s", want)
		}
	}
	runner := src[strings.Index(src, "function runSettingsSave("):]
	if end := strings.Index(runner, "\n}\n"); end > 0 {
		runner = runner[:end]
	}
	if !strings.Contains(runner, "runSavePlan(") || !strings.Contains(runner, "apiPost(step.endpoint, step.payload") {
		t.Error("runSettingsSave does not send the plan through runSavePlan and apiPost")
	}
	// leaveSettingsDecision asks through leavingWithUnsavedChangesAsks
	// (TestSettingsLeaveDecisionWaitsForASave).
	if !strings.Contains(src, "leaveSettingsDecision(") || !strings.Contains(src, "settingsAfterPoll(") {
		t.Error("app.js does not guard leaving, or the poll does not go through settingsAfterPoll")
	}
	router, err := content.ReadFile("www/router.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(router), "routeChangeAllowed(") {
		t.Error("the hash change is not guarded (routeChangeAllowed)")
	}
	for _, f := range []string{"www/app.js", "www/settings.js", "www/router.js"} {
		b, _ := content.ReadFile(f)
		if strings.Contains(string(b), "beforeunload") {
			t.Errorf("%s prompts on unload; the sandbox has no modals", f)
		}
	}
}

// --- narrow frames and measured colours -------------------

// panelColoursPassContrast is the contrast guard of the Dev Standards page
// "Temi chiaro/scuro nei plugin Zoraxy — un colore si misura", run over the
// panel's own palette on both themes. It measures the PROPERTY (contrast), not
// a direction: text 4.5:1, a dot, a ring, a fill or an edge 3:1, each against
// the ground it is painted on.
//
// The palette is read from index.html: the --fqdn-* custom properties declared
// on `body` (light) and overridden on `body.darkTheme` (dark). The grounds are
// literals copied from Zoraxy v3.3.5's src/web/darktheme.css and main.css;
// nothing re-reads them, so they must be re-checked against the new sheets on
// every Zoraxy upgrade: the panel is painted --theme_bg in dark (#121214; darktheme.css
// outranks our body rule), not --theme_bg_primary; a dark table cell is
// --table_bg_default (#2a2a2d); the selected sidebar item is main.css's
// --theme_background gradient, whose first stop (where the dot sits) is
// #543ab7 light and #5583ee dark.
//
// The guard is seen to measure before it is believed: a known-bad ink routed
// through measure() must fail, and each theme's pass must fail on its own when
// handed the other theme's inks. Every declared --fqdn-* must appear in PAIRS,
// so a new variable cannot be painted without being measured.
const panelGuardScript = `
const fs = require("fs");
const page = fs.readFileSync("www/index.html", "utf8");
const css = (page.match(/<style>([\s\S]*?)<\/style>/) || ["", ""])[1].replace(/\/\*[\s\S]*?\*\//g, "");

const hex = s => [1, 3, 5].map(i => parseInt(s.substr(i, 2), 16));
const over = (fg, a, bg) => fg.map((v, i) => v * a + bg[i] * (1 - a));
const lum = c => {
  const f = c.map(v => { v /= 255; return v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4); });
  return 0.2126 * f[0] + 0.7152 * f[1] + 0.0722 * f[2];
};
const ratio = (a, b) => { const x = lum(a), y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };

// The palette: every --fqdn-* declared in a rule whose selector is exactly
// "body" (light, and the default for dark) or "body.darkTheme" (dark only).
const declared = sel => {
  const out = {};
  for (const m of css.matchAll(/([^{}]+)\{([^}]*)\}/g)) {
    if (m[1].trim() !== sel) continue;
    for (const d of m[2].matchAll(/(--fqdn-[a-z-]+)\s*:\s*(#[0-9a-f]{6})/gi)) out[d[1]] = d[2].toLowerCase();
  }
  return out;
};
const LIGHT = declared("body");
const DARK = Object.assign({}, LIGHT, declared("body.darkTheme"));

// Zoraxy v3.3.5's grounds (see the Go comment above).
// secondary is not a ground: it is Zoraxy's --text_color_secondary, the ink of
// .muted, which the panel uses as it is and never repaints (identical in
// v3.3.6-rc1); it is measured where the panel draws text it chose to put in it.
// warning is a warning message's fill (Fomantic's #fffaf3 light, measured
// #202024 dark on v3.3.5), where the missing rule's banner draws its buttons.
// menu is an open dropdown menu's fill: Fomantic's white in light,
// darktheme.css's .ui.dropdown .menu --theme_bg_primary (#1a1a1e) in dark.
// ink is the dialog's own text, which the panel never repaints: Semantic's
// rgba(0,0,0,.87) in light, taken over white (#212121, the lightest it gets
// on any lighter ground, so the measure is a floor), and darktheme.css's
// --text_color (#fafafa), which it forces on every segment and span, in dark.
// field is a text field's fill: Fomantic's white, darktheme.css's
// --theme_bg_active (#202024) in dark. label is a basic button's ink:
// Fomantic's rgba(0,0,0,.6) (#666666 over white, darker over any tint, so a
// floor) in light, darktheme.css's forced #ffffff in dark. checkmark is the
// stroke of the selection box's tick and dash, written into its SVG (white
// light, the dark panel's #121214 dark: white measures 2.9 on the dark
// --fqdn-focus fill); TestEveryMenuTriggerStylesItsOpenState holds the
// sheet to these two.
const GROUND = {
  light: { panel: "#ffffff", cell: "#ffffff", highlight: "#543ab7", secondary: "#4b4b4b", ink: "#212121", menu: "#ffffff", warning: "#fffaf3", field: "#ffffff", label: "#666666", checkmark: "#ffffff" },
  dark:  { panel: "#121214", cell: "#2a2a2d", highlight: "#5583ee", secondary: "#94959c", ink: "#fafafa", menu: "#1a1a1e", warning: "#202024", field: "#202024", label: "#ffffff", checkmark: "#121214" },
};
// The dialog's overlay, read from the sheet: the dimmed page is the ground
// the dialog's boundary is seen against.
const dim = css.match(/\.fqdnDialogDimmer\s*\{[^}]*background-color:\s*rgba\(0,\s*0,\s*0,\s*([\d.]+)\)/);
// The row-to-review tint, read from the sheet: translucent, under
// the theme's own ink (Semantic's rgba(0,0,0,.87) light, darktheme.css's
// forced #fff dark).
const tint = css.match(/body \.ui\.table tbody tr\.toReview > td \{[^}]*background-color:\s*rgba\((\d+),\s*(\d+),\s*(\d+),\s*([\d.]+)\)/);
// The ground of a row to review, as a palette ground: the tint over the
// theme's cell, rounded to a colour.
if (tint) for (const name of ["light", "dark"]) {
  const row = over([+tint[1], +tint[2], +tint[3]], parseFloat(tint[4]), hex(GROUND[name].cell));
  GROUND[name].review = "#" + row.map(v => Math.round(v).toString(16).padStart(2, "0")).join("");
}

const TEXT = 4.5, SHAPE = 3;
// Every colour the panel declares. fg/bg are palette names or literals; a
// function receives the theme's palette and grounds. Every declared --fqdn-*
// must appear here (the coverage check below fails otherwise); painting an
// existing variable on a NEW ground means adding that ground to its pair.
const PAIRS = [
  // the status vocabulary, as words in the sources table and the dialog
  ["status ok, word", TEXT, "--fqdn-ok", ["panel", "cell"]],
  ["status amber, word", TEXT, "--fqdn-warn", ["panel", "cell"]],
  ["status red, word", TEXT, "--fqdn-bad", ["panel", "cell"]],
  ["status grey, word", TEXT, "--fqdn-idle", ["panel", "cell"]],
  // ... and as dots: sidebar, rule header, reach chips
  ["dot ok", SHAPE, "--fqdn-ok", ["panel"]],
  ["dot amber", SHAPE, "--fqdn-warn", ["panel"]],
  ["dot red", SHAPE, "--fqdn-bad", ["panel"]],
  ["dot pending / offline ring", SHAPE, "--fqdn-idle", ["panel"]],
  // on the selected sidebar item every dot wears a ring in the item's ink,
  // and the offline dot is that ring alone
  ["dot ring on the selected item", SHAPE, "--fqdn-on-fill", ["highlight"]],
  // the template icon (sidebar, sources table, template rows)
  ["template icon", SHAPE, "--fqdn-template", ["panel"]],
  // the entries filter: the pressed button is a fill under white
  ["filter pressed, label", TEXT, "--fqdn-on-fill", [P => P["--fqdn-press"]]],
  ["filter pressed, fill vs ground", SHAPE, "--fqdn-press", ["panel"]],
  // the entries filter is a segmented control: its frame on the panel, and
  // the keyboard's ring inside a plain segment (the panel's ground) and
  // inside the pressed one (on the press fill)
  ["segmented control frame", SHAPE, "--fqdn-edge", ["panel"]],
  ["segment focus ring", SHAPE, "--fqdn-press", ["panel"]],
  ["pressed segment focus ring", SHAPE, "--fqdn-on-fill", [P => P["--fqdn-press"]]],
  // the tab badges: to review is an amber fill, the count a neutral one
  ["to-review badge, text", TEXT, "--fqdn-on-fill", [P => P["--fqdn-attn"]]],
  ["to-review badge, fill vs ground", SHAPE, "--fqdn-attn", ["panel"]],
  ["count badge, text", TEXT, "--fqdn-badge-ink", [P => P["--fqdn-badge"]]],
  // a neutral outline: reach chips, the manual tag, the dark dialog's border
  ["outline (chip, tag)", SHAPE, "--fqdn-edge", ["panel"]],
  // every picker's box (the selection dropdowns, the attach button) on the
  // panel or the dialog, whose fill is the panel's own ground; and the ring
  // that marks the focused one
  ["picker border", SHAPE, "--fqdn-edge", ["panel"]],
  // the settings page's changed-field ring
  ["changed-field ring", SHAPE, "--fqdn-dirty", ["panel"]],
  // the links in a refused delete's dialog: text on the dialog's fill, which
  // is the panel's own ground
  ["refusal link, text", TEXT, "--fqdn-link", ["panel", "cell"]],
  // a country's comment on its own line: Zoraxy's secondary
  // ink, on the panel, and on a cell as the darkest ground it could sit on
  ["country comment, Zoraxy's secondary text", TEXT, "secondary", ["panel", "cell"]],
  // the owner dot before an entry: filled for the plugin's, a dashed ring for
  // an adoptable manual entry, on a table cell, plain or to review (amber)
  ["owner dot, managed", SHAPE, "--fqdn-owner", ["panel", "cell", "review"]],
  ["owner ring, adoptable", SHAPE, "--fqdn-owner-ring", ["panel", "cell", "review"]],
  // a preview's outcome box: a green tint when nothing changes, an amber one
  // when a rule gains or loses; the dialog's own text and the box's ✓ or !
  // on the tint, and the box's border against the dialog (the panel's ground)
  ["outcome same, text on its tint", TEXT, "ink", ["--fqdn-same-tint"]],
  ["outcome same, ✓ on its tint", TEXT, "--fqdn-ok", ["--fqdn-same-tint"]],
  ["outcome same, border", SHAPE, "--fqdn-same-edge", ["panel"]],
  ["outcome change, text on its tint", TEXT, "ink", ["--fqdn-change-tint"]],
  ["outcome change, ! on its tint", TEXT, "--fqdn-warn", ["--fqdn-change-tint"]],
  ["outcome change, border", SHAPE, "--fqdn-change-edge", ["panel"]],
  // the outcome table's − N and + N, on the dialog and on a dark cell
  ["outcome table, − N", TEXT, "--fqdn-bad", ["panel", "cell"]],
  ["outcome table, + N", TEXT, "--fqdn-ok", ["panel", "cell"]],
  // the dark-theme audit (20/12/2026): a menu's section header (Fomantic's
  // near-black, never repainted by Zoraxy, measured 1.18 on the dark menu),
  // and the hints in a menu, Zoraxy's secondary ink, on the same fill
  ["menu section header", TEXT, "--fqdn-menu-head", ["menu"]],
  ["menu hint, Zoraxy's secondary text", TEXT, "secondary", ["menu"]],
  // a filled green button (Add, Save): Fomantic's #21ba45 under white
  // measured 2.57 on both themes; one fill serves both
  ["green button, label", TEXT, "--fqdn-on-fill", [P => P["--fqdn-go"]]],
  ["green button, fill vs ground", SHAPE, "--fqdn-go", ["panel"]],
  // a basic red button (Remove, Detach), its label and
  // edge: Fomantic's #db2828 measured 3.87 on the dark panel
  ["basic red button, label and edge", TEXT, "--fqdn-bad", ["panel", "warning"]],
  // light only, where Fomantic paints and Zoraxy does not: a basic green
  // button (2.57), a picker's placeholder (1.68), a field's border (1.34)
  // and its focus border (2.15)
  ["basic green button, label and edge (light)", TEXT, "--fqdn-ok", ["panel"]],
  ["picker placeholder (light)", TEXT, "--fqdn-hint", ["panel"]],
  ["field border (light)", SHAPE, "--fqdn-edge", ["panel"]],
  ["field focus border (light)", SHAPE, "--fqdn-press", ["panel"]],
  // the repainted buttons' keyboard ring (an outline on the ground around
  // the button: the panel, a dialog, the warning banner) and their hover: a
  // white inner ring on the green fill, a doubled edge on the basic red
  ["green button hover ring", SHAPE, "--fqdn-on-fill", [P => P["--fqdn-go"]]],
  // the states audit (20/12/2026), made quieter after a review: a
  // hovered or open trigger (basic button, ⋯) darkens its 1px edge to
  // --fqdn-hover-edge over the --fqdn-tint fill; a picker, whose edge at rest
  // is already --fqdn-edge, darkens it to --fqdn-hover, as does a hovered
  // tab's line, a reach chip and a selection box's ring. The edges stand on
  // the grounds a control sits on and on the tint itself.
  ["trigger hover / open edge", SHAPE, "--fqdn-hover-edge", ["panel", "cell", "review", "warning", "--fqdn-tint"]],
  ["picker hover / open edge, tab line, chip and box ring", SHAPE, "--fqdn-hover", ["panel", "cell", "review", "warning", "--fqdn-tint"]],
  // the text on the tint: a menu item's (the dialog's ink) and a basic
  // button's label
  ["menu item text on the hover tint", TEXT, "ink", ["--fqdn-tint"]],
  ["basic button label on the hover tint", TEXT, "label", ["--fqdn-tint"]],
  // the grey Fomantic button keeps its #e0e1e2 fill on both themes
  ["hover edge on the grey button", SHAPE, "--fqdn-ring-on-grey", ["#e0e1e2"]],
  // the keyboard's one outline around any button or picker, and its ring
  // around a selection box (white in both themes, on the ground around it)
  ["keyboard focus outline", SHAPE, "--fqdn-focus", ["panel", "cell", "review", "warning"]],
  // a field's focus: a second pixel inside its border, on the field's fill
  ["field focus ring", SHAPE, "--fqdn-focus", ["field"]],
  // the one current menu item (hovered or keyboard-selected) and a hovered
  // sidebar item: a 3px bar on the tint (menu items) or the ground
  ["menu item bar", SHAPE, "--fqdn-focus", ["menu", "panel", "--fqdn-tint"]],
  ["sidebar item bar", SHAPE, "--fqdn-nav-bar", ["panel", "--fqdn-tint"]],
  // ... and on a dark selection menu's current item, whose fill is
  // darktheme.css's --theme_highlight (#5583ee): the item's own white ink
  ["bar on the current item's highlight", SHAPE, "--fqdn-on-fill", ["highlight"]],
  // the selection boxes (native checkboxes, drawn by the panel): the edge of
  // an empty box on every ground a row can have, the ticked or partly
  // ticked fill (--fqdn-focus, measured by "keyboard focus outline" on the
  // same grounds), and the tick on that fill
  ["selection box edge", SHAPE, "--fqdn-focus-edge", ["panel", "cell", "review", "warning"]],
  ["selection box tick on its fill", SHAPE, "checkmark", ["--fqdn-focus"]],
  // a mouse-focused basic button in dark, whose border darktheme.css takes
  // off: an inset edge on the grounds a button stands on
  ["focused button edge (dark)", SHAPE, "--fqdn-focus-edge", ["panel", "cell", "review", "warning"]],
];

function measure(name, P) {
  const G = GROUND[name], bad = [], seen = [];
  const col = v => (typeof v === "function" ? v(P) : v.startsWith("--") ? P[v] : G[v] || v);
  for (const [what, bar, fgName, grounds] of PAIRS) {
    const fg = col(fgName);
    if (!fg) { bad.push(name + ": " + what + ": " + fgName + " is not declared"); continue; }
    for (const bg of [...new Set(grounds.map(col))]) {
      if (!bg) { bad.push(name + ": " + what + ": a ground of " + grounds.join(", ") + " is not declared"); continue; }
      const r = ratio(hex(fg), hex(bg));
      seen.push(name + " " + what + " " + fg + " on " + bg + " " + r.toFixed(2));
      if (r < bar) bad.push(name + ": " + what + " " + fg + " on " + bg + " measures " + r.toFixed(2) + ", want >= " + bar);
    }
  }
  // The dialog's boundary against the dimmed page: its own fill in light
  // (white on a page under the overlay), its border in dark, where the fill
  // (#121214 under nothing) is the page's own colour.
  if (!dim) bad.push(name + ": no .fqdnDialogDimmer overlay in the sheet");
  else {
    const a = parseFloat(dim[1]);
    const dimmed = over([0, 0, 0], a, hex(G.panel));
    const edge = name === "light" ? hex("#ffffff") : hex(P["--fqdn-edge"] || "#000000");
    const r = ratio(edge, dimmed);
    seen.push(name + " dialog boundary on dimmed page " + r.toFixed(2));
    if (r < SHAPE) bad.push(name + ": the dialog's boundary measures " + r.toFixed(2) + " against the dimmed page, want >= 3");
  }
  // A row to review: the theme's ink on the tinted row, and the tint against
  // a plain row (a tint that cannot be told apart marks nothing).
  if (!tint) bad.push(name + ": no body .ui.table tbody tr.toReview > td background");
  else {
    const row = over([+tint[1], +tint[2], +tint[3]], parseFloat(tint[4]), hex(G.cell));
    const ink = name === "light" ? over([0, 0, 0], 0.87, row) : [255, 255, 255];
    const r1 = ratio(ink, row), r2 = ratio(row, hex(G.cell));
    seen.push(name + " to-review row ink " + r1.toFixed(2) + ", tint vs plain " + r2.toFixed(2));
    if (r1 < TEXT) bad.push(name + ": text on a row to review measures " + r1.toFixed(2) + ", want >= 4.5");
    if (r2 < 1.1) bad.push(name + ": a row to review measures " + r2.toFixed(2) + " against a plain row, want >= 1.1");
  }
  return { bad, seen };
}

// The guard measures: a known-bad ink (Semantic's orange as the ok word on
// white, 2.94) fails through the real measure() path, and each theme's pass
// fails alone on the other theme's inks.
const known = measure("light", Object.assign({}, LIGHT, { "--fqdn-ok": "#f2711c" })).bad
  .some(l => l.startsWith("light: status ok, word #f2711c on #ffffff measures 2.94"));
const swapLight = measure("light", Object.assign({}, LIGHT, declared("body.darkTheme"))).bad.length;
const swapDark = measure("dark", Object.assign({}, DARK, LIGHT)).bad.length;
console.log("SELFCHECK known=" + known + " light-with-dark-inks=" + swapLight + " dark-with-light-inks=" + swapDark);

// Every declared variable is measured: a name declared on either theme that
// no pair names, as foreground or ground, is painted without a measurement.
const inPairs = new Set(PAIRS.map(p => [p[2]].concat(p[3]).map(String).join(" ")).join(" ").match(/--fqdn-[a-z-]+/g));
for (const v of Object.keys(DARK)) {
  if (!inPairs.has(v)) console.log("FAIL " + v + " is declared but no pair in PAIRS measures it");
}

// Light first, dark second: the fallback of every var(--fqdn-x, y) is the
// LIGHT value, the worst case when the variable does not resolve.
for (const m of css.matchAll(/var\(\s*(--fqdn-[a-z-]+)\s*,\s*(#[0-9a-f]{6})\s*\)/gi)) {
  if (LIGHT[m[1]] !== m[2].toLowerCase()) console.log("FAIL fallback of " + m[1] + " is " + m[2] + ", not its light value " + LIGHT[m[1]]);
}

// Every rule that paints with the palette outranks the darktheme.css rule it
// competes with, the cheap way: classes, never an id (the status cells'
// #fqdnTable predates them and is the one allowed). The rivals, counted
// from darktheme.css v3.3.5: body.darkTheme .ui.table tbody td (0,3,3);
// body.darkTheme .ui.basic.label (0,4,1), which fills a basic label;
// body.darkTheme .ui.segment:not(.basic):not(.tab) (0,5,1). darktheme.css
// loads after this sheet, so a tie loses.
const spec = sel => {
  const s = sel.replace(/:not\(([^)]*)\)/g, " $1 ");
  const ids = (s.match(/#[\w-]+/g) || []).length;
  const cls = (s.match(/\.[\w-]+|\[[^\]]+\]|:(?!:)[\w-]+/g) || []).length;
  const els = (s.replace(/#[\w-]+|\.[\w-]+|\[[^\]]+\]|:+[\w-]+/g, " ").match(/[a-z][\w-]*/gi) || []).length;
  return [ids, cls, els];
};
const gt = (a, b) => a[0] !== b[0] ? a[0] > b[0] : a[1] !== b[1] ? a[1] > b[1] : a[2] > b[2];
for (const m of css.matchAll(/([^{}]+)\{([^}]*)\}/g)) {
  if (!/var\(\s*--fqdn-/.test(m[2])) continue;
  for (const sel of m[1].split(",").map(x => x.trim()).filter(Boolean)) {
    if (/#(?!fqdnTable\b)[\w-]+/.test(sel)) console.log("FAIL " + sel + " paints the palette through an id");
    const rival = /\.segment\b/.test(sel) ? [0, 5, 1] : /\.label\b/.test(sel) ? [0, 4, 1] : [0, 3, 3];
    if (!gt(spec(sel), rival)) console.log("FAIL " + sel + " does not outrank (" + rival.join(",") + "): " + spec(sel).join(","));
  }
}

// The pickers' border is the measured edge, on both themes and every
// picker: one rule with no theme selector draws it for the selection
// dropdowns (.fqdnSelect) and the attach button (.fqdnPicker), and its focus
// ring is the measured press colour. Zoraxy's --button_border_color, which
// the attach button used to wear, measures 2.51 on the dark panel and 1.35
// on white: no picker may paint with it.
const ruleList = [...css.matchAll(/([^{}]+)\{([^}]*)\}/g)];
const pickerRule = (want, prop) => ruleList.some(m => {
  const sels = m[1].split(",").map(x => x.trim());
  return !/darkTheme/.test(m[1]) && sels.some(x => x.includes(want)) && prop.test(m[2]);
});
for (const cls of [".fqdnSelect", ".fqdnPicker"]) {
  if (!pickerRule(cls, /border[^;]*var\(\s*--fqdn-edge/)) console.log("FAIL no rule draws the border of " + cls + " with --fqdn-edge on both themes");
  if (!pickerRule(cls + "[tabindex]:focus-visible", /outline:[^;]*var\(\s*--fqdn-focus/)) console.log("FAIL no keyboard outline on " + cls + " in --fqdn-focus");
  if (ruleList.some(m => m[1].includes(cls + "[tabindex]:focus") && !m[1].includes(":focus-visible") && /box-shadow/.test(m[2]))) console.log("FAIL " + cls + " draws a ring on any focus, the mouse's included");
}
// The segmented control's frame is the measured edge on both themes, and
// its focus rings the measured pairs above.
if (!pickerRule(".entriesFilter", /^\s*border:[^;]*var\(\s*--fqdn-edge/)) console.log("FAIL no rule frames .entriesFilter with --fqdn-edge on both themes");
if (!pickerRule(".entriesFilter > .ui.button:focus-visible", /inset 0 0 0 2px var\(\s*--fqdn-press/)) console.log("FAIL no focus ring on a plain segment in --fqdn-press");
if (!pickerRule(".entriesFilter > .ui.blue.button:focus-visible", /inset 0 0 0 2px var\(\s*--fqdn-on-fill/)) console.log("FAIL no focus ring on the pressed segment in --fqdn-on-fill");
for (const m of ruleList) {
  if (/attachSelect|fqdnPicker|fqdnSelect/.test(m[1].replace(/:not\([^)]*\)/g, "")) && /--button_border_color/.test(m[2])) console.log("FAIL " + m[1].replace(/\s+/g, " ").trim() + " paints a picker with --button_border_color (2.51 dark, 1.35 light)");
}

for (const [name, P] of [["light", LIGHT], ["dark", DARK]]) {
  const r = measure(name, P);
  r.seen.forEach(l => console.log("SEEN " + l));
  r.bad.forEach(l => console.log("FAIL " + l));
}
`

func TestPanelColoursPassContrast(t *testing.T) {
	out := runNodeScript(t, panelGuardScript)
	if !strings.Contains(out, "SELFCHECK known=true ") {
		t.Fatalf("the guard passes a known-bad pair, so it measures nothing:\n%s", out)
	}
	m := regexp.MustCompile(`light-with-dark-inks=(\d+) dark-with-light-inks=(\d+)`).FindStringSubmatch(out)
	if m == nil || m[1] == "0" || m[2] == "0" {
		t.Errorf("a theme's pass does not fail on the other theme's inks, so it is not measuring that theme:\n%s", out)
	}
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "FAIL ") {
			t.Error(strings.TrimPrefix(l, "FAIL "))
		}
	}
	// The owner dot's two colours, on both themes, on the page and on the
	// amber of a row to review.
	for _, want := range []string{
		"SEEN light owner dot, managed #0f7b8a on #ffffff ", "SEEN light owner dot, managed #0f7b8a on #fde8db ",
		"SEEN dark owner dot, managed #4fb3c0 on #121214 ", "SEEN dark owner dot, managed #4fb3c0 on #4a352a ",
		"SEEN light owner ring, adoptable ", "SEEN dark owner ring, adoptable #8b8b92 on #121214 ",
		// the segmented control's frame and focus rings
		"SEEN light segmented control frame #8a8a8a on #ffffff ", "SEEN dark segmented control frame #76767c on #121214 ",
		"SEEN light segment focus ring ", "SEEN dark segment focus ring ",
		"SEEN light pressed segment focus ring ", "SEEN dark pressed segment focus ring ",
		// the outcome boxes of the previews, both themes
		"SEEN light outcome same, text on its tint #212121 on #eef7f0 ", "SEEN dark outcome same, text on its tint #fafafa on #1d2b21 ",
		"SEEN light outcome same, ✓ on its tint #1a7f37 on #eef7f0 ", "SEEN dark outcome same, ✓ on its tint #21ba45 on #1d2b21 ",
		"SEEN light outcome same, border #5b8f69 on #ffffff ", "SEEN dark outcome same, border #4f8f5f on #121214 ",
		"SEEN light outcome change, text on its tint #212121 on #fff4e5 ", "SEEN dark outcome change, text on its tint #fafafa on #33270f ",
		"SEEN light outcome change, ! on its tint #b45309 on #fff4e5 ", "SEEN dark outcome change, ! on its tint #f2711c on #33270f ",
		"SEEN light outcome change, border #a8782a on #ffffff ", "SEEN dark outcome change, border #9a7430 on #121214 ",
		"SEEN light outcome table, − N ", "SEEN dark outcome table, + N ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the guard does not measure %q:\n%s", want, out)
		}
	}
	if testing.Verbose() {
		t.Log("\n" + out)
	}
}

// Every control that opens something keeps a visible state while it is open,
// the one it shows under the pointer: on Zoraxy v3.3.5 an open ⋯ was marked
// only by Fomantic's .active, which nothing drew, and in dark the focused
// trigger also lost its border, so with the pointer elsewhere the ⋯ of an
// open menu read as a bare glyph (states audit, 20/12/2026). Every dropdown
// in www/ is one of the known triggers, every aria-expanded belongs to a
// known control, and each trigger's open state is painted in the same rule
// as a hover, with the measured --fqdn-hover; the disclosure carets show it
// by turning. The menu items' hover and keyboard selection, the dark focus
// border and the keyboard outline are rules of their own.
func TestEveryMenuTriggerStylesItsOpenState(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	page := string(b)
	css := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(page[strings.Index(page, "<style>"):strings.Index(page, "</style>")], "")
	type rule struct {
		sels []string
		body string
	}
	var rules []rule
	for _, m := range regexp.MustCompile(`([^{}]+)\{([^}]*)\}`).FindAllStringSubmatch(css, -1) {
		var sels []string
		for _, x := range strings.Split(m[1], ",") {
			sels = append(sels, strings.Join(strings.Fields(x), " "))
		}
		rules = append(rules, rule{sels, m[2]})
	}
	// The rule that paints sel with prop and colour, and whether the same
	// rule also paints a :hover.
	find := func(sel, colour string) (found, withHover bool) {
		for _, r := range rules {
			if !strings.Contains(r.body, "var("+colour) {
				continue
			}
			hit, hover := false, false
			for _, x := range r.sels {
				if strings.Contains(x, sel) {
					hit = true
				}
				if strings.HasSuffix(x, ":hover") {
					hover = true
				}
			}
			if hit {
				return true, hover
			}
		}
		return false, false
	}

	var src strings.Builder
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".js") || strings.HasSuffix(e.Name(), ".html") {
			b, _ := content.ReadFile("www/" + e.Name())
			text := string(b)
			// the markup only: the sheet's own selectors name these too
			if i, j := strings.Index(text, "<style>"), strings.Index(text, "</style>"); i >= 0 && j > i {
				text = text[:i] + text[j:]
			}
			src.WriteString(text + "\n")
		}
	}
	all := src.String()

	// Every Fomantic dropdown the panel draws is a known trigger.
	// trigger -> the open state's selector and the edge it darkens to (the
	// same rule paints its hover)
	triggers := map[string][2]string{
		"rowMenu":    {".ui.basic.button.rowMenu.active", "--fqdn-hover-edge"},                  // a row's ⋯, the rule's and the template's
		"fqdnPicker": {".ui.basic.dropdown.button.fqdnPicker.active[tabindex]", "--fqdn-hover"}, // the attach picker
		"fqdnSelect": {".ui.selection.dropdown.fqdnSelect.active[tabindex]", "--fqdn-hover"},    // the selection pickers (selects.js)
	}
	for _, m := range regexp.MustCompile(`class="ui [^"]*\bdropdown\b[^"]*"`).FindAllString(all, -1) {
		known := false
		for cls := range triggers {
			if strings.Contains(m, cls) {
				known = true
			}
		}
		if !known {
			t.Errorf("%s is a dropdown that is none of the known menu triggers: give it an open state and add it here", m)
		}
	}
	for cls, tr := range triggers {
		for _, colour := range []string{tr[1], "--fqdn-tint"} {
			found, hover := find(tr[0], colour)
			if !found {
				t.Errorf("no rule paints the open %s (%s) with %s", cls, tr[0], colour)
			} else if !hover {
				t.Errorf("the open %s (%s) is not painted in the same rule as a hover", cls, tr[0])
			}
		}
	}

	// Every aria-expanded in www/ is one of these call sites, by its text.
	// Each line is the whole of what an operator can open: a site that is not
	// listed here has no open state the sheet knows of.
	sites := map[string]string{
		`$("#navSwitchRules").attr("aria-expanded", navOpen === "rules" ? "true" : "false");`:                                                                                     "switcher",
		`$("#navSwitchTemplates").attr("aria-expanded", navOpen === "templates" ? "true" : "false");`:                                                                             "switcher",
		`<a class="item" href="#" role="button" id="navSwitchRules" aria-expanded="false" aria-controls="navRules">Rules</a>`:                                                     "switcher",
		`<a class="item" href="#" role="button" id="navSwitchTemplates" aria-expanded="false" aria-controls="navTemplates">Templates</a>`:                                         "switcher",
		`<button class="ui basic button" type="button" id="exportRuleToggle" data-focus="io:export-rule" aria-expanded="false" aria-controls="exportRuleForm">One rule…</button>`: "export",
		`$(this).attr("aria-expanded", open ? "true" : "false");`:                                                                                                                 "export", // its click handler, checked below
		`' role="combobox" aria-haspopup="listbox" aria-expanded="false"' + name + ' aria-controls="' + seEsc(id + "Menu") + '"' +`:                                               "select",
		`if ($dd.attr("aria-expanded") === "true" && it && it.id) $dd.attr("aria-activedescendant", it.id);`:                                                                      "select",
		`$dd.attr({ role: "button", "aria-haspopup": "menu", "aria-expanded": "false" });`:                                                                                        "menu",
		`$dd.attr("aria-expanded", "true");`:  "select",
		`$dd.attr("aria-expanded", "false");`: "select",
		`? '<button class="ui mini basic icon button tplToggle" type="button" aria-expanded="' + open + '"' +`:                 "caret",
		`html += '<a class="item navIdleToggle" href="#" role="button" data-focus="nav:idle" aria-expanded="' + open + '">' +`: "caret",
		`navIdleOpen = $(this).attr("aria-expanded") !== "true";`:                                                              "read",
	}
	for _, line := range strings.Split(all, "\n") {
		if l := strings.TrimSpace(line); strings.Contains(l, "aria-expanded") {
			if _, ok := sites[l]; !ok {
				t.Errorf("an aria-expanded outside the known call sites: %s", l)
			}
		}
	}
	if !regexp.MustCompile(`\$\("#exportRuleToggle"\)\.on\("click", function \(\) \{[^}]*\$\(this\)\.attr\("aria-expanded", open \? "true" : "false"\);`).MatchString(all) {
		t.Error(`$(this).attr("aria-expanded", …) is no longer One rule…'s click handler`)
	}
	// The two disclosure toggles show their state by turning their caret.
	caret := `'<i class="caret ' \+ \(open \? "down" : "right"\) \+ ' icon"></i>`
	for name, re := range map[string]string{
		"tplToggle":     `button tplToggle" type="button" aria-expanded="' \+ open \+ '"'[^;]*?` + caret,
		"navIdleToggle": `item navIdleToggle"[^\n]*aria-expanded="' \+ open \+ '">' \+\s*` + caret,
	} {
		if !regexp.MustCompile(re).MatchString(all) {
			t.Errorf("%s no longer turns its caret with its aria-expanded: give its open state a rule", name)
		}
	}
	for name, sel := range map[string]string{
		"switcher": `.ui.secondary.pointing.menu.navSwitch > .item[aria-expanded="true"]`,
		"export":   `.ui.basic.button:not(.tplToggle):not(.fqdnPicker)[aria-expanded="true"]`,
	} {
		colour := "--fqdn-hover"
		if name == "export" {
			colour = "--fqdn-hover-edge"
		}
		found, hover := find(sel, colour)
		if !found || !hover {
			t.Errorf("%s: no rule paints %s with %s beside a hover (found %v, with hover %v)", name, sel, colour, found, hover)
		}
	}

	// The rest of the audit's cues, by rule.
	for _, c := range []struct{ sel, colour, why string }{
		{".ui.dropdown .menu > .item.item:not(.disabled):not(.active):hover", "--fqdn-tint", "a hovered menu item's tint"},
		{".ui.dropdown .menu > .item.item:not(.disabled):not(.active):hover", "--fqdn-focus", "a hovered menu item's bar"},
		{".ui.dropdown .menu > .item.item:not(.active).selected", "--fqdn-focus", "the keyboard's item, the same cue"},
		{"body.darkTheme .ui.selection.dropdown .menu > .item.active:hover", "--fqdn-on-fill", "a hovered current item on the dark highlight"},
		{"body.darkTheme .ui.selection.dropdown .menu > .item.active.selected", "--fqdn-on-fill", "the keyboard on the current item, dark highlight"},
		{"body.darkTheme .ui.basic.button:not(.red):not(.fqdnPicker):not(.active):not([aria-expanded=\"true\"]):focus:not(:hover)", "--fqdn-focus-edge", "a mouse-focused basic button's edge in dark"},
		{".fqdnSidebar .ui.menu a.item:not(.active):hover", "--fqdn-nav-bar", "a hovered sidebar item"},
		{".ui.secondary.pointing.menu > .item:not(.active):hover", "--fqdn-hover", "a hovered tab"},
		{".ui.button:not(.entriesFilter > *):not(.disabled):focus-visible", "--fqdn-focus", "a button's keyboard focus"},
		{".ui.dropdown.fqdnSelect[tabindex]:focus-visible", "--fqdn-focus", "a selection picker's keyboard focus"},
		{".selHit:hover input.selBox:not(:disabled)", "--fqdn-hover", "a hovered selection box"},
		{"input.selBox:focus-visible", "--fqdn-focus", "a focused selection box"},
		{"input.selBox:checked", "--fqdn-focus", "a ticked selection box's fill"},
		{"input.selBox:indeterminate", "--fqdn-focus", "the header box, some selected"},
		{"input.selBox", "--fqdn-focus-edge", "a selection box's edge"},
		{".ui.form input:not([type=\"checkbox\"]):not([readonly]):focus", "--fqdn-focus", "a focused field"},
		{".ui.button:not(.basic):not(.green):not(.blue):not(.red):not(:disabled):hover", "--fqdn-ring-on-grey", "a hovered grey button"},
	} {
		if found, _ := find(c.sel, c.colour); !found {
			t.Errorf("%s: no rule paints %s with %s", c.why, c.sel, c.colour)
		}
	}
	// Zoraxy's dark sheet takes a focused basic button's border off: the
	// panel never overrides it (an unmeasured colour, !important). The edge
	// it draws instead is an inset ring, not important, measured.
	for _, r := range rules {
		for _, x := range r.sels {
			// The only borders drawn on focus are the six action buttons' own,
			// in dark: a border drawn in light, where a basic button has none
			// at rest, grew it by 2 px (measured on v3.3.5).
			if strings.Contains(x, ":focus") && strings.Contains(r.body, "--button_border_color") && !regexp.MustCompile(`^body\.darkTheme #[A-Za-z]+:focus$`).MatchString(x) {
				t.Errorf("%s repaints a focused button with Zoraxy's --button_border_color", x)
			}
			if strings.Contains(x, ":focus:not(:hover)") && strings.Contains(r.body, "!important") {
				t.Errorf("%s: the mouse-focused edge must not be important", x)
			}
			// the keyboard's selected item has a cue of its own: no rule hides it under the pointer
			if strings.Contains(x, ":not(:hover) > .item.selected") {
				t.Errorf("%s hides the keyboard's selected item while the pointer is in the menu", x)
			}
		}
	}
	// Quiet cues: no menu item wears a box ring, no
	// trigger, picker or basic button a ring of 2px on hover or while open,
	// and the keyboard's outline is one 2px line 1px out.
	for _, r := range rules {
		for _, x := range r.sels {
			if strings.Contains(x, ".dropdown") && strings.Contains(x, ".item") && strings.Contains(x, ".menu") && strings.Contains(r.body, "inset 0 0 0") {
				t.Errorf("%s draws a box ring around a menu item", x)
			}
			if (strings.Contains(x, ".active") || strings.Contains(x, "aria-expanded") || strings.HasSuffix(x, ":hover")) &&
				(strings.Contains(x, ".basic") || strings.Contains(x, "fqdnSelect") || strings.Contains(x, "fqdnPicker")) &&
				!strings.Contains(x, ".red") && !strings.Contains(x, ".green") && !strings.Contains(x, ".label") && strings.Contains(r.body, "0 0 0 2px") {
				t.Errorf("%s: a 2px ring on hover or while open", x)
			}
		}
	}
	if !strings.Contains(css, "outline: 2px solid var(--fqdn-focus, #1678c2); outline-offset: 1px;") {
		t.Error("the keyboard's outline is not one 2px line in --fqdn-focus, offset 1px")
	}
	// The selection box's tick and dash are SVG strokes in the colours the
	// guard measures as "checkmark": white in light, #121214 in dark.
	for _, c := range []struct{ sel, stroke string }{
		{"html body:not(.darkTheme) .ui.table .selCell .selHit input.selBox:checked", "stroke='%23ffffff'"},
		{"html body:not(.darkTheme) .ui.table .selCell .selHit input.selBox:indeterminate", "stroke='%23ffffff'"},
		{"html body.darkTheme .ui.table .selCell .selHit input.selBox:checked", "stroke='%23121214'"},
		{"html body.darkTheme .ui.table .selCell .selHit input.selBox:indeterminate", "stroke='%23121214'"},
	} {
		ok := false
		for _, r := range rules {
			for _, x := range r.sels {
				if x == c.sel && strings.Contains(r.body, c.stroke) {
					ok = true
				}
			}
		}
		if !ok {
			t.Errorf("no rule %s draws its mark with %s", c.sel, c.stroke)
		}
	}
	// A selection box clicked with the pointer takes the focus (so Esc
	// clears its table) but shows no keyboard outline: Chrome counts that
	// scripted focus as :focus-visible. The class goes at the next key.
	if !strings.Contains(css, "input.selBox:focus-visible:not(.selPointer)") ||
		!strings.Contains(all, `if (ev.detail > 0) $(document.activeElement).filter("input.selBox").addClass("selPointer");`) ||
		!strings.Contains(all, `$(document).on("keydown", "input.selPointer", function () { $(this).removeClass("selPointer"); });`) {
		t.Error("a selection box clicked with the pointer draws the keyboard's outline")
	}
	// One current item in a menu: the pointer's item becomes the keyboard's.
	if !strings.Contains(all, `$(document).on("mouseenter", ".ui.dropdown > .menu > .item:not(.disabled)", function () {`) ||
		!strings.Contains(all, `$(this).addClass("selected").siblings(".item.selected").removeClass("selected");`) {
		t.Error("hovering a menu item no longer makes it the selected one: two items can look current")
	}
	// A menu trigger's tooltip covered its own open menu: the ⋯ carry an
	// aria-label and no title.
	for _, m := range regexp.MustCompile(`<div class="ui [^"]*dropdown button rowMenu[^>]*`).FindAllString(all, -1) {
		if strings.Contains(m, "title=") {
			t.Errorf("a ⋯ trigger still has a title tooltip: %s", m)
		}
	}
	// One keyboard outline for every button: the green, the basic red and the
	// selection bar's buttons no longer carry a --fqdn-press outline of their own.
	if strings.Contains(css, "outline: 2px solid var(--fqdn-press") {
		t.Error("a button still draws its keyboard outline in --fqdn-press, not the measured --fqdn-focus")
	}
}

// The grey ring on hover is for Fomantic's plain grey button only, whose
// fill (#e0e1e2) is the same on both themes; it excludes basic, green, blue
// and red. Any other coloured Fomantic button would wear it on its own
// fill, unmeasured, so the panel draws none.
func TestNoUnmeasuredColouredButtons(t *testing.T) {
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`class="ui [^"]*\b(orange|teal|primary|secondary|positive|negative|yellow|olive|violet|purple|pink|brown|grey|black)\b[^"]*\bbuttons?\b`)
	for _, e := range entries {
		b, _ := content.ReadFile("www/" + e.Name())
		for _, m := range re.FindAllString(string(b), -1) {
			t.Errorf("%s: %s is a coloured Fomantic button the hover rings do not measure", e.Name(), m)
		}
	}
}

// No menu opens because the focus came back to its trigger. The dialog
// gives the focus back to the control that opened it; Fomantic's default
// showOnFocus then reopened the attach picker after a Cancel.
// Every dropdown the panel initialises turns it off, and one
// that can be opened from the keyboard opens on Enter and Space itself.
func TestNoMenuReopensWhenFocusReturns(t *testing.T) {
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatal(err)
	}
	inits := 0
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".js") {
			continue
		}
		b, _ := content.ReadFile("www/" + e.Name())
		src := string(b)
		for _, loc := range regexp.MustCompile(`\.dropdown\(\{`).FindAllStringIndex(src, -1) {
			inits++
			// the object literal, to its closing "});"
			body := src[loc[1]:]
			if i := strings.Index(body, "\n    });"); i >= 0 {
				body = body[:i]
			}
			if j := strings.Index(body, "\n        });"); j >= 0 && !strings.Contains(body[:j], "showOnFocus") {
				body = body[:j]
			}
			if !strings.Contains(body, "showOnFocus: false") {
				t.Errorf("%s: a dropdown initialised without showOnFocus: false opens when the focus returns to it:\n%s", e.Name(), body)
			}
		}
	}
	if inits < 3 {
		t.Errorf("found %d dropdown inits, want the row menus', the attach picker's and the selects' (3)", inits)
	}
	body := funcBody(t, appJS(t), "populateAttachDropdown")
	if !regexp.MustCompile(`\$\("#attachSelect"\)\.on\("keydown"`).MatchString(appJS(t)) {
		t.Errorf("the attach picker no longer opens on Enter and Space from the keyboard:\n%s", body)
	}
}

// The tables' separators in dark: Fomantic draws a cell's top and left
// edges in rgba(34,36,38,.1), which vanishes on the dark cell (#2a2a2d), so
// the body had no row and no column lines; Zoraxy
// does not repaint them. They take Zoraxy's own --divider_color,
// header and body alike; colour only, so no row grows.
func TestDarkTableSeparatorsUseZoraxysDivider(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, want := range []string{
		"html body.darkTheme .ui.table > tbody > tr > td { border-top-color: var(--divider_color, #3e3e42); }",
		"html body.darkTheme .ui.celled.table > thead > tr > th, html body.darkTheme .ui.celled.table > tbody > tr > td { border-left-color: var(--divider_color, #3e3e42); }",
		"html body.darkTheme .ui.table > thead > tr > th { border-bottom-color: var(--divider_color, #3e3e42); }",
	} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	if regexp.MustCompile(`(?s)darkTheme \.ui\.(celled\.)?table >[^{]*\{[^}]*border-(top|left|bottom)(-width)?:`).MatchString(css) {
		t.Error("a dark separator rule changes a border's width, which moves the rows")
	}
}

// "Rules without sources" redraws its menu, which dropped
// the keyboard focus. Every control the sidebar draws carries a data-focus
// key, and drawKeepingFocus (app.js) puts the focus back by that key after a redraw.
func TestSidebarKeepsFocusAcrossARedraw(t *testing.T) {
	out := runNavScript(t, `
const model = {rules:[{id:"r", name:"R", dot:"green", count:1}], idle:[{id:"i", name:"I", dot:"pending", count:""}], templates:[{id:"t", name:"T", usage:"unused"}]};
console.log(N.renderRuleItems(model, {kind:"rule", id:"r"}, false));
console.log(N.renderTemplateItems(model, {kind:"template", id:"t"}));`)
	for _, want := range []string{`class="item navIdleToggle" href="#" role="button" data-focus="nav:idle"`,
		`href="#rule/r" data-focus="nav:#rule/r"`, `href="#template/t" data-focus="nav:#template/t"`} {
		if !strings.Contains(out, want) {
			t.Errorf("sidebar lacks %q:\n%s", want, out)
		}
	}
	// The sidebar is redrawn through app.js drawKeepingFocus, the one
	// focus-keeping helper (TestEveryFocusableInTheRuleHeaderAndTabsHasAFocusKey).
	body := funcBody(t, appJS(t), "drawKeepingFocus")
	for _, want := range []string{`getAttribute("data-focus")`, `trigger("focus")`} {
		if !strings.Contains(body, want) {
			t.Errorf("drawKeepingFocus does not restore the focus (%q):\n%s", want, body)
		}
	}
}

// Narrow frames: below 760 px the layout's own media rule stacks the columns
// (Semantic's stackable grid would stack at 767 and keep the whole sidebar);
// the sidebar is a compact Rules / Templates / Settings / Import switcher; every table sits in its own scroll box.
func TestNarrowFrameLayout(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	for _, want := range []string{
		`<div class="ui grid fqdnLayout">`, `@media (max-width: 759.98px)`,
		`id="navSwitchRules" aria-expanded="false" aria-controls="navRules"`,
		`id="navSwitchTemplates" aria-expanded="false" aria-controls="navTemplates"`,
		`href="#settings" id="navSwitchSettings"`,
		`<div id="tabSources" data-sel-table="rule">`, `<div class="templateOnly" data-sel-table="template"`,
		`.tableScroll.overflowing { overflow-x: auto; }`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	if strings.Contains(page, `class="ui stackable grid"`) {
		t.Error("the layout is still Semantic's stackable grid")
	}
	entries := runEntriesModule(t, `console.log(E.renderEntries(fixture));`)
	if !strings.Contains(entries, `<div class="tableScroll"><table class="ui unstackable basic celled compact table entriesTable">`) {
		t.Errorf("the entries table is not in its own scroll box:\n%s", entries)
	}
	app := appJS(t)
	if !strings.Contains(funcBody(t, app, "markScrollingTables"), `classList.toggle("overflowing"`) || !strings.Contains(app, "startTableScrollMarks();") {
		t.Error("app.js does not mark the tables wider than their box")
	}
	r, _ := content.ReadFile("www/router.js")
	// The footer's countdown asks for its two numbers, not for the whole model.
	if b := funcBody(t, string(r), "renderNavFooter"); !strings.Contains(b, "syncTiming(stateCache, ") || strings.Contains(b, "navModel(") {
		t.Errorf("the countdown recomputes the sidebar every second:\n%s", b)
	}
}

// What the browser check at 400 px found: a row menu opened
// downward out of a scrolling table's box and was cut off, the visually hidden
// "Actions" escaped the box and widened the whole page, the link to the page
// already shown left the compact list open, and the menu's question was 8.6 px.
// Each is a line of CSS or wiring a reader can miss; the browser saw them.
func TestNarrowFrameFindingsStayFixed(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	for _, want := range []string{
		`.tableScroll { position: relative; }`,
		`body .ui.table .rowMenu.ui.dropdown .menu > .header { text-transform: none; white-space: normal; max-width: 22em; font-size: 0.92857143rem; }`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %q", want)
		}
	}
	app := appJS(t)
	menus := funcBody(t, app, "initRowMenus")
	if !strings.Contains(menus, `$dd.closest(".tableScroll")`) || !strings.Contains(menus, `context: $box.length ? $box : window`) {
		t.Errorf("row menus are not measured against their table's box:\n%s", menus)
	}
	// No menu turns into its confirmation any more: Remove and Detach ask in
	// the dialog (TestRowMenuConfirmationsAreDialogs).
	if strings.Contains(funcBody(t, app, "rowMenuChoice"), `$dd.find(".menu").html(`) {
		t.Error("a row menu still redraws itself into a confirmation")
	}
	r, _ := content.ReadFile("www/router.js")
	start := funcBody(t, string(r), "startRouter")
	if !strings.Contains(start, `$("#navRules, #navTemplates").on("click", "a.navRule, a.navTemplate"`) || !strings.Contains(start, `to.kind !== currentRoute.kind || to.id !== currentRoute.id`) {
		t.Errorf("the compact list does not close on the link to the page already shown:\n%s", start)
	}
}

// --- copy, save as template and unpack from the menus ------

func runCopyScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const C = require("./www/copy.js");
const P = require("./www/preview.js");
const S = require("./www/sources.js");
`+body)
}

// A copy report in the five groups of the brief, in its order: what will be
// added, by kind; what is already there; the note conflicts; what was skipped
// with its reason; the notes shortened. Templates and providers are named.
func TestCopyReportRendersEveryGroup(t *testing.T) {
	out := runCopyScript(t, `
const report = {
  added: {templates:["t1"], fqdns:[{name:"vpn.example.net"}], providers:["cloudflare"], static:[{cidr:"192.0.2.0/24", note:"office"}]},
  already_present: {templates:[], fqdns:[{name:"old.example.net"}], providers:[], static:[{cidr:"198.51.100.7/32", note:""}]},
  note_conflicts: [{kind:"static", value:"198.51.100.7/32", kept:"home", discarded:"house"}],
  skipped: [{entry:"203.0.113.*", reason:"not an address or CIDR"}],
  shortened_notes: ["192.0.2.0/24"],
};
const opts = {templateName: id => id === "t1" ? "Lavoro" : id, providerName: id => id === "cloudflare" ? "Cloudflare" : id};
console.log(P.renderCopyReport(report, opts));
console.log("---");
console.log(P.renderPreview({revision:"r", no_whitelist_change:true, rules:[], copy:report}, opts));`)
	parts := strings.SplitN(out, "---", 2)
	rep, prev := parts[0], parts[1]
	order := []string{"Will be added (4)", "Lavoro", "vpn.example.net", "Cloudflare", "192.0.2.0/24", "office",
		"Already there (2)", "old.example.net", "198.51.100.7/32",
		"kept «home», dropped «house»",
		"Skipped (1)", "203.0.113.*", "not an address or CIDR",
		"Notes shortened (1)"}
	last := -1
	for _, want := range order {
		i := strings.Index(rep[last+1:], want)
		if i < 0 {
			t.Fatalf("report lacks %q after position %d:\n%s", want, last, rep)
		}
		last += 1 + i
	}
	for _, kind := range []string{"Template", "FQDN", "Provider", "Static"} {
		if !strings.Contains(rep, kind) {
			t.Errorf("report does not name the kind %s:\n%s", kind, rep)
		}
	}
	if strings.Contains(rep, "Nothing to add") {
		t.Errorf("a report that adds something says nothing to add:\n%s", rep)
	}
	// Appended to the preview, under its headline.
	no, will := strings.Index(prev, "<b>The whitelist stays the same.</b>"), strings.Index(prev, "Will be added")
	if no < 0 || will < 0 || no > will {
		t.Errorf("the no-whitelist-change headline must come first, then the report:\n%s", prev)
	}
	// Nothing added: said, and the empty groups are not drawn.
	out = runCopyScript(t, `
const empty = {templates:[], fqdns:[], providers:[], static:[]};
console.log(P.renderCopyReport({added:empty, already_present:empty, note_conflicts:[], skipped:[], shortened_notes:[]}, {}));
console.log("---");
console.log(P.renderPreview({revision:"r", no_whitelist_change:true, rules:[]}, {}));`)
	parts = strings.SplitN(out, "---", 2)
	if !strings.Contains(parts[0], "Nothing to add") {
		t.Errorf("an empty report does not say nothing to add:\n%s", parts[0])
	}
	for _, gone := range []string{"Already there", "Skipped", "Notes shortened", "kept «"} {
		if strings.Contains(parts[0], gone) {
			t.Errorf("an empty report draws %q:\n%s", gone, parts[0])
		}
	}
	if strings.Contains(parts[1], "Will be added") || strings.Contains(parts[1], "Nothing to add") {
		t.Errorf("a preview without a copy report draws one:\n%s", parts[1])
	}
}

func TestCopyReportEscapes(t *testing.T) {
	out := runCopyScript(t, `
const x = "<img src=x onerror=y>";
const report = {
  added: {templates:["<b>t</b>"], fqdns:[{name:x}], providers:[x], static:[{cidr:x, note:x}]},
  already_present: {templates:[x], fqdns:[{name:x}], providers:[x], static:[{cidr:x, note:x}]},
  note_conflicts: [{kind:"static", value:x, kept:x, discarded:x}],
  skipped: [{entry:x, reason:x}],
  shortened_notes: [x],
};
console.log(P.renderCopyReport(report, {templateName: id => id, providerName: id => id}));
console.log(P.renderCopyReport(report, {}));`)
	for _, bad := range []string{"<img", "<b>t"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q:\n%s", bad, out)
		}
	}
	if !strings.Contains(out, "&lt;img src=x onerror=y&gt;") || !strings.Contains(out, "&lt;b&gt;t&lt;/b&gt;") {
		t.Errorf("escaped values missing:\n%s", out)
	}
}

// A template row's ⋯ offers Unpack here beside Open and Detach, on a rule
// and on a parent template's page alike; a missing template can only be
// detached. Its preview is its confirmation, so the menu asks nothing.
func TestRowActionsOfferUnpackHere(t *testing.T) {
	out := runCopyScript(t, `
console.log("labels " + S.rowActions("template", false).map(a => a.label).join(","));
console.log("missing " + S.rowActions("template", true).map(a => a.value).join(","));
console.log("pick " + JSON.stringify([S.rowMenuPick("unpack", null, false), S.rowMenuPick("unpack", null, true)]));
console.log("rule " + JSON.stringify(C.unpackRequest("t1", "Lavoro", {rule_id:"r1"}, "Ufficio")));
console.log("tpl " + JSON.stringify(C.unpackRequest("t1", "Lavoro", {template_id:"p1"}, "Partner")));
console.log("label " + C.previewConfirmLabel("unpack") + "|" + C.previewConfirmLabel("attach"));`)
	for _, want := range []string{
		"labels Open,Detach,Unpack here",
		"missing detach",
		`pick [{"run":"unpack"},{"run":"unpack"}]`,
		`rule {"op":"unpack","params":{"rule_id":"r1","id":"t1"},"endpoint":"./api/template/unpack","title":"Unpack «Lavoro» into «Ufficio»"}`,
		`tpl {"op":"unpack","params":{"template_id":"p1","id":"t1"},"endpoint":"./api/template/unpack","title":"Unpack «Lavoro» into «Partner»"}`,
		"label Unpack here|Confirm",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The template page's ⋯: Rename, Unpack everywhere, Delete; a refused
// Delete offers Unpack everywhere, which opens its preview.
func TestTemplatePageActionsOfferUnpackEverywhere(t *testing.T) {
	out := runCopyScript(t, `
console.log("labels " + S.rowActions("templatePage", false).map(a => a.label).join(","));
console.log("pick " + JSON.stringify(S.rowMenuPick("unpack_all", null, true)));
console.log("req " + JSON.stringify(C.unpackAllRequest({id:"t1", name:"Lavoro"})));
console.log("label " + C.previewConfirmLabel("unpack_all"));`)
	for _, want := range []string{
		"labels Rename,Export,Unpack everywhere and delete,Delete",
		`pick {"run":"unpack_all"}`,
		`req {"op":"unpack_all","params":{"id":"t1"},"endpoint":"./api/template/unpack-all","title":"Unpack Lavoro everywhere"}`,
		"label Unpack everywhere and delete",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	// Wiring: the refusal's dialog has the button, and it opens the preview.
	del := funcBody(t, appJS(t), "deleteTemplate")
	for _, want := range []string{`"Unpack everywhere and delete", () => unpackEverywhere(tpl.id),`} {
		if !strings.Contains(del, want) {
			t.Errorf("wiring: the delete refusal lacks %s:\n%s", want, del)
		}
	}
	if !strings.Contains(funcBody(t, appJS(t), "unpackEverywhere"), "unpackAllRequest(") {
		t.Error("wiring: unpackEverywhere does not preview through unpackAllRequest")
	}
}

// The copy picker offers every Zoraxy rule except the one on screen, and
// never a template (the panel's targets for copy are rules only).
func TestCopyPickerExcludesThisRule(t *testing.T) {
	out := runCopyScript(t, `
const rules = [{id:"r1", name:"Ufficio"}, {id:"r2", name:"Casa"}, {id:"r3", name:""}];
console.log(JSON.stringify(C.copyPickerChoices(rules, "r1")));
console.log(JSON.stringify(C.copyPickerChoices([{id:"r1", name:"Ufficio"}], "r1")));
console.log(C.copyDialogHTML("copy_sources", C.copyPickerChoices([{id:"r1", name:"Ufficio"}], "r1")));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if lines[0] != `[{"id":"r2","name":"Casa"},{"id":"r3","name":"r3"}]` {
		t.Errorf("choices = %s", lines[0])
	}
	if lines[1] != `[]` {
		t.Errorf("choices with one rule = %s", lines[1])
	}
	if !strings.Contains(out, "No other rule") || strings.Contains(out, "<select") {
		t.Errorf("no other rule: the picker should say so and offer nothing:\n%s", out)
	}
}

// What the copy dialogs send and when Confirm is offered: a choice is needed
// before a preview; a preview that would add nothing cannot be confirmed (an
// empty change is never saved); the confirmation carries the preview's
// entries fingerprint when it has one.
func TestCopyDialogDecisions(t *testing.T) {
	out := runCopyScript(t, `
const empty = {templates:[], fqdns:[], providers:[], static:[]};
const report = (added) => ({added: Object.assign({}, empty, added), already_present: empty, note_conflicts:[], skipped:[], shortened_notes:[]});
console.log("p " + JSON.stringify([
  C.copyParams("copy_sources", "r1", {from:"r2"}),
  C.copyParams("copy_manual", "r1", {from:"r2"}),
  C.copyParams("copy_sources", "r1", {from:""}),
  C.copyParams("template_from_rule", "r1", {name:"  Lavoro  ", withManual:false}),
  C.copyParams("template_from_rule", "r1", {name:"Lavoro", withManual:true}),
  C.copyParams("template_from_rule", "r1", {name:"   "}),
]));
console.log("ok " + [
  C.copyConfirmable({copy: report({fqdns:[{name:"a.example.net"}]})}),
  C.copyConfirmable({copy: report({})}),
  C.copyConfirmable({copy: report({static:[{cidr:"192.0.2.1/32", note:""}]})}),
  C.copyConfirmable(null),
  C.copyConfirmable({}),
].join(","));
console.log("c " + JSON.stringify([
  C.copyConfirmParams({rule_id:"r1", from_rule:"r2"}, {revision:"x", entries:"abc"}),
  C.copyConfirmParams({rule_id:"r1", from_rule:"r2"}, {revision:"x"}),
]));
console.log("ops " + ["copy_sources", "copy_manual", "template_from_rule"].map(op => C.COPY_OPS[op].endpoint).join(","));`)
	for _, want := range []string{
		`p [{"rule_id":"r1","from_rule":"r2"},{"rule_id":"r1","from_rule":"r2"},null,` +
			`{"rule_id":"r1","name":"Lavoro"},{"rule_id":"r1","name":"Lavoro","with_manual":"1"},null]`,
		"ok true,false,true,false,false",
		`c [{"rule_id":"r1","from_rule":"r2","entries":"abc"},{"rule_id":"r1","from_rule":"r2"}]`,
		"ops ./api/copy/sources,./api/copy/manual,./api/template/from-rule",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The rule's ⋯ holds Bring in (two copies) and Reuse (save as template), as
// in the agreed layout. Every focusable element of
// the menu and of the copy dialogs carries a data-focus key, and every value
// is escaped.
func TestRuleMenuAndCopyDialogsHaveFocusKeys(t *testing.T) {
	out := runCopyScript(t, `
console.log(C.ruleMenuHTML());
const choices = C.copyPickerChoices([{id:"r1", name:"Ufficio"}, {id:'r"2', name:"<b>Casa</b>"}], "r1");
["copy_sources", "copy_manual", "template_from_rule"].forEach(op => console.log(C.copyDialogHTML(op, choices)));`)
	order := []string{"Bring in", "Add sources from another rule…", "Add another rule's manual entries as statics…", "Reuse", "Save as template…", "Export this rule"}
	last := -1
	for _, want := range order {
		i := strings.Index(html.UnescapeString(out[last+1:]), want)
		if i < 0 {
			t.Fatalf("lacks %q in order:\n%s", want, out)
		}
		last += 1 + i
	}
	for _, want := range []string{`data-value="copy_sources"`, `data-value="copy_manual"`, `data-value="template_from_rule"`, `data-value="export_rule"`,
		"Include this rule's manual entries", `value="r&quot;2"`, "&lt;b&gt;Casa&lt;/b&gt;"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<b>Casa") || strings.Contains(out, `"r"2"`) {
		t.Errorf("unescaped value:\n%s", out)
	}
	// The pick is a selectHTML dropdown: its box takes the focus, its
	// hidden input never does.
	if !strings.Contains(out, `class="ui selection dropdown fqdnSelect"`) {
		t.Errorf("the copy dialog's picker is not a styled dropdown:\n%s", out)
	}
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	kinds := map[string]bool{}
	for _, tag := range tags {
		if strings.Contains(tag, `type="hidden"`) {
			continue
		}
		kinds[strings.Fields(strings.TrimPrefix(tag, "<"))[0]] = true
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	for _, k := range []string{"div", "input", "button"} {
		if !kinds[k] {
			t.Errorf("the fixture draws no <%s>; this guard no longer covers it", k)
		}
	}
}

// Wiring only: the rule's ⋯ has its place in the header (rule pages only),
// copy.js loads before app.js, the copy dialog previews and confirms through
// the shared helpers with the preview's revision and entries, Confirm waits
// for a preview that adds something, Save as template opens the new
// template's page, and a row's Unpack here previews through unpackRequest.
func TestCopyAndUnpackWiring(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	if !regexp.MustCompile(`<div class="ruleOnly ruleMenuSlot" id="ruleMenuSlot"[^>]*></div>`).MatchString(page) {
		t.Error("index.html has no rule-only slot for the rule's ⋯ in the header")
	}
	if strings.Index(page, `id="ruleMenuSlot"`) > strings.Index(page, `id="pageHeading"`)+2000 || strings.Index(page, `id="ruleMenuSlot"`) < strings.Index(page, `class="pageHeader"`) {
		t.Error("the rule's ⋯ is not in the page header")
	}
	if p := strings.Index(page, `src="./copy.js"`); p < 0 || p > strings.Index(page, `src="./app.js"`) || p < strings.Index(page, `src="./html.js"`) {
		t.Error("./copy.js must load after ./html.js and before ./app.js")
	}
	app := appJS(t)
	if !strings.Contains(app, `$("#ruleMenuSlot").html(ruleMenuHTML())`) || !strings.Contains(app, `initRowMenus($("#ruleMenuSlot"))`) {
		t.Error("wiring: the rule's ⋯ is not drawn once and initialised as a row menu")
	}
	open := funcBody(t, app, "openCopyDialog")
	for _, want := range []string{"copyPickerChoices(rulesCache, currentRule)", "copyDialogHTML(", `$("#dialogConfirmBtn").prop("disabled", true)`} {
		if !strings.Contains(open, want) {
			t.Errorf("wiring: openCopyDialog lacks %s:\n%s", want, open)
		}
	}
	prev := funcBody(t, app, "copyPreviewWhole")
	for _, want := range []string{`apiPost("./api/preview"`, "copyParams(", "renderPreview(", "seq !== copyFlow", "pickItems(", "pickDefault(items, keep"} {
		if !strings.Contains(prev, want) {
			t.Errorf("wiring: copyPreviewWhole lacks %s:\n%s", want, prev)
		}
	}
	if !strings.Contains(funcBody(t, app, "updateCopyConfirm"), "copyConfirmable(flow.preview)") {
		t.Error("wiring: Confirm does not wait for a preview that adds something")
	}
	// A 409 offers Review again, which previews the whole copy anew keeping
	// the ticks (the copy dialogs no longer close on it).
	conf := funcBody(t, app, "copyConfirm")
	for _, want := range []string{"confirmOrReview(", "copyConfirmParams(", "preview.revision", `navigateTo({ kind: "template", id: resp.id })`, "copyPreviewWhole(flow.pick)"} {
		if !strings.Contains(conf, want) {
			t.Errorf("wiring: copyConfirm lacks %s:\n%s", want, conf)
		}
	}
	changed := funcBody(t, app, "copyPickerChanged")
	if !strings.Contains(changed, "copyFlow.preview = null") || !strings.Contains(changed, "copyFlow.pick = null") || !strings.Contains(changed, "updateCopyConfirm()") {
		t.Error("wiring: changing the picker leaves the old preview, or its list, confirmable")
	}
	// A changed tick: debounced, the stale answer dropped, Confirm waiting.
	tick := funcBody(t, app, "copyPickChanged")
	for _, want := range []string{"PICK_DEBOUNCE_MS", "seq !== flow.seq", "flow.preview = null", "pickParams(flow.op", "flow.params = params"} {
		if !strings.Contains(tick, want) {
			t.Errorf("wiring: copyPickChanged lacks %s:\n%s", want, tick)
		}
	}
	if !strings.Contains(app, "const PICK_DEBOUNCE_MS = 300;") {
		t.Error("wiring: the pick is not previewed after 300 ms")
	}
	if !strings.Contains(funcBody(t, app, "confirmOrReview"), "done(resp)") {
		t.Error("wiring: confirmOrReview does not hand the answer to done (Save as template needs the new id)")
	}
	choice := funcBody(t, app, "rowMenuChoice")
	for _, want := range []string{"unpackRequest(", "openCopyDialog(", "unpackEverywhere("} {
		if !strings.Contains(choice, want) {
			t.Errorf("wiring: rowMenuChoice lacks %s:\n%s", want, choice)
		}
	}
	if !strings.Contains(funcBody(t, app, "openPreview"), "previewConfirmLabel(op)") {
		t.Error("wiring: a preview's Confirm is not labelled by its op")
	}
}

// Each operation words its report: a copy's sources are not the whitelist's
// "Added", Save as template saves rather than adds, and its empty result says
// the rule has nothing to save. Unpack everywhere lists a source once, with
// how many users receive it.
func TestCopyReportWordsEachOperation(t *testing.T) {
	out := runCopyScript(t, `
const empty = {templates:[], fqdns:[], providers:[], static:[]};
const none = {added:empty, already_present:empty, note_conflicts:[], skipped:[], shortened_notes:[]};
const one = Object.assign({}, none, {added:{templates:[], fqdns:[], providers:[], static:[{cidr:"10.70.0.8/32", note:"VPN"}]}});
for (const op of ["copy_sources", "copy_manual", "template_from_rule", "unpack"]) {
  console.log(op + " NONE " + P.renderCopyReport(none, {op}));
  console.log(op + " ONE " + P.renderCopyReport(one, {op}));
}
const twice = Object.assign({}, none, {added:{templates:[], fqdns:[{name:"a.example.net"}], providers:[], static:[{cidr:"10.70.0.8/32", note:"VPN"}, {cidr:"10.70.0.8/32", note:"VPN"}]}});
console.log("ALL " + P.renderCopyReport(twice, {op:"unpack_all"}));
console.log("COPY " + P.renderCopyReport(twice, {op:"copy_sources"}));`)
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if i := strings.Index(l, " "); i > 0 {
			rest := l[i+1:]
			if j := strings.Index(rest, " "); j > 0 {
				lines[l[:i]+" "+rest[:j]] = rest[j+1:]
			} else {
				lines[l[:i]] = rest
			}
		}
	}
	want := map[string]string{
		"copy_sources NONE":       "Every source of that rule is already here",
		"copy_sources ONE":        "Sources to add (1)",
		"copy_manual NONE":        "Every manual entry of that rule is already here, or was skipped",
		"copy_manual ONE":         "Statics to add (1)",
		"template_from_rule NONE": "Nothing to save.",
		"template_from_rule ONE":  "Saved in the template (1)",
		"unpack NONE":             "Nothing to move.",
		"unpack ONE":              "Moving here (1)",
	}
	for k, w := range want {
		if !strings.Contains(lines[k], w) {
			t.Errorf("%s lacks %q:\n%s", k, w, lines[k])
		}
	}
	if strings.Contains(lines["template_from_rule NONE"], "Nothing to add") || strings.Contains(lines["template_from_rule ONE"], "Will be added") {
		t.Errorf("Save as template speaks of adding:\n%s\n%s", lines["template_from_rule NONE"], lines["template_from_rule ONE"])
	}
	all := strings.SplitN(out, "ALL ", 2)[1]
	all = strings.SplitN(all, "\n", 2)[0]
	if !strings.Contains(all, "Moving to its users (2)") || strings.Count(all, "10.70.0.8/32") != 1 || !strings.Contains(all, "to 2 users") {
		t.Errorf("unpack everywhere does not collapse a source its users share:\n%s", all)
	}
	copyLine := strings.SplitN(strings.SplitN(out, "COPY ", 2)[1], "\n", 2)[0]
	if strings.Count(copyLine, "10.70.0.8/32") != 2 || strings.Contains(copyLine, "users") {
		t.Errorf("only unpack everywhere collapses:\n%s", copyLine)
	}
}

// Unpack here names where the sources go; the name is escaped.
func TestUnpackIntroNamesTheTarget(t *testing.T) {
	out := runCopyScript(t, `
console.log(C.unpackIntro("unpack", "<i>Ufficio</i>"));
console.log(C.unpackIntro("unpack", ""));
console.log(C.unpackIntro("unpack_all", "x"));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if !strings.Contains(lines[0], "<b>&lt;i&gt;Ufficio&lt;/i&gt;</b>'s own") || strings.Contains(lines[0], "this page") {
		t.Errorf("the intro does not name the target:\n%s", lines[0])
	}
	if !strings.Contains(lines[1], "this page's own") {
		t.Errorf("without a name the intro does not fall back to this page:\n%s", lines[1])
	}
	if !strings.Contains(lines[2], "every rule and template that uses it") {
		t.Errorf("unpack everywhere intro changed:\n%s", lines[2])
	}
}

// A refused delete lists the users by name in place of the server's in-use
// sentence (which names them by id), and offers unpacking as the other way
// out. Any other refusal is still shown as the server said it.
func TestDeleteRefusalNamesUsersAndOffersUnpack(t *testing.T) {
	out := runTemplatePageScript(t, `
const refs = [{kind:"rule", id:"0f3c-uuid", name:"Partners"}];
console.log(P.renderDeleteRefusal('template "Contractors" is still used by rule "0f3c-uuid": detach it first', refs));
console.log(P.renderDeleteRefusal('the whitelist listing failed', refs));
console.log(P.renderDeleteRefusal('template "Contractors" is still used by rule "0f3c-uuid": detach it first', []));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if strings.Contains(lines[0], "still used by rule") || strings.Contains(lines[0], "detach it first") {
		t.Errorf("the in-use refusal still shows the server's ids:\n%s", lines[0])
	}
	for _, w := range []string{">Partners</a>", "or unpack it everywhere", "no whitelist change"} {
		if !strings.Contains(lines[0], w) {
			t.Errorf("the refusal lacks %q:\n%s", w, lines[0])
		}
	}
	if !strings.Contains(lines[1], "the whitelist listing failed") || !strings.Contains(lines[1], ">Partners</a>") {
		t.Errorf("another refusal is hidden:\n%s", lines[1])
	}
	if !strings.Contains(lines[2], "detach it first") {
		t.Errorf("with no users known the server's words are hidden:\n%s", lines[2])
	}
}

// The toast of a refused delete shows the same names as the dialog, never the
// rule ids the server's sentence carries. Plain text: notify() escapes it.
func TestDeleteRefusalToastNamesRulesNotIds(t *testing.T) {
	out := runTemplatePageScript(t, `
const refs = [{kind:"rule", id:"0f3c-uuid", name:"Partners"}, {kind:"template", id:"t_2", name:"Staff"}];
const inUse = 'template "Contractors" is still used by rule "0f3c-uuid", template "Staff": detach it first';
console.log(P.deleteRefusalToast(inUse, refs));
console.log(P.deleteRefusalToast('the whitelist listing failed', refs));
console.log(P.deleteRefusalToast(inUse, []));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if strings.Contains(lines[0], "0f3c-uuid") || !strings.Contains(lines[0], "Partners") || !strings.Contains(lines[0], "Staff") {
		t.Errorf("the toast does not name the users:\n%s", lines[0])
	}
	if lines[1] != "the whitelist listing failed" {
		t.Errorf("another refusal must pass through, got %q", lines[1])
	}
	if !strings.Contains(lines[2], "0f3c-uuid") {
		t.Errorf("with no names known the server's words stay, got %q", lines[2])
	}
	app := appJS(t)
	if !strings.Contains(funcBody(t, app, "deleteTemplate"), "deleteRefusalToast(") {
		t.Error("deleteTemplate does not use deleteRefusalToast")
	}
}

// darktheme.css takes a link's colour away inside the dialog, so the refusal's
// links carry a class and the sheet paints it with a measured --fqdn-link
// (light value as the fallback); the contrast guard's PAIRS measure it.
func TestRefusalLinksKeepAMeasuredColour(t *testing.T) {
	out := runTemplatePageScript(t, `console.log(P.renderDeleteRefusal("x", [{kind:"rule", id:"r1", name:"Partners"}]));`)
	if !strings.Contains(out, `<a class="refusalLink" href=`) {
		t.Errorf("the refusal link has no class to paint:\n%s", out)
	}
	page, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(page), "a.refusalLink { color: var(--fqdn-link, #0b5cad) !important;") {
		t.Error("index.html has no rule painting a.refusalLink with var(--fqdn-link, <light value>)")
	}
	if !strings.Contains(uiTestSource(t), `"--fqdn-link", ["panel", "cell"]`) {
		t.Error("the contrast guard's PAIRS do not measure --fqdn-link")
	}
}

func uiTestSource(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("ui_test.go")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// --- the Import / export page (www/io.js) ---------------------------

func runIOScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const IO = require("./www/io.js");
const P = require("./www/preview.js");
`+body)
}

// An import preview with every group of the report filled: templates with the
// three outcomes (one reached only through another template), the rule's
// three columns, a note conflict, settings changed, unchanged and refused,
// skipped values, a shortened note, and a whitelist diff.
const importPreviewFixture = `
const preview = {
  revision: "rev1", file_hash: "abc123", no_whitelist_change: false,
  rules: [{rule_id: "r2", added: ["198.51.100.4/32"], removed: [], entries_after: 5}],
  import: {
    templates: [
      {file_id: "t_bbbbbbbbbb", name: "Branch", outcome: "added", id: "t_bbbbbbbbbb", new_name: ""},
      {file_id: "t_aaaaaaaaaa", name: "Office", outcome: "copied", id: "t_cccccccccc", new_name: "Office (imported)"},
      {file_id: "t_dddddddddd", name: "Nested", outcome: "identical", id: "t_dddddddddd", new_name: ""},
    ],
    rule: {
      added: {templates: ["t_bbbbbbbbbb"], fqdns: [{name:"new.example.com"}], providers: ["cloudflare"], static: [{cidr: "198.51.100.4/32", note: "lab"}]},
      already_present: {templates: [], fqdns: [{name:"both.example.com"}], providers: [], static: [{cidr: "203.0.113.7/32", note: "mio"}]},
      note_conflicts: [{kind:"static", value:"203.0.113.7/32", kept: "mio", discarded: "tuo"}],
      skipped: [], shortened_notes: [],
    },
    kept: {templates: ["t_eeeeeeeeee"], fqdns: [{name:"own.example.com"}], providers: ["fastly"], static: []},
    settings: [
      {name: "interval_seconds", current: "60", file: "120", skipped: ""},
      {name: "grace_seconds", current: "0", file: "0", skipped: ""},
      {name: "dns_servers", current: "", file: "bad server", skipped: "invalid DNS server"},
    ],
    skipped: [{entry: "10.0.0.0/4", reason: "wider than /8"}],
    shortened_notes: ["192.0.2.9/32"],
  },
};
const opts = {
  ruleName: id => ({r2: "Ufficio"})[id] || null,
  templateName: id => ({t_eeeeeeeeee: "Local"})[id] || id,
  providerName: id => ({cloudflare: "Cloudflare", fastly: "Fastly"})[id] || id,
  directTemplates: ["t_bbbbbbbbbb", "t_aaaaaaaaaa"],
};
`

// The report in the brief's order: the whitelist outcome drawn by
// renderPreview first (20/12/2026), then templates and their outcomes, the
// rule's three columns by kind, note conflicts, settings, skipped values,
// shortened notes. A template the
// operator did not pick, brought because an imported one uses it, says so.
func TestImportReportRendersEveryGroup(t *testing.T) {
	out := runIOScript(t, importPreviewFixture+`
console.log(IO.renderImportReport(preview, opts));`)
	order := []string{
		"<b>Ufficio gains 1 address</b> (4 → 5 entries):", "198.51.100.4/32",
		"Templates (2)", "Branch", "added", "Office", "copied as «Office (imported)»",
		"Only in the file · added", "Only here · kept", "In both",
		"FQDNs", "+ new.example.com", "own.example.com", "both.example.com",
		"Statics", "+ 198.51.100.4/32", "lab", "203.0.113.7/32",
		"Providers", "+ Cloudflare", "Fastly",
		"Templates", "+ Branch", "Local",
		"kept «mio», dropped «tuo»",
		"Refresh every: 60 → 120 seconds", "DNS servers", "invalid DNS server",
		"Skipped (1)", "10.0.0.0/4", "wider than /8",
		"Notes shortened (1)", "192.0.2.9/32",
		"<details", "Already identical: 1 template and 1 setting", "Nested", "Keep last known IPs for: 0 seconds",
	}
	last := -1
	for _, want := range order {
		i := strings.Index(out[last+1:], want)
		if i < 0 {
			t.Fatalf("report lacks %q after position %d:\n%s", want, last, out)
		}
		last += 1 + i
	}
	// The closure is labelled: Nested was not among the rule's templates.
	nested := out[strings.Index(out, "Nested"):]
	nested = nested[:strings.Index(nested, "</li>")]
	if !strings.Contains(nested, "used by another imported template") {
		t.Errorf("a template brought through a reference is not labelled:\n%s", nested)
	}
	branch := out[strings.Index(out, "Branch"):]
	branch = branch[:strings.Index(branch, "</li>")]
	if strings.Contains(branch, "used by another imported template") {
		t.Errorf("a template the rule names is labelled as pulled in:\n%s", branch)
	}
	// The table's templates are named from the report (a copy's new id is not
	// in the state yet).
	if !strings.Contains(out, "<th") || strings.Contains(out, "+ t_bbbbbbbbbb") {
		t.Errorf("the rule's templates are not named from the report:\n%s", out)
	}

	// Scope templates: no rule table, no settings, no closure label.
	out = runIOScript(t, importPreviewFixture+`
const t = JSON.parse(JSON.stringify(preview));
t.import.rule = null; t.import.kept = null; t.import.settings = [];
console.log(IO.renderImportReport(t, Object.assign({}, opts, {directTemplates: null})));`)
	for _, gone := range []string{"Only in the file", "Refresh every", "used by another imported template"} {
		if strings.Contains(out, gone) {
			t.Errorf("a templates-only report draws %q:\n%s", gone, out)
		}
	}
	if !strings.Contains(out, "Templates (2)") {
		t.Errorf("a templates-only report lost its templates:\n%s", out)
	}
}

// A review of a file that brings nothing says so in one line, and folds what
// is identical; a list setting shows only the values that come and go.
func TestImportReviewSaysOnlyWhatChanges(t *testing.T) {
	out := runIOScript(t, `
const none = {templates: [], fqdns: [], providers: [], static: []};
const rep = (settings, o) => Object.assign({templates: [{file_id: "a", name: "Office", outcome: "identical", id: "a", new_name: ""}],
  rule: null, kept: null, settings: settings, skipped: [], shortened_notes: []}, o);
const set = (name, current, file, skipped) => ({name: name, current: current, file: file, skipped: skipped || ""});
const review = (imp, rules, st) => IO.renderImportBody(Object.assign({step: 3, fileName: "f", info: {scope: "all", rules: []},
  params: {scope: "templates"}, preview: {no_whitelist_change: true, rules: rules || [], import: imp}}, st), {ruleName: id => id});
const long = "0.0.0.0/8, 127.0.0.0/8, 192.0.2.0/24";
console.log("same " + review(rep([set("interval_seconds", "30", "30"), set("unroutable_cidrs", long, long)])));
console.log("skipped " + review(rep([], {skipped: [{entry: "x", reason: "bad"}]})));
console.log("rule " + review(rep([], {rule: {added: none, already_present: Object.assign({}, none, {fqdns: [{name: "a.example.com"}]}), note_conflicts: [], skipped: [], shortened_notes: []}, kept: none})));
const C = require("./www/copy.js");
const pickOf = copy => { const items = C.pickItems(copy, {}); return {items: items, sel: C.pickDefault(items)}; };
const ruleReview = (word, added, present) => { const c = {added: added, already_present: present, note_conflicts: [], skipped: [], shortened_notes: []};
  console.log(word + " " + review(rep([], {rule: c, kept: none}), [], {params: {scope: "rule", from_rule: "a", rule_id: "b"}, pick: pickOf(c)})); };
ruleReview("picks", Object.assign({}, none, {fqdns: [{name: "a.example.com"}]}), none);
ruleReview("nopicks", none, Object.assign({}, none, {fqdns: [{name: "a.example.com"}]}));
console.log("list " + review(rep([set("unroutable_cidrs", long, "0.0.0.0/8, 10.9.0.0/16, 127.0.0.0/8"), set("provider_interval_seconds", "", "1")]), [{rule_id: "r", added: [], removed: [], entries_after: 2}]));
console.log("order " + review(rep([set("dns_servers", "192.0.2.1, 192.0.2.2", "192.0.2.2, 192.0.2.1")])));
console.log("cleared " + review(rep([set("dns_servers", "192.0.2.1", "")])));`)
	same := lineWith(out, "same ")
	if want := outcomeSameOpen + `<span class="outcomeText"><b>Nothing to import.</b> Everything chosen from this file is already here.</span></div></div>` +
		`<details class="importSame"><summary data-focus="io:fold-same">Already identical: 1 template and 2 settings</summary>`; !strings.Contains(same, want) {
		t.Errorf("same:\n%s\nwant %s", same, want)
	}
	if n := strings.Count(same, "127.0.0.0/8"); n != 1 {
		t.Errorf("an unchanged list is drawn %d times:\n%s", n, same)
	}
	for _, bad := range []string{"whitelist stays the same", "Nothing would change", "→"} {
		if strings.Contains(same, bad) {
			t.Errorf("same says %q:\n%s", bad, same)
		}
	}
	if s := lineWith(out, "skipped "); !strings.Contains(s, "What the file adds was skipped: see below.") || !strings.Contains(s, "Skipped (1)") {
		t.Errorf("skipped:\n%s", s)
	}
	if s := lineWith(out, "rule "); strings.Contains(s, "Nothing to add to the rule") || strings.Index(s, "importRuleTable") < strings.Index(s, "io:fold-rule") {
		t.Errorf("rule: the table is not folded:\n%s", s)
	}
	// With sources to pick, the list above says what is added: the table of
	// both sides is folded. With none, there is no list of dead boxes.
	if s := lineWith(out, "picks "); !strings.Contains(s, "importPick") || !strings.Contains(s, "side by side</summary>") ||
		strings.Index(s, "importRuleTable") < strings.Index(s, "io:fold-rule") {
		t.Errorf("picks:\n%s", s)
	}
	if s := lineWith(out, "nopicks "); strings.Contains(s, "importPick") || !strings.Contains(s, "Nothing to import.") {
		t.Errorf("nopicks:\n%s", s)
	}
	if s := lineWith(out, "list "); !strings.Contains(s, "Never authorise: + 10.9.0.0/16, − 192.0.2.0/24</li>") || !strings.Contains(s, "→ 1 second</li>") ||
		!strings.Contains(s, "No rule gains or loses an address.") || strings.Contains(s, "127.0.0.0/8") {
		t.Errorf("list:\n%s", s)
	}
	if s := lineWith(out, "order "); !strings.Contains(s, "same values, in this order: 192.0.2.2, 192.0.2.1") {
		t.Errorf("order:\n%s", s)
	}
	if s := lineWith(out, "cleared "); !strings.Contains(s, "− 192.0.2.1") || !strings.Contains(s, "left empty") {
		t.Errorf("cleared:\n%s", s)
	}
}

// Review Focus 1: every value of the file is untrusted, and the report draws
// all of them escaped.
func TestImportReportEscapes(t *testing.T) {
	out := runIOScript(t, `
const x = "<img src=x onerror=y>";
const set = {templates: [x], fqdns: [{name:x}], providers: [x], static: [{cidr: x, note: x}]};
const preview = {revision: "r", file_hash: "h", no_whitelist_change: false,
  rules: [{rule_id: x, added: [x], removed: [x], entries_after: 1}],
  import: {
    templates: [{file_id: x, name: x, outcome: "copied", id: x, new_name: x}, {file_id: "b", name: x, outcome: x, id: "b", new_name: x}],
    rule: {added: set, already_present: set, note_conflicts: [{kind:"static", value:x, kept: x, discarded: x}], skipped: [{entry: x, reason: x}], shortened_notes: [x]},
    kept: set,
    settings: [{name: x, current: x, file: x, skipped: ""}, {name: x, current: x, file: x, skipped: x}],
    skipped: [{entry: x, reason: x}], shortened_notes: [x],
  }};
console.log(IO.renderImportReport(preview, {directTemplates: [], ruleName: () => null}));
const info = IO.readImportInfo(JSON.stringify({format: "fqdn-whitelist-sync-export", version: 1, scope: "all",
  rules: [{rule_id: x, name: x}, {rule_id: 'q"1', name: ""}]}));
const st = {step: 2, fileName: x, info: info, scope: "rule", fromRule: x, target: x, withSettings: false, preview: null, error: x};
console.log(IO.renderImportBody(st, {targets: [{id: x, name: x}]}));
console.log(IO.renderImportSteps(st));
const st3 = Object.assign({}, st, {step: 3, preview: preview});
console.log(IO.renderImportBody(st3, {targets: [{id: x, name: x}], ruleName: () => x}));
console.log(IO.renderImportBody({step: 1, error: x}, {}));
console.log(IO.exportRuleSelectHTML([{id: x, name: x}], x));`)
	if strings.Contains(out, "<img") || strings.Contains(out, `"q"1"`) {
		t.Errorf("unescaped value:\n%s", out)
	}
	if !strings.Contains(out, "&lt;img src=x onerror=y&gt;") || !strings.Contains(out, `q&quot;1`) {
		t.Errorf("escaped values missing:\n%s", out)
	}
}

// Review Focus 5: a file picked by mistake is refused before it is read or
// sent, with the exact sentence. 1 MiB itself is accepted.
func TestImportFileTooLarge(t *testing.T) {
	out := runIOScript(t, `
console.log(IO.IMPORT_MAX_BYTES);
console.log(JSON.stringify(IO.importFileRefusal(1048576)));
console.log(IO.importFileRefusal(1048577));
console.log(IO.importFileRefusal(3 * 1024 * 1024));`)
	for _, want := range []string{
		"1048576\n", "null\n",
		"that file is 1024 KB; an export is a few kilobytes, so this is very likely the wrong file\n",
		"that file is 3072 KB; an export is a few kilobytes, so this is very likely the wrong file\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	// Wiring: the file input's handler refuses before reading.
	app := appJS(t)
	h := funcBody(t, app, "importFilePicked")
	refuse, read := strings.Index(h, "importFileRefusal("), strings.Index(h, "readAsText(")
	if refuse < 0 || read < 0 || refuse > read {
		t.Errorf("wiring: importFilePicked must refuse an oversize file before reading it:\n%s", h)
	}
}

// The settings checkbox is offered only for a file of scope all, and only with
// one rule (the server imports settings with a rule import only). What the
// panel reads of a file decides the pickers; the server is the validator.
func TestSettingsCheckboxOnlyForScopeAll(t *testing.T) {
	out := runIOScript(t, `
const f = (scope, rules) => IO.readImportInfo(JSON.stringify({format: "fqdn-whitelist-sync-export", version: 1, scope: scope, rules: rules || []}));
const all = f("all", [{rule_id: "r1", name: "Ufficio"}, {rule_id: "r2", name: ""}]);
console.log("info " + JSON.stringify(all));
console.log("enabled " + JSON.stringify([
  IO.importSettingsEnabled(all, "rule"), IO.importSettingsEnabled(all, "templates"),
  IO.importSettingsEnabled(f("rule", [{rule_id: "r1"}]), "rule"), IO.importSettingsEnabled(f("templates"), "templates"),
  IO.importSettingsEnabled(null, "rule"), IO.importSettingsEnabled(all, "")]));
console.log("bad " + JSON.stringify([IO.readImportInfo("{nope"), IO.readImportInfo(JSON.stringify({format: "other"})), IO.readImportInfo("[1]")]));
const st = {step: 2, fileName: "a.json", info: all, scope: "rule", fromRule: "r1", target: "", withSettings: true};
console.log("params " + JSON.stringify([
  IO.importParams(st), IO.importParams(Object.assign({}, st, {target: "x"})),
  IO.importParams(Object.assign({}, st, {target: "x", scope: "templates"})),
  IO.importParams(Object.assign({}, st, {scope: "templates", withSettings: false})),
  IO.importParams(Object.assign({}, st, {scope: "templates", info: f("templates")})),
  IO.importParams(Object.assign({}, st, {target: "x", info: f("rule", [{rule_id: "r1"}])})),
  IO.importParams(Object.assign({}, st, {scope: ""}))]));
console.log("confirm " + JSON.stringify(IO.importConfirmParams({scope: "templates"}, {revision: "rv", file_hash: "fh", params_hash: "ph"})));
const html = IO.renderImportBody(Object.assign({}, st, {scope: "rule"}), {targets: [{id: "x", name: "X"}]});
const box = html.match(/<input type="checkbox"[^>]*>/)[0];
console.log("box-all " + box);
const html2 = IO.renderImportBody(Object.assign({}, st, {info: f("rule", [{rule_id: "r1"}])}), {targets: []});
console.log("box-rule " + html2.match(/<input type="checkbox"[^>]*>/)[0]);
console.log("note " + (html.indexOf("Includes the never-authorise list, which decides what can ever be authorised.") >= 0));`)
	for _, want := range []string{
		`info {"scope":"all","rules":[{"id":"r1","name":"Ufficio"},{"id":"r2","name":""}],"error":null}`,
		"enabled [true,true,false,false,false,false]",
		`bad [{"error":"the file is not valid JSON"},{"error":"the file is not an fqdn-whitelist-sync export"},{"error":"the file is not an fqdn-whitelist-sync export"}]`,
		`params [null,{"scope":"rule","from_rule":"r1","rule_id":"x","with_settings":"1"},{"scope":"templates","with_settings":"1"},{"scope":"templates"},{"scope":"templates"},{"scope":"rule","from_rule":"r1","rule_id":"x"},null]`,
		`confirm {"scope":"templates","revision":"rv","file_hash":"fh","params_hash":"ph"}`,
		"note true",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	all := regexp.MustCompile(`box-all (.*)`).FindStringSubmatch(out)
	rule := regexp.MustCompile(`box-rule (.*)`).FindStringSubmatch(out)
	if all == nil || strings.Contains(all[1], "disabled") || !strings.Contains(all[1], "checked") {
		t.Errorf("the checkbox of a scope-all file is not enabled and ticked as chosen: %v", all)
	}
	if rule == nil || !strings.Contains(rule[1], "disabled") || strings.Contains(rule[1], "checked") {
		t.Errorf("the checkbox of a scope-rule file is not disabled and clear: %v", rule)
	}
}

// Import is offered only when something would change; the preview's own
// revision and hash are what the confirmation sends. The form travels as
// multipart FormData, every field a string.
func TestImportConfirmableOnlyWhenSomethingChanges(t *testing.T) {
	out := runIOScript(t, importPreviewFixture+`
const none = {templates: [], fqdns: [], providers: [], static: []};
const same = {revision: "r", file_hash: "h", no_whitelist_change: true, rules: [], import: {
  templates: [{file_id: "a", name: "A", outcome: "identical", id: "a", new_name: ""}],
  rule: {added: none, already_present: none, note_conflicts: [], skipped: [], shortened_notes: []}, kept: none,
  settings: [{name: "grace_seconds", current: "0", file: "0", skipped: ""}, {name: "dns_servers", current: "", file: "x", skipped: "bad"}],
  skipped: [], shortened_notes: []}};
const withSetting = JSON.parse(JSON.stringify(same)); withSetting.import.settings.push({name: "interval_seconds", current: "60", file: "120", skipped: ""});
const withTpl = JSON.parse(JSON.stringify(same)); withTpl.import.templates[0].outcome = "copied";
console.log(JSON.stringify([IO.importChanges(preview), IO.importChanges(same), IO.importChanges(withSetting), IO.importChanges(withTpl), IO.importChanges(null)]));
console.log(/<button[^>]*importConfirmBtn[^>]*disabled/.test(IO.renderImportBody({step: 3, fileName: "f", info: {scope: "all", rules: []}, scope: "templates", preview: same}, {})));
console.log(/<button[^>]*importConfirmBtn[^>]*disabled/.test(IO.renderImportBody({step: 3, fileName: "f", info: {scope: "all", rules: []}, scope: "templates", preview: withTpl}, {})));
const fd = IO.importFormData({scope: "rule", from_rule: "r1", rule_id: "x"}, "{\"a\":1}");
console.log("fd " + JSON.stringify(Array.from(fd.entries())));
const A = require("./www/api.js");
const b = A.ajaxBody(fd), u = A.ajaxBody({a: 1});
console.log("ajax " + JSON.stringify([b.processData, b.contentType, b.data === fd, u.processData, u.contentType, u.data]));`)
	for _, want := range []string{
		"[true,false,true,true,false]\ntrue\nfalse",
		`fd [["scope","rule"],["from_rule","r1"],["rule_id","x"],["file","{\"a\":1}"]]`,
		`ajax [false,false,true,null,null,{"a":1}]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	// Wiring: apiPost forwards ajaxBody's options through $.cjax, and the
	// import's confirmation sends the preview's revision and hash.
	app := appJS(t)
	post := funcBody(t, app, "apiPost")
	if !strings.Contains(post, "ajaxBody(data)") || !strings.Contains(post, "$.cjax(") {
		t.Errorf("wiring: apiPost does not send through ajaxBody:\n%s", post)
	}
	conf := funcBody(t, app, "importConfirm")
	for _, want := range []string{"importConfirmParams(", `apiPost("./api/import"`, "importFormData(", "status === 409"} {
		if !strings.Contains(conf, want) {
			t.Errorf("wiring: importConfirm lacks %s:\n%s", want, conf)
		}
	}
	prev := funcBody(t, app, "importRunPreview")
	for _, want := range []string{`apiPost("./api/import/preview"`, "importFormData(", "importPreviewStart("} {
		if !strings.Contains(prev, want) {
			t.Errorf("wiring: importRunPreview lacks %s:\n%s", want, prev)
		}
	}
	if strings.Contains(app, "sha256") || strings.Contains(app, "crypto.subtle") {
		t.Error("the panel must not compute the file hash: it takes the preview's")
	}
}

// The export URLs of each scope, ids URI-encoded; the download goes through
// a link in the parent document (the frame has no allow-downloads), falling
// back to navigating the frame.
func TestExportURLs(t *testing.T) {
	out := runIOScript(t, `
console.log([IO.exportURL("all"), IO.exportURL("templates"), IO.exportURL("templates", {template_id: "t a&b"}),
  IO.exportURL("rule", {rule_id: "r/1?x"})].join("\n"));
console.log("rule " + JSON.stringify([IO.exportRuleRequest("r1", {rule_id: "r1"}), IO.exportRuleRequest("r2", null)]));
console.log("choices " + JSON.stringify(IO.exportRuleChoices([{rule_id: "r1"}, {rule_id: "r9"}], [{id: "r1", name: "Ufficio"}])));
const made = [];
const doc = {body: {appendChild: a => made.push("append"), removeChild: a => made.push("remove")},
  createElement: tag => ({tag: tag, style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, click() { made.push("click " + this.href + " " + JSON.stringify(this.attrs)); }})};
const win = {location: {href: "https://zoraxy.example.net/plugin.ui/x/index.html"}, parent: {document: doc}};
console.log("ok " + IO.ioDownload("./api/export?scope=all", win) + " " + made.join(","));
const lone = {location: {href: "https://zoraxy.example.net/plugin.ui/x/index.html"}, get parent() { throw new Error("cross-origin"); }};
console.log("fallback " + IO.ioDownload("./api/export?scope=all", lone) + " " + lone.location.href);`)
	for _, want := range []string{
		"./api/export?scope=all\n", "./api/export?scope=templates\n", "./api/export?scope=templates&template_id=t%20a%26b\n",
		"./api/export?scope=rule&rule_id=r%2F1%3Fx\n",
		`rule [{"url":"./api/export?scope=rule&rule_id=r1"},{"error":"this rule has no sources to export yet"}]`,
		`choices [{"id":"r1","name":"Ufficio"},{"id":"r9","name":"r9"}]`,
		`ok true append,click https://zoraxy.example.net/plugin.ui/x/api/export?scope=all {"download":""},remove`,
		"fallback false https://zoraxy.example.net/plugin.ui/x/api/export?scope=all",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// A refused export is said in the panel: the export is checked first
// (check=1, JSON), and only an accepted one is downloaded through the parent
// document; a refusal is reported with the server's words and nothing is
// downloaded. Every export of the panel goes through exportDownload.
func TestExportIsCheckedBeforeTheDownload(t *testing.T) {
	out := runIOScript(t, `
const log = [];
const get = answer => (url, ok, fail) => { log.push("get " + url); if (answer) { fail("unknown template \"zzz\""); } else { fail(null); ok({ok: true}); } };
const download = url => log.push("download " + url);
const report = msg => log.push("report " + msg);
IO.exportChecked("./api/export?scope=templates&template_id=zzz", get(true), download, report);
console.log("refused " + JSON.stringify(log.splice(0)));
IO.exportChecked("./api/export?scope=all", get(false), download, report);
console.log("given " + JSON.stringify(log.splice(0)));`)
	for _, want := range []string{
		`refused ["get ./api/export?scope=templates&template_id=zzz&check=1","report unknown template \"zzz\""]`,
		`given ["get ./api/export?scope=all&check=1","download ./api/export?scope=all"]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	app := appJS(t)
	if n := strings.Count(app, "ioDownload("); n != 0 {
		t.Errorf("ioDownload( is called %d times in app.js, want none: every export goes through exportDownload", n)
	}
	if g := funcBody(t, app, "exportDownload"); !strings.Contains(g, "exportChecked(") || !strings.Contains(g, "apiGet") || !strings.Contains(g, "ioDownload") {
		t.Errorf("wiring: exportDownload does not check through apiGet before ioDownload:\n%s", g)
	}
}

// The sidebar has Import / export after Settings, the compact switcher too,
// the route #io parses and resolves, and leaving unsaved settings for it asks.
func TestNavHasImportExport(t *testing.T) {
	out := runNavScript(t, `
const S = require("./www/settings.js");
console.log(JSON.stringify([N.parseRoute("#io"), N.routeHref({kind: "io"}), N.resolveRoute({kind: "io"}, {rules: [{id: "a"}], idle: [], templates: []})]));
console.log(S.leaveSettingsDecision({kind: "settings"}, {kind: "io"}, 1, false));`)
	for _, want := range []string{
		`[{"kind":"io"},"#io",{"kind":"io"}]`, "ask\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	settings, io := strings.Index(page, `id="navSettings"`), strings.Index(page, `id="navIO" href="#io"`)
	if settings < 0 || io < 0 || io < settings {
		t.Error("the sidebar has no Import / export item after Settings")
	}
	if !strings.Contains(page, `href="#io" id="navSwitchIO"`) || !strings.Contains(page, `ui four item secondary pointing menu navSwitch`) {
		t.Error("the compact switcher has no Import / export")
	}
	for _, want := range []string{`<div id="pageIO" style="display:none;">`, "<!-- /pageIO -->", `id="importFileInput"`,
		`accept=".json,application/json"`, `id="exportAllBtn"`, `id="exportTemplatesBtn"`, `id="exportRuleToggle"`, `id="importBody"`, `id="importSteps"`} {
		if !strings.Contains(page, want) {
			t.Errorf("index.html lacks %s", want)
		}
	}
	if p := strings.Index(page, `src="./io.js"`); p < 0 || p > strings.Index(page, `src="./app.js"`) || p < strings.Index(page, `src="./preview.js"`) {
		t.Error("./io.js must load after ./preview.js and before ./app.js")
	}
	r, _ := content.ReadFile("www/router.js")
	sync := funcBody(t, string(r), "syncRoute")
	if !strings.Contains(sync, `$("#pageIO").toggle(route.kind === "io")`) {
		t.Errorf("wiring: syncRoute does not show the Import / export page:\n%s", sync)
	}
	if !strings.Contains(funcBody(t, string(r), "renderNav"), `$("#navIO")`) {
		t.Error("wiring: renderNav does not mark the Import / export item")
	}
}

// The template's ⋯ offers Export, the rule's ⋯ Export this rule under Reuse;
// both run at once, without a question in the menu.
func TestRowActionsOfferExport(t *testing.T) {
	out := runCopyScript(t, `
console.log("labels " + S.rowActions("templatePage", false).map(a => a.label).join(","));
console.log("pick " + JSON.stringify([S.rowMenuPick("export", null, true), S.rowMenuPick("export_rule", null, false)]));
console.log(C.ruleMenuHTML());`)
	for _, want := range []string{"labels Rename,Export,Unpack everywhere and delete,Delete\n", `pick [{"run":"export"},{"run":"export_rule"}]`} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	reuse := strings.Index(out, "Reuse")
	exp := strings.Index(out, `data-value="export_rule"`)
	if reuse < 0 || exp < reuse || !strings.Contains(out, "Export this rule") {
		t.Errorf("Export this rule is not under Reuse:\n%s", out)
	}
	choice := funcBody(t, appJS(t), "rowMenuChoice")
	for _, want := range []string{"exportRuleRequest(", "exportDownload(", `exportURL("templates", { template_id: id })`} {
		if !strings.Contains(choice, want) {
			t.Errorf("wiring: rowMenuChoice lacks %s:\n%s", want, choice)
		}
	}
}

// Every focusable element of the page carries data-focus: the static page in
// index.html, each import step, its pickers and the export rule picker.
func TestEveryFocusableInTheImportExportPageHasAFocusKey(t *testing.T) {
	out := runIOScript(t, importPreviewFixture+`
const info = {scope: "all", rules: [{id: "r1", name: "Ufficio"}], error: null};
const base = {fileName: "f.json", info: info, scope: "rule", fromRule: "r1", target: "x", withSettings: false};
console.log(IO.renderImportBody({step: 1, error: "e"}, {}));
console.log(IO.renderImportBody(Object.assign({step: 2}, base), {targets: [{id: "x", name: "X"}]}));
console.log(IO.renderImportBody(Object.assign({step: 3, preview: preview}, base), opts));
console.log(IO.renderImportSteps(Object.assign({step: 3}, base)));
console.log(IO.exportRuleSelectHTML([{id: "x", name: "X"}], "x"));`)
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	start, end := strings.Index(page, `id="pageIO"`), strings.Index(page, "<!-- /pageIO -->")
	if start < 0 || end < start {
		t.Fatal("no Import / export page in index.html")
	}
	all := out + page[start:end]
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(all, -1)
	kinds := map[string]bool{}
	for _, tag := range tags {
		if strings.Contains(tag, `type="hidden"`) {
			continue // a dropdown's value: its box takes the focus
		}
		kinds[strings.Fields(strings.TrimPrefix(tag, "<"))[0]] = true
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	for _, k := range []string{"div", "input", "button"} {
		if !kinds[k] {
			t.Errorf("the fixture draws no <%s>; this guard no longer covers it", k)
		}
	}
	// Wiring: the poll never redraws the import steps.
	app := appJS(t)
	for _, fn := range []string{"renderCurrent", "renderIOPage", "renderPage", "loadState", "pollTick"} {
		body := funcBody(t, app, fn)
		for _, call := range []string{"renderImportBody(", "renderImportSteps(", "drawImport("} {
			if strings.Contains(body, call) {
				t.Errorf("wiring: %s (the poll's path) calls %s and would redraw the import steps", fn, call)
			}
		}
	}
}

// A pick changed while a preview is in flight is a different import: the late
// answer is dropped and the step stays 2. An answer that applies freezes the
// params it was taken with, and the review's headline names those, which is
// what Import sends. While a request runs the pickers and Back are disabled.
func TestImportLatePreviewIsDroppedAndReviewNamesItsParams(t *testing.T) {
	out := runIOScript(t, `
const info = {scope: "all", rules: [{id: "src", name: "Source"}], error: null};
let st = {step: 2, seq: 4, fileName: "f.json", info: info, scope: "rule", fromRule: "src", target: "r1", withSettings: false, busy: false, preview: null, params: null, error: ""};
const start = IO.importPreviewStart(st);
st = start.st;
console.log("start " + JSON.stringify([start.seq, start.params, st.busy]) + " again " + IO.importPreviewStart(st));
const busy = IO.renderImportBody(st, {targets: [{id: "r1", name: "Ufficio"}, {id: "r2", name: "Casa"}]});
console.log("busy " + JSON.stringify([/class="importTarget"[^>]*disabled/.test(busy), /importFromRule"[^>]*disabled/.test(busy),
  /importBackBtn"[^>]*disabled/.test(busy), (busy.match(/name="importScope"[^>]*disabled/g) || []).length]));
st = IO.importPick(st, {target: "r2"});
const preview = {revision: "rv", file_hash: "fh", params_hash: "ph", rules: [], no_whitelist_change: true, import: {templates: [], rule: null, kept: null, settings: [], skipped: [], shortened_notes: []}};
const late = IO.importPreviewAnswer(st, start.seq, start.params, preview, []);
console.log("late " + JSON.stringify([late === st, late.step, late.busy, late.params, late.target]));
// The preview of the new pick, answered: step 3, the headline from its params.
const s2 = IO.importPreviewStart(late);
let done = IO.importPreviewAnswer(s2.st, s2.seq, s2.params, preview, []);
console.log("done " + JSON.stringify([done.step, done.params]));
// Even if the live picks were to differ, the review names the params.
done = Object.assign({}, done, {target: "r1"});
const names = {ruleName: id => ({r1: "Ufficio", r2: "Casa"})[id]};
const html = IO.renderImportBody(done, names);
console.log("headline " + html.match(/<div class="importWhat">(.*?)<\/div>/)[1]);
console.log("confirm " + JSON.stringify(IO.importConfirmParams(done.params, preview)));
const inflight = IO.renderImportBody(Object.assign({}, done, {busy: true}), names);
console.log("importing " + JSON.stringify([/importBackBtn"[^>]*disabled/.test(inflight), /importConfirmBtn"[^>]*disabled/.test(inflight)]));`)
	for _, want := range []string{
		`start [5,{"scope":"rule","from_rule":"src","rule_id":"r1"},true] again null`,
		"busy [true,true,true,2]",
		`late [true,2,false,null,"r2"]`,
		`done [3,{"scope":"rule","from_rule":"src","rule_id":"r2"}]`,
		"headline Rule <b>Source</b> from the file → onto <b>Casa</b>",
		`confirm {"scope":"rule","from_rule":"src","rule_id":"r2","revision":"rv","file_hash":"fh","params_hash":"ph"}`,
		"importing [true,true]",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	// Wiring: the handlers go through the pure transitions, and FileReader
	// reports an abort as it reports an error.
	app := appJS(t)
	for fn, wants := range map[string][]string{
		"importPicked":     {"importPick("},
		"importRunPreview": {"importPreviewStart(", "importPreviewAnswer("},
		"importBack":       {"if (ioImport.busy) return;"},
		"importFilePicked": {"reader.onabort", "reader.onerror"},
	} {
		body := funcBody(t, app, fn)
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("wiring: %s lacks %s", fn, w)
			}
		}
	}
}

// The review's headline carries names that are not ours: a rule's name in the
// file, the file's own name, the target rule's name from Zoraxy. Every one is
// escaped, in both scopes.
func TestImportHeadlineEscapesHostileNames(t *testing.T) {
	out := runIOScript(t, `
const hostile = '<img src=x onerror=alert(1)>';
const preview = {revision: "rv", file_hash: "fh", rules: [], no_whitelist_change: true, import: {templates: [], rule: null, kept: null, settings: [], skipped: [], shortened_notes: []}};
const names = {ruleName: id => hostile + id};
const rule = {step: 3, fileName: hostile + ".json", info: {scope: "all", rules: [{id: "src", name: hostile + "src"}]}, params: {scope: "rule", from_rule: "src", rule_id: "r1"}, preview: preview};
console.log("rule " + IO.renderImportBody(rule, names).match(/<div class="importWhat">(.*?)<\/div>/)[1]);
const tpl = {step: 3, fileName: hostile + ".json", info: {scope: "all", rules: []}, params: {scope: "templates"}, preview: preview};
console.log("templates " + IO.renderImportBody(tpl, names).match(/<div class="importWhat">(.*?)<\/div>/)[1]);
console.log("whole " + IO.renderImportBody(rule, names).includes("<img") + " " + IO.renderImportBody(tpl, names).includes("<img"));`)
	for _, want := range []string{
		"rule Rule <b>&lt;img src=x onerror=alert(1)&gt;src</b> from the file → onto <b>&lt;img src=x onerror=alert(1)&gt;r1</b>",
		"templates The templates of <b>&lt;img src=x onerror=alert(1)&gt;.json</b>",
		"whole false false",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// Found on real Zoraxy: the In both column showed the
// file's note beside a line saying the target's is kept; the summary beside
// Import listed every rule a settings change re-evaluates, moved or not; the
// server's lower-case refusals opened the warning box mid-sentence.
func TestImportReviewShowsTheKeptNoteAndOnlyMovingRules(t *testing.T) {
	out := runIOScript(t, `
const preview = {
  rules: [{rule_id: "r1", added: ["10.1.0.1/32"], removed: [], entries_after: 3},
          {rule_id: "r2", added: [], removed: [], entries_after: 1}],
  import: {templates: [], kept: {}, settings: [], skipped: [], shortened_notes: [],
    rule: {added: {}, already_present: {static: [{cidr: "10.40.0.0/24", note: "theirs"}]},
           note_conflicts: [{kind:"static", value:"10.40.0.0/24", kept: "ours", discarded: "theirs"}], skipped: [], shortened_notes: []}},
};
const html = IO.renderImportReport(preview, {});
const table = html.slice(html.indexOf("importRuleTable"));
const both = table.slice(table.indexOf("<tbody>"), table.indexOf("</tbody>"));
console.log("both " + JSON.stringify([/ours/.test(both), /theirs/.test(both)]));
console.log("summary " + IO.importEffectSummary(preview, id => id.toUpperCase()));
console.log("none [" + IO.importEffectSummary({rules: [{rule_id: "r2", added: [], removed: [], entries_after: 1}]}) + "]");
console.log(IO.renderImportBody({step: 1, error: "the file changed since the preview"}, {}));`)
	for _, want := range []string{
		"both [true,false]",
		"summary R1: +1 address, none removed, 2 → 3 entries\n",
		"none []",
		">The file changed since the preview</div>",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The compact switcher opens the section it names: Rules and
// Templates route to the last page of that kind visited in the panel session,
// else the first one; with nothing to open the list alone stays expanded; the
// section already open toggles its list only; Settings and Import / export
// are plain routes.
func TestSwitcherTarget(t *testing.T) {
	out := runNavScript(t, `
const model = {rules:[{id:"r1"},{id:"r2"}], idle:[{id:"i1"}], templates:[{id:"t1"},{id:"t2"}]};
const empty = {rules:[], idle:[], templates:[]};
const onlyIdle = {rules:[], idle:[{id:"i1"}], templates:[]};
const show = (s, last, m, cur) => console.log(JSON.stringify(N.switcherTarget(s, last, {model:m, route:cur})));
const set = {kind:"settings"};
show("rules", {}, model, set);
show("rules", {rule:"r2"}, model, set);
show("rules", {rule:"i1"}, model, set);
show("rules", {rule:"gone"}, model, set);
show("rules", {}, onlyIdle, set);
show("rules", {}, empty, set);
show("templates", {}, model, set);
show("templates", {template:"t2"}, model, set);
show("templates", {template:"gone"}, model, set);
show("templates", {}, empty, set);
show("settings", {rule:"r2"}, model, {kind:"rule", id:"r1"});
show("io", {}, model, set);
show("rules", {rule:"r2"}, model, {kind:"rule", id:"r1"});
show("templates", {template:"t2"}, model, {kind:"template", id:"t1"});`)
	want := []string{
		`{"kind":"rule","id":"r1","tab":null}`,
		`{"kind":"rule","id":"r2","tab":null}`,
		`{"kind":"rule","id":"i1","tab":null}`,
		`{"kind":"rule","id":"r1","tab":null}`,
		`{"kind":"rule","id":"i1","tab":null}`,
		`{"kind":"rule","id":null,"tab":null}`,
		`{"kind":"template","id":"t1"}`,
		`{"kind":"template","id":"t2"}`,
		`{"kind":"template","id":"t1"}`,
		`{"kind":"template","id":null}`,
		`{"kind":"settings"}`,
		`{"kind":"io"}`,
		`{"listOnly":true}`,
		`{"listOnly":true}`,
	}
	got := strings.Split(strings.TrimSpace(out), "\n")
	if len(got) != len(want) {
		t.Fatalf("got %d lines, want %d:\n%s", len(got), len(want), out)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("row %d: got %s, want %s", i, got[i], want[i])
		}
	}
}

// The router records the last rule and template visited and sends the
// switcher through switcherTarget; the leave-settings guard still sits on the
// hash change that follows.
func TestSwitcherWiring(t *testing.T) {
	r, _ := content.ReadFile("www/router.js")
	src := string(r)
	for _, want := range []string{"lastVisited", "switcherTarget(", "navKeepOpen"} {
		if !strings.Contains(src, want) {
			t.Errorf("router.js lacks %q", want)
		}
	}
	if !strings.Contains(funcBody(t, src, "syncRoute"), "lastVisited[") {
		t.Error("syncRoute does not record the last page visited")
	}
}

// The empty-state routes of a section with nothing in it round-trip through
// the hash grammar, and resolveRoute keeps them only while the section is
// empty (a template appearing moves #template to the first one).
func TestEmptySectionRoutes(t *testing.T) {
	out := runNavScript(t, `
const rt = r => console.log(N.routeHref(r) + " " + JSON.stringify(N.parseRoute(N.routeHref(r))));
rt({kind:"template", id:null});
rt({kind:"rule", id:null, tab:null});
const some = {rules:[{id:"r1"}], idle:[], templates:[{id:"t1"}]};
const none = {rules:[], idle:[], templates:[]};
console.log(JSON.stringify(N.resolveRoute({kind:"template", id:null}, none)));
console.log(JSON.stringify(N.resolveRoute({kind:"rule", id:null, tab:null}, none)));
console.log(JSON.stringify(N.resolveRoute({kind:"template", id:null}, some)));
console.log(JSON.stringify(N.resolveRoute({kind:"rule", id:null, tab:null}, some)));`)
	want := []string{
		`#template {"kind":"template","id":null}`,
		`#rule {"kind":"rule","id":null,"tab":null}`,
		`{"kind":"template","id":null}`,
		`{"kind":"rule","id":null,"tab":null}`,
		`{"kind":"template","id":"t1"}`,
		`{"kind":"rule","id":"r1","tab":null}`,
	}
	got := strings.Split(strings.TrimSpace(out), "\n")
	if len(got) != len(want) {
		t.Fatalf("got %d lines:\n%s", len(got), out)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: got %s, want %s", i, got[i], want[i])
		}
	}
}

// Plain Adopt on an address already a static: the job also removes the
// other manual spellings of the address, so the panel predicts them with the
// same function as adopt-as-static, keeping the canonical key when listed,
// else the spelling clicked.
func TestPlainAdoptPredictsTheDuplicateSpellings(t *testing.T) {
	out := runEntriesModule(t, `
const v = {entries:[
  mk("2001:DB8::7/128", {canonical:"2001:db8::7/128", adoptable:true, comment:"upper"}),
  mk("2001:db8:0::7/128", {canonical:"2001:db8::7/128", adoptable:true, comment:"long"}),
  mk("10.40.0.7", {canonical:"10.40.0.7/32", adoptable:true, comment:"front"}),
  mk("10.40.0.7/32", {canonical:"10.40.0.7/32", adoptable:true, comment:"back"}),
  mk("10.40.0.8/32", {canonical:"10.40.0.8/32", adoptable:true}),
  mk("2001:db8::9", {canonical:"2001:db8::9/128", ...fnd("bare_ipv6")}),
  mk("2001:db8::9/128", {canonical:"2001:db8::9/128", adoptable:true}),
]};
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["2001:db8:0::7/128"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["2001:DB8::7/128"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.7"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["10.40.0.8/32"])));
console.log(JSON.stringify(E.adoptDuplicateSpellings(v, ["2001:db8::9/128"])));`)
	want := []string{
		`[{"ip":"2001:DB8::7/128","comment":"upper"}]`,
		`[{"ip":"2001:db8:0::7/128","comment":"long"}]`,
		`[{"ip":"10.40.0.7","comment":"front"}]`,
		`[]`,
		`[]`,
	}
	got := strings.Split(strings.TrimSpace(out), "\n")
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Errorf("duplicates =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// Adopt carries the stored spelling it was drawn for.
	row := runEntriesModule(t, `console.log(E.renderEntries({rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("10.40.0.7", {canonical:"10.40.0.7/32", adoptable:true})]}));`)
	if !strings.Contains(row, `class="ui basic mini button adoptBtn" data-cidr="10.40.0.7/32" data-ip="10.40.0.7"`) {
		t.Errorf("Adopt does not carry the stored spelling:\n%s", row)
	}
}

// Plain Adopt asks first only when it will remove a duplicate spelling: the
// dialog names each one with its comment, escaped, and says the address stays
// authorised. With no duplicate there is no dialog (null): one click.
func TestPlainAdoptAsksOnlyWithADuplicate(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<img src=x onerror=y>";
console.log(JSON.stringify(P.plainAdoptDialog("10.40.0.7/32", [])));
console.log(JSON.stringify(P.plainAdoptDialog("10.40.0.7/32", null)));
console.log(P.plainAdoptDialog("10.40.0.7/32", [{ip:"10.40.0.7", comment:x}, {ip:x, comment:""}]));`)
	lines := strings.Split(out, "\n")
	if strings.TrimSpace(lines[0]) != "null" || strings.TrimSpace(lines[1]) != "null" {
		t.Errorf("no duplicate must mean no dialog: %q %q", lines[0], lines[1])
	}
	body := lines[2]
	for _, want := range []string{"10.40.0.7/32", "stays authorised",
		"<li>10.40.0.7 <span class=\"muted\">“&lt;img src=x onerror=y&gt;”</span></li>", "<li>&lt;img src=x onerror=y&gt;</li>"} {
		if !strings.Contains(body, want) {
			t.Errorf("dialog lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<img") {
		t.Errorf("dialog unescaped:\n%s", body)
	}
	app := appJS(t)
	h := app[strings.Index(app, `"click", ".adoptBtn, .releaseBtn"`):]
	h = h[:strings.Index(h, "\n    });")]
	for _, want := range []string{
		"adoptDuplicateSpellings(entriesViewCache, [ip])",
		"plainAdoptDialog(cidr, dupes)",
		`"Adopt", send`,
		"plainAdoptParams(rule, cidr, ip, dupes)",
	} {
		if !strings.Contains(h, want) {
			t.Errorf("the Adopt handler lacks %s:\n%s", want, h)
		}
	}
}

// Zoraxy stores comments HTML-escaped; the rule view decodes them, so a
// duplicate spelling's comment reaches either adopt dialog as text and is
// escaped once: "Mario &amp; Co" is shown "Mario & Co", never "&amp;amp;".
func TestAdoptDialogsShowADuplicateCommentDecoded(t *testing.T) {
	v := AnalyseRule("r1", []WhitelistEntry{{EntryType: 1, IP: "10.40.0.7", Comment: "Mario &amp; Co"}}, nil, nil, RuleConfig{RuleID: "r1"})
	if len(v.Entries) != 1 || v.Entries[0].Comment != "Mario & Co" {
		t.Fatalf("view entries = %+v", v.Entries)
	}
	b, _ := json.Marshal(v.Entries[0].Comment)
	out := runPreviewScript(t, `const c = `+string(b)+`;
console.log(P.plainAdoptDialog("10.40.0.7/32", [{ip:"10.40.0.7", comment:c}]));
console.log(P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[], copy:{added:{static:[{cidr:"10.40.0.7/32", note:"Mario & Co"}]}}},
  {ruleName, duplicates:[{ip:"10.40.0.7", comment:c}]}));`)
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if !strings.Contains(l, "“Mario &amp; Co”") || strings.Contains(l, "&amp;amp;") {
			t.Errorf("line %d does not show the comment decoded once:\n%s", i, l)
		}
	}
}

// --- editing a static's note from the Sources table ---------------------------

// Edit note is offered on an FQDN or a static the page owns (the rule's own, or a
// template's on its own page) and nowhere else: a static the rule reaches
// through a template has no menu at all, the template's Open leads to it.
func TestRowActionsOfferEditNoteOnFQDNsAndStatics(t *testing.T) {
	out := runSourcesScript(t, sourcesFixtureTemplates+`
const acts = k => S.rowActions(k, false).map(a => a.value).join(",");
["fqdn", "provider", "static", "template", "templatePage"].forEach(k => console.log(k + "=" + acts(k)));
console.log("label " + S.rowActions("static", false).find(a => a.value === "edit_note").label);
console.log("pick " + JSON.stringify(S.rowMenuPick("edit_note", null)) + JSON.stringify(S.rowMenuPick("edit_note", null, true)));
const cfg = {rule_id:"r", templates:["B"], static:[{cidr:"192.0.2.0/24", note:"own"}]};
const html = S.renderSourcesTable(S.sourcesTableModel(cfg, null, templates, [], 0), {expandedTemplates:new Set(["B"])});
const rows = html.split("<tr ").filter(r => r.indexOf("srcChild") >= 0);
console.log("childRows " + rows.length + " childMenus " + rows.filter(r => r.indexOf("rowMenu") >= 0).length);
console.log("ownEdit " + (html.match(/data-value="edit_note"/g) || []).length);`)
	for _, want := range []string{"fqdn=add_to_template,move_to_template,edit_note,ipv6_network_on,remove", "provider=add_to_template,move_to_template,remove",
		"static=add_to_template,move_to_template,edit_note,remove", "template=open,detach,unpack",
		"templatePage=rename,export,unpack_all,delete", "label Edit note",
		`pick {"run":"edit_note"}{"run":"edit_note"}`, "childMenus 0", "ownEdit 1"} {
		if !strings.Contains(out, want+"\n") && !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "childRows ") || strings.Contains(out, "childRows 0 ") {
		t.Errorf("the fixture drew no template-reached rows:\n%s", out)
	}
}

// The editor puts the operator's text and the address through esc(), takes
// Enter as Save and Escape as Cancel, and every control it draws has a
// data-focus key, on the rule page and on the template page alike.
func TestNoteEditorEscapes(t *testing.T) {
	out := runTemplatePageScript(t, `
const note = '"><img src=x onerror=1> <b>n</b>';
const cidr = '192.0.2.1/32" onfocus="x', open = S.sourceSelKey("static", cidr);
console.log(S.noteEditorHTML("static", cidr, note));
const cfg = {rule_id:"r", static:[{cidr:cidr, note:note}, {cidr:"198.51.100.0/24", note:"keep"}]};
console.log("RULE " + S.renderSourcesTable(S.sourcesTableModel(cfg, null, [], [], 0), {noteEditing: open}));
const tpl = {id:"t", name:"T", static:[{cidr:cidr, note:note}, {cidr:"198.51.100.0/24", note:"keep"}]};
console.log("TPL " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], []), {noteEditing: open}));
console.log("keys " + ["Enter", "Escape", "a", "Tab"].map(k => S.noteEditorKey(k)).join(","));`)
	for _, bad := range []string{"<img", "<b>n", `onfocus="x`} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q:\n%s", bad, out)
		}
	}
	for _, want := range []string{
		`value="&quot;&gt;&lt;img src=x onerror=1&gt; &lt;b&gt;n&lt;/b&gt;"`, `data-focus="note:input:static:192.0.2.1/32&quot; onfocus=&quot;x"`,
		"noteSave", "noteCancel", "noteInput", "keys save,cancel,,",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	// Only the row being edited turns into an editor.
	for _, label := range []string{"RULE ", "TPL "} {
		seg := strings.Split(out, label)[1]
		if i := strings.Index(seg, "TPL "); i >= 0 {
			seg = seg[:i]
		}
		if strings.Count(seg, `class="noteInput"`) != 1 || !strings.Contains(seg, "keep") {
			t.Errorf("%s: want exactly one editor and the other note intact:\n%s", label, seg)
		}
	}
	tags := regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(out, -1)
	kinds := map[string]bool{}
	for _, tag := range tags {
		kinds[strings.Fields(strings.TrimPrefix(tag, "<"))[0]] = true
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
	for _, k := range []string{"input", "button", "div"} {
		if !kinds[k] {
			t.Errorf("the fixture draws no <%s>; this guard no longer covers it", k)
		}
	}
}

// While a note is being typed the table is busy, like an open row menu: the
// poll must not redraw it over the text.
func TestNoteEditorKeepsBusy(t *testing.T) {
	out := runSourcesScript(t, `
const b = s => console.log(JSON.stringify(s) + "=" + S.tableBusy(s));
b({menuOpen:false, noteEditing:null});
b({menuOpen:true, noteEditing:null});
b({menuOpen:false, noteEditing:"static:192.0.2.1/32"});
b({menuOpen:true, noteEditing:"static:192.0.2.1/32"});
b({});`)
	for _, want := range []string{`{"menuOpen":false,"noteEditing":null}=false`, `{"menuOpen":true,"noteEditing":null}=true`,
		`{"menuOpen":false,"noteEditing":"static:192.0.2.1/32"}=true`, `{}=false`} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	app, err := os.ReadFile("www/app.js")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"tableBusy(", "api/source/note", "noteEditorKey("} {
		if !strings.Contains(string(app), want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

// --- notes in the adopt dialog -------------------------------------------------

// Each static to add is a note input prefilled with the derived note, keyed
// by the stored form (opts.stored maps the canonical form to it), with the
// placeholder when the comment was empty; the values are escaped, the input
// carries data-focus, and the preview's own note text is gone.
func TestAdoptDialogNoteInputs(t *testing.T) {
	out := runPreviewScript(t, `
const p = {revision:"v", no_whitelist_change:true, rules:[], copy:{added:{static:[
  {cidr:"10.40.0.7/32", note:'say "hi" <b>&'}, {cidr:"10.40.0.8/32", note:""}]}}};
console.log(P.renderAdoptManual(p, {ruleName, stored:{"10.40.0.7/32":"10.40.0.7"}}));`)
	for _, want := range []string{
		`class="adoptNote"`, `data-ip="10.40.0.7"`, `data-focus="adopt-note:10.40.0.7"`,
		`value="say &quot;hi&quot; &lt;b&gt;&amp;"`,
		`data-ip="10.40.0.8/32"`, `placeholder="add a description"`, `maxlength="200"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("dialog lacks %s:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<b>&") || strings.Contains(out, "· say") {
		t.Errorf("a note is drawn raw or twice:\n%s", out)
	}
}

// Confirm sends every input's current value as notes (JSON, keyed by the
// stored form), and typing in one does not run the preview again.
func TestAdoptConfirmSendsNotes(t *testing.T) {
	app := appJS(t)
	f := funcBody(t, app, "adoptManual")
	if !strings.Contains(f, "notes: adoptNotesJSON()") {
		t.Errorf("the confirmation does not send the notes:\n%s", f)
	}
	if !strings.Contains(f, "{ duplicates, stored }") {
		t.Errorf("adoptManual does not pass the stored forms to the dialog:\n%s", f)
	}
	g := funcBody(t, app, "adoptNotesJSON")
	for _, want := range []string{`.adoptNote`, `data-ip`, "JSON.stringify"} {
		if !strings.Contains(g, want) {
			t.Errorf("adoptNotesJSON lacks %s:\n%s", want, g)
		}
	}
	if strings.Contains(app, `".adoptNote"`+", preview") || strings.Contains(app, `.on("input", ".adoptNote"`) {
		t.Error("editing a note must not be wired to anything")
	}
}

// Carried from the note editor's review: the editor closes after the reload
// whether or not it succeeds, and a second Save while one is in flight is
// ignored.
func TestNoteSaveIsGuardedAndAlwaysClosesTheEditor(t *testing.T) {
	f := funcBody(t, appJS(t), "saveNoteEdit")
	if !strings.Contains(f, ".always(") || strings.Contains(f, ".done(") {
		t.Errorf("the editor must close with .always:\n%s", f)
	}
	if !strings.Contains(f, "noteSaving") {
		t.Errorf("no in-flight guard on Save:\n%s", f)
	}
}

// Both note inputs sit in a Fomantic `ui mini input`: Zoraxy's darktheme.css
// themes `.ui.input input` and nothing bare, so a bare input is a white box in
// dark mode (seen in real Zoraxy 3.3.5, 20/12/2026).
func TestNoteInputsAreFomanticInputs(t *testing.T) {
	editor := runTemplatePageScript(t, `console.log(S.noteEditorHTML("static", "10.40.0.9/32", "n"));`)
	if !regexp.MustCompile(`<span class="ui mini input"><input type="text" class="noteInput"`).MatchString(editor) {
		t.Errorf("the static note editor's input is not inside a ui input:\n%s", editor)
	}
	dialog := runPreviewScript(t, `
const p = {revision:"v", no_whitelist_change:true, rules:[], copy:{added:{static:[{cidr:"10.40.0.8/32", note:""}]}}};
console.log(P.renderAdoptManual(p, {ruleName, stored:{}}));`)
	if !regexp.MustCompile(`<span class="ui mini input"><input type="text" class="adoptNote"`).MatchString(dialog) {
		t.Errorf("the adopt dialog's note input is not inside a ui input:\n%s", dialog)
	}
}

// A pasted tab or newline in a note is not a refusal: the panel turns every
// control character, and U+2028/U+2029, into a space before posting, as
// noteFromComment does server side, both in the adopt dialog and in the
// Sources note editor.
func TestNoteTextFoldsControlCharacters(t *testing.T) {
	out := runNodeScript(t, `const { noteText } = require("./www/html.js");
console.log(JSON.stringify([noteText("a\tb"), noteText("x\r\ny"), noteText("p\u0085q\u007fr\u0001s"), noteText("plain é"), noteText(null), noteText("l\u2028p\u2029e")]));`)
	if strings.TrimSpace(out) != `["a b","x  y","p q r s","plain é","","l p e"]` {
		t.Errorf("noteText = %s", out)
	}
	app := appJS(t)
	if g := funcBody(t, app, "adoptNotesJSON"); !strings.Contains(g, "noteText(") {
		t.Errorf("adoptNotesJSON posts the raw value:\n%s", g)
	}
	if g := funcBody(t, app, "saveNoteEdit"); !strings.Contains(g, "noteText(") {
		t.Errorf("saveNoteEdit posts the raw value:\n%s", g)
	}
}

// A refused adoption keeps the dialog, and every note typed in it, open with
// Adopt usable again; only a 409 (the preview is stale) closes it.
func TestAdoptRefusalKeepsTheDialogUnlessStale(t *testing.T) {
	f := funcBody(t, appJS(t), "adoptManual")
	if strings.Contains(f, `"Adopt failed", closeDialog)`) {
		t.Errorf("any refusal closes the dialog and loses the typed notes:\n%s", f)
	}
	for _, want := range []string{"409", "closeDialog()", `$("#dialogConfirmBtn").prop("disabled", false)`} {
		if !strings.Contains(f, want) {
			t.Errorf("adoptManual's refusal handler lacks %s:\n%s", want, f)
		}
	}
}

// The owner still wants the address beside the first source that does (no
// relabel_to): "Comes from" names the owner with its own template paths, as
// it does when the two agree, never the wanting source's.
func TestEntriesViewShowsTheOwnersOwnPaths(t *testing.T) {
	out := runEntriesScript(t, `
const mk = o => ({ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true, owner_kind:"fqdn", findings:[], ...o});
const base = {rule_id:"r", analysed:true, incomplete:false, countries:[]};
console.log("A:" + renderEntries({...base, entries:[mk({owner:"tpl.example.com", wanted_by:"home.example.com", via:["rule"], owner_via:["Lavoro → <b>Amm</b>"]})]}));
console.log("B:" + renderEntries({...base, entries:[mk({owner:"tpl.example.com", wanted_by:"home.example.com", via:["Other"], owner_via:["rule", "Lavoro"]})]}));
console.log("C:" + renderEntries({...base, entries:[mk({owner:"gone.example.com", wanted_by:"home.example.com", relabel_to:"home.example.com", via:["rule"], owner_via:["Lavoro"]})]}));`)
	// The template icons before each step add no text: compare without them.
	out = regexp.MustCompile(`<span class="srcStep">|</span>|`+regexp.QuoteMeta(templateStepIcon)).ReplaceAllString(out, "")
	parts := strings.Split(out, "A:")[1]
	a, rest, _ := strings.Cut(parts, "B:")
	b, c, _ := strings.Cut(rest, "C:")
	if !strings.Contains(a, "via Lavoro → &lt;b&gt;Amm&lt;/b&gt;") || strings.Contains(a, "<b>Amm") {
		t.Errorf("the owner's own path is missing or unescaped:\n%s", a)
	}
	if !strings.Contains(b, "directly and via Lavoro") || strings.Contains(b, "Other") {
		t.Errorf("want the owner's paths, not the wanting source's:\n%s", b)
	}
	if strings.Contains(c, "via Lavoro") {
		t.Errorf("a relabelled entry shows its old owner's paths:\n%s", c)
	}
}

// The selection model is pure (selection.js): state, toggle, range, header
// state, prune. Tested through node like the other pure modules.
func runSelectionScript(t *testing.T, body string) string {
	t.Helper()
	if _, err := exec.LookPath("node"); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("node not found in CI: %v", err)
		}
		t.Skipf("node not installed: %v", err)
	}
	script := `const { selNew, selToggle, selAllVisible, selHeaderState, selPrune, selHidden, selClear, selCellHTML, selHeaderHTML, selBarHTML } = require("./www/selection.js");
const rows = (...ks) => ks.map(k => ({key: k, selectable: !k.startsWith("x")}));
const keys = s => [...s.keys].sort().join(",");
` + body
	cmd := exec.Command("node", "-e", script)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("running node: %v\n%s", err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

func TestSelectionModel(t *testing.T) {
	cases := []struct{ name, body, want string }{
		{"toggle flips and sets the anchor", `
const s = selNew(), r = rows("a","b","c");
selToggle(s, "b", r, false); const on = keys(s) + "|" + s.anchor;
selToggle(s, "b", r, false);
console.log(on + "|" + keys(s));`, "b|b|"},
		{"shift range downwards", `
const s = selNew(), r = rows("a","b","c","d");
selToggle(s, "a", r, false); selToggle(s, "c", r, true);
console.log(keys(s));`, "a,b,c"},
		{"shift range upwards", `
const s = selNew(), r = rows("a","b","c","d");
selToggle(s, "d", r, false); selToggle(s, "b", r, true);
console.log(keys(s));`, "b,c,d"},
		{"shift range clears with the clicked row's new state", `
const s = selNew(), r = rows("a","b","c");
selAllVisible(s, r, true); selToggle(s, "a", r, false); selToggle(s, "c", r, true);
console.log(keys(s) + "|" + s.anchor);`, "|c"},
		{"shift with the anchor filtered away is a plain toggle", `
const s = selNew();
selToggle(s, "a", rows("a","b","c"), false);
selToggle(s, "c", rows("b","c","d"), true);
console.log(keys(s));`, "a,c"},
		{"shift without an anchor is a plain toggle", `
const s = selNew();
selToggle(s, "c", rows("a","b","c"), true);
console.log(keys(s));`, "c"},
		{"range skips unselectable rows", `
const s = selNew(), r = rows("a","x1","b","x2","c");
selToggle(s, "a", r, false); selToggle(s, "c", r, true);
console.log(keys(s));`, "a,b,c"},
		{"header state", `
const s = selNew(), r = rows("a","x1","b");
const n = selHeaderState(s, r);
selToggle(s, "a", r, false); const m = selHeaderState(s, r);
selToggle(s, "b", r, false); const a = selHeaderState(s, r);
console.log([n, m, a].join(","));`, "none,some,all"},
		{"header state with no selectable row", `
console.log(selHeaderState(selNew(), rows("x1")) + "," + selHeaderState(selNew(), []));`, "none,none"},
		{"all-visible leaves hidden keys and unselectable rows alone", `
const s = selNew();
selToggle(s, "z", rows("z"), false);
const r = rows("a","x1","b");
selAllVisible(s, r, true); const on = keys(s);
selAllVisible(s, r, false);
console.log(on + "|" + keys(s));`, "a,b,z|z"},
		{"prune drops what no longer exists and counts it", `
const s = selNew(), r = rows("a","b","c");
selAllVisible(s, r, true);
const n = selPrune(s, ["a","c","q"]);
console.log(n + "|" + keys(s));`, "1|a,c"},
		{"prune forgets a vanished anchor", `
const s = selNew();
selToggle(s, "a", rows("a"), false); selPrune(s, ["b"]);
console.log(String(s.anchor));`, "null"},
		{"hidden counts selected keys that are not visible", `
const s = selNew();
selAllVisible(s, rows("a","b","c"), true);
console.log(selHidden(s, rows("a","x1")));`, "2"},
		{"toggle ignores an unselectable or absent key", `
const s = selNew(), r = rows("a","x1","b");
selToggle(s, "a", r, false);
selToggle(s, "x1", r, false); selToggle(s, "x1", r, true);
selToggle(s, "zz", r, false); selToggle(s, "zz", r, true);
console.log(keys(s) + "|" + s.anchor);`, "a|a"},
		{"shift range takes the clicked row's new state, not the anchor's", `
const s = selNew(), r = rows("a","b","c","d");
selToggle(s, "a", r, false); selToggle(s, "a", r, false);
selToggle(s, "c", r, true);
console.log(keys(s) + "|" + s.anchor);`, "a,b,c|c"},
		{"clear empties keys and anchor", `
const s = selNew();
selToggle(s, "a", rows("a"), false); selClear(s);
console.log(keys(s) + "|" + s.anchor);`, "|null"},
	}
	for _, c := range cases {
		if got := runSelectionScript(t, c.body); got != c.want {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
}

// --- one selection column, header box and bar -----------

// focusTags is every focusable tag an HTML string holds.
func focusTags(html string) []string {
	return regexp.MustCompile(`<(a|button|summary|input|select|textarea)\b[^>]*>|<[a-z]+\b[^>]*\btabindex=[^>]*>`).FindAllString(html, -1)
}

// The cell, the header box and the bar are one renderer for every table: a
// selectable row's cell is a label filling it around a Fomantic fitted
// checkbox, an unselectable row's the same cell empty, so the second column
// starts at the same edge on every row. Keys are escaped wherever they land.
func TestSelectionRenderers(t *testing.T) {
	out := runSelectionScript(t, `
console.log("on " + selCellHTML("rule", 'fqdn:a<b"', true, true));
console.log("named " + selCellHTML("rule", "provider:cf", true, false, "Cloudflare <x> (provider)"));
console.log("off " + selCellHTML("rule", "fqdn:a.example", true, false));
console.log("no " + selCellHTML("rule", "template:A", false, false));
console.log("hnone " + selHeaderHTML("entries", "none"));
console.log("hsome " + selHeaderHTML("entries", "some"));
console.log("hall " + selHeaderHTML("entries", "all"));
console.log("hempty " + selHeaderHTML("entries", "none", true));
console.log("b0 " + JSON.stringify(selBarHTML("rule", 0, 0, [])));
console.log("bnone " + JSON.stringify(selBarHTML("rule", 0, 0, [], true)));
console.log("b2 " + selBarHTML("rule", 2, 0, [{id:"remove", label:"Remove", enabled:false, reason:"coming next"}]));
console.log("b3 " + selBarHTML("entries", 3, 1, [{id:"adopt", label:"Adopt <x>", enabled:true, reason:"r"}, {id:"z", label:"Z", enabled:false, reason:"<b>why</b>"}]));`)
	lines := strings.Split(out, "\n")
	get := func(prefix string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix+" ") {
				return strings.TrimPrefix(l, prefix+" ")
			}
		}
		t.Fatalf("no %q line:\n%s", prefix, out)
		return ""
	}
	on := get("on")
	for _, want := range []string{
		`<td class="selCell"><label class="selHit" data-sel="rule" data-key="fqdn:a&lt;b&quot;">`,
		`<input type="checkbox" class="selBox"`,
		`data-focus="sel:rule:fqdn:a&lt;b&quot;"`, `aria-label="Select fqdn:a&lt;b&quot;"`, " checked",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("selected cell lacks %q:\n%s", want, on)
		}
	}
	if strings.Contains(on, "<b") || !strings.HasSuffix(on, "</label></td>") {
		t.Errorf("selected cell unescaped or not closed:\n%s", on)
	}
	if named := get("named"); !strings.Contains(named, `aria-label="Select Cloudflare &lt;x&gt; (provider)"`) || !strings.Contains(named, `data-key="provider:cf"`) {
		t.Errorf("a named cell does not say the name, or lost its key:\n%s", named)
	}
	if off := get("off"); strings.Contains(off, "checked") || !strings.Contains(off, `data-key="fqdn:a.example"`) {
		t.Errorf("unselected cell:\n%s", off)
	}
	if no := get("no"); no != `<td class="selCell"></td>` {
		t.Errorf("unselectable cell = %q, want the empty cell", no)
	}
	hnone, hsome, hall, hempty := get("hnone"), get("hsome"), get("hall"), get("hempty")
	for _, h := range []string{hnone, hsome, hall, hempty} {
		if !strings.Contains(h, `<label class="selHit selAll" data-sel="entries" data-all="true">`) ||
			!strings.Contains(h, `data-focus="sel:entries:*"`) || !strings.Contains(h, `class="selBox"`) || strings.Contains(h, "<td") || strings.Contains(h, "<th") {
			t.Errorf("header box:\n%s", h)
		}
	}
	if strings.Contains(hnone, "checked") || strings.Contains(hnone, "indeterminate") || strings.Contains(hnone, "disabled") {
		t.Errorf("none:\n%s", hnone)
	}
	if strings.Contains(hsome, "checked") || !strings.Contains(hsome, `data-indeterminate="true"`) {
		t.Errorf("some:\n%s", hsome)
	}
	if !strings.Contains(hall, " checked") || strings.Contains(hall, "indeterminate") {
		t.Errorf("all:\n%s", hall)
	}
	if !strings.Contains(hempty, " disabled") {
		t.Errorf("a header over no selectable row is not disabled:\n%s", hempty)
	}
	// The bar is always there, so the first selection never moves the table.
	if b0 := get("b0"); b0 != `"<div class=\"selBar selBarEmpty\" data-sel=\"rule\"><span class=\"selHint muted\">Select rows to act on them</span></div>"` {
		t.Errorf("an empty selection's bar = %s", b0)
	}
	// No row to select: the place is kept, blank, since the hint would invite nothing.
	if bn := get("bnone"); bn != `"<div class=\"selBar selBarEmpty\" data-sel=\"rule\"></div>"` {
		t.Errorf("the bar over no selectable row = %s", bn)
	}
	b2 := get("b2")
	for _, want := range []string{`class="selBar"`, `data-sel="rule"`, "2 selected<", `title="coming next"`, `<span class="selReason">coming next</span>`,
		`data-act="remove"`, `data-focus="selact:rule:remove"`, `data-focus="selclear:rule"`, `<span class="selLong">Clear</span>`} {
		if !strings.Contains(b2, want) {
			t.Errorf("bar lacks %q:\n%s", want, b2)
		}
	}
	if strings.Contains(b2, "hidden by the filter") || !regexp.MustCompile(`<button[^>]*data-act="remove"[^>]*\bdisabled\b`).MatchString(b2) {
		t.Errorf("bar with nothing hidden, disabled Remove:\n%s", b2)
	}
	b3 := get("b3")
	if !strings.Contains(b3, "3 selected, 1 hidden by the filter") || !strings.Contains(b3, "Adopt &lt;x&gt;") ||
		!strings.Contains(b3, "&lt;b&gt;why&lt;/b&gt;") || strings.Contains(b3, "<b>") || strings.Contains(b3, "<x>") {
		t.Errorf("bar with hidden rows, escaping:\n%s", b3)
	}
	if regexp.MustCompile(`<button[^>]*data-act="adopt"[^>]*\bdisabled\b`).MatchString(b3) || strings.Contains(b3, `title="r"`) {
		t.Errorf("an enabled action is drawn disabled or with a reason:\n%s", b3)
	}
	tags := focusTags(out)
	if len(tags) < 12 {
		t.Fatalf("found only %d focusable elements:\n%s", len(tags), out)
	}
	for _, tag := range tags {
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
}

// Every row of both sources tables carries the first cell: a box on the
// owner's own sources, empty on a template row, on the sources a template row
// expands into and on a missing template. The rows the selection walks are
// the owner's in the table's order, templates first and unselectable.
func TestSourcesTablesCarryTheSelectionColumn(t *testing.T) {
	out := runSourcesScript(t, sourcesFixtureTemplates+`
const P = require("./www/templatepage.js");
const res = {RuleID:"r", Resolved:{"many.example":["192.0.2.1"]}, Providers:[], Statics:[], Desired:{}};
const cfg = {rule_id:"r", templates:["A", "gone"], fqdns:[{name:"many.example"}], providers:["cloudflare"], static:[{cidr:"192.0.2.0/24"}]};
console.log("rule " + S.renderSourcesTable(S.sourcesTableModel(cfg, res, templates, [], 0),
  {expandedTemplates:new Set(["A"]), selected:new Set(["fqdn:many.example", "fqdn:gone.example"])}));
console.log("rows " + JSON.stringify(S.sourceSelRows(cfg)));
console.log("ruleEmpty " + S.renderSourcesTable({rows:[]}, {}));
const tpl = Object.assign({}, templates[1], {providers:["cloudflare"]});
console.log("tpl " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, templates, [{id:"cloudflare", name:"Cloudflare"}], []), {selected:new Set(["static:10.0.0.0/24"])}));
console.log("tplEmpty " + P.renderTemplateSourcesTable(P.templatePageModel({id:"E", name:"E"}, templates, [], []), {}));`)
	lines := strings.Split(out, "\n")
	get := func(prefix string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix+" ") {
				return strings.TrimPrefix(l, prefix+" ")
			}
		}
		t.Fatalf("no %q line:\n%s", prefix, out)
		return ""
	}
	everyRow := func(name, html string, want int) {
		trs := regexp.MustCompile(`<tr[^>]*>`).FindAllStringIndex(html, -1)
		if len(trs) != want {
			t.Errorf("%s: %d rows, want %d:\n%s", name, len(trs), want, html)
		}
		for _, tr := range trs {
			if !strings.HasPrefix(html[tr[1]:], `<td class="selCell">`) {
				t.Errorf("%s: a row does not start with the selection cell: %.120s", name, html[tr[0]:])
			}
		}
	}
	rule := get("rule")
	// A, the four sources it reaches, gone, then the three own.
	everyRow("rule", rule, 9)
	if strings.Count(rule, `class="selHit"`) != 3 || strings.Contains(rule, `data-key="template:`) || strings.Contains(rule, `data-key="fqdn:a.example"`) {
		t.Errorf("rule: only the rule's own sources are selectable:\n%s", rule)
	}
	for _, key := range []string{"fqdn:many.example", "provider:cloudflare", "static:192.0.2.0/24"} {
		if !strings.Contains(rule, `data-sel="rule" data-key="`+key+`"`) {
			t.Errorf("rule: no box for %s:\n%s", key, rule)
		}
	}
	if strings.Count(rule, " checked") != 1 || !regexp.MustCompile(`data-key="fqdn:many\.example"><input type="checkbox" class="selBox"[^>]*\bchecked\b`).MatchString(rule) {
		t.Errorf("rule: the selection is not drawn:\n%s", rule)
	}
	if got := get("rows"); got != `[{"key":"template:A","selectable":false},{"key":"template:gone","selectable":false},{"key":"fqdn:many.example","selectable":true},{"key":"provider:cloudflare","selectable":true},{"key":"static:192.0.2.0/24","selectable":true}]` {
		t.Errorf("selection rows = %s", got)
	}
	for _, want := range []string{`aria-label="Select many.example"`, `aria-label="Select cloudflare (provider)"`, `aria-label="Select 192.0.2.0/24"`} {
		if !strings.Contains(rule, want) {
			t.Errorf("rule: lacks %s:\n%s", want, rule)
		}
	}
	if strings.Contains(rule, `aria-label="Select fqdn:`) {
		t.Errorf("rule: a box is named by its key:\n%s", rule)
	}
	if !strings.Contains(get("ruleEmpty"), `colspan="5"`) {
		t.Errorf("the empty rule table does not span the selection column:\n%s", get("ruleEmpty"))
	}
	tpl := get("tpl")
	everyRow("tpl", tpl, 5)
	if strings.Count(tpl, `class="selHit"`) != 4 || strings.Contains(tpl, `data-key="template:`) ||
		!regexp.MustCompile(`data-sel="template" data-key="static:10\.0\.0\.0/24"><input type="checkbox" class="selBox"[^>]*\bchecked\b`).MatchString(tpl) {
		t.Errorf("template table:\n%s", tpl)
	}
	if !strings.Contains(tpl, `aria-label="Select 10.0.0.0/24"`) || !strings.Contains(tpl, `aria-label="Select Cloudflare (provider)"`) {
		t.Errorf("template table: boxes not named by what they show:\n%s", tpl)
	}
	if !strings.Contains(get("tplEmpty"), `colspan="5"`) {
		t.Errorf("the empty template table does not span the selection column:\n%s", get("tplEmpty"))
	}
	for _, tag := range focusTags(rule + tpl) {
		if !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
}

// The effective whitelist draws the shared column in place of the inline pick
// box: every row carries the cell, a box only on today's adopt candidates;
// the header carries the all-visible box; the bar counts the selection,
// names what the filter hides, and offers Adopt.
func TestEntriesCarryTheSelectionColumn(t *testing.T) {
	out := runEntriesModule(t, `
fixture.entries.push(mk("192.0.2.7", {static_candidate:true}), mk("192.0.2.8", {static_candidate:true}));
console.log("all " + E.renderEntries(fixture, {filter:"all", selected:["192.0.2.7", "198.51.100.2/32"]}));
console.log("managed " + E.renderEntries(fixture, {filter:"managed", selected:["192.0.2.7"]}));
console.log("busy " + E.renderEntries(fixture, {filter:"all", selected:["192.0.2.7"], busy:true}));
console.log("none " + E.renderEntries(fixture, {filter:"all"}));
console.log("nocand " + E.renderEntries(Object.assign({}, fixture, {entries: fixture.entries.filter(e => !e.static_candidate)}), {filter:"all"}));
console.log("rows " + JSON.stringify(E.entriesSelRows(fixture, "manual")));
console.log("keys " + JSON.stringify(E.entriesSelKeys(fixture)));`)
	lines := strings.Split(out, "\n")
	get := func(prefix string) string {
		for _, l := range lines {
			if strings.HasPrefix(l, prefix+" ") {
				return strings.TrimPrefix(l, prefix+" ")
			}
		}
		t.Fatalf("no %q line:\n%s", prefix, out)
		return ""
	}
	all := get("all")
	for _, gone := range []string{"adoptPick", "adoptSelectedBtn", "Adopt selected"} {
		if strings.Contains(all, gone) {
			t.Errorf("the old pick box is still drawn (%s):\n%s", gone, all)
		}
	}
	body := all[strings.Index(all, "<tbody>"):]
	trs := regexp.MustCompile(`<tr[^>]*>`).FindAllStringIndex(body, -1)
	if len(trs) != 9 {
		t.Errorf("%d rows, want 9:\n%s", len(trs), body)
	}
	for _, tr := range trs {
		if !strings.HasPrefix(body[tr[1]:], `<td class="selCell">`) {
			t.Errorf("a row does not start with the selection cell: %.120s", body[tr[0]:])
		}
	}
	if strings.Count(all, `class="selHit"`) != 2 || !regexp.MustCompile(`data-sel="entries" data-key="192\.0\.2\.7"><input type="checkbox" class="selBox"[^>]*\bchecked\b`).MatchString(all) ||
		regexp.MustCompile(`data-key="192\.0\.2\.8"><input type="checkbox" class="selBox"[^>]*\bchecked\b`).MatchString(all) {
		t.Errorf("the candidates' boxes:\n%s", all)
	}
	if !strings.Contains(all, `<thead><tr><th class="selCell"><label class="selHit selAll" data-sel="entries" data-all="true">`) || !strings.Contains(all, `data-indeterminate="true"`) {
		t.Errorf("the header box:\n%s", all)
	}
	// The bar sits above the table, outside its sideways-scrolling box, so a
	// narrow frame scrolling the table keeps it in view.
	bar, scroll := strings.Index(all, `class="selBar"`), strings.Index(all, `class="tableScroll"`)
	if bar < 0 || scroll < 0 || bar > scroll || !strings.Contains(all, ">1 selected<") || !strings.Contains(all, `data-act="adopt"`) {
		t.Errorf("the bar (a non-candidate in the selection is not counted):\n%s", all)
	}
	if managed := get("managed"); !strings.Contains(managed, "1 selected, 1 hidden by the filter") || strings.Contains(managed, `class="selHit"`) && !strings.Contains(managed, "selAll") {
		t.Errorf("a filter hiding the selection:\n%s", managed)
	}
	if none := get("none"); !strings.Contains(none, `<div class="selBar selBarEmpty" data-sel="entries"><span class="selHint muted">`) || strings.Contains(none, "selAct") {
		t.Errorf("with nothing selected the bar's place is not kept by the hint:\n%s", none)
	}
	if nc := get("nocand"); !strings.Contains(nc, `<div class="selBar selBarEmpty" data-sel="entries"></div>`) {
		t.Errorf("a view without candidates shows the hint:\n%s", nc)
	}
	if busy := get("busy"); !regexp.MustCompile(`<button[^>]*data-act="adopt"[^>]*\bdisabled\b`).MatchString(busy) {
		t.Errorf("the bar's Adopt is usable while a preview is in flight:\n%s", busy)
	}
	if got := get("rows"); got != `[{"key":"198.51.100.1/32","selectable":false},{"key":"203.0.113.*","selectable":false},{"key":"192.0.2.5/32","selectable":false},{"key":"192.0.2.7","selectable":true},{"key":"192.0.2.8","selectable":true}]` {
		t.Errorf("rows = %s", got)
	}
	if !strings.Contains(all, `aria-label="Select 192.0.2.7"`) {
		t.Errorf("an entry's box is not named by its address:\n%s", all)
	}
	if got := get("keys"); got != `["192.0.2.7","192.0.2.8"]` {
		t.Errorf("keys = %s", got)
	}
}

// The hit target is the whole first cell, at least 40x40 CSS px, in the sheet.
func TestSelectionHitTargetIsLarge(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	m := regexp.MustCompile(`(?s)\.selHit\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if m == nil {
		t.Fatal("index.html has no .selHit rule")
	}
	for _, prop := range []string{"min-width", "min-height"} {
		v := regexp.MustCompile(prop + `:\s*(\d+)px`).FindStringSubmatch(m[1])
		if v == nil {
			t.Errorf(".selHit has no %s in px: %s", prop, m[1])
			continue
		}
		if n, _ := strconv.Atoi(v[1]); n < 40 {
			t.Errorf(".selHit %s is %spx, want >= 40", prop, v[1])
		}
	}
	for _, want := range []string{`id="fqdnSelBar"`, `id="fqdnSelHead"`, `id="templateSelBar"`, `id="templateSelHead"`,
		`data-sel-table="rule"`, `data-sel-table="template"`, `data-sel-table="entries"`} {
		if !strings.Contains(css, want) {
			t.Errorf("index.html lacks %s", want)
		}
	}
	bar := regexp.MustCompile(`(?s)\.selBar\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if bar == nil {
		t.Fatal("index.html has no .selBar rule")
	}
	// The bar sits outside the sideways-scrolling box instead: sticky in it
	// had a containing block the bar's own size, and did nothing.
	if strings.Contains(bar[1], "sticky") {
		t.Errorf(".selBar claims sticky: %s", bar[1])
	}
	for _, id := range []string{"fqdnSelBar", "templateSelBar"} {
		if regexp.MustCompile(`class="tableScroll"[^>]*>\s*<div id="` + id + `"`).MatchString(css) {
			t.Errorf("#%s is inside the scroll box", id)
		}
	}
	// The label fills the whole first cell, however tall the row.
	if !regexp.MustCompile(`td\.selCell[^{]*\{[^}]*position:\s*relative`).MatchString(css) ||
		!regexp.MustCompile(`position:\s*absolute`).MatchString(m[1]) || !regexp.MustCompile(`inset:\s*0`).MatchString(m[1]) {
		t.Errorf("the hit label does not fill the cell: .selHit {%s}", m[1])
	}
	if v := regexp.MustCompile(`min-height:\s*(\d+)px`).FindStringSubmatch(bar[1]); v == nil {
		t.Errorf(".selBar has no fixed min-height, so the first selection moves the table: %s", bar[1])
	}
}

// The wiring: one delegated click handler on .selHit reads Shift; Esc clears
// the selection of the table with the focus unless a menu or the dialog is
// open; each table's selection belongs to its owner and is pruned on every
// load; the bar and the header are drawn before the busy check, so a
// selection never holds the rows back.
func TestSelectionWiring(t *testing.T) {
	app := appJS(t)
	if n := strings.Count(app, `"click", ".selHit"`); n != 1 {
		t.Errorf("%d click handlers on .selHit, want 1", n)
	}
	h := app[strings.Index(app, `"click", ".selHit"`):]
	h = h[:strings.Index(h, "\n    });")]
	for _, want := range []string{"ev.shiftKey", "ev.preventDefault()", "selToggle(", "selAllVisible("} {
		if !strings.Contains(h, want) {
			t.Errorf(".selHit handler lacks %s:\n%s", want, h)
		}
	}
	esc := funcBody(t, app, "escClearsSelection")
	for _, want := range []string{`"Escape"`, "keyComposing(ev)", "dialogState.isOpen()", ".rowMenu.active", "data-sel-table", "clearSelection("} {
		if !strings.Contains(esc, want) {
			t.Errorf("escClearsSelection lacks %s:\n%s", want, esc)
		}
	}
	clr := funcBody(t, app, "clearSelection")
	if !strings.Contains(clr, `"sel:" + table + ":*"`) || !strings.Contains(clr, `.trigger("focus")`) {
		t.Errorf("clearSelection does not put the focus on the header box:\n%s", clr)
	}
	if h := app[strings.Index(app, `"click", ".selClear"`):]; !strings.Contains(h[:strings.Index(h, "});")], "clearSelection($(this).attr(\"data-sel\"), true)") {
		t.Errorf("Clear does not ask for the focus on the header box:\n%s", h[:200])
	}
	if sel := funcBody(t, app, "selOf"); !strings.Contains(sel, "selClear(") || !strings.Contains(sel, ".owner !== owner") {
		t.Errorf("selOf does not clear on an owner switch:\n%s", sel)
	}
	for name, owner := range map[string]string{"renderTable": `selOf("rule", currentRule)`, "renderTemplateTable": `selOf("template", currentTemplate)`} {
		f := funcBody(t, app, name)
		chrome, busy := strings.Index(f, "drawSelChrome("), strings.Index(f, "tableBusy(")
		if !strings.Contains(f, owner) || !strings.Contains(f, "selPrune(") || chrome < 0 || busy < 0 || chrome > busy {
			t.Errorf("%s: selection not taken from its owner, not pruned, or the bar waits for the busy check:\n%s", name, f)
		}
		if !strings.Contains(f, "selected: sel.keys") {
			t.Errorf("%s does not draw the selection in the rows:\n%s", name, f)
		}
	}
	load := funcBody(t, app, "loadEntries")
	if !strings.Contains(load, "selPrune(") || !strings.Contains(load, "entriesSelKeys(view)") {
		t.Errorf("loadEntries does not prune the selection with the new view:\n%s", load)
	}
	if !strings.Contains(funcBody(t, app, "drawEntries"), `selected: selOf("entries", entriesShownFor).keys`) {
		t.Error("drawEntries does not draw the selection")
	}
	act := funcBody(t, app, "selAction")
	if !strings.Contains(act, `"adopt"`) || !strings.Contains(act, "adoptManual(entriesShownFor, adoptSelection(entriesViewCache, ") {
		t.Errorf("the bar's Adopt does not run the adoption with the selection:\n%s", act)
	}
	for _, gone := range []string{"entriesSelection", ".adoptPick", ".adoptSelectedBtn"} {
		if strings.Contains(app, gone) {
			t.Errorf("app.js still uses %s", gone)
		}
	}
}

// --- styled selects --------------------------------

func runSelectsScript(t *testing.T, body string) string {
	t.Helper()
	return runNodeScript(t, `const SE = require("./www/selects.js");
`+body)
}

// selectHTML draws a Semantic selection dropdown, never a native <select>:
// a hidden input carrying the id and class the readers use, the focusable
// box with its data-focus key and accessible name, the chosen value's text
// (or the placeholder), and every value and text escaped.
func TestSelectHTMLDrawsAnEscapedSelectionDropdown(t *testing.T) {
	out := runSelectsScript(t, `
const x = "<img src=x onerror=y>";
const opts = [{value: 'a"1', text: x}, {value: "b", text: "Casa"}];
console.log("picked " + SE.selectHTML({id: "pickA", cls: "pickA", focus: "t:a", label: "Rule " + x, options: opts, value: "b", placeholder: "Choose…"}));
console.log("empty " + SE.selectHTML({id: "pickB", cls: "pickB", focus: "t:b", label: "L", options: opts, value: "", placeholder: "Choose " + x}));
console.log("off " + SE.selectHTML({id: "pickC", cls: "pickC", focus: "t:c", label: "L", options: opts, value: 'a"1', disabled: true}));`)
	get := func(prefix string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, prefix+" ") {
				return strings.TrimPrefix(l, prefix+" ")
			}
		}
		t.Fatalf("no %q line:\n%s", prefix, out)
		return ""
	}
	if strings.Contains(out, "<select") || strings.Contains(out, "<img") || strings.Contains(out, `"a"1"`) {
		t.Errorf("a native select or an unescaped value:\n%s", out)
	}
	picked := get("picked")
	for _, want := range []string{
		`class="ui selection dropdown fqdnSelect"`, `tabindex="0"`, `data-focus="t:a"`, `aria-label="Rule &lt;img src=x onerror=y&gt;"`,
		`<input type="hidden" id="pickA" class="pickA" value="b">`,
		`<div class="text">Casa</div>`, `data-value="a&quot;1"`, "&lt;img src=x onerror=y&gt;",
		`<div class="item active selected" id="pickAOpt1" data-value="b"`,
	} {
		if !strings.Contains(picked, want) {
			t.Errorf("picked lacks %s:\n%s", want, picked)
		}
	}
	if strings.Contains(picked, "default text") {
		t.Errorf("a chosen value still shows the placeholder:\n%s", picked)
	}
	empty := get("empty")
	if !strings.Contains(empty, `<div class="default text">Choose &lt;img src=x onerror=y&gt;</div>`) || !strings.Contains(empty, `value=""`) ||
		strings.Contains(empty, "active selected") {
		t.Errorf("no value: the placeholder is not shown, or an item is marked:\n%s", empty)
	}
	off := get("off")
	for _, want := range []string{`class="ui selection dropdown fqdnSelect disabled"`, `tabindex="-1"`, `aria-disabled="true"`, `class="pickC" value="a&quot;1" disabled>`} {
		if !strings.Contains(off, want) {
			t.Errorf("disabled lacks %s:\n%s", want, off)
		}
	}
	// Every focusable element carries its focus key; the hidden input is not focusable.
	for _, tag := range focusTags(out) {
		if !strings.Contains(tag, `type="hidden"`) && !strings.Contains(tag, "data-focus=") {
			t.Errorf("focusable element without data-focus: %s", tag)
		}
	}
}

// Where an open menu goes, in the frame's viewport: below the box when it
// fits in the part of the frame the operator can see, above when only that
// side has room, otherwise on the roomier side with its height cut to fit.
// The visible band, not the frame: Zoraxy's frame is taller than the window.
func TestSelectMenuPlacementStaysInTheVisibleBand(t *testing.T) {
	out := runSelectsScript(t, `
const band = {top: 0, bottom: 600};
const P = (top, h, b) => JSON.stringify(SE.selectMenuPlacement({top: top, bottom: top + 38}, h, b || band));
console.log("below " + P(100, 200));
console.log("above " + P(500, 200));
console.log("roomier-below " + P(250, 500));
console.log("roomier-above " + P(400, 500));
console.log("band " + P(800, 200, {top: 700, bottom: 1100}));
console.log("folded " + P(1000, 200, {top: 700, bottom: 1100}));`)
	for _, want := range []string{
		`below {"up":false,"top":138,"maxHeight":200}`,
		`above {"up":true,"top":300,"maxHeight":200}`,
		`roomier-below {"up":false,"top":288,"maxHeight":304}`,
		`roomier-above {"up":true,"top":8,"maxHeight":392}`,
		`band {"up":false,"top":838,"maxHeight":200}`,
		`folded {"up":true,"top":800,"maxHeight":200}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
}

// No native <select> is left in the panel: every pick is a selectHTML
// dropdown, themed by Zoraxy's own sheet like the rest of its panel.
func TestPanelHasNoNativeSelect(t *testing.T) {
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := content.ReadFile("www/" + e.Name())
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(strings.ToLower(string(b)), "<select") {
			t.Errorf("www/%s still draws a native <select>", e.Name())
		}
	}
}

// Wiring: selects.js loads before its users; every dropdown it draws is
// initialised where it is drawn; an open menu is never redrawn by the poll;
// Esc on an open menu closes the menu alone, and a key never picks a value
// before Enter (a pick redraws the import step).
func TestStyledSelectsWiring(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	page := string(b)
	pos := func(name string) int { return strings.Index(page, `src="./`+name+`"`) }
	if pos("selects.js") < 0 || pos("selects.js") < pos("html.js") || pos("selects.js") > pos("copy.js") || pos("selects.js") > pos("io.js") {
		t.Error("./selects.js must load after ./html.js and before ./copy.js and ./io.js")
	}
	if !strings.Contains(page, `id="exportRuleSlot"`) {
		t.Error("index.html has no slot for the export's rule picker")
	}
	sel, err := content.ReadFile("www/selects.js")
	if err != nil {
		t.Fatal(err)
	}
	src := string(sel)
	init := funcBody(t, src, "initSelect")
	for _, want := range []string{"selectOnKeydown: false", "showOnFocus: false", `ev.key === "Escape"`, "stopPropagation()", "openSelectMenu(", "closeSelectMenu("} {
		if !strings.Contains(init, want) {
			t.Errorf("initSelect lacks %s", want)
		}
	}
	open := funcBody(t, src, "openSelectMenu") + funcBody(t, src, "placeSelectMenu")
	for _, want := range []string{"showPopover()", "placeSelectMenu(", "selectMenuPlacement(", "frameGeometry(window)", "visibleBand("} {
		if !strings.Contains(open, want) {
			t.Errorf("openSelectMenu/placeSelectMenu lack %s", want)
		}
	}
	app := appJS(t)
	if !strings.Contains(funcBody(t, app, "openCopyDialog"), `initSelects($("#dialogBody"))`) {
		t.Error("the copy dialog's picker is not initialised")
	}
	if !strings.Contains(funcBody(t, app, "drawImport"), `initSelects($("#importBody"))`) {
		t.Error("the import step's pickers are not initialised after a draw")
	}
	io := funcBody(t, app, "renderIOPage")
	for _, want := range []string{"selectBusy(", "exportRuleSelectHTML(", `initSelects($("#exportRuleSlot"))`} {
		if !strings.Contains(io, want) {
			t.Errorf("renderIOPage lacks %s:\n%s", want, io)
		}
	}
	if strings.Index(io, "selectBusy(") > strings.Index(io, "drawIfChanged(") {
		t.Errorf("renderIOPage draws before checking the open picker:\n%s", io)
	}
}

// The pickers' follow-up (found in review): a value with a quote is read back
// raw, a picker names its visible label and its menu, and the listed
// pickers carry their labels.
func TestSelectRawValuesAndLabels(t *testing.T) {
	out := runSelectsScript(t, `
console.log("raw " + JSON.stringify([
  SE.selectRawValue("a&quot;1", ['a"1', "b"]),
  SE.selectRawValue("b", ['a"1', "b"]),
  SE.selectRawValue("x&quot;", ["x&quot;", 'x"']),
  SE.selectRawValue("gone", ["b"]),
  SE.selectRawValue('a&quot;&amp;', ['a"&amp;', 'a"&']),
]));
console.log("lab " + SE.selectHTML({id: "pickD", cls: "pickD", focus: "t:d", label: "Rule <x>", withLabel: true,
  options: [{value: "a", text: "A"}, {value: "b", text: "B"}], value: "b"}));
const C = require("./www/copy.js");
console.log("copy " + C.copyDialogHTML("copy_sources", [{id: "r2", name: "Casa"}]));
const IO = require("./www/io.js");
console.log("io " + IO.renderImportBody({step: 2, fileName: "f", info: {scope: "all", rules: [{id: "a", name: "A"}]}, scope: "rule", fromRule: "", target: ""}, {targets: [{id: "r1", name: "U"}]}));`)
	if !strings.Contains(out, `raw ["a\"1","b","x&quot;","gone","a\"&amp;"]`+"\n") {
		t.Errorf("raw values:\n%s", out)
	}
	lab := ""
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, "lab ") {
			lab = l
		}
	}
	for _, want := range []string{
		`<label id="pickDLabel" class="fqdnSelectLabel" data-picker="t:d">Rule &lt;x&gt;</label>`,
		`aria-labelledby="pickDLabel"`, `aria-controls="pickDMenu"`, `<div class="menu" role="listbox" id="pickDMenu">`,
		`id="pickDOpt0"`, `id="pickDOpt1"`,
	} {
		if !strings.Contains(lab, want) {
			t.Errorf("labelled picker lacks %s:\n%s", want, lab)
		}
	}
	if strings.Contains(lab, "aria-label=") {
		t.Errorf("a labelled picker also carries aria-label:\n%s", lab)
	}
	for _, want := range []string{`aria-labelledby="copyFromLabel"`, `aria-labelledby="importFromRuleLabel"`, `aria-labelledby="importTargetLabel"`} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
}

// Wiring: a route change and a closing dialog close every open picker; a
// resize repositions an open menu rather than closing it; Space on an open
// menu picks the highlighted item; the input is given its raw value before
// any reader's change handler; the highlighted item is the active descendant;
// a click on a picker's label focuses the picker.
func TestPickerFollowUpWiring(t *testing.T) {
	sel, _ := content.ReadFile("www/selects.js")
	src := string(sel)
	router, _ := content.ReadFile("www/router.js")
	if !strings.Contains(funcBody(t, string(router), "syncRoute"), "closeOpenSelects()") {
		t.Error("syncRoute does not close the open pickers")
	}
	dialog, _ := content.ReadFile("www/dialog.js")
	if !strings.Contains(funcBody(t, string(dialog), "hideDialog"), "closeOpenSelects()") {
		t.Error("hideDialog does not close the open pickers")
	}
	init := funcBody(t, src, "initSelect")
	for _, want := range []string{"selectRawValue(", `ev.key === " " && isOpen()`, `.trigger("click")`, "aria-activedescendant", "MutationObserver"} {
		if !strings.Contains(init, want) {
			t.Errorf("initSelect lacks %s", want)
		}
	}
	if strings.Count(init, "rawBack()") < 1 || strings.Index(init, "rawBack()") < strings.Index(init, "$dd.dropdown({") {
		t.Error("initSelect does not put the raw value back after Semantic's initialisation")
	}
	if !strings.Contains(src, `addEventListener("resize", placeOpenSelects)`) || strings.Contains(src, `addEventListener("resize", closeOpenSelects)`) {
		t.Error("a resize closes the open menu instead of placing it again")
	}
	if !strings.Contains(src, `"click", "label[data-picker]"`) {
		t.Error("a click on a picker's label does not focus the picker")
	}
}

// --- sources to a template, in the panel -----------

// An owner's own source offers Add to template and Move to template before
// Edit note and Remove; Move is disabled, saying why, when the owner reaches
// no template. A template row offers to remove the owner's duplicates of its
// sources only when it brings one. A source a template brings has no ⋯.
func TestSourceRowMenusOfferTemplateActions(t *testing.T) {
	out := runSourcesScript(t, `
const acts = (k, o) => S.rowActions(k, false, o).map(a => a.value + (a.disabled ? "[" + a.reason + "]" : "")).join(",");
["fqdn", "provider", "static"].forEach(k => console.log(k + "=" + acts(k, {canMove: true})));
console.log("nomove=" + acts("fqdn", {canMove: false}));
console.log("tpl=" + acts("template", {absorbable: false}));
console.log("tplabs=" + acts("template", {absorbable: true}));
console.log("missing=" + S.rowActions("template", true, {absorbable: true}).map(a => a.value).join(","));
console.log("item " + S.rowMenuItemsHTML([{value: "move_to_template", label: "Move to template…", disabled: true, reason: "<b>why</b>"}]));
const templates = [{id: "A", name: "Office", fqdns: [{name:"dup.example.com"}], static: [{cidr: "192.0.2.1/32", note: "x"}]},
  {id: "B", name: "Other", fqdns: [{name:"other.example.com"}]}];
const cfg = {rule_id: "r", templates: ["A", "B"], fqdns: [{name:"dup.example.com"}, {name:"own.example.com"}]};
console.log("dups " + S.ownDuplicateCount(cfg, "A", templates) + " " + S.ownDuplicateCount(cfg, "B", templates));
const model = S.sourcesTableModel(cfg, null, templates, [], 0);
console.log("flags " + JSON.stringify(model.rows.map(r => [r.value, !!r.absorbable, r.canMove])));
console.log("table " + S.renderSourcesTable(model, {expandedTemplates: new Set(["A"])}));
const lone = S.sourcesTableModel({rule_id: "q", fqdns: [{name:"own.example.com"}]}, null, templates, [], 0);
console.log("lone " + S.renderSourcesTable(lone, {}));`)
	for _, want := range []string{
		"fqdn=add_to_template,move_to_template,edit_note,ipv6_network_on,remove", "provider=add_to_template,move_to_template,remove",
		"static=add_to_template,move_to_template,edit_note,remove",
		"nomove=add_to_template,move_to_template[no template to move into],edit_note,ipv6_network_on,remove",
		"tpl=open,detach,unpack", "tplabs=open,detach,unpack,absorb", "missing=detach",
		"dups 1 0",
		`flags [["A",true,null],["B",false,null],["dup.example.com",false,true],["own.example.com",false,true]]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	item := lineWith(out, "item ")
	for _, want := range []string{`class="disabled item"`, `data-value="move_to_template"`, `title="&lt;b&gt;why&lt;/b&gt;"`} {
		if !strings.Contains(item, want) {
			t.Errorf("disabled item lacks %q:\n%s", want, item)
		}
	}
	table := lineWith(out, "table ")
	if !strings.Contains(table, "Remove duplicates of this template&#39;s sources") && !strings.Contains(table, "Remove duplicates of this template's sources") {
		t.Errorf("Office's row does not offer to remove the duplicates:\n%s", table)
	}
	// Office is expanded: its two sources are drawn under it, without a ⋯.
	if n := strings.Count(table, `class="ui icon basic mini floating dropdown button rowMenu"`); n != 4 {
		t.Errorf("%d row menus, want 4 (two templates, two own sources; none on Office's own rows):\n%s", n, table)
	}
	if strings.Count(table, `data-value="add_to_template"`) != 2 {
		t.Errorf("Add to template is not on each own source:\n%s", table)
	}
	if lone := lineWith(out, "lone "); !strings.Contains(lone, `class="disabled item" data-value="move_to_template" title="no template to move into"`) {
		t.Errorf("a rule reaching no template offers Move:\n%s", lone)
	}
}

// unkeyedFocusables lists the focusable tags of html without a data-focus key
// (a hidden input is never focused).
func unkeyedFocusables(html string) []string {
	var out []string
	for _, tag := range focusTags(html) {
		if !strings.Contains(tag, "data-focus=") && !strings.Contains(tag, `type="hidden"`) {
			out = append(out, tag)
		}
	}
	return out
}

// lineWith returns the line of out that starts with prefix ("" when none).
func lineWith(out, prefix string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.HasPrefix(l, prefix) {
			return l
		}
	}
	return ""
}

// No confirmation inside a menu: Remove and Detach
// close the menu and ask for the dialog, whose title is plain text (set with
// .text()); its preview's outcome is the body.
func TestRowMenuConfirmationsAreDialogs(t *testing.T) {
	out := runSourcesScript(t, `
for (const v of ["remove", "detach", "open", "add_to_template", "move_to_template", "absorb", "edit_note", "confirm", "cancel"]) {
  console.log("pick " + v + " " + JSON.stringify(S.rowMenuPick(v)));
}
console.log("gone " + (typeof S.rowConfirmItemsHTML) + " " + (typeof S.rowRemoveRequest) + " " + (typeof S.rowDialog));
const d = S.detachDialog("<b>Prova</b>", {name: "Home", kind: "rule"});
console.log("detach " + JSON.stringify(d));`)
	for _, want := range []string{
		`pick remove {"dialog":"remove"}`, `pick detach {"dialog":"detach"}`, `pick open {"run":"open"}`,
		`pick add_to_template {"run":"add_to_template"}`, `pick move_to_template {"run":"move_to_template"}`,
		`pick absorb {"run":"absorb"}`, `pick edit_note {"run":"edit_note"}`,
		`pick confirm {"close":true}`, `pick cancel {"close":true}`,
		"gone undefined undefined undefined",
		`detach {"title":"Detach <b>Prova</b> from Home?","body":"","verb":"Detach","count":1}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	app := appJS(t)
	for _, gone := range []string{"rowConfirmItemsHTML", `$dd.data("pending")`, `data("pending"`, "rowRemoveRequest"} {
		if strings.Contains(app, gone) {
			t.Errorf("app.js still has the in-menu confirmation: %s", gone)
		}
	}
	choice := funcBody(t, app, "rowMenuChoice")
	for _, want := range []string{"pick.dialog", "detachDialog(", "openRemove(", "openToTemplate(", "openAbsorb("} {
		if !strings.Contains(choice, want) {
			t.Errorf("rowMenuChoice lacks %s:\n%s", want, choice)
		}
	}
	// The dialog's confirm button is red for a removal, green otherwise.
	open := funcBody(t, app, "openDialog")
	if !strings.Contains(open, `toggleClass("red", !!danger)`) || !strings.Contains(open, `toggleClass("green", !danger)`) {
		t.Errorf("openDialog does not paint the confirm red for a removal:\n%s", open)
	}
}

// The picker of Add offers every template but the owner itself; Move only the
// templates the owner reaches, at any depth, skipping a reference that no
// longer exists. Both end with New template…, set apart by a divider. Each
// template wears the template icon the sidebar uses, New template… the
// sidebar's plus.
func TestTemplatePickerChoices(t *testing.T) {
	out := runCopyScript(t, `
const T = require("./www/templates.js");
const templates = [{id: "A", name: "Office <1>", templates: ["N", "gone"]}, {id: "N", name: "Nested", templates: ["A"]},
  {id: "E", name: "Elsewhere"}];
const rule = {rule_id: "r", templates: ["A"]};
console.log("reached " + JSON.stringify(T.templatesReachedBy(rule, templates, null)));
console.log("add " + JSON.stringify(C.templatePickerChoices("add", rule, null, templates)));
console.log("move " + JSON.stringify(C.templatePickerChoices("move", rule, null, templates)));
console.log("tadd " + JSON.stringify(C.templatePickerChoices("add", templates[0], "A", templates)));
console.log("tmove " + JSON.stringify(C.templatePickerChoices("move", templates[0], "A", templates)));
console.log("none " + JSON.stringify(C.templatePickerChoices("move", {rule_id: "q"}, null, templates)));`)
	nw := `{"value":"+new","text":"New template…","icon":"add","divider":true}`
	for _, want := range []string{
		`reached [{"id":"A","name":"Office <1>"},{"id":"N","name":"Nested"}]`,
		`add [{"value":"A","text":"Office <1>","icon":"violet clone outline"},{"value":"N","text":"Nested","icon":"violet clone outline"},{"value":"E","text":"Elsewhere","icon":"violet clone outline"},` + nw + `]`,
		`move [{"value":"A","text":"Office <1>","icon":"violet clone outline"},{"value":"N","text":"Nested","icon":"violet clone outline"},` + nw + `]`,
		`tadd [{"value":"N","text":"Nested","icon":"violet clone outline"},{"value":"E","text":"Elsewhere","icon":"violet clone outline"},` + nw + `]`,
		`tmove [{"value":"N","text":"Nested","icon":"violet clone outline"},` + nw + `]`,
		`none [` + nw + `]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The dialog: the sources it acts on, the picker, the New template name field
// (shared with the sidebar's New template dialog) and, for a move, why a new
// template changes nothing here. What it sends: the owner, the refs as JSON
// arrays, the mode, and the template or the new name.
func TestToTemplateDialogAndParams(t *testing.T) {
	out := runCopyScript(t, `
const x = "<img src=x onerror=y>";
const sources = [{kind: "fqdn", value: "a.example.com", name: "a.example.com", note: ""},
  {kind: "provider", value: "cloudflare", name: "Cloud " + x, note: ""},
  {kind: "static", value: "192.0.2.1/32", name: "192.0.2.1/32", note: "desk " + x}];
const options = [{value: "A", text: "Office " + x}, {value: "+new", text: "New template…"}];
console.log("title " + C.toTemplateTitle("move", sources.slice(0, 1)) + " | " + C.toTemplateTitle("add", sources));
console.log("move " + C.toTemplateDialogHTML("move", {ownerName: "Rule " + x, sources, options}));
console.log("add " + C.toTemplateDialogHTML("add", {ownerName: "Rule " + x, sources, options}));
console.log("refs " + JSON.stringify(C.refsParams(C.sourceRefs(sources))));
console.log("p1 " + JSON.stringify(C.toTemplateParams("move", {rule_id: "r"}, sources, {to: "A", name: ""})));
console.log("p2 " + JSON.stringify(C.toTemplateParams("add", {template_id: "T"}, sources.slice(0, 1), {to: "+new", name: "  Fresh  "})));
console.log("p3 " + JSON.stringify(C.toTemplateParams("add", {rule_id: "r"}, sources, {to: "+new", name: "   "})));
console.log("p4 " + JSON.stringify(C.toTemplateParams("add", {rule_id: "r"}, sources, {to: "", name: ""})));`)
	for _, want := range []string{
		"title Move a.example.com to a template | Add 3 sources to a template",
		`refs {"fqdns":"[\"a.example.com\"]","providers":"[\"cloudflare\"]","statics":"[\"192.0.2.1/32\"]"}`,
		`p1 {"params":{"rule_id":"r","mode":"move","fqdns":"[\"a.example.com\"]","providers":"[\"cloudflare\"]","statics":"[\"192.0.2.1/32\"]","to":"A"}}`,
		`p2 {"params":{"template_id":"T","mode":"add","fqdns":"[\"a.example.com\"]","providers":"[]","statics":"[]","new_name":"Fresh"}}`,
		`p3 {"error":"template name is empty"}`,
		"p4 null",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	move, add := lineWith(out, "move "), lineWith(out, "add ")
	for _, want := range []string{
		`data-focus="totpl:pick"`, `data-focus="newtemplate:name"`, `id="newTemplateName"`, `class="toTplNew" hidden`,
		"A new template is attached to Rule &lt;img src=x onerror=y&gt;, so nothing changes here.",
		"Cloud &lt;img", "desk &lt;img", `class="toTplResult"`,
	} {
		if !strings.Contains(move, want) {
			t.Errorf("move dialog lacks %q:\n%s", want, move)
		}
	}
	if strings.Contains(add, "so nothing changes here") {
		t.Errorf("the add dialog says a new template is attached:\n%s", add)
	}
	if strings.Contains(out, "<img") {
		t.Errorf("unescaped:\n%s", out)
	}
	if fs := unkeyedFocusables(move); len(fs) > 0 {
		t.Errorf("focusables without data-focus: %v", fs)
	}
}

// The report a Next shows: what happens to each source, then what every other
// rule gains or loses, the note conflicts with both notes (a move can change
// a static's effective note), and everything escaped.
func TestToTemplateReportRendering(t *testing.T) {
	out := runCopyScript(t, `
const x = "<i>x</i>";
const names = {ruleName: id => ({r: "Mine", q: "Other " + x})[id], providerName: id => id === "cloudflare" ? "Cloudflare" : id};
const p = {revision: "v", no_whitelist_change: false, rules: [
  {rule_id: "r", added: ["198.51.100.1/32"], removed: [], entries_after: 3},
  {rule_id: "q", added: ["198.51.100.1/32", x], removed: ["203.0.113.4/32"], entries_after: 3, unresolved_fqdns: ["new.example.com"]}],
  copy: {added: {fqdns: [{name:"a.example.com"}, {name:x}], providers: ["cloudflare"], static: [{cidr: "192.0.2.1/32", note: "n"}]},
         already_present: {fqdns: [{name:"b.example.com"}]},
         note_conflicts: [{kind:"static", value:"192.0.2.9/32", kept: "theirs " + x, discarded: "mine " + x}],
         skipped: [{entry: "10.0.0.1/32", reason: "never authorised " + x}]}};
console.log("add " + C.renderToTemplateReport(p, Object.assign({mode: "add", ownerRule: "r"}, names)));
console.log("move " + C.renderToTemplateReport(p, Object.assign({mode: "move", ownerRule: "r"}, names)));
const quiet = {revision: "v", no_whitelist_change: true, rules: [{rule_id: "r", added: [], removed: [], entries_after: 1}],
  copy: {added: {fqdns: [{name:"a.example.com"}]}}};
console.log("quiet " + C.renderToTemplateReport(quiet, Object.assign({mode: "move", ownerRule: "r"}, names)));
console.log("ok " + C.toTemplateConfirmable("add", p) + " " + C.toTemplateConfirmable("add", {copy: {already_present: {fqdns: [{name:"b"}]}}}) +
  " " + C.toTemplateConfirmable("move", {copy: {already_present: {fqdns: [{name:"b"}]}}}) + " " + C.toTemplateConfirmable("move", {copy: {}}));`)
	add, move, quiet := lineWith(out, "add "), lineWith(out, "move "), lineWith(out, "quiet ")
	for _, want := range []string{"a.example.com", "— added", "Cloudflare", "b.example.com", "— already there",
		"192.0.2.1/32", "Other &lt;i&gt;x&lt;/i&gt;", "gains 2", "loses 1", "203.0.113.4/32", "new.example.com",
		"theirs &lt;i&gt;x&lt;/i&gt;", "mine &lt;i&gt;x&lt;/i&gt;", "never authorised &lt;i&gt;x&lt;/i&gt;"} {
		if !strings.Contains(add, want) {
			t.Errorf("add report lacks %q:\n%s", want, add)
		}
	}
	if strings.Contains(add, ">Mine<") || strings.Contains(add, "Mine:") {
		t.Errorf("the owner is listed among the other rules:\n%s", add)
	}
	for _, want := range []string{"— moved", "— removed here only"} {
		if !strings.Contains(move, want) {
			t.Errorf("move report lacks %q:\n%s", want, move)
		}
	}
	if !strings.Contains(quiet, "<b>The whitelist stays the same.</b> No rule gains or loses an address.") {
		t.Errorf("a report with no other rule changing does not say so:\n%s", quiet)
	}
	if strings.Contains(out, "<i>x") {
		t.Errorf("unescaped:\n%s", out)
	}
	if !strings.Contains(out, "ok true false true false\n") {
		t.Errorf("confirmable:\n%s", out)
	}
}

// The bar's actions: all three enabled, Move disabled with its reason when
// the owner reaches no template. A reason never adds a line to the bar: the
// bar keeps one height at every width (it does not wrap, and the reason is
// read from the title and by assistive technology only).
func TestSourcesBarActionsAreEnabled(t *testing.T) {
	out := runSourcesScript(t, `
console.log("yes " + JSON.stringify(S.sourcesSelActions(true)));
console.log("no " + JSON.stringify(S.sourcesSelActions(false)));`)
	for _, want := range []string{
		`yes [{"id":"add_to_template","label":"Add to template","short":"Add…","icon":"plus","enabled":true},{"id":"move_to_template","label":"Move to template","short":"Move…","icon":"share","enabled":true},{"id":"remove","label":"Remove","short":"Remove","icon":"trash alternate outline","enabled":true}]`,
		`no [{"id":"add_to_template","label":"Add to template","short":"Add…","icon":"plus","enabled":true},{"id":"move_to_template","label":"Move to template","short":"Move…","icon":"share","enabled":false,"reason":"no template to move into"},{"id":"remove","label":"Remove","short":"Remove","icon":"trash alternate outline","enabled":true}]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "coming next") {
		t.Error("an action still says coming next")
	}
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	bar := regexp.MustCompile(`(?s)\n\s*\.selBar\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if bar == nil || !regexp.MustCompile(`flex-wrap:\s*nowrap`).MatchString(bar[1]) || !regexp.MustCompile(`(^|[^-])height:\s*44px`).MatchString(bar[1]) {
		t.Errorf(".selBar may wrap or grow: %v", bar)
	}
	acts := regexp.MustCompile(`(?s)\.selBar \.selActions\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if acts == nil || !regexp.MustCompile(`flex-wrap:\s*nowrap`).MatchString(acts[1]) {
		t.Errorf(".selActions may wrap: %v", acts)
	}
	if strings.Contains(css, ".selBar .selReason { display: inline; }") {
		t.Error("a narrow frame still writes the reason beside the button, adding a line")
	}
	app := appJS(t)
	act := funcBody(t, app, "selAction")
	for _, want := range []string{"openToTemplate(", "openRemove("} {
		if !strings.Contains(act, want) {
			t.Errorf("selAction lacks %s:\n%s", want, act)
		}
	}
	if !strings.Contains(funcBody(t, app, "drawSelChrome"), "sourcesSelActions(canMoveFrom(table))") {
		t.Error("the bar's Move does not know whether the owner reaches a template")
	}
}

// One confirmation for one row and for many: its title names the source or
// counts them and where; for many it lists every source, escaped, under the
// preview's outcome.
func TestRemoveDialogListsEverySource(t *testing.T) {
	out := runCopyScript(t, `
const x = "<b>x</b>";
const one = [{kind: "fqdn", value: "a.example.com", name: "a.example.com " + x, note: ""}];
const many = one.concat([{kind: "static", value: "192.0.2.1/32", name: "192.0.2.1/32", note: "desk " + x}, {kind: "provider", value: "cloudflare", name: "Cloudflare", note: ""}]);
console.log("one " + JSON.stringify(C.removeDialog(one, {name: "Home", kind: "rule"})));
console.log("many " + JSON.stringify(C.removeDialog(many, {name: "Home", kind: "rule"})));`)
	one, many := lineWith(out, "one "), lineWith(out, "many ")
	if !strings.Contains(one, `"title":"Remove a.example.com <b>x</b> from Home?","body":""`) {
		t.Errorf("one:\n%s", one)
	}
	for _, want := range []string{`"title":"Remove 3 sources from Home?"`, "The 3 sources:",
		"a.example.com &lt;b&gt;x&lt;/b&gt;", "192.0.2.1/32", "desk &lt;b&gt;x&lt;/b&gt;", "Cloudflare", `"verb":"Remove"`} {
		if !strings.Contains(many, want) {
			t.Errorf("many lacks %q:\n%s", want, many)
		}
	}
	if strings.Contains(strings.Split(many, `"body"`)[1], "<b>x") {
		t.Errorf("unescaped body:\n%s", many)
	}
}

// New template opens the dialog: one name field, focused, Create and Cancel;
// a refusal stays in it with the server's words, escaped. The inline form
// under the sidebar item is gone.
func TestNewTemplateDialog(t *testing.T) {
	out := runCopyScript(t, `
console.log("field " + C.newTemplateFieldHTML("Mine \"1\"", ""));
console.log("err " + C.newTemplateErrorHTML("a template named \"<b>X</b>\" already exists"));`)
	field := lineWith(out, "field ")
	for _, want := range []string{`id="newTemplateName"`, `class="newTemplateName"`, `data-focus="newtemplate:name"`, `value="Mine &quot;1&quot;"`,
		`class="newTemplateError"`, `<label for="newTemplateName">Template name</label>`} {
		if !strings.Contains(field, want) {
			t.Errorf("field lacks %q:\n%s", want, field)
		}
	}
	if e := lineWith(out, "err "); !strings.Contains(e, "&lt;b&gt;X&lt;/b&gt;") || strings.Contains(e, "<b>X") {
		t.Errorf("refusal not escaped:\n%s", e)
	}
	b, _ := content.ReadFile("www/index.html")
	for _, gone := range []string{"newTemplateForm", "newTemplateInput", `id="newTemplateBtn"`} {
		if strings.Contains(string(b), gone) {
			t.Errorf("index.html still has %s", gone)
		}
	}
	r, _ := content.ReadFile("www/router.js")
	if strings.Contains(string(r), "showNewTemplateForm") || strings.Contains(appJS(t), "showNewTemplateForm") {
		t.Error("showNewTemplateForm is still there")
	}
	app := appJS(t)
	open := funcBody(t, app, "openNewTemplateDialog")
	for _, want := range []string{`openDialog("New template"`, "newTemplateFieldHTML(", `"Create"`, `$("#newTemplateName").trigger("focus")`} {
		if !strings.Contains(open, want) {
			t.Errorf("openNewTemplateDialog lacks %s:\n%s", want, open)
		}
	}
	create := funcBody(t, app, "createTemplateFromDialog")
	for _, want := range []string{"./api/template/create", "newTemplateErrorHTML(err)", `$("#dialogConfirmBtn").prop("disabled", false)`,
		"navigateTo({ kind: \"template\", id: resp.id })"} {
		if !strings.Contains(create, want) {
			t.Errorf("createTemplateFromDialog lacks %s:\n%s", want, create)
		}
	}
	if !strings.Contains(app, `$("#newTemplateToggle").on("click"`) {
		t.Error("the sidebar's New template does not open the dialog")
	}
}

// A change that leaves the whitelist as it is says so positively, with the
// sources the owner already has, from the preview's duplicates, naming the
// owner's kind; a rule a change does not touch reads "unchanged". The panel
// computes no list of its own, and the old negative
// wording is gone from every panel file.
func TestPreviewSaysAlreadyAuthorised(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<b>x</b>";
const p = {revision: "v", no_whitelist_change: true,
  rules: [{rule_id: "r1", added: [], removed: [], entries_after: 3}],
  duplicates: [{kind: "fqdn", value: "a.example.com"}, {kind: "provider", value: "cloudflare"}, {kind: "static", value: "192.0.2.9/32"}],
  note_differs: [{kind:"static", value:"192.0.2.9/32", own_note: "mine", template_note: "theirs"}]};
console.log("attach " + P.renderPreview(p, {ruleName, op: "attach", providerName: id => "Cloud " + x, alreadyAuthorised: ["198.51.100.4", x]}));
console.log("tplowner " + P.renderPreview(p, {ruleName, op: "attach", ownerKind: "template"}));
console.log("other " + P.renderPreview({revision: "v", no_whitelist_change: true, rules: [{rule_id: "r2", added: [], removed: [], entries_after: 1}]}, {ruleName, op: "sources_to_template"}));
console.log("several " + P.renderPreview({revision: "v", no_whitelist_change: true, rules: [{rule_id: "r1"}, {rule_id: "r2"}]}, {ruleName, op: "attach"}));
console.log("removal " + P.renderPreview({revision: "v", no_whitelist_change: true, rules: [{rule_id: "r2", added: [], removed: [], entries_after: 1}]}, {ruleName, op: "sources_remove"}));
console.log("unused " + P.renderPreview({revision: "v", no_whitelist_change: true, rules: []}, {ruleName, op: "sources_to_template"}));
console.log("mixed " + P.renderPreview({revision: "v", no_whitelist_change: false, rules: [
  {rule_id: "r1", added: ["198.51.100.1/32"], removed: [], entries_after: 2}, {rule_id: "r2", added: [], removed: [], entries_after: 1}]}, {ruleName}));`)
	attach := lineWith(out, "attach ")
	for _, want := range []string{"<b>The whitelist stays the same.</b>",
		"Every address this template brings is already on Rule &lt;one&gt;, so the rule keeps all 3 entries.",
		"Already a source of this rule:", "a.example.com", "Cloud &lt;b&gt;x&lt;/b&gt;"} {
		if !strings.Contains(attach, want) {
			t.Errorf("attach lacks %q:\n%s", want, attach)
		}
	}
	// Even handed one, the preview draws no address list the panel computed.
	if strings.Contains(attach, "another source:") || strings.Contains(attach, "198.51.100.4") {
		t.Errorf("a panel-computed address list is drawn:\n%s", attach)
	}
	if to := lineWith(out, "tplowner "); !strings.Contains(to, "Already a source of this template:") {
		t.Errorf("a template owner is called a rule:\n%s", to)
	}
	for _, f := range []string{"app.js", "preview.js"} {
		b, _ := content.ReadFile("www/" + f)
		if strings.Contains(string(b), "alreadyAuthorised") {
			t.Errorf("www/%s still computes the already-authorised addresses", f)
		}
	}
	// The static whose note differs is listed apart, with its own box.
	if strings.Contains(attach, "192.0.2.9/32") {
		t.Errorf("a static with another note is listed as a plain duplicate:\n%s", attach)
	}
	if !strings.Contains(lineWith(out, "other "), "Every address it brings is already on Two, so the rule keeps its 1 entry.") {
		t.Errorf("other:\n%s", lineWith(out, "other "))
	}
	if !strings.Contains(lineWith(out, "several "), "is already on each of the 2 rules it reaches.") {
		t.Errorf("several:\n%s", lineWith(out, "several "))
	}
	if r := lineWith(out, "removal "); !strings.Contains(r, "<b>The whitelist stays the same.</b> No entry on Two depends only on it") || strings.Contains(r, "brings") {
		t.Errorf("removal:\n%s", r)
	}
	if u := lineWith(out, "unused "); !strings.Contains(u, "<b>The whitelist stays the same.</b> No rule gains or loses an address.") {
		t.Errorf("unused:\n%s", u)
	}
	if m := lineWith(out, "mixed "); !strings.Contains(m, `<tr><td>Two</td><td><span class="muted">unchanged</span></td><td class="outcomeNum">1</td></tr>`) {
		t.Errorf("mixed:\n%s", m)
	}
	if strings.Contains(attach, "<b>x") {
		t.Errorf("unescaped:\n%s", attach)
	}
	for _, f := range []string{"app.js", "preview.js", "copy.js", "sources.js", "templatepage.js", "entries.js", "io.js", "index.html"} {
		b, _ := content.ReadFile("www/" + f)
		for _, old := range []string{"No whitelist changes", "Whitelist unchanged", "entries after", "Already authorised"} {
			if strings.Contains(string(b), old) {
				t.Errorf("www/%s still says %s", f, old)
			}
		}
	}
}

// Absorb: one box, ticked, for the sources the template already brings; each
// static it brings under another note apart, unticked, with both notes. What
// is sent is only what is ticked.
func TestAbsorbChoices(t *testing.T) {
	out := runCopyScript(t, `
const x = "<b>x</b>";
const dups = [{kind: "fqdn", value: "a.example.com"}, {kind: "provider", value: "cloudflare"},
  {kind: "static", value: "192.0.2.1/32"}, {kind: "static", value: "192.0.2.9/32"}];
const nd = [{kind:"static", value:"192.0.2.9/32", own_note: "mine " + x, template_note: "theirs " + x}];
const ctx = {ownerName: "Rule " + x, templateName: "Office " + x, providerName: id => "Cloudflare"};
console.log("html " + C.absorbHTML(dups, nd, ctx));
console.log("listed " + C.absorbHTML(dups, nd, Object.assign({listed: true}, ctx)));
console.log("none [" + C.absorbHTML([], [], ctx) + "]");
console.log("all " + JSON.stringify(C.absorbRefs(dups, nd, true, [])));
console.log("notes " + JSON.stringify(C.absorbRefs(dups, nd, false, ["static:192.0.2.9/32"])));
console.log("both " + JSON.stringify(C.absorbRefs(dups, nd, true, ["static:192.0.2.9/32"])));
console.log("nothing " + JSON.stringify(C.absorbRefs(dups, nd, false, [])) + " " + C.refsEmpty(C.absorbRefs(dups, nd, false, [])));`)
	html := lineWith(out, "html ")
	for _, want := range []string{
		`class="absorbAll" data-focus="absorb:all" checked`,
		"Also remove from Rule &lt;b&gt;x&lt;/b&gt; the 3 sources Office &lt;b&gt;x&lt;/b&gt; already brings",
		"a.example.com", "Cloudflare", "192.0.2.1/32",
		`class="absorbNote" data-key="static:192.0.2.9/32" data-focus="absorb:note:static:192.0.2.9/32">`,
		"mine &lt;b&gt;x&lt;/b&gt;", "theirs &lt;b&gt;x&lt;/b&gt;", "The whitelist stays the same either way.",
	} {
		if !strings.Contains(html, want) {
			t.Errorf("absorb lacks %q:\n%s", want, html)
		}
	}
	if strings.Contains(html, `data-key="static:192.0.2.9/32" data-focus="absorb:note:static:192.0.2.9/32" checked`) {
		t.Errorf("a static with another note is ticked by default:\n%s", html)
	}
	if strings.Contains(html, "<b>x") {
		t.Errorf("unescaped:\n%s", html)
	}
	if listed := lineWith(out, "listed "); strings.Contains(listed, "a.example.com") || !strings.Contains(listed, "absorbAll") {
		t.Errorf("listed above already, the box repeats the list:\n%s", listed)
	}
	for _, want := range []string{
		"none []",
		`all {"fqdns":["a.example.com"],"providers":["cloudflare"],"statics":["192.0.2.1/32"]}`,
		`notes {"fqdns":[],"providers":[],"statics":["192.0.2.9/32"]}`,
		`both {"fqdns":["a.example.com"],"providers":["cloudflare"],"statics":["192.0.2.1/32","192.0.2.9/32"]}`,
		`nothing {"fqdns":[],"providers":[],"statics":[]} true`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if fs := unkeyedFocusables(html); len(fs) > 0 {
		t.Errorf("focusables without data-focus: %v", fs)
	}
}

// The selected keys become the owner's sources, in its order, named as the
// table names them; and the refs the routes take.
func TestSelectedSourcesAndRefs(t *testing.T) {
	out := runSourcesScript(t, `
const owner = {fqdns: [{name:"a.example.com"}, {name:"b.example.com"}], providers: ["cloudflare"], static: [{cidr: "2001:db8::1/128", note: "v6"}]};
const keys = new Set(["static:2001:db8::1/128", "fqdn:b.example.com", "provider:cloudflare", "fqdn:gone.example.com"]);
console.log("sel " + JSON.stringify(S.selectedSources(keys, owner, [{id: "cloudflare", name: "Cloudflare"}])));`)
	want := `sel [{"kind":"fqdn","value":"b.example.com","note":"","name":"b.example.com"},{"kind":"provider","value":"cloudflare","note":"","name":"Cloudflare"},{"kind":"static","value":"2001:db8::1/128","note":"v6","name":"2001:db8::1/128"}]`
	if !strings.Contains(out, want+"\n") {
		t.Errorf("got:\n%s\nwant %s", out, want)
	}
}

// The wiring of the flows: every confirmation carries the preview's revision;
// a 409 offers Review again in the dialog; a success clears the selection; the
// attach dialog sends the ticked absorb (with or without an adoption); the
// poll never draws into the dialog.
func TestSourcesToTemplateWiring(t *testing.T) {
	app := appJS(t)
	for name, wants := range map[string][]string{
		"openToTemplate":   {"templatePickerChoices(", "toTemplateDialogHTML(", `"Next"`, "initSelects($(\"#dialogBody\"))", `[data-focus="totpl:pick"]`},
		"toTplNext":        {`op: "sources_to_template"`, "renderToTemplateReport(", "toTemplateConfirmable(", "newTemplateErrorHTML("},
		"toTplConfirm":     {"./api/sources/to-template", "flow.preview.revision", "clearOwnerSelection(", "confirmOrReview("},
		"confirmOrReview":  {"revision: revision", "status === 409", "offerReviewAgain(rerun)"},
		"offerReviewAgain": {"staleReviewHTML()", `"Review again"`, "dialogConfirm = rerun"},
		"openRemove":       {"removeDialog(", "refsParams(sourceRefs(", `"sources_remove"`, "./api/sources/remove", "clearOwnerSelection("},
		"previewDanger":    {"./api/preview", "openDialog(", "true)", "confirmOrReview("},
		"openAbsorb":       {"./api/template/duplicates", "absorbHTML(", "absorbStep"},
		"absorbNext":       {`op: "absorb"`, "absorbRefs(", "noteConflictsHTML("},
		"absorbConfirm":    {"./api/template/absorb", "flow.preview.revision", "confirmOrReview("},
		"openPreview":      {"absorbHTML(", "absorbRefs(", "absorb: JSON.stringify(", `ownerKind: params.template_id ? "template" : "rule"`},
	} {
		body := funcBody(t, app, name)
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %s:\n%s", name, w, body)
			}
		}
	}
	// The poll redraws tables and the sidebar, never the dialog's body.
	for _, fn := range []string{"loadState", "renderCurrent", "renderPage", "renderTable"} {
		if strings.Contains(funcBody(t, app, fn), "#dialogBody") {
			t.Errorf("%s touches the dialog", fn)
		}
	}
	if !strings.Contains(app, `$("#dialogBody").on("change", ".toTplPick", toTplChanged)`) || !strings.Contains(app, `$("#dialogBody").on("input", ".newTemplateName", toTplChanged)`) {
		t.Error("a changed pick or name does not take the preview back")
	}
	if !strings.Contains(app, `$("#dialogBody").on("change", ".absorbAll, .absorbNote", absorbChanged)`) {
		t.Error("a changed absorb box does not take the absorb preview back")
	}
}

// The template page's rows carry the same flags: its own sources can be added
// or moved (Move only when it includes another template), and a nested
// template offers to remove the duplicates it brings.
func TestTemplatePageRowsOfferTemplateActions(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
const own = {id: "M", name: "Mine", fqdns: [{name:"amm.example.net"}, {name:"solo.example.net"}], templates: ["LA"]};
const all = templates.concat([own]);
const model = P.templatePageModel(own, all, available, []);
console.log("flags " + JSON.stringify(model.rows.map(r => [r.value, !!r.absorbable, r.canMove])));
console.log("table " + P.renderTemplateSourcesTable(model, {}));
const flat = P.templatePageModel(templates[9], templates, available, []);
console.log("flat " + JSON.stringify(flat.rows.map(r => [r.value, r.canMove])));`)
	for _, want := range []string{
		`flags [["LA",true,null],["amm.example.net",false,true],["solo.example.net",false,true]]`,
		`flat [["z.example.net",false]]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	table := lineWith(out, "table ")
	if strings.Count(table, `data-value="move_to_template"`) != 2 || !strings.Contains(table, `data-value="absorb"`) {
		t.Errorf("template page menus:\n%s", table)
	}
}

// Statics are compared by canonical form, as the server's staticOriginKey
// does: a spelling difference is not a different source.
func TestStaticsCompareByCanonicalForm(t *testing.T) {
	out := runSourcesScript(t, `
const St = require("./www/statics.js");
for (const v of ["192.0.2.1", "192.0.2.77/24", " 192.0.2.1/32 ", "2001:DB8:0:0::1", "2001:db8:0:0:1:0:0:1/128",
  "::ffff:192.0.2.1", "::ffff:c000:0201/120", "::ffff:0:0/80", "fe80::1%eth0", "2001:db8::/32", "::", "not an address"]) {
  console.log("c [" + v + "] " + St.canonicalStatic(v));
}
const templates = [{id: "A", name: "Office", static: [{cidr: "192.0.2.1/32"}, {cidr: "2001:db8::1/128"}]}];
console.log("dups " + S.ownDuplicateCount({static: [{cidr: "192.0.2.1"}, {cidr: "2001:DB8:0::1"}]}, "A", templates));`)
	for _, want := range []string{
		"c [192.0.2.1] 192.0.2.1/32", "c [192.0.2.77/24] 192.0.2.0/24", "c [ 192.0.2.1/32 ] 192.0.2.1/32",
		"c [2001:DB8:0:0::1] 2001:db8::1/128", "c [2001:db8:0:0:1:0:0:1/128] 2001:db8::1:0:0:1/128",
		"c [::ffff:192.0.2.1] 192.0.2.1/32", "c [::ffff:c000:0201/120] 192.0.2.0/24", "c [::ffff:0:0/80] ::ffff:0:0/80",
		"c [fe80::1%eth0] fe80::1%eth0", "c [2001:db8::/32] 2001:db8::/32", "c [::] ::/128", "c [not an address] not an address",
		"dups 2",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The name field takes the preview back on input only (a change
// event on leaving the field would take a fresh preview away); the
// duplicates GET tolerates apiGet's null onFail on success, and its answer
// opens nothing once another dialog has opened; Review again keeps the
// operator's ticks where the refs still exist, and a refused re-preview says
// why and leaves Review again usable.
func TestToTemplateDialogWiring(t *testing.T) {
	app := appJS(t)
	if !strings.Contains(app, `$("#dialogBody").on("change", ".toTplPick", toTplChanged)`) ||
		!strings.Contains(app, `$("#dialogBody").on("input", ".newTemplateName", toTplChanged)`) ||
		strings.Contains(app, `"change input", ".toTplPick, .newTemplateName"`) {
		t.Error("the name field is not bound to input alone")
	}
	abs := funcBody(t, app, "openAbsorb")
	for _, want := range []string{"const seq = dialogSeq", "seq !== dialogSeq || dialogState.isOpen()", "if (err) notify(err, false)"} {
		if !strings.Contains(abs, want) {
			t.Errorf("openAbsorb lacks %s:\n%s", want, abs)
		}
	}
	prev := funcBody(t, app, "openPreview")
	for _, want := range []string{"dialogTicks()", "applyTicks(keep)", "reviewFailed("} {
		if !strings.Contains(prev, want) {
			t.Errorf("openPreview lacks %s:\n%s", want, prev)
		}
	}
	if !strings.Contains(funcBody(t, app, "previewDanger"), "reviewFailed(") {
		t.Error("previewDanger's re-preview does not report a refusal in the dialog")
	}
	rf := funcBody(t, app, "reviewFailed")
	for _, want := range []string{"staleReviewHTML()", "esc(err)", `$("#dialogConfirmBtn").prop("disabled", false)`} {
		if !strings.Contains(rf, want) {
			t.Errorf("reviewFailed lacks %s:\n%s", want, rf)
		}
	}
	ap := funcBody(t, app, "applyTicks")
	for _, want := range []string{".absorbAll", ".absorbNote", ".adoptCidr", "boxKey(this)"} {
		if !strings.Contains(ap, want) {
			t.Errorf("applyTicks lacks %s:\n%s", want, ap)
		}
	}
}

// The bar never hides anything in a scroller. An action
// with a short form carries its icon, its full label and its short label
// (index.html shows the short one on a narrow frame); Clear is an icon
// button there, named "Clear selection", outside the actions.
func TestSelectionBarShortForms(t *testing.T) {
	out := runSelectionScript(t, `
console.log("bar " + selBarHTML("rule", 2, 0, [{id: "add_to_template", label: "Add to template", short: "Add…", icon: "plus", enabled: true},
  {id: "z", label: "Z <x>", enabled: true}]));`)
	bar := lineWith(out, "bar ")
	for _, want := range []string{
		`<i class="plus icon selIcon" aria-hidden="true"></i><span class="selLong">Add to template</span><span class="selShort" aria-hidden="true">Add…</span>`,
		`>Z &lt;x&gt;</button>`,
		`</span><a href="#" role="button" class="selClear" data-sel="rule" data-focus="selclear:rule" aria-label="Clear selection" title="Clear selection">` +
			`<span class="selLong">Clear</span><i class="close icon selShort" aria-hidden="true"></i></a></div>`,
	} {
		if !strings.Contains(bar, want) {
			t.Errorf("bar lacks %q:\n%s", want, bar)
		}
	}
	src := runSourcesScript(t, `console.log(JSON.stringify(S.sourcesSelActions(true).map(a => [a.short, a.icon])));`)
	if !strings.Contains(src, `[["Add…","plus"],["Move…","share"],["Remove","trash alternate outline"]]`) {
		t.Errorf("sources actions short forms: %s", src)
	}
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, gone := range []string{"scrollbar-width: none", "::-webkit-scrollbar", "overflow-x: auto; scrollbar"} {
		if strings.Contains(css, gone) {
			t.Errorf("index.html still hides a scroller: %s", gone)
		}
	}
	acts := regexp.MustCompile(`(?s)\.selBar \.selActions\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if acts == nil || strings.Contains(acts[1], "overflow") {
		t.Errorf(".selActions scrolls: %v", acts)
	}
	if !strings.Contains(css, ".selBar .selShort { display: none; }") || !regexp.MustCompile(`@media \(max-width: \d+px\) \{[^}]*\.selBar \.selLong \{ display: none; \}`).MatchString(css) {
		t.Error("index.html does not switch the bar to its short forms on a narrow frame")
	}
}

// --- picking what to copy or import ------------------------------------------

// The pick list of a copy or an import, from the preview of the whole copy:
// what the target lacks is listed with a box, ticked by default; what it
// already has says "already here", with the first cell empty (no box) so
// the column holds; every value is escaped.
func TestPickListDefaultsAndAlreadyHere(t *testing.T) {
	out := runCopyScript(t, `
const report = {
  added: {templates:["t_aaaaaaaaaa"], fqdns:[{name:"a.example.net"}], providers:["cf"], static:[{cidr:"192.0.2.1/32", note:"<b>lab</b>"}]},
  already_present: {templates:[], fqdns:[{name:"<i>b.example.net</i>"}], providers:[], static:[]},
  note_conflicts:[], skipped:[], shortened_notes:[]};
const items = C.pickItems(report, {templateName: id => "Office", providerName: id => "Cloudflare"});
console.log("KEYS " + JSON.stringify(items.map(i => [i.key, !!i.here])));
const sel = C.pickDefault(items);
console.log("SEL " + JSON.stringify(Array.from(sel.keys)));
console.log("HTML " + C.pickListHTML("pick", items, sel));
const none = C.pickDefault(items); none.keys.clear();
console.log("NONE " + C.pickListHTML("pick", items, none));
console.log("MANUAL " + JSON.stringify(C.pickItems(report, {kinds: ["static"]}).map(i => i.key)));`)
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, " "); ok {
			lines[k] = v
		}
	}
	if want := `[["template:t_aaaaaaaaaa",false],["fqdn:a.example.net",false],["fqdn:<i>b.example.net</i>",true],["provider:cf",false],["static:192.0.2.1/32",false]]`; lines["KEYS"] != want {
		t.Errorf("keys = %s, want %s", lines["KEYS"], want)
	}
	if want := `["template:t_aaaaaaaaaa","fqdn:a.example.net","provider:cf","static:192.0.2.1/32"]`; lines["SEL"] != want {
		t.Errorf("default selection = %s, want every pickable item", lines["SEL"])
	}
	html := lines["HTML"]
	if n := strings.Count(html, `class="selCell"`); n != 6 {
		t.Errorf("selCell cells = %d, want 6 (the header and every row, already here included)", n)
	}
	if n := strings.Count(html, `type="checkbox"`); n != 5 {
		t.Errorf("boxes = %d, want 5 (the header and the four pickable rows)", n)
	}
	if n := strings.Count(html, " checked"); n != 5 {
		t.Errorf("ticked boxes = %d, want 5: every item ticked by default, and the header", n)
	}
	if !strings.Contains(html, `<td class="selCell"></td>`) || !strings.Contains(html, "already here") {
		t.Errorf("an item already here lacks its empty cell or its words:\n%s", html)
	}
	for _, bad := range []string{"<b>lab", "<i>b.example"} {
		if strings.Contains(html, bad) {
			t.Errorf("unescaped %q:\n%s", bad, html)
		}
	}
	for _, want := range []string{"Office", "Cloudflare", "&lt;b&gt;lab&lt;/b&gt;", `data-sel="pick"`, `data-focus="sel:pick:*"`} {
		if !strings.Contains(html, want) {
			t.Errorf("lacks %q:\n%s", want, html)
		}
	}
	if !strings.Contains(lines["NONE"], "Nothing selected") {
		t.Errorf("nothing ticked: the list does not say so:\n%s", lines["NONE"])
	}
	if lines["MANUAL"] != `["static:192.0.2.1/32"]` {
		t.Errorf("a statics-only pick = %s", lines["MANUAL"])
	}
}

// Confirm names how many the operator picked, and with nothing picked it is
// disabled with the reason; what it sends is the pick, per operation.
func TestPickConfirmLabelAndParams(t *testing.T) {
	out := runCopyScript(t, `
const report = {
  added: {templates:["t_aaaaaaaaaa"], fqdns:[{name:"a.example.net"}, {name:"c.example.net"}], providers:["cf"], static:[{cidr:"192.0.2.1/32", note:""}]},
  already_present: {templates:[], fqdns:[{name:"b.example.net"}], providers:[], static:[{cidr:"198.51.100.0/24", note:""}]}};
const items = C.pickItems(report, {});
const sel = C.pickDefault(items);
console.log("L " + [C.pickConfirm("copy_sources", items, sel).label, C.pickConfirm("copy_manual", items, sel).label,
  C.pickConfirm("import", items, sel).label].join("|"));
sel.keys.delete("fqdn:c.example.net"); sel.keys.delete("template:t_aaaaaaaaaa"); sel.keys.delete("provider:cf");
console.log("ONE " + [C.pickConfirm("copy_sources", items, sel).label, C.pickConfirm("copy_manual", items, sel).label].join("|"));
console.log("P " + JSON.stringify([C.pickParams("copy_sources", items, sel), C.pickParams("copy_manual", items, sel), C.pickParams("import", items, sel)]));
sel.keys.clear();
console.log("NONE " + JSON.stringify(C.pickConfirm("copy_sources", items, sel)));`)
	for _, want := range []string{
		"L Add 5 sources|Add 5 statics|Import 5 sources",
		"ONE Add 2 sources|Add 2 statics",
		`P [{"templates":"[]","fqdns":"[\"a.example.net\"]","providers":"[]","statics":"[\"192.0.2.1/32\"]"},` +
			`{"cidrs":"192.0.2.1/32"},{"fqdns":"[\"a.example.net\"]","providers":"[]","statics":"[\"192.0.2.1/32\"]"}]`,
		`NONE {"label":"Add 0 sources","enabled":false,"reason":"Nothing selected"}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	out = runCopyScript(t, `
const items = C.pickItems({added:{static:[{cidr:"192.0.2.1/32",note:""}]}, already_present:{}}, {kinds:["static"]});
console.log(C.pickConfirm("copy_manual", items, C.pickDefault(items)).label);`)
	if strings.TrimSpace(out) != "Add 1 static" {
		t.Errorf("one static: %q", out)
	}
}

// A pick kept across a review: the boxes the operator unticked stay
// unticked; an item new to the list comes ticked.
func TestPickKeepsTicksOnReview(t *testing.T) {
	out := runCopyScript(t, `
const mk = f => C.pickItems({added:{fqdns:f.map(n => ({name:n}))}, already_present:{}}, {});
const first = mk(["a.example.net","b.example.net"]);
const sel = C.pickDefault(first); sel.keys.delete("fqdn:b.example.net");
const again = mk(["a.example.net","b.example.net","c.example.net"]);
console.log(JSON.stringify(Array.from(C.pickDefault(again, first, sel).keys)));`)
	if strings.TrimSpace(out) != `["fqdn:a.example.net","fqdn:c.example.net"]` {
		t.Errorf("kept pick = %s", out)
	}
}

// The import's review lists the file rule's FQDNs, providers and statics with
// the selection column; Import counts the pick, is disabled with nothing
// picked (saying why) and while the pick's own preview runs; a late answer
// to an earlier pick is dropped.
func TestImportReviewPick(t *testing.T) {
	out := runIOScript(t, `
const C = require("./www/copy.js");
const rule = {added: {templates:["t_bbbbbbbbbb"], fqdns:[{name:"new.example.com"}], providers:["cf"], static:[{cidr:"198.51.100.4/32", note:"<lab>"}]},
  already_present: {templates:[], fqdns:[{name:"own.example.com"}], providers:[], static:[]}, note_conflicts:[], skipped:[], shortened_notes:[]};
const preview = {revision:"r", file_hash:"h", params_hash:"p", rules:[], import:{templates:[], rule: rule, kept:{}, settings:[], skipped:[], shortened_notes:[]}};
const items = C.pickItems(rule, {kinds:["fqdn","provider","static"]});
const params = {scope:"rule", from_rule:"src", rule_id:"r2"};
let st = {step:2, seq:4, busy:true, fileName:"f.json", info:{scope:"rule", rules:[{id:"src", name:"Source"}]}, scope:"rule", fromRule:"src", target:"r2"};
st = IO.importPreviewAnswer(st, 4, params, preview, [], {items: items, sel: C.pickDefault(items)});
const btn = h => (h.match(/<button[^>]*importConfirmBtn[^>]*>[^<]*/) || [""])[0];
let html = IO.renderImportBody(st, {});
console.log("LIST " + (html.indexOf('data-sel="importpick"') >= 0) + " " + (html.indexOf("&lt;lab&gt;") >= 0) + " " + (html.indexOf("already here") >= 0) +
  " " + (html.indexOf("template:") < 0));
console.log("BTN " + btn(html));
const ch = IO.importPickChanged(st);
console.log("PENDING " + ch.seq + " " + /disabled/.test(btn(IO.renderImportBody(ch, {}))));
const late = IO.importPickAnswer(ch, 4, Object.assign({fqdns:"[]"}, params), preview);
console.log("LATE " + (late === ch));
const fresh = IO.importPickAnswer(ch, ch.seq, Object.assign({fqdns:"[]"}, params), preview);
console.log("FRESH " + fresh.pickPending + " " + fresh.params.fqdns + " " + /disabled/.test(btn(IO.renderImportBody(fresh, {}))));
st.pick.sel.keys.clear();
html = IO.renderImportBody(st, {});
console.log("NONE " + btn(html) + " " + (html.indexOf("Nothing selected") >= 0));
console.log("PARAMS " + JSON.stringify(IO.importConfirmParams(fresh.params, preview)));`)
	for _, want := range []string{
		"LIST true true true true",
		"PENDING 5 true",
		"LATE true",
		`FRESH false [] false`,
		`PARAMS {"fqdns":"[]","scope":"rule","from_rule":"src","rule_id":"r2","revision":"r","file_hash":"h","params_hash":"p"}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		switch {
		case strings.HasPrefix(l, "BTN "):
			if strings.Contains(l, "disabled") || !strings.HasSuffix(l, ">Import 3 sources") {
				t.Errorf("the pick's Import: %s", l)
			}
		case strings.HasPrefix(l, "NONE "):
			if !strings.Contains(l, "disabled") || !strings.Contains(l, `title="Nothing selected"`) || !strings.HasSuffix(l, "true") {
				t.Errorf("nothing picked: %s", l)
			}
		}
	}
}

// copy_manual lists the entries by their stored form: two spellings of one
// address are two rows, each picked apart, and the pick sends stored forms.
func TestManualPickUsesStoredForms(t *testing.T) {
	out := runCopyScript(t, `
const preview = {manual: [{stored:"198.51.100.9", cidr:"198.51.100.9/32", note:"short"}, {stored:"198.51.100.9/32", cidr:"198.51.100.9/32", note:"<long>"},
  {stored:"203.0.113.7", cidr:"203.0.113.7/32", note:""}],
  copy: {added:{static:[{cidr:"198.51.100.9/32", note:"short"}]}, already_present:{static:[{cidr:"203.0.113.7/32", note:""}]}}};
const items = C.manualPickItems(preview);
console.log("K " + JSON.stringify(items.map(i => [i.key, i.here])));
const sel = C.pickDefault(items);
sel.keys.delete("static:198.51.100.9");
console.log("P " + JSON.stringify(C.pickParams("copy_manual", items, sel)) + " " + C.pickConfirm("copy_manual", items, sel).label);
const html = C.pickListHTML("pick", items, sel);
console.log("H " + (html.indexOf("&lt;long&gt;") >= 0) + " " + (html.indexOf("→ 198.51.100.9/32") >= 0) + " " + (html.indexOf("<long>") < 0));`)
	for _, want := range []string{
		`K [["static:198.51.100.9",false],["static:198.51.100.9/32",false],["static:203.0.113.7",true]]`,
		`P {"cidrs":"198.51.100.9/32"} Add 1 static`,
		"H true true true",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// An import's rule brings its templates whatever is ticked: they are listed,
// muted, as coming with the rule, with the empty first cell and no box, and
// never counted.
func TestPickListTemplatesThatComeWithTheRule(t *testing.T) {
	out := runCopyScript(t, `
const report = {added: {templates:["t_bbbbbbbbbb"], fqdns:[{name:"new.example.com"}]}, already_present: {}};
const items = C.pickItems(report, {fixed: ["template"], templateName: () => "<Branch>"});
const sel = C.pickDefault(items);
console.log("SEL " + JSON.stringify(Array.from(sel.keys)) + " " + C.pickConfirm("import", items, sel).label);
console.log("H " + C.pickListHTML("importpick", items, sel));`)
	if !strings.Contains(out, `SEL ["fqdn:new.example.com"] Import 1 source`) {
		t.Errorf("a fixed template is pickable or counted:\n%s", out)
	}
	h := out[strings.Index(out, "H "):]
	at := strings.Index(h, "&lt;Branch&gt;")
	row := h[strings.LastIndex(h[:at], "<tr>"):]
	row = row[:strings.Index(row, "</tr>")]
	if !strings.Contains(row, `<td class="selCell"></td>`) || strings.Contains(row, "checkbox") || !strings.Contains(row, "comes with the rule") ||
		!strings.Contains(row, "muted") {
		t.Errorf("the template's row:\n%s", row)
	}
	if strings.Count(h, `class="selCell"`) != 3 || strings.Contains(h, "<Branch>") {
		t.Errorf("cells or escaping:\n%s", h)
	}
}

// An import confirmation answered 409: Review again, keeping the file and
// the ticks, unless the file itself changed, which goes back to step 1.
func TestImportConflictOffersReviewAgain(t *testing.T) {
	out := runIOScript(t, `
console.log("C " + IO.importConflict("the configuration changed since the preview — review it again") + " " +
  IO.importConflict("the file changed since the preview — review it again"));
const st = IO.importStale({step:3, seq:2, busy:true, fileName:"f", info:{scope:"rule", rules:[]}, params:{scope:"rule", from_rule:"s", rule_id:"r"},
  preview:{import:{templates:[], rule:{added:{fqdns:[{name:"a.example.net"}]}}, settings:[]}, rules:[]}}, "the configuration changed since the preview — review it again");
console.log("S " + st.stale + " " + st.busy + " " + st.seq);
const html = IO.renderImportBody(st, {});
console.log("H " + /<button[^>]*importReviewAgainBtn[^>]*data-focus="io:review-again"[^>]*>Review again/.test(html) + " " +
  /importConfirmBtn/.test(html) + " " + (html.indexOf("review it again") >= 0));`)
	for _, want := range []string{"C review restart", "S true false 3", "H true false true"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// Import's 409 reviews again with the same file and ticks; the manual copy
// lists stored forms; the import's templates come with the rule.
func TestImportReviewAgainWiring(t *testing.T) {
	app := appJS(t)
	conf := funcBody(t, app, "importConfirm")
	for _, want := range []string{`importConflict(err) === "restart"`, "importRestart(err)", "importStale(ioImport, err)"} {
		if !strings.Contains(conf, want) {
			t.Errorf("wiring: importConfirm lacks %s", want)
		}
	}
	again := funcBody(t, app, "importReviewAgain")
	for _, want := range []string{"importFormData(base, ioImport.text)", "importPickOf(base, preview, keep)", "seq !== ioImport.seq"} {
		if !strings.Contains(again, want) {
			t.Errorf("wiring: importReviewAgain lacks %s", want)
		}
	}
	if !strings.Contains(funcBody(t, app, "importPickOf"), `fixed: ["template"]`) {
		t.Error("wiring: the import's templates are not listed as coming with the rule")
	}
	if !strings.Contains(funcBody(t, app, "copyPreviewWhole"), "manualPickItems(preview)") {
		t.Error("wiring: the manual copy does not list stored forms")
	}
	if !strings.Contains(app, `.on("click", ".importReviewAgainBtn", importReviewAgain)`) {
		t.Error("wiring: Review again on the import page has no handler")
	}
}

// An import whose rule offers nothing to pick (every row already here or
// coming with it, a templates-only rule) is not blocked: Import keeps its
// label and its gate is the change itself.
func TestImportWithNothingToPick(t *testing.T) {
	out := runIOScript(t, `
const C = require("./www/copy.js");
const btn = h => (h.match(/<button[^>]*importConfirmBtn[^>]*>[^<]*/) || [""])[0];
const run = (rule, templates) => {
  const preview = {revision:"r", file_hash:"h", rules:[], import:{templates: templates, rule: rule, kept:{}, settings:[], skipped:[], shortened_notes:[]}};
  const items = C.pickItems(rule, {fixed:["template"]});
  let st = {step:2, seq:1, busy:true, fileName:"f", info:{scope:"rule", rules:[]}, scope:"rule"};
  st = IO.importPreviewAnswer(st, 1, {scope:"rule", from_rule:"s", rule_id:"r"}, preview, [], {items: items, sel: C.pickDefault(items)});
  return btn(IO.renderImportBody(st, {}));
};
console.log("TPL " + run({added:{templates:["t_bbbbbbbbbb"]}, already_present:{}}, [{file_id:"t_bbbbbbbbbb", id:"t_bbbbbbbbbb", name:"B", outcome:"added"}]));
console.log("MIX " + run({added:{templates:["t_bbbbbbbbbb"]}, already_present:{fqdns:[{name:"a.example.net"}]}}, [{file_id:"t_bbbbbbbbbb", id:"t_bbbbbbbbbb", name:"B", outcome:"added"}]));`)
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if strings.Contains(l, "disabled") || !strings.HasSuffix(l, ">Import") {
			t.Errorf("nothing to pick blocks Import: %s", l)
		}
	}
	if !strings.Contains(funcBody(t, appJS(t), "importConfirm"), "ioImport.pick.items.some(pickable)") {
		t.Error("wiring: importConfirm refuses an import with nothing to pick")
	}
}

// While a confirmation is in flight the pick boxes are drawn disabled, so
// what is sent is what the boxes show; a failed pick preview offers Preview
// again instead of a dead button.
func TestPickBoxesFreezeAndPreviewAgain(t *testing.T) {
	out := runIOScript(t, `
const C = require("./www/copy.js");
const rule = {added:{fqdns:[{name:"a.example.net"}, {name:"b.example.net"}]}, already_present:{}};
const items = C.pickItems(rule, {});
const frozen = C.pickListHTML("pick", items, C.pickDefault(items), true);
console.log("F " + (frozen.match(/<input[^>]*>/g) || []).every(t => / disabled/.test(t)));
const preview = {revision:"r", file_hash:"h", rules:[], import:{templates:[], rule: rule, kept:{}, settings:[], skipped:[], shortened_notes:[]}};
let st = IO.importPreviewAnswer({step:2, seq:1, busy:true, fileName:"f", info:{scope:"rule", rules:[]}}, 1, {scope:"rule"}, preview, [], {items: items, sel: C.pickDefault(items)});
const busy = IO.renderImportBody(Object.assign({}, st, {busy: true}), {});
console.log("B " + (busy.match(/<input[^>]*data-focus="sel:importpick[^>]*>/g) || []).every(t => / disabled/.test(t)));
const failed = IO.importPickFailed(IO.importPickChanged(st), "boom");
const html = IO.renderImportBody(failed, {});
console.log("R " + failed.pickPending + " " + /<button[^>]*importPickRetryBtn[^>]*data-focus="io:pick-retry"[^>]*>(<i[^>]*><\/i>)?Preview again/.test(html) +
  " " + /importPickRetryBtn[^>]*disabled/.test(html) + " " + /importConfirmBtn/.test(html) + " " + (html.indexOf("Boom") >= 0));`)
	for _, want := range []string{"F true", "B true", "R false true false false true"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	app := appJS(t)
	for fn, wants := range map[string][]string{
		"copyPickChanged": {`text("Preview again")`},
		"copyConfirm":     {"flow.saving = true", "updateCopyConfirm()"},
		"drawCopyPick":    {"flow.saving"},
	} {
		body := funcBody(t, app, fn)
		for _, want := range wants {
			if !strings.Contains(body, want) {
				t.Errorf("wiring: %s lacks %s", fn, want)
			}
		}
	}
}

// An empty result says what is true of this request: Save as template without
// "with manual entries" never names manual entries, and unpacking a template
// that has no sources does not claim "every source is already here".
func TestCopyReportEmptyWordingFollowsTheRequest(t *testing.T) {
	out := runCopyScript(t, `
const empty = {templates:[], fqdns:[], providers:[], static:[]};
const none = {added:empty, already_present:empty, note_conflicts:[], skipped:[], shortened_notes:[]};
const present = Object.assign({}, none, {already_present:{templates:[], fqdns:[{name:"a.example.net"}], providers:[], static:[]}});
const say = (k, r, o) => console.log(k + " " + JSON.stringify(P.renderCopyReport(r, o)));
say("TFR_PLAIN", none, {op:"template_from_rule"});
say("TFR_MANUAL", none, {op:"template_from_rule", withManual:true});
say("UNPACK_EMPTY", none, {op:"unpack", templateEmpty:true});
say("UNPACK_HELD", present, {op:"unpack"});
say("UNPACK_PLAIN", none, {op:"unpack"});`)
	line := func(k string) string {
		return strings.SplitN(strings.SplitN(out, k+" ", 2)[1], "\n", 2)[0]
	}
	if l := line("TFR_PLAIN"); !strings.Contains(l, "Nothing to save.") || strings.Contains(strings.ToLower(l), "manual") {
		t.Errorf("Save as template without manual entries names them:\n%s", l)
	}
	if l := line("TFR_MANUAL"); !strings.Contains(l, "none of its manual entries could be taken") {
		t.Errorf("with manual entries ticked the wording must still say so:\n%s", l)
	}
	if l := line("UNPACK_EMPTY"); strings.Contains(l, "already here") || !strings.Contains(l, "has no sources") || !strings.Contains(l, "only the reference goes") {
		t.Errorf("unpacking an empty template claims its sources are here:\n%s", l)
	}
	if l := line("UNPACK_HELD"); !strings.Contains(l, "Every source of the template is already here") {
		t.Errorf("unpack with sources all present lost its wording:\n%s", l)
	}
	app := appJS(t)
	if !strings.Contains(funcBody(t, app, "previewNames"), "withManual") || !strings.Contains(funcBody(t, app, "previewNames"), "templateEmpty") {
		t.Error("wiring: previewNames does not hand the request's facts to the report")
	}
}

// The line beside Import counts "before" the way the preview does: the
// removals already due are not in entries_after, so they are put back.
func TestImportEffectSummaryCountsDueRemovals(t *testing.T) {
	out := runIOScript(t, `
console.log("S " + IO.importEffectSummary({rules: [{rule_id: "r1", added: ["10.1.0.1/32"], removed: [], pending_removals: ["10.1.0.2/32", "10.1.0.3/32"], entries_after: 3}]}));`)
	if !strings.Contains(out, "S r1: +1 address, none removed, 4 → 3 entries") {
		t.Errorf("before count ignores the due removals:\n%s", out)
	}
}

// What Tab can reach in the dialog: every branch of the selector leaves out
// tabindex=-1, summary and contenteditable are in, and a hidden element is out
// unless it holds focus already.
func TestDialogFocusableSelectorAndVisibility(t *testing.T) {
	out := runDialogScript(t, `
console.log("SEL " + JSON.stringify(D.DIALOG_FOCUSABLE.split(", ")));
console.log("VIS " + JSON.stringify([
  D.focusableVisible({offsetParent: {}}, null),
  D.focusableVisible({offsetParent: null}, null),
  (function () { const el = {offsetParent: null}; return D.focusableVisible(el, el); })(),
]));`)
	if !strings.Contains(out, "VIS [true,false,true]") {
		t.Errorf("visibility filter:\n%s", out)
	}
	var sel []string
	if err := json.Unmarshal([]byte(strings.TrimSpace(strings.SplitN(strings.SplitN(out, "SEL ", 2)[1], "\n", 2)[0])), &sel); err != nil {
		t.Fatalf("selector output: %v\n%s", err, out)
	}
	hasSummary, hasEditable := false, false
	for _, b := range sel {
		if !strings.Contains(b, `:not([tabindex="-1"])`) {
			t.Errorf("branch %q does not exclude tabindex=-1", b)
		}
		hasSummary = hasSummary || strings.HasPrefix(b, "summary")
		hasEditable = hasEditable || strings.HasPrefix(b, "[contenteditable")
	}
	if !hasSummary || !hasEditable {
		t.Errorf("selector lacks summary (%v) or contenteditable (%v): %v", hasSummary, hasEditable, sel)
	}
}

// The parent page scrolls under the frame: the band the dialog is placed in
// moves with it, so the placement listens to the parent's scroll too.
func TestDialogFollowsTheParentScroll(t *testing.T) {
	d, err := content.ReadFile("www/dialog.js")
	if err != nil {
		t.Fatalf("reading embedded dialog.js: %v", err)
	}
	if !strings.Contains(string(d), `window.parent.addEventListener("scroll", queuePlaceDialog)`) {
		t.Error("dialog.js does not re-place the dialog when the parent scrolls")
	}
}

// Tab's candidates come from the pure pieces the tests pin: the selector and
// the visibility predicate, not a filter written again inline.
func TestTrapDialogTabUsesThePinnedPieces(t *testing.T) {
	d, err := content.ReadFile("www/dialog.js")
	if err != nil {
		t.Fatalf("reading embedded dialog.js: %v", err)
	}
	body := funcBody(t, string(d), "trapDialogTab")
	for _, want := range []string{"focusableVisible(", "DIALOG_FOCUSABLE"} {
		if !strings.Contains(body, want) {
			t.Errorf("trapDialogTab no longer uses %s", want)
		}
	}
}

// The listeners put on Zoraxy's window (the parent) must not outlive this
// frame: a reloaded plugin frame would leave closures behind.
func TestDialogDropsParentListenersOnPagehide(t *testing.T) {
	d, err := content.ReadFile("www/dialog.js")
	if err != nil {
		t.Fatalf("reading embedded dialog.js: %v", err)
	}
	s := string(d)
	for _, want := range []string{
		`window.addEventListener("pagehide"`,
		`window.parent.removeEventListener("scroll", queuePlaceDialog)`,
		`window.parent.removeEventListener("resize", queuePlaceDialog)`,
	} {
		if !strings.Contains(s, want) {
			t.Errorf("dialog.js lacks %s", want)
		}
	}
}

// --- effective whitelist, notes and countries ---------

// keydownBody returns the source of the jQuery keydown handler delegated to
// child under the element sel ($(sel).on("keydown", child, ...)), or, with
// child "", the one bound on sel itself.
func keydownBody(t *testing.T, src, sel, child string) string {
	t.Helper()
	head := "$(" + sel + `).on("keydown", `
	if child != "" {
		head += `"` + child + `", `
	}
	start := strings.Index(src, head+"function")
	if start < 0 {
		t.Fatalf("no keydown handler %s %s", sel, child)
	}
	end := strings.Index(src[start:], "\n    });")
	if end < 0 {
		t.Fatalf("keydown handler %s %s does not end", sel, child)
	}
	return src[start : start+end]
}

// A refresh that fails while the rule's view is on screen keeps the view
// and says the refresh failed; only with nothing drawn yet is the error the
// whole tab.
func TestEntriesKeepTheViewOnAFailedRefresh(t *testing.T) {
	out := runEntriesModule(t, `
console.log("KEEP " + E.entriesKeepOnFailure(fixture) + " " + E.entriesKeepOnFailure(null));
console.log("VIEW " + E.renderEntries(fixture, {refreshError: "HTTP 502: <bad>"}));
console.log("PLAIN " + E.renderEntries(fixture));`)
	if !strings.Contains(out, "KEEP true false") {
		t.Errorf("decision:\n%s", out)
	}
	view := out[strings.Index(out, "VIEW "):strings.Index(out, "PLAIN ")]
	if !strings.Contains(view, `class="muted entriesStale"`) || !strings.Contains(view, "HTTP 502: &lt;bad&gt;") ||
		!strings.Contains(view, "entriesTable") || strings.Contains(view, "<bad>") {
		t.Errorf("a failed refresh does not keep the table with an escaped notice:\n%s", view)
	}
	if strings.Contains(out[strings.Index(out, "PLAIN "):], "entriesStale") {
		t.Error("the notice is drawn without a failed refresh")
	}
	app := appJS(t)
	load := funcBody(t, app, "loadEntries")
	for _, want := range []string{"entriesKeepOnFailure(entriesViewCache)", "entriesRefreshError = err", "entriesRefreshError = null"} {
		if !strings.Contains(load, want) {
			t.Errorf("loadEntries lacks %s:\n%s", want, load)
		}
	}
	if !strings.Contains(funcBody(t, app, "drawEntries"), "refreshError: entriesRefreshError") {
		t.Error("drawEntries does not pass the failed refresh")
	}
}

// An adopt-as-static preview in flight holds back the Adopt buttons of
// its own rule only.
func TestAdoptPreviewBusyIsPerRule(t *testing.T) {
	out := runEntriesModule(t, `
const f = new Set(["r1"]);
console.log("BUSY " + [E.adoptPreviewBusy(f, "r1"), E.adoptPreviewBusy(f, "r2"), E.adoptPreviewBusy(new Set(), "r1"), E.adoptPreviewBusy(f, null), E.adoptPreviewBusy(null, "r1")].join(","));`)
	if !strings.Contains(out, "BUSY true,false,false,false,false") {
		t.Errorf("busy:\n%s", out)
	}
	app := appJS(t)
	if !strings.Contains(funcBody(t, app, "drawEntries"), "adoptPreviewBusy(adoptPreviewsInFlight, entriesShownFor)") {
		t.Error("drawEntries does not ask whether this rule's preview is in flight")
	}
	adopt := funcBody(t, app, "adoptManual")
	for _, want := range []string{"adoptPreviewsInFlight.has(rule)", "adoptPreviewsInFlight.add(rule)", "adoptPreviewsInFlight.delete(rule)"} {
		if !strings.Contains(adopt, want) {
			t.Errorf("adoptManual lacks %s", want)
		}
	}
	if strings.Contains(app, "adoptPreviewInFlight") {
		t.Error("the global adoptPreviewInFlight flag is still there")
	}
}

// Enter (or Escape) that ends an IME composition commits the composed
// text; it must not also save a note, add a source or submit a name.
func TestIMECompositionNeverSavesOrSubmits(t *testing.T) {
	out := runNodeScript(t, `const H = require("./www/html.js"); const S = require("./www/sources.js");
console.log("COMP " + [{isComposing:true}, {originalEvent:{isComposing:true}}, {keyCode:229}, {originalEvent:{keyCode:229}},
  {key:"Enter"}, {originalEvent:{isComposing:false, keyCode:13}}, null].map(H.keyComposing).join(","));
console.log("NOTE " + [S.noteEditorKey("Enter", true), S.noteEditorKey("Escape", true), S.noteEditorKey("Enter", false), S.noteEditorKey("Escape")].join(","));`)
	if !strings.Contains(out, "COMP true,true,true,true,false,false,false") {
		t.Errorf("keyComposing:\n%s", out)
	}
	if !strings.Contains(out, "NOTE ,,save,cancel") {
		t.Errorf("noteEditorKey:\n%s", out)
	}
	app := appJS(t)
	for _, h := range []struct{ sel, child string }{
		{`"#fqdnTable, #templateTable"`, ".noteInput"},
		{`"#sourceInput, #sourceNoteInput"`, ""},
		{`"#pageHeading"`, ".tplRenameInput"},
		{`"#dialogBody"`, ".copyName"},
		{`"#dialogBody"`, ".newTemplateName"},
	} {
		if body := keydownBody(t, app, h.sel, h.child); !strings.Contains(body, "keyComposing(ev)") {
			t.Errorf("the keydown on %s %s ignores IME composition:\n%s", h.sel, h.child, body)
		}
	}
}

// An open note editor ends with its page: any other route — the
// settings page, Import / export, another rule or template — closes it, so
// coming back does not find it open.
func TestNoteEditorEndsWithItsPage(t *testing.T) {
	out := runSourcesScript(t, `
const ed = {rule:"r1", kind:"fqdn", value:"x"}, et = {template:"t1", kind:"static", value:"y"};
const cases = [[ed, {kind:"rule", id:"r1", tab:null}], [ed, {kind:"rule", id:"r1", tab:"whitelist"}], [ed, {kind:"settings"}],
  [ed, {kind:"io"}], [ed, {kind:"rule", id:"r2"}], [ed, {kind:"template", id:"r1"}], [et, {kind:"template", id:"t1"}],
  [et, {kind:"rule", id:"t1"}], [null, {kind:"rule", id:"r1"}], [ed, null]];
console.log("AFTER " + cases.map(([e, r]) => { const x = S.noteEditingAfterRoute(e, r); return x ? x.value : "-"; }).join(","));`)
	if !strings.Contains(out, "AFTER x,x,-,-,-,-,y,-,-,x") {
		t.Errorf("noteEditingAfterRoute:\n%s", out)
	}
	r, err := content.ReadFile("www/router.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(funcBody(t, string(r), "syncRoute"), "noteEditing = noteEditingAfterRoute(noteEditing, route)") {
		t.Error("a route change does not end the note editor")
	}
	if !strings.Contains(funcBody(t, appJS(t), "noteEditingKey"), "noteEditingAfterRoute(") {
		t.Error("noteEditingKey has a here-check of its own")
	}
}

// Intl names an unknown region "Unknown Region" (ZZ); that is no name.
func TestCountryNameOfAnUnknownRegion(t *testing.T) {
	out := runEntriesModule(t, `
console.log("NAMES " + JSON.stringify(["ZZ", "IT"].map(E.countryName)));
console.log(E.renderEntries({...fixture, countries:[{cc:"zz", comment:""}]}));`)
	if !strings.Contains(out, `NAMES ["","Italy"]`) || strings.Contains(out, "Unknown Region") ||
		!strings.Contains(out, `<strong class="countryCode">ZZ</strong>`) {
		t.Errorf("ZZ:\n%s", out)
	}
}

// A country's comment sits on its own line under the name, quoted and
// muted, so it does not read as part of the name; the line's ink is Zoraxy's
// secondary text, measured in TestPanelColoursPassContrast.
func TestCountryCommentOnItsOwnLine(t *testing.T) {
	out := runEntriesModule(t, `
console.log(E.renderEntries({...fixture, countries:[{cc:"it", comment:"<b>office</b>"}, {cc:"de", comment:""}]}));`)
	if !strings.Contains(out, `<span class="countryName">Italy</span><span class="countryComment muted">“&lt;b&gt;office&lt;/b&gt;”</span>`) {
		t.Errorf("comment markup:\n%s", out)
	}
	if strings.Count(out, "countryComment") != 1 {
		t.Errorf("a country without a comment draws its line:\n%s", out)
	}
	b, _ := content.ReadFile("www/index.html")
	if !strings.Contains(string(b), ".countriesRow .countryItem .countryComment { display: block;") {
		t.Error("index.html does not put the comment on its own line")
	}
	if !strings.Contains(panelGuardScript, `"country comment, Zoraxy's secondary text"`) {
		t.Error("the contrast guard does not measure the comment's ink")
	}
}

// The adopt dialog keys each note by the stored form the
// operator picked, read from the view they picked from, never from the view
// on screen when the preview answers.
func TestAdoptDialogKeysNotesFromThePickedView(t *testing.T) {
	out := runEntriesModule(t, `
const v = {entries:[{ip:"10.40.0.9", canonical:"10.40.0.9/32"}, {ip:"10.40.0.10/32", canonical:"10.40.0.10/32"}, {ip:"10.40.0.11", canonical:"10.40.0.11/32"}]};
console.log("STORED " + JSON.stringify(E.adoptStoredForms(v, ["10.40.0.9", "10.40.0.10/32"])) + " " + JSON.stringify(E.adoptStoredForms(null, ["x"])));`)
	if !strings.Contains(out, `STORED {"10.40.0.9/32":"10.40.0.9","10.40.0.10/32":"10.40.0.10/32"} {}`) {
		t.Errorf("adoptStoredForms:\n%s", out)
	}
	adopt := funcBody(t, appJS(t), "adoptManual")
	if !strings.Contains(adopt, "const view = entriesViewCache;") || !strings.Contains(adopt, "adoptStoredForms(view, ips)") ||
		strings.Count(adopt, "entriesViewCache") != 1 {
		t.Errorf("adoptManual reads the view again after the click:\n%s", adopt)
	}
}

// --- the template page and the copy dialogs ---------

// A small stand-in for jQuery over named elements, for the functions lifted
// out of app.js below: each selector is one element that records its HTML,
// its text, its jQuery data and the properties set on it.
const jqStub = `
const els = {};
function el(sel) { return els[sel] || (els[sel] = { html: undefined, text: undefined, data: {}, props: {}, attrs: {}, classes: {} }); }
const $ = function (sel) {
  const e = el(String(sel));
  const api = {
    length: 1,
    html(h) { if (h === undefined) return e.html; e.html = h; return api; },
    empty() { e.html = ""; return api; },
    text(t) { if (t === undefined) return e.text; e.text = t; return api; },
    data(k, v) { if (v === undefined) return e.data[k]; e.data[k] = v; return api; },
    removeData(k) { delete e.data[k]; return api; },
    prop(k, v) { if (v === undefined) return e.props[k]; e.props[k] = v; return api; },
    attr(k, v) { if (v === undefined) return e.attrs[k]; e.attrs[k] = v; return api; },
    toggleClass(c, on) { e.classes[c] = !!on; return api; },
    toggle() { return api; }, remove() { return api; }, trigger() { return api; }, on() { return api; },
    find(s) { return $(String(sel) + " " + s); }, first() { return api; },
    dropdown() { return api; }, removeClass() { return api; }, addClass() { return api; },
  };
  return api;
};
$.extend = function () { return Object.assign.apply(null, arguments); };
function drawIfChanged($el, html) { if ($el.data("drawn") === html) return; $el.data("drawn", html); $el.html(html); }
`

// A template delete whose preview never reached the plugin (no answer,
// the proxy's 200 with an error, a 5xx) is a toast, not the "Cannot delete"
// dialog: that dialog explains a refusal the plugin made, which a transport
// failure is not. Exactly one of the two speaks. deleteTemplate is lifted out of app.js and its onFail
// called with each status.
func TestTemplateDeleteFailureOpensTheRefusalDialogOnlyOnA4xx(t *testing.T) {
	src := appJS(t)
	out := runNodeScript(t, `const P = require("./www/templatepage.js");
const deleteFailOpensDialog = P.deleteFailOpensDialog || (() => true);
let onFail = null, toast = null, dialogs = 0, dialogSeq = 0;
function editedTemplate() { return { id: "t1", name: "Lavoro" }; }
function previewChange(op, params, endpoint, title, done, fail, toastFor) { onFail = fail; toast = toastFor; }
function openDialog() { dialogs++; }
function renderDeleteRefusal() { return ""; }
function templateReferrerItems() { return []; }
function cfgRules() { return []; } function stateTemplates() { return []; }
const rulesCache = []; function deleteRefusalToast(e) { return e; } function unpackEverywhere() {}
`+funcBody(t, src, "deleteTemplate")+`
deleteTemplate();
const got = {};
[0, 200, 400, 404, 409, 422, 500, 502].forEach(s => { const before = dialogs; onFail("boom", s); got[s] = dialogs > before;
  if ((toast("boom", s) === null) !== got[s]) got[s] = "toast and dialog " + s; });
dialogSeq++;
if (toast("boom", 409) !== "boom") got.late = "no toast";
// A 403 of Zoraxy's own (an expired token) is not the plugin's refusal.
if (deleteFailOpensDialog(403, "no answer from the plugin")) got.foreign = "dialog";
console.log(JSON.stringify(got));`)
	want := `{"0":false,"200":false,"400":true,"404":true,"409":true,"422":true,"500":false,"502":false}`
	if strings.TrimSpace(out) != want {
		t.Errorf("refusal dialog per status = %s, want %s", strings.TrimSpace(out), want)
	}
}

// A template route the state has not confirmed yet draws its
// heading and a loading line, and never leaves under it the reaches, the
// table or the table's selection bar and header box an earlier page drew.
func TestTemplatePageWithNoTemplateClearsReachesAndTable(t *testing.T) {
	src := appJS(t)
	i := strings.Index(src, "const SEL_SLOTS = {")
	if i < 0 {
		t.Fatal("app.js has no SEL_SLOTS")
	}
	selSlots := src[i:i+strings.Index(src[i:], "};")+2] + "\n"
	out := runNodeScript(t, `const P = require("./www/templatepage.js");
const R = require("./www/rulepage.js");
`+jqStub+`
const renderPageHeading = R.renderPageHeading;
const renderReachesLoading = P.renderReachesLoading || (() => "");
const currentTemplate = "t1";
function editedTemplate() { return null; }
$("#templateReaches").html("OLD REACHES").data("drawn", "OLD REACHES");
$("#templateTable").html("OLD ROWS").data("drawn", "OLD ROWS");
$("#templateSelBar").html("OLD BAR").data("drawn", "OLD BAR");
$("#templateSelHead").html("OLD HEAD").data("drawn", "OLD HEAD");
`+selSlots+funcBody(t, src, "renderTemplatePage")+funcBody(t, src, "renderTemplateTable")+`
renderTemplatePage();
renderTemplateTable();
console.log(JSON.stringify({ reaches: $("#templateReaches").html(), table: $("#templateTable").html(), heading: $("#pageHeading").html(),
  bar: $("#templateSelBar").html(), head: $("#templateSelHead").html() }));`)
	if strings.Contains(out, "OLD REACHES") || strings.Contains(out, "OLD ROWS") {
		t.Errorf("an earlier page's reaches or rows stay under an unconfirmed template:\n%s", out)
	}
	// Nor its selection bar and header box.
	if strings.Contains(out, "OLD BAR") || strings.Contains(out, "OLD HEAD") {
		t.Errorf("an earlier template page's selection bar stays under an unconfirmed template:\n%s", out)
	}
	if !strings.Contains(out, "Loading") {
		t.Errorf("no loading line while the state has not answered:\n%s", out)
	}
	if !strings.Contains(out, "t1") {
		t.Errorf("the heading lost the template's id:\n%s", out)
	}
}

// The empty-state routes (#rule, #template) say "No … yet" only once the
// state has answered; before it, the page says it is loading.
func TestEmptyPageTextWaitsForTheState(t *testing.T) {
	out := runNavScript(t, `
const f = N.emptyPageText || (() => "missing");
console.log([f({kind:"rule", id:null}, false), f({kind:"template", id:null}, false), f({kind:"rule", id:null}, true), f({kind:"template", id:null}, true)].join("|"));`)
	if strings.TrimSpace(out) != "Loading…|Loading…|No rules yet|No templates yet" {
		t.Errorf("empty page texts = %q", strings.TrimSpace(out))
	}
	router, err := content.ReadFile("www/router.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(router), "emptyPageText(route, !!stateCache)") {
		t.Error("wiring: syncRoute does not word #pageEmpty with emptyPageText(route, !!stateCache)")
	}
}

// The empty attach menu uses its page's verb ("include" on a template),
// and a page switch with nothing to offer on either side still redraws it.
// populateAttachDropdown is lifted out of app.js.
func TestEmptyAttachMenuSaysIncludeOnATemplate(t *testing.T) {
	src := appJS(t)
	out := runNodeScript(t, `const R = require("./www/rulepage.js");
const { esc } = require("./www/html.js");
`+jqStub+`
const attachEmptyLabel = R.attachEmptyLabel || (() => "Nothing left to attach");
function initMenuAria() {}
function renderAttachMenu() { return "MENU"; }
function attachChoice() {}
let attachDropdownValues = [];
let attachDropdownReady = false;
`+funcBody(t, src, "populateAttachDropdown")+`
populateAttachDropdown([], "rule");
const onRule = $("#attachMenu").html();
populateAttachDropdown([], "template");
console.log(onRule + "|" + $("#attachMenu").html());`)
	if strings.TrimSpace(out) != `<div class="disabled item">Nothing left to attach</div>|<div class="disabled item">Nothing left to include</div>` {
		t.Errorf("empty attach menu, rule then template = %q", strings.TrimSpace(out))
	}
	if !strings.Contains(funcBody(t, src, "renderPage"), `populateAttachDropdown(attachChoices(refs, stateTemplates(), stateProviders(), tpl ? tpl.id : null), onTemplate ? "template" : "rule")`) {
		t.Error("wiring: renderPage does not tell populateAttachDropdown which page it is on")
	}
}

// The template's heading lists the cycles that name it, from the
// results of the rules that reach it, once each; a cycle among other
// templates, or a fault no template owns, is not this page's.
func TestTemplateHeadingShowsTheCyclesThatNameIt(t *testing.T) {
	out := runTemplatePageScript(t, templatePageFixture+`
results.push({RuleID:"r5", ErrorDetails:[{text:"templates form a cycle: Cyc1 → Cyc2 → Cyc1 (each template applied once)", cycle:["Cyc1","Cyc2","Cyc1"]}]});
results.push({RuleID:"r7", ErrorDetails:[{text:"templates form a cycle: Cyc3 → Cyc4 → Cyc3 (each template applied once)", cycle:["Cyc3","Cyc4","Cyc3"]}, {text:"templates form a cycle: Cyc3 → Cyc4 → Cyc3 (each template applied once)", cycle:["Cyc3","Cyc4","Cyc3"]}, {text:"templates nested deeper than 8 (applied in full)", note:true}]});
const f = P.templateSyncMessages || (() => []);
const show = id => { const tpl = templates.find(x => x.id === id); return id + " " + JSON.stringify(f(tpl, cfgRules, templates, results)); };
console.log(show("C1"));
console.log(show("C4"));
console.log(show("L"));
console.log(show("Z"));
const c1 = templates.find(x => x.id === "C1");
console.log("h " + P.renderTemplateHeading(c1, P.templateSummary("C1", templates, cfgRules, results, available), { messages: f(c1, cfgRules, templates, results) }));`)
	for _, want := range []string{
		`C1 [{"text":"templates form a cycle: Cyc1 → Cyc2 → Cyc1 (each template applied once)","fault":true}]`,
		`C4 [{"text":"templates form a cycle: Cyc3 → Cyc4 → Cyc3 (each template applied once)","fault":true}]`,
		`L []`,
		`Z []`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "pageMessages") || !strings.Contains(out, "Cyc1 → Cyc2 → Cyc1") {
		t.Errorf("the heading does not list the cycle:\n%s", out)
	}
	if !strings.Contains(funcBody(t, appJS(t), "renderTemplatePage"), "templateSyncMessages(tpl, cfgRules(), stateTemplates(), stateResults())") {
		t.Error("wiring: renderTemplatePage does not pass the template's sync messages to its heading")
	}
}

// A done that loads the state itself (Save as template: the route to
// the new template resolves only once the state knows it) returns that load,
// and the confirmation does not load the state a second time.
func TestConfirmLoadsTheStateOnce(t *testing.T) {
	src := appJS(t)
	run := func(done string) string {
		return runNodeScript(t, jqStub+`
let loads = 0, dialogSeq = 1;
function loadState() { loads++; return { done(f) { f(); return this; }, then(f) { f(); return this; } }; }
function closeDialog() {} function notify() {} function offerReviewAgain() {}
function apiPost(url, data, ok) { ok({ id: "t9" }); }
`+funcBody(t, src, "confirmOrReview")+`
confirmOrReview("./api/x", {}, "rev", `+done+`, null);
console.log(loads);`)
	}
	if got := strings.TrimSpace(run(`function (resp) { return loadState(); }`)); got != "1" {
		t.Errorf("a done that loads the state: %s loads, want 1", got)
	}
	if got := strings.TrimSpace(run(`function () {}`)); got != "1" {
		t.Errorf("a done that does not: %s loads, want 1", got)
	}
	if got := strings.TrimSpace(run(`null`)); got != "1" {
		t.Errorf("no done: %s loads, want 1", got)
	}
	if !strings.Contains(funcBody(t, src, "copyConfirm"), "return loadState().done(") {
		t.Error("wiring: Save as template's done does not return its loadState")
	}
}

// While a copy's confirmation is in flight, Preview, Enter in the name
// and a changed pick do nothing: what is saved stays what the operator read.
// The picker is frozen on screen too (freezeCopyPicker) and thawed on a
// refusal.
func TestCopyPreviewWaitsForAConfirmationInFlight(t *testing.T) {
	src := appJS(t)
	out := runNodeScript(t, jqStub+`
let posts = 0, dialogSeq = 1, dialogConfirm = null;
function apiPost() { posts++; }
function copyParams() { return { rule_id: "r1", from_rule: "r2" }; }
function copyPicked() { return {}; }
function copyPicks() { return true; } function notify() {} function updateCopyConfirm() {} function copyConfirm() {}
const preview = { revision: "x" };
let copyFlow = { op: "copy_sources", rule: "r1", dialog: 1, seq: 0, params: {rule_id:"r1"}, preview: preview, base: {}, pick: null, timer: null, saving: true };
const flow = copyFlow;
`+funcBody(t, src, "copyRunPreview")+funcBody(t, src, "copyPreviewWhole")+funcBody(t, src, "copyPickerChanged")+`
copyRunPreview();
copyPickerChanged();
console.log(JSON.stringify({ posts, kept: copyFlow.preview === preview }));`)
	if strings.TrimSpace(out) != `{"posts":0,"kept":true}` {
		t.Errorf("during a confirmation in flight: %s", strings.TrimSpace(out))
	}
	confirm := funcBody(t, src, "copyConfirm")
	if !strings.Contains(confirm, "freezeCopyPicker(true)") || !strings.Contains(confirm, "freezeCopyPicker(false)") {
		t.Errorf("wiring: copyConfirm does not freeze the picker while in flight and thaw it on a refusal:\n%s", confirm)
	}
}

// A provider stale for more than a week is amber like any stale row: the
// colour of the row agrees with the dot and the header, which say amber
// (nav.js ruleDotFromResult); the age is in the label. No rule of the page
// paints a stale row red.
func TestAStaleRowStaysAmberPastAWeek(t *testing.T) {
	out := runSourcesScript(t, `
const now = Date.parse("2026-12-20T12:00:00Z");
const res = age => ({Providers:[{id:"cf", error:"timeout", prefixes:["8.8.8.0/24"], stale_for:"8d", last_success: age}]});
const p = r => S.providerStatus("cf", r, [], now);
console.log("cls " + JSON.stringify([p(res("2026-12-19T12:00:00Z")).cls, p(res("2026-12-12T12:00:00Z")).cls, p(res("")).cls]));
console.log("state " + JSON.stringify([p(res("2026-12-12T12:00:00Z")).state, p(res("")).state]));`)
	if want := `cls ["status-stale","status-stale","status-stale"]`; !strings.Contains(out, want+"\n") {
		t.Errorf("lacks %q:\n%s", want, out)
	}
	if want := `state ["stale","stale"]`; !strings.Contains(out, want+"\n") {
		t.Errorf("lacks %q:\n%s", want, out)
	}
	b, _ := content.ReadFile("www/index.html")
	for _, line := range strings.Split(string(b), "\n") {
		if strings.Contains(line, "status-stale") && strings.Contains(line, "--fqdn-bad") {
			t.Errorf("a stale row is painted red: %s", strings.TrimSpace(line))
		}
	}
}

// The last cycle's relabels are said under the rule's header, beside what the
// same cycle added and removed: a note (no fault, no sync error), escaped,
// naming the first five and counting the rest. A cycle that relabelled
// nothing adds no line.
func TestLastCycleRelabelsAreShown(t *testing.T) {
	out := runSourcesScript(t, `
const res = {RuleID:"r", Desired:{"10.42.0.5/32":"home.example"}, Added:["10.42.0.9/32"], Removed:[],
  Relabelled:["10.42.0.5/32", "<b>x</b>"]};
console.log("msgs " + JSON.stringify(R.ruleSyncMessages(res)));
console.log("one " + JSON.stringify(R.ruleSyncMessages({RuleID:"r", Relabelled:["10.42.0.5/32"], Added:null, Removed:["10.42.0.7/32"]})));
console.log("quiet " + JSON.stringify(R.ruleSyncMessages({RuleID:"r", Added:["10.42.0.9/32"], Removed:["10.42.0.7/32"]})));
const many = Array.from({length: 8}, (_, i) => "10.42.1." + i + "/32");
console.log("many " + JSON.stringify(R.ruleSyncMessages({RuleID:"r", Relabelled: many})));
console.log("items " + JSON.stringify(R.ruleHeaderSummary({rule_id:"r"}, res, null, []).items));
console.log("html " + R.renderRuleHeading("Office", "r", R.ruleHeaderSummary({rule_id:"r"}, res, null, []), R.ruleSyncMessages(res)));`)
	for _, want := range []string{
		`msgs [{"text":"Last cycle: 2 entries relabelled to the source that wants them now (10.42.0.5/32, <b>x</b>) · 1 added · 0 removed","fault":false}]`,
		`one [{"text":"Last cycle: 1 entry relabelled to the source that wants it now (10.42.0.5/32) · 0 added · 1 removed","fault":false}]`,
		"quiet []",
		"items []",
		`many [{"text":"Last cycle: 8 entries relabelled to the source that wants them now (10.42.1.0/32, 10.42.1.1/32, 10.42.1.2/32, 10.42.1.3/32, 10.42.1.4/32 and 3 more) · 0 added · 0 removed","fault":false}]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "(10.42.0.5/32, &lt;b&gt;x&lt;/b&gt;)") || strings.Contains(out, "<b>x</b>)</span>") {
		t.Errorf("the relabel line is not escaped:\n%s", out)
	}
}

// Plain Adopt sends the spellings its dialog named as remove, each with the
// comment it showed, so the job deletes only those, and only unchanged (a
// spelling added after the view loaded survives); the one-click path, with no
// dialog, names none. keep is the spelling clicked.
func TestPlainAdoptSendsTheNamedSpellings(t *testing.T) {
	out := runEntriesModule(t, `
console.log(JSON.stringify(E.plainAdoptParams("r1", "2001:db8::7/128", "2001:DB8::7/128", [{ip:"2001:db8::7/128", comment:"a"}, {ip:"2001:db8:0::7/128", comment:""}])));
console.log(JSON.stringify(E.plainAdoptParams("r1", "10.40.0.7/32", "10.40.0.7/32", [])));
console.log(JSON.stringify(E.plainAdoptParams("r1", "10.40.0.7/32", "10.40.0.7", null)));`)
	for _, want := range []string{
		`{"rule_id":"r1","cidrs":"2001:db8::7/128","keep":"2001:DB8::7/128","remove":"[{\"ip\":\"2001:db8::7/128\",\"comment\":\"a\"},{\"ip\":\"2001:db8:0::7/128\",\"comment\":\"\"}]"}`,
		`{"rule_id":"r1","cidrs":"10.40.0.7/32","keep":"10.40.0.7/32","remove":"[]"}`,
		`{"rule_id":"r1","cidrs":"10.40.0.7/32","keep":"10.40.0.7","remove":"[]"}`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
}

// One address, one spelling per adoption (the server refuses two): once a
// spelling of an address is picked, every other spelling's box is drawn
// disabled, with the reason in its title and to assistive technology, and a
// click on it changes nothing. Select all, or a shift range, keeps one
// spelling per address: the one adoptDuplicateSpellings keeps (the canonical
// key when it is picked, otherwise the first in the view's order).
func TestEntriesSelectionTakesOneSpellingPerAddress(t *testing.T) {
	out := runEntriesModule(t, `
const S = require("./www/selection.js");
const v = {rule_id:"r", state:"analysed", analysed:true, entries:[
  mk("10.40.0.7", {canonical:"10.40.0.7/32", static_candidate:true, comment:"front"}),
  mk("10.40.0.7/32", {static_candidate:true, comment:"back"}),
  mk("fd00:40::21/128", {canonical:"fd00:40::21/128", static_candidate:true}),
  mk("FD00:40::22/128", {canonical:"fd00:40::22/128", static_candidate:true}),
  mk("fd00:40:0::22/128", {canonical:"fd00:40::22/128", static_candidate:true})]};
console.log("rows " + JSON.stringify(E.entriesSelRows(v, "all", new Set(["10.40.0.7"]))));
const html = E.renderEntries(v, {filter:"all", selected:["10.40.0.7"]});
console.log("cell " + html.match(/<td class="selCell">(?:(?!<\/td>).)*data-focus="sel:entries:10\.40\.0\.7\/32"(?:(?!<\/td>).)*<\/td>/)[0]);
const all = S.selNew();
S.selAllVisible(all, E.entriesSelRows(v, "all", all.keys), true);
E.entriesSelNormalise(all, v);
console.log("all " + JSON.stringify([...all.keys].sort()));
const two = {keys: new Set(["10.40.0.7", "10.40.0.7/32", "fd00:40:0::22/128", "FD00:40::22/128"]), anchor: null};
E.entriesSelNormalise(two, v);
console.log("norm " + JSON.stringify([...two.keys].sort()));
const click = {keys: new Set(["10.40.0.7"]), anchor: "10.40.0.7"};
S.selToggle(click, "10.40.0.7/32", E.entriesSelRows(v, "all", click.keys), false);
console.log("click " + JSON.stringify([...click.keys]));`)
	for _, want := range []string{
		`rows [{"key":"10.40.0.7","selectable":true},{"key":"10.40.0.7/32","selectable":false,"reason":"Another spelling of 10.40.0.7/32 is selected: an adoption takes one spelling per address"},` +
			`{"key":"fd00:40::21/128","selectable":true},{"key":"FD00:40::22/128","selectable":true},{"key":"fd00:40:0::22/128","selectable":true}]`,
		`all ["10.40.0.7/32","FD00:40::22/128","fd00:40::21/128"]`,
		`norm ["10.40.0.7/32","FD00:40::22/128"]`,
		`click ["10.40.0.7"]`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
	cell := regexp.MustCompile(`(?m)^cell (.*)$`).FindStringSubmatch(out)
	if cell == nil {
		t.Fatalf("no disabled cell for the other spelling:\n%s", out)
	}
	for _, want := range []string{" disabled", `title="Another spelling of 10.40.0.7/32 is selected`, `class="selReason"`} {
		if !strings.Contains(cell[1], want) {
			t.Errorf("the other spelling's cell lacks %s:\n%s", want, cell[1])
		}
	}
	app := appJS(t)
	if g := funcBody(t, app, "selContext"); !strings.Contains(g, "entriesSelRows(entriesViewCache, entriesFilterChoice, sel.keys)") || !strings.Contains(g, "entriesSelNormalise(") {
		t.Errorf("wiring: selContext does not give the entries rows the selection and its normaliser:\n%s", g)
	}
	h := app[strings.Index(app, `$(document).on("click", ".selHit"`):]
	h = h[:strings.Index(h, "\n    });")]
	if !strings.Contains(h, "ctx.after") {
		t.Errorf("wiring: the selection click does not run the table's normaliser:\n%s", h)
	}
}

// The cycle's notes (ReconcileResult.Notes: no fault, such as a legacy
// spelling's text not carried beside the operator's entry) are listed under
// the rule's header as notes, escaped, and never count as sync errors.
func TestCycleNotesAreShown(t *testing.T) {
	out := runSourcesScript(t, `
const res = {RuleID:"r", Desired:{}, Notes:["removed the marked spelling 10.43.0.7 beside <b>x</b>"]};
console.log("msgs " + JSON.stringify(R.ruleSyncMessages(res)));
console.log("items " + JSON.stringify(R.ruleHeaderSummary({rule_id:"r"}, res, null, []).items));
console.log("html " + R.renderRuleHeading("Office", "r", R.ruleHeaderSummary({rule_id:"r"}, res, null, []), R.ruleSyncMessages(res)));
console.log("null " + JSON.stringify(R.ruleSyncMessages({RuleID:"r", Notes:null})));`)
	for _, want := range []string{
		`msgs [{"text":"removed the marked spelling 10.43.0.7 beside <b>x</b>","fault":false}]`,
		"items []",
		"null []",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
	if !strings.Contains(out, "beside &lt;b&gt;x&lt;/b&gt;") {
		t.Errorf("the note is not escaped:\n%s", out)
	}
}

// Adopt as static sends the duplicate spellings its dialog listed, captured
// with the view it was drawn from, as remove: the job removes no other.
func TestAdoptManualSendsTheListedSpellings(t *testing.T) {
	g := funcBody(t, appJS(t), "adoptManual")
	for _, want := range []string{"const duplicates = adoptDuplicateSpellings(view, ips);", "remove: adoptRemoveParam(duplicates)"} {
		if !strings.Contains(g, want) {
			t.Errorf("adoptManual lacks %s:\n%s", want, g)
		}
	}
}

// The attach dialog's adoption lists the duplicate spellings it will remove
// for the adoptions ticked, each with its comment, escaped, and sends them
// back as remove with the spellings kept as keep: the job removes no other.
// Unticking an adoption drops its duplicates from the list and from remove.
func TestAttachAdoptionListsAndSendsItsDuplicates(t *testing.T) {
	out := runPreviewScript(t, `
const adoptable = [
  {cidr:"10.40.0.1/32", stored:"10.40.0.1/32", comment:"a", duplicates:[{ip:"10.40.0.1", comment:"<b>bare</b>"}]},
  {cidr:"10.40.0.2/32", stored:"10.40.0.2", comment:"", duplicates:null},
  {cidr:"fd00::3/128", stored:"FD00::3/128", comment:"", duplicates:[{ip:"fd00:0::3/128", comment:""}]}];
const p = {revision:"r", no_whitelist_change:true, rules:[{rule_id:"r1", added:[], removed:[], entries_after:3, adoptable: adoptable}]};
console.log("of " + JSON.stringify(P.attachAdoptable(p, "r1").map(a => a.cidr)) + " " + JSON.stringify(P.attachAdoptable(p, "r9")));
console.log("all " + JSON.stringify(P.attachAdoptParams(adoptable, ["10.40.0.1/32", "10.40.0.2/32", "fd00::3/128"])));
console.log("some " + JSON.stringify(P.attachAdoptParams(adoptable, ["10.40.0.2/32", "fd00::3/128"])));
console.log("html " + P.attachDupesHTML(adoptable, ["10.40.0.1/32", "10.40.0.2/32"]));
console.log("none " + JSON.stringify(P.attachDupesHTML(adoptable, ["10.40.0.2/32"])));
console.log("dialog " + P.renderPreview(p, {ruleName, adoption:{templateName:"T"}}));`)
	for _, want := range []string{
		`of ["10.40.0.1/32","10.40.0.2/32","fd00::3/128"] []`,
		`all {"keep":"10.40.0.1/32,10.40.0.2,FD00::3/128","remove":"[{\"ip\":\"10.40.0.1\",\"comment\":\"<b>bare</b>\"},{\"ip\":\"fd00:0::3/128\",\"comment\":\"\"}]"}`,
		`some {"keep":"10.40.0.2,FD00::3/128","remove":"[{\"ip\":\"fd00:0::3/128\",\"comment\":\"\"}]"}`,
		`none ""`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %s:\n%s", want, out)
		}
	}
	html := regexp.MustCompile(`(?m)^html (.*)$`).FindStringSubmatch(out)
	if html == nil || !strings.Contains(html[1], "<li>10.40.0.1 <span class=\"muted\">“&lt;b&gt;bare&lt;/b&gt;”</span></li>") || strings.Contains(html[1], "fd00:0::3") {
		t.Errorf("the ticked adoptions' duplicates are not listed, escaped, alone:\n%s", out)
	}
	dialog := regexp.MustCompile(`(?m)^dialog (.*)$`).FindStringSubmatch(out)
	if dialog == nil || !strings.Contains(dialog[1], `<div class="attachDupes">`) || !strings.Contains(dialog[1], "fd00:0::3/128") {
		t.Errorf("the dialog does not list every ticked adoption's duplicates at first:\n%s", out)
	}
	app := appJS(t)
	op := funcBody(t, app, "openPreview")
	for _, want := range []string{"attachAdoptParams(", "keep: ", "remove: ", "drawAttachDupes("} {
		if !strings.Contains(op, want) {
			t.Errorf("openPreview lacks %s:\n%s", want, op)
		}
	}
	if !strings.Contains(app, `$("#dialogBody").on("change", ".adoptCidr", drawAttachDupes)`) {
		t.Error("wiring: ticking an adoption does not redraw its duplicates")
	}
}

// --- browser check on Zoraxy v3.3.5 -----------------------------------

// A click on the cell around a selection box focuses nothing by itself (the
// label's activation is cancelled), so Esc — which clears the table holding
// the focus — did nothing after a mouse selection. The clicked box takes the
// focus once the row is redrawn.
func TestSelectionClickFocusesTheClickedBox(t *testing.T) {
	app := appJS(t)
	h := app[strings.Index(app, `"click", ".selHit"`):]
	h = h[:strings.Index(h, "\n    });")]
	key, redraw, focus := strings.Index(h, `$hit.find("input").attr("data-focus")`), strings.Index(h, "redrawSelection(table)"), strings.Index(h, "focusSelBox(focusKey)")
	if key < 0 || redraw < 0 || focus < 0 || !(key < redraw && redraw < focus) {
		t.Errorf("the .selHit handler does not focus the clicked box after the redraw:\n%s", h)
	}
	f := funcBody(t, app, "focusSelBox")
	for _, want := range []string{`this.getAttribute("data-focus") === key`, "document.activeElement !== $box[0]", `.trigger("focus")`} {
		if !strings.Contains(f, want) {
			t.Errorf("focusSelBox lacks %s:\n%s", want, f)
		}
	}
}

// Clear is at least 32x32 CSS px to hit; the narrow frame's bare icon
// measured 16x20 on v3.3.5.
func TestSelClearTargetIsAtLeast32px(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\.selBar \.selClear\s*\{([^}]*)\}`).FindStringSubmatch(string(b))
	if m == nil {
		t.Fatal("index.html has no .selBar .selClear rule")
	}
	for _, prop := range []string{"min-width", "min-height"} {
		v := regexp.MustCompile(prop + `:\s*(\d+)px`).FindStringSubmatch(m[1])
		if v == nil {
			t.Errorf(".selClear has no %s in px: %s", prop, m[1])
			continue
		}
		if n, _ := strconv.Atoi(v[1]); n < 32 {
			t.Errorf(".selClear %s is %spx, want >= 32", prop, v[1])
		}
	}
}

// The header's messages (a relabel, a cycle note) keep their icon on the
// message's line: Semantic's list rules make the item a list-item and the icon
// a table-cell, and outrank a plain ".pageMessages .item".
func TestPageMessagesKeepTheIconOnTheLine(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	item := regexp.MustCompile(`html body \.pageMessages\.ui\.list > \.item\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if item == nil || !strings.Contains(item[1], "display: flex") {
		t.Errorf("the message item does not outrank .ui.list > .item with display: flex: %v", item)
	}
	icon := regexp.MustCompile(`html body \.pageMessages\.ui\.list > \.item > i\.icon\s*\{([^}]*)\}`).FindStringSubmatch(css)
	if icon == nil || !strings.Contains(icon[1], "display: inline-block") {
		t.Errorf("the message icon does not outrank .ui.list > .item > i.icon: %v", icon)
	}
}

// Absorb leaves every whitelist as it is, and the template it absorbs into is
// attached: the preview must not say the change reaches no rule.
func TestAbsorbPreviewDoesNotSayItReachesNoRule(t *testing.T) {
	out := runPreviewScript(t, `
const p = {revision:"x-1", no_whitelist_change:true, rules:[]};
console.log("absorb " + P.renderPreview(p, {ruleName, op:"absorb"}));
console.log("other " + P.renderPreview(p, {ruleName, op:"source_add"}));`)
	if a := lineWith(out, "absorb "); strings.Contains(a, "reaches no rule") || !strings.Contains(a, "<b>The whitelist stays the same.</b>") ||
		!strings.Contains(a, "The template still brings every source removed here") {
		t.Errorf("absorb:\n%s", a)
	}
	if o := lineWith(out, "other "); !strings.Contains(o, "This reaches no rule yet") {
		t.Errorf("an unattached change lost its wording:\n%s", o)
	}
}

// An option may carry an icon (aria-hidden, before its text, in the menu and
// in the closed box when it is the value) and a divider drawn before it,
// outside the items, so the keyboard and the item ids skip it. The text is
// escaped as before, and the raw value still comes back through
// selectRawValue.
func TestSelectHTMLDrawsOptionIconsAndDividers(t *testing.T) {
	out := runSelectsScript(t, `
const x = "<img src=x onerror=y>";
const opts = [{value: "t_a", text: "Office " + x, icon: "violet clone outline"}, {value: "+new", text: "New template…", icon: "add", divider: true}];
console.log("picked " + SE.selectHTML({id: "pickT", cls: "pickT", focus: "t:t", label: "Template", options: opts, value: "t_a", placeholder: "Choose a template…"}));
console.log("new " + SE.selectHTML({id: "pickN", cls: "pickN", focus: "t:n", label: "Template", options: opts, value: "+new"}));
console.log("raw " + SE.selectRawValue("+new", ["t_a", "+new"]) + " " + SE.selectRawValue("t_a", ["t_a", "+new"]));`)
	for _, want := range []string{
		`<div class="text"><i class="violet clone outline icon" aria-hidden="true"></i>Office &lt;img src=x onerror=y&gt;</div>`,
		`<div class="item active selected" id="pickTOpt0" data-value="t_a" role="option"><i class="violet clone outline icon" aria-hidden="true"></i>Office &lt;img src=x onerror=y&gt;</div>`,
		`<div class="divider" aria-hidden="true"></div><div class="item" id="pickTOpt1" data-value="+new" role="option"><i class="add icon" aria-hidden="true"></i>New template…</div>`,
		`<div class="text"><i class="add icon" aria-hidden="true"></i>New template…</div>`,
		"raw +new t_a",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "<img") {
		t.Errorf("an unescaped name:\n%s", out)
	}
}

// The attach picker's template items wear the same icon as the sidebar's
// and the template picker's, aria-hidden.
func TestAttachMenuTemplateIcon(t *testing.T) {
	src, _ := content.ReadFile("www/templates.js")
	if !strings.Contains(string(src), `(c.kind === "template" ? "violet clone outline" : "cloud") + ' icon" aria-hidden="true"></i>'`) {
		t.Errorf("templates.js renderAttachMenu does not draw the violet template icon, aria-hidden")
	}
}

const templateStepIcon = `<i class="violet clone outline icon" aria-hidden="true"></i>`

// "Comes from" puts the source's kind icon before a managed entry's owner,
// the one the sources table uses for that kind, and the template icon before
// each step of a template path, the arrows kept. The icons are aria-hidden
// and add no text: with them taken out the cell reads as before, escaped. A
// manual entry keeps its tag and has no kind icon; an owner of no known kind
// has none either.
func TestEntriesComesFromIcons(t *testing.T) {
	out := runEntriesScript(t, `
const mk = o => ({ip:"203.0.113.7/32", canonical:"203.0.113.7/32", comment:"", managed:true, findings:[], ...o});
[["fqdn", mk({owner_kind:"fqdn", owner:"host.<b>x</b>", wanted_by:"host.<b>x</b>", via:["rule", "Office", "Branch → Off<i>ice</i>"]})],
 ["provider", mk({owner_kind:"provider", owner:"cloudflare", wanted_by:"cloudflare", via:["rule"]})],
 ["static", mk({owner_kind:"static", owner:"static", wanted_by:"static", via:["Office"]})],
 ["unknown", mk({owner_kind:"unknown", owner:"who", wanted_by:"who", via:["rule"]})],
 ["manual", mk({managed:false, comment:"desk"})],
].forEach(([k, e]) => console.log(k + " " + comesFrom(e)));`)
	line := func(k string) string {
		for _, l := range strings.Split(out, "\n") {
			if strings.HasPrefix(l, k+" ") {
				return strings.TrimPrefix(l, k+" ")
			}
		}
		t.Fatalf("no %q line:\n%s", k, out)
		return ""
	}
	kind := func(icon string) string { return `<i class="` + icon + ` icon" aria-hidden="true"></i>` }
	fqdn := line("fqdn")
	for _, want := range []string{
		`<span class="srcStep">` + kind("globe") + "host.&lt;b&gt;x&lt;/b&gt;</span>",
		`directly and via <span class="srcStep">` + templateStepIcon + `Office</span>, <span class="srcStep">` + templateStepIcon +
			`Branch</span> → <span class="srcStep">` + templateStepIcon + "Off&lt;i&gt;ice&lt;/i&gt;</span>",
	} {
		if !strings.Contains(fqdn, want) {
			t.Errorf("fqdn lacks %q:\n%s", want, fqdn)
		}
	}
	if strings.Count(fqdn, templateStepIcon) != 3 {
		t.Errorf("want one template icon per step (3):\n%s", fqdn)
	}
	plain := regexp.MustCompile(`<[^>]*>`).ReplaceAllString(fqdn, "")
	if !strings.Contains(plain, "host.&lt;b&gt;x&lt;/b&gt; directly and via Office, Branch → Off&lt;i&gt;ice&lt;/i&gt;") {
		t.Errorf("the text changed under the icons:\n%s", plain)
	}
	if p := line("provider"); !strings.HasPrefix(p, `<span class="srcStep">`+kind("cloud")+"cloudflare</span>") {
		t.Errorf("provider: %s", p)
	}
	if st := line("static"); !strings.HasPrefix(st, `<span class="srcStep">`+kind("map pin")+"static address</span>") || !strings.Contains(st, `via <span class="srcStep">`+templateStepIcon+"Office</span>") {
		t.Errorf("static: %s", st)
	}
	if u := line("unknown"); strings.Contains(u, "<i ") {
		t.Errorf("an owner of no known kind has an icon: %s", u)
	}
	if m := line("manual"); strings.Contains(m, "<i ") || !strings.Contains(m, ">manual</span>") {
		t.Errorf("a manual entry: %s", m)
	}
	// An icon never ends a line alone: at 600 px the template icon wrapped
	// apart from "Office" on Zoraxy v3.3.5.
	b, _ := content.ReadFile("www/index.html")
	if !strings.Contains(string(b), ".entriesTable .srcStep { white-space: nowrap; }") {
		t.Errorf("index.html lacks the no-wrap rule that keeps an icon on its name's line")
	}
}

// --- previews and confirmations lead with their outcome (20/12/2026) ----------
//
// Every preview opens with one boxed line saying what happens to the
// whitelist: a ✓ box when nothing changes, with one clause on why; a ! box
// naming the rule and what it gains or loses, before → after; for several
// rules a count, a compact table and the addresses folded. What the preview
// had besides (grace, unresolved, unpredictable, due removals, suspended
// removals) follows as short lines. Fixtures use documentation addresses.

const outcomeSameOpen = `<div class="fqdnOutcome outcomeSame" data-outcome="same" role="note"><span class="outcomeIcon" aria-hidden="true">✓</span>`
const outcomeChangeOpen = `<div class="fqdnOutcome outcomeChange" data-outcome="change" role="note"><span class="outcomeIcon" aria-hidden="true">!</span>`

func TestPreviewLeadsWithTheOutcome(t *testing.T) {
	out := runPreviewScript(t, `
const names2 = {h:"Home", i:"Italy and France", m:"Office and Lab"};
const rn = id => names2[id];
const rule = (id, o) => Object.assign({rule_id:id, added:[], removed:[], entries_after:9, removals_suspended:false,
  unresolved_fqdns:[], unpredictable:[], pending_removals:[], held_by_grace:[], adoptable:[]}, o);
console.log("same " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h")]}, {ruleName:rn, op:"sources_remove"}));
console.log("samemany " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h")]}, {ruleName:rn, op:"sources_remove", count:3}));
console.log("loses " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule("h", {removed:["203.0.113.40/32","2001:db8:40::12/128"], entries_after:7})]}, {ruleName:rn, op:"sources_remove"}));
console.log("gains " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule("h", {added:["198.51.100.1/32","198.51.100.2/32"], entries_after:9})]}, {ruleName:rn, op:"attach"}));
console.log("both " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule("h", {added:["198.51.100.1/32"], removed:["203.0.113.40/32","203.0.113.41/32"], entries_after:8})]}, {ruleName:rn}));
console.log("several " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[
  rule("h", {removed:["203.0.113.40/32","2001:db8:40::12/128"], entries_after:7}),
  rule("i", {removed:["203.0.113.40/32","2001:db8:40::12/128"], entries_after:7}),
  rule("m")]}, {ruleName:rn, op:"sources_remove"}));
console.log("severalgain " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[
  rule("h", {added:["198.51.100.1/32"], entries_after:10}), rule("i", {added:["198.51.100.1/32"], removed:["203.0.113.9/32"], entries_after:9})]}, {ruleName:rn}));
console.log("mixed " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule("h", {removed:["203.0.113.40/32"], entries_after:7,
  held_by_grace:["203.0.113.50/32"], unresolved_fqdns:["new.example.com"], pending_removals:["203.0.113.60/32"],
  unpredictable:["provider:cloudflare"], removals_suspended:true})]}, {ruleName:rn, op:"sources_remove"}));
console.log("sameseveral " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h"), rule("i"), rule("m")]}, {ruleName:rn, op:"attach"}));
console.log("samepending " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h", {pending_removals:["203.0.113.60/32"], entries_after:8})]}, {ruleName:rn, op:"detach"}));
console.log("unresolved " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h", {unresolved_fqdns:["new.example.com"]})]}, {ruleName:rn, op:"source_add"}));
console.log("unknownseveral " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h", {unpredictable:["provider:cloudflare"]}), rule("i")]}, {ruleName:rn, op:"attach"}));
console.log("importsettings " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h")]}, {ruleName:rn, op:"import"}));
console.log("importsame " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h"), rule("i")]}, {ruleName:rn, op:"import"}));
console.log("importunknown " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h", {unresolved_fqdns:["new.example.com"]}), rule("i")]}, {ruleName:rn, op:"import"}));
console.log("norule-attach " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[]}, {ruleName:rn, op:"attach", ownerRuleName:"Home"}));
console.log("norule-remove " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[]}, {ruleName:rn, op:"sources_remove", ownerRuleName:"Home", count:2}));
console.log("norule-tpl " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[]}, {ruleName:rn, op:"sources_remove", ownerTemplate:true}));
console.log("norule-unpackall " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[]}, {ruleName:rn, op:"unpack_all"}));
console.log("norule-delete " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[]}, {ruleName:rn, op:"template_delete"}));
console.log("duerows " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[
  rule("h", {removed:["203.0.113.40/32"], pending_removals:["203.0.113.60/32"], entries_after:7}),
  rule("i", {pending_removals:["203.0.113.61/32"], entries_after:8})]}, {ruleName:rn, op:"sources_remove"}));
console.log("intro " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("h")]}, {ruleName:rn, op:"sources_remove", intro:"<p>INTRO</p>"}));
`)
	same := lineWith(out, "same ")
	if want := "same " + outcomeSameOpen + `<span class="outcomeText"><b>The whitelist stays the same.</b> No entry on Home depends only on it, so the rule keeps all 9 entries.</span></div>`; !strings.HasPrefix(same, want) {
		t.Errorf("nothing changes:\n got %s\nwant %s", same, want)
	}
	if !strings.Contains(lineWith(out, "samemany "), "No entry on Home depends only on them, so the rule keeps all 9 entries.") {
		t.Errorf("several sources removed, nothing changes:\n%s", lineWith(out, "samemany "))
	}
	loses := lineWith(out, "loses ")
	if want := "loses " + outcomeChangeOpen + `<span class="outcomeText"><b>Home loses 2 addresses</b> on the next cycle (9 → 7 entries):</span></div>` +
		`<ul class="outcomeAddrs"><li>203.0.113.40/32</li><li>2001:db8:40::12/128</li></ul>`; !strings.HasPrefix(loses, want) {
		t.Errorf("one rule loses:\n got %s\nwant %s", loses, want)
	}
	gains := lineWith(out, "gains ")
	if !strings.HasPrefix(gains, "gains "+outcomeChangeOpen+`<span class="outcomeText"><b>Home gains 2 addresses</b> (7 → 9 entries):</span></div><ul class="outcomeAddrs"><li>198.51.100.1/32</li><li>198.51.100.2/32</li></ul>`) {
		t.Errorf("one rule gains:\n%s", gains)
	}
	both := lineWith(out, "both ")
	for _, want := range []string{"<b>Home gains 1 address and loses 2</b> on the next cycle (9 → 8 entries):", "Gains:", "Loses:", "198.51.100.1/32", "203.0.113.41/32"} {
		if !strings.Contains(both, want) {
			t.Errorf("both lacks %q:\n%s", want, both)
		}
	}
	several := lineWith(out, "several ")
	for _, want := range []string{
		outcomeChangeOpen + `<span class="outcomeText"><b>2 of 3 rules lose addresses</b> on the next cycle.</span></div>`,
		`<th scope="col">Rule</th><th scope="col">Change</th><th scope="col">Entries</th>`,
		`<tr><td>Home</td><td><span class="outcomeMinus">− 2</span></td><td class="outcomeNum">9 → 7</td></tr>`,
		`<tr><td>Office and Lab</td><td><span class="muted">unchanged</span></td><td class="outcomeNum">9</td></tr>`,
		`<details class="outcomeMore"><summary data-focus="outcome:addresses">Show the addresses</summary>`,
		"Home loses:", "Italy and France loses:",
	} {
		if !strings.Contains(several, want) {
			t.Errorf("several lacks %q:\n%s", want, several)
		}
	}
	if !strings.HasPrefix(several, "several "+outcomeChangeOpen) {
		t.Errorf("several does not open with the outcome:\n%s", several)
	}
	sg := lineWith(out, "severalgain ")
	for _, want := range []string{"<b>2 of 2 rules change</b> on the next cycle.", `<span class="outcomePlus">+ 1</span>`,
		`<span class="outcomePlus">+ 1</span> <span class="outcomeMinus">− 1</span>`, "9 → 10", "Italy and France gains:", "Italy and France loses:"} {
		if !strings.Contains(sg, want) {
			t.Errorf("severalgain lacks %q:\n%s", want, sg)
		}
	}
	mixed := lineWith(out, "mixed ")
	at := strings.Index(mixed, "Home loses 1 address")
	for _, want := range []string{"Removals suspended on Home: nothing it holds is removed.", "Not resolved yet — looked up on the next cycle:", "new.example.com",
		"Outcome unknown until the next cycle (no recent result to predict from):", "cloudflare (provider)",
		"Kept only by a DNS grace window — removed when it ends:", "203.0.113.50/32",
		"Removals already due, not caused by this change — the next cycle removes them anyway:", "203.0.113.60/32"} {
		i := strings.Index(mixed, want)
		if i < 0 {
			t.Errorf("mixed lacks %q:\n%s", want, mixed)
		} else if at < 0 || i < at {
			t.Errorf("mixed: %q comes before the outcome:\n%s", want, mixed)
		}
	}
	// before = after - added + removed + due removals: 7 - 0 + 1 + 1, and
	// the headline says the due one so it adds up.
	if !strings.Contains(mixed, "(9 → 7 entries, and 1 already due):") {
		t.Errorf("mixed: before does not count the due removals back:\n%s", mixed)
	}
	// Several rules and no change: still named, in the same table.
	if s := lineWith(out, "sameseveral "); !strings.Contains(s, "<b>The whitelist stays the same.</b> Every address this template brings is already on each of the 3 rules it reaches.") ||
		!strings.Contains(s, `<tr><td>Home</td><td><span class="muted">unchanged</span></td><td class="outcomeNum">9</td></tr>`) ||
		!strings.Contains(s, `<tr><td>Office and Lab</td><td><span class="muted">unchanged</span></td><td class="outcomeNum">9</td></tr>`) ||
		strings.Contains(s, "Show the addresses") {
		t.Errorf("sameseveral:\n%s", s)
	}
	if s := lineWith(out, "samepending "); !strings.Contains(s, "<b>The whitelist stays the same.</b> No entry on Home depends only on it, so this change adds and removes nothing there.") ||
		!strings.Contains(s, "203.0.113.60/32") {
		t.Errorf("samepending:\n%s", s)
	}
	if s := lineWith(out, "unresolved "); !strings.HasPrefix(s, "unresolved "+outcomeChangeOpen) ||
		!strings.Contains(s, "<b>The whitelist may change on the next cycle.</b> Some addresses are not known yet: see below.") {
		t.Errorf("unresolved:\n%s", s)
	}
	// A rule whose new addresses are not known yet is not "unchanged".
	if s := lineWith(out, "unknownseveral "); !strings.Contains(s, `<tr><td>Home</td><td><span class="muted">not known yet</span></td>`) ||
		!strings.Contains(s, `<tr><td>Italy and France</td><td><span class="muted">unchanged</span></td>`) {
		t.Errorf("unknownseveral:\n%s", s)
	}
	if s := lineWith(out, "importsettings "); !strings.Contains(s, "<b>The whitelist stays the same.</b> No rule gains or loses an address.") {
		t.Errorf("importsettings:\n%s", s)
	}
	// Settings reach every rule: with none changed no table repeats it.
	if s := lineWith(out, "importsame "); !strings.Contains(s, "No rule gains or loses an address.") || strings.Contains(s, "<table") {
		t.Errorf("importsame:\n%s", s)
	}
	if s := lineWith(out, "importunknown "); !strings.Contains(s, "not known yet") || !strings.Contains(s, "<table") {
		t.Errorf("importunknown:\n%s", s)
	}
	// An attach whose template brings nothing new reaches no rule in the
	// preview, yet it reaches its owner: seen on real Zoraxy, 20/12/2026.
	for p, want := range map[string]string{
		"norule-attach ":    "<b>The whitelist stays the same.</b> Home already has everything it brings, so nothing is added or removed.",
		"norule-remove ":    "<b>The whitelist stays the same.</b> Home keeps the same sources, so nothing is added or removed.",
		"norule-tpl ":       "<b>The whitelist stays the same.</b> No rule gains or loses an address.",
		"norule-unpackall ": "<b>The whitelist stays the same.</b> Every rule and template that uses it keeps the same sources, so nothing is added or removed.",
		"norule-delete ":    "<b>The whitelist stays the same.</b> No rule uses the template, so nothing is added or removed.",
	} {
		if !strings.Contains(lineWith(out, p), want) {
			t.Errorf("%s:\n%s\nwant %s", p, lineWith(out, p), want)
		}
	}
	d := lineWith(out, "duerows ")
	for _, want := range []string{
		`<tr><td>Home</td><td><span class="outcomeMinus">− 1</span> <span class="muted">(and 1 already due)</span></td><td class="outcomeNum">9 → 7</td></tr>`,
		`<tr><td>Italy and France</td><td><span class="muted">unchanged (1 already due)</span></td><td class="outcomeNum">9 → 8</td></tr>`,
	} {
		if !strings.Contains(d, want) {
			t.Errorf("duerows lacks %q:\n%s", want, d)
		}
	}
	if s := lineWith(out, "intro "); !strings.HasPrefix(s, "intro "+outcomeSameOpen) || !strings.Contains(s, "</div><p>INTRO</p>") {
		t.Errorf("the intro must follow the outcome:\n%s", s)
	}
	for _, bad := range []string{"entries after", "entry after", "Whitelist unchanged", "No whitelist changes", "Already authorised", `class="previewRule"`, "<h5"} {
		if strings.Contains(out, bad) {
			t.Errorf("a preview still says %q:\n%s", bad, out)
		}
	}
}

// Hostile rule names and addresses are escaped in every part of the outcome.
func TestPreviewOutcomeEscapes(t *testing.T) {
	out := runPreviewScript(t, `
const x = "<img src=x onerror=y>";
const rule = (id, o) => Object.assign({rule_id:id, added:[], removed:[], entries_after:3, held_by_grace:[x], unresolved_fqdns:[x], pending_removals:[x], unpredictable:["fqdn:"+x]}, o);
console.log("one " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule(x, {removed:[x]})]}, {ruleName:()=>x+"R"}));
console.log("same " + P.renderPreview({revision:"v", no_whitelist_change:true, rules:[rule("a")]}, {ruleName:()=>x+"R", op:"detach"}));
console.log("many " + P.renderPreview({revision:"v", no_whitelist_change:false, rules:[rule("a", {added:[x]}), rule("b", {removed:[x]})]}, {ruleName:id=>x+id}));`)
	if strings.Contains(out, "<img") {
		t.Errorf("unescaped:\n%s", out)
	}
	for _, p := range []string{"one ", "same ", "many "} {
		if !strings.Contains(lineWith(out, p), "&lt;img src=x onerror=y&gt;") {
			t.Errorf("%s lost the escaped value:\n%s", p, lineWith(out, p))
		}
	}
}

// The titles name the action, the object and where it acts; the bodies hold
// no generic sentence and no list repeating the title.
func TestConfirmationTitlesNameWhereTheyAct(t *testing.T) {
	out := runCopyScript(t, `
const x = "<b>x</b>";
const one = [{kind: "fqdn", value: "prova.example.com", name: "prova.example.com", note: ""}];
const many = one.concat([{kind: "static", value: "192.0.2.1/32", name: "192.0.2.1/32", note: "desk " + x}, {kind: "provider", value: "cloudflare", name: "Cloudflare", note: ""}]);
console.log("one " + JSON.stringify(C.removeDialog(one, {name: "Home", kind: "rule"})));
console.log("tpl " + JSON.stringify(C.removeDialog(one, {name: "Office and Lab", kind: "template"})));
console.log("many " + JSON.stringify(C.removeDialog(many, {name: "Home", kind: "rule"})));
console.log("detach " + JSON.stringify(S.detachDialog("Office", {name: "Home", kind: "rule"})));
console.log("detachtpl " + JSON.stringify(S.detachDialog("Office", {name: "Branch", kind: "template"})));
console.log("totpl " + C.toTemplateTitle("move", one, {name: "Home", kind: "rule"}) + " | " + C.toTemplateTitle("add", many, {name: "Branch", kind: "template"}));
console.log("copy " + ["copy_sources", "copy_manual", "template_from_rule"].map(op => C.copyTitle(op, "Home")).join(" | "));
console.log("attach " + C.attachTitle("Office", {name: "Home", kind: "rule"}) + " | " + C.attachTitle("Office", {name: "Branch", kind: "template"}));
console.log("absorb " + C.absorbTitle("Office", "Home"));`)
	for _, want := range []string{
		`one {"title":"Remove prova.example.com from Home?","body":"","verb":"Remove","count":1}`,
		`tpl {"title":"Remove prova.example.com from the template Office and Lab?","body":"","verb":"Remove","count":1}`,
		`detach {"title":"Detach Office from Home?","body":"","verb":"Detach","count":1}`,
		`detachtpl {"title":"Detach Office from the template Branch?","body":"","verb":"Detach","count":1}`,
		"totpl Move prova.example.com from Home to a template | Add 3 sources from the template Branch to a template",
		"copy Add sources to Home from another rule | Add another rule's manual entries to Home as statics | Save Home as a template",
		"attach Attach Office to Home | Include Office in the template Branch",
		"absorb Remove from Home the sources Office already brings",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	m := lineWith(out, "many ")
	for _, want := range []string{`"title":"Remove 3 sources from Home?"`, `"count":3`, "The 3 sources:", "desk &lt;b&gt;x&lt;/b&gt;", "Cloudflare"} {
		if !strings.Contains(m, want) {
			t.Errorf("many lacks %q:\n%s", want, m)
		}
	}
	for _, bad := range []string{"revoked on the next cycle", "stop applying here", "<b>x"} {
		if strings.Contains(out, bad) {
			t.Errorf("a confirmation still says %q:\n%s", bad, out)
		}
	}
}

// The wiring hands each dialog its owner and count, and the import review
// opens its report with the whitelist outcome.
func TestOutcomeWiring(t *testing.T) {
	app := appJS(t)
	for name, wants := range map[string][]string{
		"openRemove":     {"removeDialog(sources, ownerOf(table, owner))"},
		"previewDanger":  {`intro: typeof dlg.body === "function" ? dlg.body(preview) : dlg.body`, "count: dlg.count", "previewNames(op, params)"},
		"openPreview":    {"intro: intro"},
		"previewNames":   {"ownerRuleName:", "ownerTemplate:", `op !== "template_from_rule"`},
		"openAbsorb":     {"absorbTitle(tplName, owner.name)"},
		"openCopyDialog": {"copyTitle(op, ruleNameOf(rule) || rule)"},
		"attachChoice":   {"attachTitle("},
		"openToTemplate": {"toTemplateTitle(mode, sources, ownerOf(table, owner))"},
	} {
		body := funcBody(t, app, name)
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %s:\n%s", name, w, body)
			}
		}
	}
	out := runIOScript(t, importPreviewFixture+`
console.log(IO.renderImportReport(preview, opts));`)
	if i, j := strings.Index(out, `class="fqdnOutcome`), strings.Index(out, "Templates ("); i < 0 || j < 0 || i > j {
		t.Errorf("the import report does not open with the outcome:\n%s", out)
	}
	// The boxes, their marks and the table's numbers are painted with the
	// measured palette, on both themes (no darkTheme selector).
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, re := range []string{
		`html body \.fqdnOutcome\.outcomeSame\[data-outcome="same"\]\[role="note"\] \{[^}]*background-color: var\(--fqdn-same-tint, #eef7f0\);[^}]*border: 1px solid var\(--fqdn-same-edge, #5b8f69\);`,
		`html body \.fqdnOutcome\.outcomeChange\[data-outcome="change"\]\[role="note"\] \{[^}]*background-color: var\(--fqdn-change-tint, #fff4e5\);[^}]*border: 1px solid var\(--fqdn-change-edge, #a8782a\);`,
		`html body \.fqdnOutcome\.outcomeSame\[data-outcome\]\[role="note"\] > \.outcomeIcon \{[^}]*color: var\(--fqdn-ok, #1a7f37\)`,
		`html body \.fqdnOutcome\.outcomeChange\[data-outcome\]\[role="note"\] > \.outcomeIcon \{[^}]*color: var\(--fqdn-warn, #b45309\)`,
		`html body \.ui\.table\.outcomeTable td > \.outcomeMinus \{[^}]*color: var\(--fqdn-bad, #c81e1e\)`,
		`html body \.ui\.table\.outcomeTable td > \.outcomePlus \{[^}]*color: var\(--fqdn-ok, #1a7f37\)`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("index.html lacks a rule matching %s", re)
		}
	}
}

// The adopt dialogs lead with the outcome too: the ✓ box, then the statics
// with their note inputs, then the duplicate spellings.
func TestAdoptDialogsLeadWithTheOutcome(t *testing.T) {
	out := runPreviewScript(t, `
console.log("manual " + P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[{rule_id:"r1", added:[], removed:[], pending_removals:["203.0.113.9/32"], entries_after:3}],
  copy:{added:{static:[{cidr:"192.0.2.7/32", note:"n"}]}}}, {ruleName}));
console.log("dupes " + P.renderAdoptManual({revision:"v", no_whitelist_change:true, rules:[], copy:{added:{static:[{cidr:"192.0.2.7/32", note:""}]}}},
  {ruleName, duplicates:[{ip:"192.0.2.7", comment:"front"}]}));
console.log("change " + P.renderAdoptManual({revision:"v", no_whitelist_change:false, rules:[{rule_id:"r1", added:["192.0.2.8/32"], removed:[], entries_after:3}],
  copy:{added:{static:[{cidr:"192.0.2.7/32", note:""}]}}}, {ruleName}));
console.log("plain " + P.plainAdoptDialog("192.0.2.7/32", [{ip:"192.0.2.7", comment:"front"}]));`)
	m := lineWith(out, "manual ")
	if !strings.HasPrefix(m, "manual "+outcomeSameOpen+`<span class="outcomeText"><b>The whitelist stays the same.</b> The addresses are already authorised; from now on they belong to the plugin.</span></div>`) {
		t.Errorf("manual:\n%s", m)
	}
	if strings.Index(m, "203.0.113.9/32") > strings.Index(m, "Statics to add") || strings.Index(m, "Statics to add") < 0 {
		t.Errorf("manual: the due removals belong under the outcome, before the statics:\n%s", m)
	}
	d := lineWith(out, "dupes ")
	if !strings.HasPrefix(d, "dupes "+outcomeSameOpen) || !strings.Contains(d, "Every address keeps its authorisation") ||
		strings.Index(d, "Statics to add") > strings.Index(d, "Duplicate spellings removed") {
		t.Errorf("dupes:\n%s", d)
	}
	if c := lineWith(out, "change "); !strings.HasPrefix(c, "change "+outcomeChangeOpen) || !strings.Contains(c, "Rule &lt;one&gt; gains 1 address") {
		t.Errorf("change:\n%s", c)
	}
	if p := lineWith(out, "plain "); !strings.HasPrefix(p, "plain "+outcomeSameOpen) || !strings.Contains(p, "192.0.2.7/32 stays authorised") || !strings.Contains(p, "front") {
		t.Errorf("plain:\n%s", p)
	}
}

// The dark-theme audit (20/12/2026, Zoraxy v3.3.5): what Fomantic paints and
// Zoraxy's darktheme.css does not repaint is the panel's to fix, with the
// measured palette; what darktheme.css paints (basic buttons' and fields'
// borders in dark, the active tab, the toasts) is measured and annotated in
// the report, never overridden.
func TestDarkAuditPaintsWithThePalette(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, re := range []string{
		`html body \.ui\.dropdown \.menu > \.header:not\(\.item\) \{[^}]*color: var\(--fqdn-menu-head, #262626\) !important;`,
		`html body \.ui\.green\.button:not\(\.basic\)(, [^{]*)? \{[^}]*background-color: var\(--fqdn-go, #1a7f37\);[^}]*color: var\(--fqdn-on-fill, #ffffff\)`,
		`html body \.ui\.basic\.red\.button:not\(:disabled\) \{[^}]*color: var\(--fqdn-bad, #c81e1e\) !important;[^}]*box-shadow: 0 0 0 1px var\(--fqdn-bad, #c81e1e\) inset !important;`,
		`html body:not\(\.darkTheme\) \.ui\.basic\.green\.button:not\(:disabled\) \{[^}]*color: var\(--fqdn-ok, #1a7f37\) !important;[^}]*box-shadow: 0 0 0 1px var\(--fqdn-ok, #1a7f37\) inset !important;`,
		`html body:not\(\.darkTheme\) \.ui\.selection\.dropdown > \.default\.text \{[^}]*color: var\(--fqdn-hint, #6b6b6b\)`,
		`html body:not\(\.darkTheme\) input\[type="text"\]:not\(\[readonly\]\):not\(\[hidden\]\), html body:not\(\.darkTheme\) textarea:not\(\[readonly\]\):not\(\[hidden\]\):not\(\[disabled\]\) \{[^}]*border-color: var\(--fqdn-edge, #8a8a8a\) !important;`,
		`html body:not\(\.darkTheme\) input\[type="text"\]:not\(\[readonly\]\):not\(\[hidden\]\):focus, html body:not\(\.darkTheme\) textarea:not\(\[readonly\]\):not\(\[hidden\]\):not\(\[disabled\]\):focus \{[^}]*border-color: var\(--fqdn-press, #1678c2\) !important;`,
		`html body:not\(\.darkTheme\) a\[href\]:not\(\.item\):not\(\.ui\) \{[^}]*color: var\(--fqdn-link, #0b5cad\)`,
		`html body:not\(\.darkTheme\) input\[type="number"\]:not\(\[readonly\]\):not\(\[hidden\]\) \{[^}]*border-color: var\(--fqdn-edge, #8a8a8a\) !important;`,
		`html body \.navFooter \.ui\.basic\.button > i\.green\.refresh\.icon \{[^}]*color: var\(--fqdn-ok, #1a7f37\) !important;`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("index.html lacks a rule matching %s", re)
		}
	}
	// The segment's count reads at full strength: at 0.8 it measured 3.71 on white.
	if strings.Contains(css, ".entriesBar .filterCount { opacity: 0.8;") {
		t.Error("the filter count is still drawn at 0.8 opacity")
	}
	out := runNodeScript(t, panelGuardScript)
	for _, want := range []string{
		"SEEN dark menu section header ", "SEEN light menu section header ", "SEEN dark menu hint, Zoraxy's secondary text #94959c on #1a1a1e ",
		"SEEN dark green button, label #ffffff on #1a7f37 ", "SEEN dark green button, fill vs ground #1a7f37 on #121214 ",
		"SEEN dark basic red button, label and edge #f26d6d on #121214 ", "SEEN dark basic red button, label and edge #f26d6d on #202024 ",
		"SEEN light basic red button, label and edge #c81e1e on #fffaf3 ",
		"SEEN light basic green button, label and edge (light) #1a7f37 on #ffffff ", "SEEN light picker placeholder (light) ",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the guard does not measure %q", want)
		}
	}
}

// --- a rule deleted in Zoraxy (rule_forget) -----------------------------------

const ruleGoneError = "list gone: zoraxy api error: target access rule not exists"

// The banner says what happened and offers the two ways out; the raw listing
// error becomes a sentence on the rule's page and in its header, while any
// other listing error keeps its text.
func TestRuleMissingInZoraxyBannerAndErrors(t *testing.T) {
	out := runSourcesScript(t, `
console.log("one " + R.ruleMissingHTML(1));
console.log("many " + R.ruleMissingHTML(3));
const gone = {RuleID: "gone", ListFailed: true, ErrorDetails: [{text:"`+ruleGoneError+`"}]};
const other = {RuleID: "r", ListFailed: true, ErrorDetails: [{text:"list r: connection refused"}]};
console.log("sum " + JSON.stringify(R.ruleHeaderSummary({rule_id: "gone", fqdns: [{name:"a.example.com"}]}, gone, null, []).items));
console.log("msgs " + JSON.stringify(R.ruleSyncMessages(gone)));
console.log("othersum " + JSON.stringify(R.ruleHeaderSummary({rule_id: "r", fqdns: [{name:"a.example.com"}]}, other, null, []).items));
console.log("othermsgs " + JSON.stringify(R.ruleSyncMessages(other)));`)
	many := lineWith(out, "many ")
	for _, want := range []string{
		`<i class="exclamation triangle icon"></i> This rule was not found in Zoraxy — it was probably deleted there. Its 3 sources authorise nothing now.`,
		`<button type="button" class="ui basic button ruleMissingSave" data-focus="missing:save">Save its sources as a template…</button>`,
		`<button type="button" class="ui basic red button ruleMissingForget" data-focus="missing:forget">Forget this rule</button>`,
	} {
		if !strings.Contains(many, want) {
			t.Errorf("banner lacks %q:\n%s", want, many)
		}
	}
	if !strings.Contains(lineWith(out, "one "), "Its 1 source authorises nothing now.") {
		t.Errorf("one:\n%s", lineWith(out, "one "))
	}
	const friendly = "whitelist unreadable: the rule no longer exists in Zoraxy"
	if s := lineWith(out, "sum "); !strings.Contains(s, `"text":"`+friendly+`"`) {
		t.Errorf("header summary:\n%s", s)
	}
	// Said once, in the summary: the raw line is not drawn under it (seen
	// twice on real Zoraxy before this, 20/12/2026).
	if m := lineWith(out, "msgs "); strings.Contains(m, friendly) || strings.Contains(m, "target access rule not exists") {
		t.Errorf("messages:\n%s", m)
	}
	if s := lineWith(out, "othersum "); !strings.Contains(s, `"text":"whitelist unreadable"`) {
		t.Errorf("another list error lost its summary:\n%s", s)
	}
	if m := lineWith(out, "othermsgs "); !strings.Contains(m, "list r: connection refused") {
		t.Errorf("another list error lost its text:\n%s", m)
	}
}

// The forget dialog leads with the outcome in Zoraxy, then what the plugin's
// config drops, every name escaped; Save as template offers no manual entries
// for a rule Zoraxy no longer has.
func TestForgetDialog(t *testing.T) {
	out := runCopyScript(t, `
const x = "<img src=x onerror=y>";
const p = {revision: "v", no_whitelist_change: true, rules: [], forget: {rule_id: "gone",
  fqdns: [{name:"a.example.com"}, {name:x}], providers: ["cloudflare"], static: [{cidr: "10.70.0.7/32", note: x}], templates: ["t1"]}};
console.log("title " + P.forgetTitle("Home " + x));
console.log("body " + P.renderForget(p, {providerName: id => id === "cloudflare" ? "Cloudflare" : id, templateName: id => "Office " + x}));
console.log("empty " + P.renderForget({forget: {rule_id: "gone", fqdns: [], providers: [], static: [], templates: []}}, {}));
console.log("plain " + C.copyDialogHTML("template_from_rule", [], {noManual: true}));
console.log("full " + C.copyDialogHTML("template_from_rule", []));`)
	if l := lineWith(out, "title "); l != "title Forget Home <img src=x onerror=y> in the plugin?" {
		t.Errorf("title: %s", l)
	}
	body := lineWith(out, "body ")
	for _, want := range []string{
		"body " + outcomeSameOpen + `<span class="outcomeText"><b>Nothing changes in Zoraxy:</b> the rule no longer exists there.</span></div>`,
		"Dropped from the plugin's configuration:",
		"2 FQDNs:", "a.example.com", "1 provider:", "Cloudflare", "1 static:", "10.70.0.7/32", "1 template detached:", "Office &lt;img",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("body lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "<img") {
		t.Errorf("unescaped:\n%s", body)
	}
	if e := lineWith(out, "empty "); !strings.Contains(e, "It holds no sources of its own: only its entry goes.") {
		t.Errorf("empty:\n%s", e)
	}
	if strings.Contains(lineWith(out, "plain "), "copyWithManual") || !strings.Contains(lineWith(out, "full "), "copyWithManual") {
		t.Errorf("the manual entries option:\n%s\n%s", lineWith(out, "plain "), lineWith(out, "full "))
	}
	app := appJS(t)
	for name, wants := range map[string][]string{
		"forgetRule":     {`op: "rule_forget"`, "./api/rule/forget", "forgetTitle(", "renderForget(", `"Forget"`, "null, true)", "confirmOrReview(", "navigateTo("},
		"openCopyDialog": {"copyDialogHTML(op, choices, opts)"},
	} {
		body := funcBody(t, app, name)
		for _, w := range wants {
			if !strings.Contains(body, w) {
				t.Errorf("%s lacks %s:\n%s", name, w, body)
			}
		}
	}
	for _, want := range []string{`".ruleMissingForget"`, `".ruleMissingSave"`, "statusMessage("} {
		if !strings.Contains(app, want) {
			t.Errorf("app.js lacks %s", want)
		}
	}
}

// --- fixes after a review -----------------------------------

// The status message is drawn through one helper: only the missing rule's
// banner keeps its drawing across polls, and every other message forgets
// it, so the banner comes back, buttons and all, after an unreachable spell.
func TestStatusMessageBannerSurvivesAnotherMessage(t *testing.T) {
	out := runSourcesScript(t, `
const el = { cache: undefined, shown: "", cls: "", visible: false,
  data(k) { return this.cache; }, removeData(k) { this.cache = undefined; return this; },
  attr(k, v) { this.cls = v; return this; }, show() { this.visible = true; return this; }, hide() { this.visible = false; return this; },
  html(h) { this.shown = h; return this; } };
// drawKeepingFocus as app.js has it: redraws only when the HTML changed.
const keep = (e, h) => { if (e.data("drawn") === h) return false; e.cache = h; e.html(h); return true; };
const base = {onRulePage: true, ruleKnown: false, missing: {sources: 2}};
const steps = [base, Object.assign({}, base, {unreachable: "timeout"}), base, Object.assign({}, base, {schemaTooNew: true}), base,
  Object.assign({}, base, {rulesUnavailable: "502"}), base];
steps.forEach((s, i) => { R.applyStatusMessage(el, R.statusMessage(s), keep);
  console.log("step" + i + " " + el.visible + " " + el.cls + " | " + el.shown); });
R.applyStatusMessage(el, R.statusMessage({onRulePage: false}), keep);
console.log("off " + el.visible);
console.log("enabled " + JSON.stringify(R.statusMessage({onRulePage: true, ruleKnown: true, whitelistEnabled: true})));`)
	for _, i := range []string{"0", "2", "4", "6"} {
		l := lineWith(out, "step"+i+" ")
		if !strings.Contains(l, "true ui warning message") || !strings.Contains(l, "ruleMissingForget") || !strings.Contains(l, "ruleMissingSave") {
			t.Errorf("step %s does not show the banner with its buttons:\n%s", i, l)
		}
	}
	for i, want := range map[string]string{"1": "Cannot reach the plugin (timeout)", "3": "newer version of this plugin", "5": "did not return its access rules (502)"} {
		if l := lineWith(out, "step"+i+" "); !strings.Contains(l, want) {
			t.Errorf("step %s:\n%s", i, l)
		}
	}
	if !strings.Contains(out, "off false") || !strings.Contains(out, `"cls":"ui positive message"`) {
		t.Errorf("hide / enabled:\n%s", out)
	}
	if body := funcBody(t, appJS(t), "renderStatusMsg"); !strings.Contains(body, "applyStatusMessage(") || !strings.Contains(body, "statusMessage(") || strings.Contains(body, ".html(") {
		t.Errorf("renderStatusMsg does not draw through the helper:\n%s", body)
	}
}

// The repainted green and red buttons keep a keyboard ring and a hover
// feedback on both themes, measured.
func TestRepaintedButtonsShowFocusAndHover(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, re := range []string{
		// one keyboard outline for every button, the repainted ones included
		`html body \.ui\.button:not\(\.entriesFilter > \*\):not\(\.disabled\):focus-visible,[^{]*\{[^}]*outline: 2px solid var\(--fqdn-focus, #1678c2\); outline-offset: 1px;`,
		`html body \.ui\.green\.button:not\(\.basic\):hover \{[^}]*box-shadow: inset 0 0 0 2px var\(--fqdn-on-fill, #ffffff\)`,
		`html body \.ui\.basic\.red\.button:not\(:disabled\):hover \{[^}]*box-shadow: 0 0 0 2px var\(--fqdn-bad, #c81e1e\) inset !important;`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("index.html lacks a rule matching %s", re)
		}
	}
	out := runNodeScript(t, panelGuardScript)
	for _, want := range []string{"SEEN dark keyboard focus outline #4d9de0 on #121214 ", "SEEN light keyboard focus outline #1678c2 on #fffaf3 ",
		"SEEN dark green button hover ring #ffffff on #1a7f37 "} {
		if !strings.Contains(out, want) {
			t.Errorf("the guard does not measure %q", want)
		}
	}
}

// A rule Zoraxy no longer lists has no whitelist: once the rule list is
// known, the Effective whitelist is not fetched (it answered 502 every five
// seconds) and its tab is disabled. While the list is
// unknown or failed, the entries are still fetched.
func TestDeletedRuleStopsFetchingItsWhitelist(t *testing.T) {
	out := runNodeScript(t, `const E = require("./www/entries.js"); const R = require("./www/rulepage.js");
const rules = [{id: "default"}, {id: "r2"}];
console.log("gone " + JSON.stringify([E.entriesRuleGone("x", true, rules), E.entriesRuleGone("r2", true, rules),
  E.entriesRuleGone("x", false, rules), E.entriesRuleGone("x", false, [])]));
console.log("tabs " + R.renderRuleTabs("x", "whitelist", 3, null, {gone: true}));
console.log("tabsok " + R.renderRuleTabs("x", "whitelist", 3, null));`)
	if !strings.Contains(out, "gone [true,false,false,false]") {
		t.Errorf("entriesRuleGone:\n%s", out)
	}
	tabs := lineWith(out, "tabs ")
	if !strings.Contains(tabs, `<a class="item disabled" role="tab" aria-selected="false" aria-disabled="true">Effective whitelist</a>`) ||
		!strings.Contains(tabs, `aria-selected="true"`) || !strings.Contains(tabs, ">Sources") {
		t.Errorf("tabs of a deleted rule:\n%s", tabs)
	}
	if strings.Contains(lineWith(out, "tabsok "), "disabled") {
		t.Errorf("a listed rule's tab is disabled:\n%s", lineWith(out, "tabsok "))
	}
	app := appJS(t)
	if b := funcBody(t, app, "loadEntries"); !strings.Contains(b, "entriesRuleGone(rule, rulesLoaded && !rulesUnavailable, rulesCache)") ||
		!strings.Contains(b, `drawIfChanged($("#entriesBody"), "")`) || strings.Index(b, "entriesRuleGone(") > strings.Index(b, "apiGet(") {
		t.Errorf("loadEntries does not stop before fetching a deleted rule:\n%s", b)
	}
	if !strings.Contains(funcBody(t, app, "loadRules"), "rulesLoaded = true") {
		t.Error("loadRules does not record that the rule list is known")
	}
}

// A refused Review again of the forget dialog keeps the dialog, with the
// refusal under the stale note, as previewDanger's does.
func TestForgetReviewAgainKeepsTheDialog(t *testing.T) {
	b := funcBody(t, appJS(t), "forgetRule")
	for _, want := range []string{"function forgetRule(rule, rerunning)", "forgetRule(rule, true)", "if (seq !== dialogSeq) return;",
		"function (err) { if (rerunning && seq === dialogSeq) reviewFailed(err); }"} {
		if !strings.Contains(b, want) {
			t.Errorf("forgetRule lacks %s:\n%s", want, b)
		}
	}
	if strings.Contains(b, "closeDialog(); forgetRule(") {
		t.Errorf("Review again still closes the dialog first:\n%s", b)
	}
}

// The sidebar's names clip at their box (ellipsis), and the box was the
// menu item's line-height, 1em: on Zoraxy v3.3.5 the glyphs measured 17 px
// in a 14 px box, so a "g" lost its tail. The clip box is padded by 0.15em
// above and below and the margin gives it back, so the row keeps its height.
func TestSidebarNamesKeepTheirDescenders(t *testing.T) {
	b, _ := content.ReadFile("www/index.html")
	css := string(b)
	for _, re := range []string{
		`\.fqdnSidebar \.navName \{[^}]*overflow: hidden;[^}]*padding: 0\.15em 0; margin: -0\.15em 0;`,
	} {
		if !regexp.MustCompile(re).MatchString(css) {
			t.Errorf("index.html lacks a rule matching %s", re)
		}
	}
}

// A re-preview redraws the boxes and puts the ticks back by each box's key:
// kind and value for a source with another note, the address for an adoption.
func TestDialogTicksFindBothKindsOfBox(t *testing.T) {
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatal(err)
	}
	app := string(b)
	at := strings.Index(app, "function boxKey(")
	if at < 0 {
		t.Fatal("app.js has no boxKey")
	}
	end := strings.Index(app[at:], "\n}")
	out := runNodeScript(t, app[at:at+end+2]+`
const el = a => ({getAttribute: k => k in a ? a[k] : null});
console.log(JSON.stringify([boxKey(el({"data-key": "fqdn:a.example.com"})), boxKey(el({"data-cidr": "192.0.2.1/32"}))]));`)
	if strings.TrimSpace(out) != `["fqdn:a.example.com","192.0.2.1/32"]` {
		t.Errorf("box keys = %s", out)
	}
	for _, f := range []string{"dialogTicks", "applyTicks"} {
		if body := funcBody(t, app, f); !strings.Contains(body, "boxKey(this)") || strings.Contains(body, "data-cidr") {
			t.Errorf("%s does not read a box by its key:\n%s", f, body)
		}
	}
}

// An own FQDN says its note under its name, a template's FQDN the note it has
// there, read-only; one without a note keeps the plain row. The template page
// has a Kind column, so its line is the note alone.
func TestFQDNRowShowsNote(t *testing.T) {
	out := runTemplatePageScript(t, `
const tpl = {id:"t", name:"T", fqdns:[{name:"tpl.example.com", note:"front desk"}]};
const cfg = {rule_id:"r", templates:["t"], fqdns:[{name:"nb.example.com", note:"notebook"}, {name:"plain.example.com"}]};
const rows = S.renderSourcesTable(S.sourcesTableModel(cfg, null, [tpl], []), {expandedTemplates:new Set(["t"])}).split("<tr ");
const row = n => rows.find(r => r.indexOf(n) >= 0 && r.indexOf("tplRow") < 0);
console.log("OWN " + row("nb.example.com"));
console.log("PLAIN " + row("plain.example.com"));
console.log("CHILD " + row("tpl.example.com"));
console.log("PAGE " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], []), {}));`)
	own, plain, child, page := lineWith(out, "OWN "), lineWith(out, "PLAIN "), lineWith(out, "CHILD "), lineWith(out, "PAGE ")
	if !strings.Contains(own, `<div class="graceNote">FQDN · notebook</div>`) {
		t.Errorf("own row:\n%s", own)
	}
	if strings.Contains(plain, "FQDN") {
		t.Errorf("a row without a note gained a line:\n%s", plain)
	}
	if !strings.Contains(child, "FQDN · front desk") || strings.Contains(child, "rowMenu") {
		t.Errorf("template-reached row:\n%s", child)
	}
	if !strings.Contains(page, `<div class="graceNote">front desk</div>`) {
		t.Errorf("template page row:\n%s", page)
	}
}

// The editor opens on the row whose kind and value it was opened for: a
// static spelled like an FQDN stays closed, on both pages.
func TestNoteEditorOpensOnOneKindOnly(t *testing.T) {
	out := runTemplatePageScript(t, `
const src = {fqdns:[{name:"same", note:"f-note"}], static:[{cidr:"same", note:"s-note"}]};
const cfg = Object.assign({rule_id:"r"}, src), tpl = Object.assign({id:"t", name:"T"}, src);
const o = {noteEditing: S.sourceSelKey("fqdn", "same")};
console.log("RULE " + S.renderSourcesTable(S.sourcesTableModel(cfg, null, [], []), o));
console.log("PAGE " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], []), o));`)
	for _, l := range []string{"RULE ", "PAGE "} {
		h := lineWith(out, l)
		if strings.Count(h, `class="noteInput"`) != 1 || !strings.Contains(h, `data-focus="note:input:fqdn:same"`) ||
			!strings.Contains(h, `value="f-note"`) || !strings.Contains(h, "s-note") {
			t.Errorf("%s: want the FQDN's editor alone:\n%s", l, h)
		}
	}
	app := appJS(t)
	if b := funcBody(t, app, "saveNoteEdit"); !strings.Contains(b, "params.kind = ed.kind") || !strings.Contains(b, "params.value = ed.value") {
		t.Errorf("Save does not send the source being edited:\n%s", b)
	}
	if b := funcBody(t, app, "endNoteEdit"); !strings.Contains(b, `"menu:" + key`) {
		t.Errorf("focus does not go back to the row's own menu:\n%s", b)
	}
}

func TestAbsorbListsFQDNNoteDiffersApart(t *testing.T) {
	out := runCopyScript(t, `
const dups = [{kind:"fqdn", value:"a.example.com"}, {kind:"fqdn", value:"b.example.com"}];
const nd = [{kind:"fqdn", value:"a.example.com", own_note:"mine", template_note:"theirs"}];
console.log("html " + C.absorbHTML(dups, nd, {ownerName:"R", templateName:"T"}));
console.log("all " + JSON.stringify(C.absorbRefs(dups, nd, true, []).fqdns));
console.log("ticked " + JSON.stringify(C.absorbRefs(dups, nd, false, ["fqdn:a.example.com"]).fqdns));`)
	html := lineWith(out, "html ")
	for _, want := range []string{"the 1 source T already brings", `data-key="fqdn:a.example.com" data-focus="absorb:note:fqdn:a.example.com">`, "here «mine», in the template «theirs»"} {
		if !strings.Contains(html, want) {
			t.Errorf("lacks %q:\n%s", want, html)
		}
	}
	if !strings.Contains(out, `all ["b.example.com"]`) || !strings.Contains(out, `ticked ["a.example.com"]`) {
		t.Errorf("refs:\n%s", out)
	}
}

// Every dialog that lists sources says an FQDN's note as it says a static's,
// and escapes it like everything else the operator or a file wrote.
func TestDialogsShowFQDNNotesEscaped(t *testing.T) {
	const hostile = `"><img src=x onerror=1>&`
	const escaped = `&quot;&gt;&lt;img src=x onerror=1&gt;&amp;`
	set := `const x = ` + "'" + hostile + "'" + `;
const none = {templates:[], fqdns:[], providers:[], static:[]};
const set = {templates:[], fqdns:[{name:"nb.example.com", note:x}], providers:[], static:[]};
const rep = {added:set, already_present:none, note_conflicts:[{kind:"fqdn", value:"both.example.com", kept:x, discarded:x}], skipped:[], shortened_notes:[]};
`
	outs := map[string]string{
		"copy and forget": runPreviewScript(t, set+`console.log("A " + P.renderCopyReport(rep, {})); console.log("B " + P.renderForget({forget:set}, {}));`),
		"pick and absorb": runCopyScript(t, set+`
const items = C.pickItems(rep, {});
console.log("A " + C.pickListHTML("pick", items, {keys: new Set(items.map(i => i.key))}));
console.log("B " + C.removeDialog([{kind:"fqdn", value:"nb.example.com", name:"nb.example.com", note:x}, {kind:"provider", value:"p", name:"P", note:""}], {name:"R", kind:"rule"}).body);
console.log("C " + C.absorbHTML([], [{kind:"fqdn", value:"nb.example.com", own_note:x, template_note:x}], {ownerName:"R", templateName:"T"}));`),
		"import": runIOScript(t, set+`
const both = Object.assign({}, rep, {added:none, already_present:{templates:[], fqdns:[{name:"both.example.com", note:"file"}], providers:[], static:[]}});
console.log("A " + IO.renderImportReport({import:{templates:[], rule:rep, kept:set}}, {}));
console.log("B " + IO.renderImportReport({import:{templates:[], rule:both, kept:none}}, {}));`),
		"rows": runTemplatePageScript(t, set+`
const cfg = Object.assign({rule_id:"r"}, set), tpl = Object.assign({id:"t", name:"T"}, set);
console.log("A " + S.renderSourcesTable(S.sourcesTableModel(cfg, null, [], []), {}));
console.log("B " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], []), {}));
console.log("C " + S.noteEditorHTML("fqdn", "nb.example.com", x));`),
	}
	for name, out := range outs {
		if strings.Contains(out, "<img") {
			t.Errorf("%s: unescaped note:\n%s", name, out)
		}
		for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
			if strings.Contains(l, "<") && !strings.Contains(l, escaped) {
				t.Errorf("%s: no FQDN note in:\n%s", name, l)
			}
		}
	}
	if strings.Contains(outs["import"], "· file") {
		t.Errorf("In both shows the file's note, not the one kept:\n%s", outs["import"])
	}
}

// What the pages know of an FQDN's note reaches the sources the dialogs act on.
func TestSourceModelsCarryFQDNNotes(t *testing.T) {
	out := runSourcesScript(t, `
const tpl = {id:"t", name:"T", fqdns:[{name:"tpl.example.com", note:"front desk"}]};
const cfg = {rule_id:"r", templates:["t"], fqdns:[{name:"nb.example.com", note:"notebook"}]};
console.log(JSON.stringify(S.effectiveSources(cfg, [tpl]).map(s => s.note)));
console.log(JSON.stringify(S.selectedSources(new Set(["fqdn:nb.example.com"]), cfg, []).map(s => s.note)));`)
	if strings.TrimSpace(out) != `["notebook","front desk"]`+"\n"+`["notebook"]` {
		t.Errorf("notes = %s", out)
	}
}

// A note is free text: one long word in it must break rather than widen its
// table and push the ⋯ column out of a narrow frame.
func TestLongNotesWrap(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), ".graceNote, #dialogBody .muted, .importRuleTable .muted { overflow-wrap: anywhere; }") {
		t.Error("index.html does not let a long note break")
	}
}

// A hand-edited file can name one source twice. The server keeps and edits the
// first entry; the panel shows that one, once, so a note is never edited on a
// row whose text belongs to another entry.
func TestRepeatedSourceIsOneRow(t *testing.T) {
	out := runTemplatePageScript(t, `
const src = {fqdns:[{name:"a.example.com", note:"first"}, {name:"a.example.com", note:"second"}],
  static:[{cidr:"10.0.0.1/32", note:"one"}, {cidr:"10.0.0.1/32", note:"later"}]};
const cfg = Object.assign({rule_id:"r"}, src), tpl = Object.assign({id:"t", name:"T"}, src);
const o = {noteEditing: "fqdn:a.example.com"};
console.log("RULE " + S.renderSourcesTable(S.sourcesTableModel(cfg, null, [], []), o));
console.log("PAGE " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], []), o));
console.log("SEL " + S.sourceSelRows(cfg).length + " " + S.selectedSources(new Set(["fqdn:a.example.com"]), cfg, []).map(s => s.note).join());`)
	for _, l := range []string{"RULE ", "PAGE "} {
		h := lineWith(out, l)
		if strings.Count(h, `class="noteInput"`) != 1 || strings.Count(h, "srcRow") != 2 || !strings.Contains(h, `value="first"`) ||
			strings.Contains(h, "second") || strings.Contains(h, "later") {
			t.Errorf("%s: want one row per source, with the first note:\n%s", l, h)
		}
	}
	if !strings.Contains(out, "SEL 2 first\n") {
		t.Errorf("selection:\n%s", out)
	}
}

// A save that finishes after another row's note was opened leaves that editor,
// and what is typed in it, alone.
func TestFinishedSaveLeavesAnotherEditorOpen(t *testing.T) {
	app := appJS(t)
	fn := func(name string) string {
		b := funcBody(t, app, name)
		return b[:strings.Index(b, "\n}")+2]
	}
	out := runNodeScript(t, `
let noteEditing = {rule:"r", kind:"fqdn", value:"a"}, noteSaving = false, reloaded, draws = 0;
const sourceSelKey = (k, v) => k + ":" + v, noteText = v => v, notify = () => {};
const chain = {find: () => chain, filter: () => chain, first: () => chain, val: () => "x", trigger: () => chain};
const noteTable = () => chain, renderTable = () => { draws++; };
let saved; const apiPost = (u, p, ok) => { saved = ok; };
const loadState = () => ({always: f => { reloaded = f; }});
`+fn("endNoteEdit")+fn("saveNoteEdit")+`
const show = l => console.log(l + " " + (noteEditing ? noteEditing.value : "-"));
saveNoteEdit(chain); saved(); reloaded(); show("alone");
noteEditing = {rule:"r", kind:"fqdn", value:"a"};
saveNoteEdit(chain); saved(); noteEditing = {rule:"r", kind:"fqdn", value:"b"}; draws = 0; reloaded(); show("after-reply"); console.log("draws " + draws);
noteEditing = {rule:"r", kind:"fqdn", value:"a"};
saveNoteEdit(chain); noteEditing = {rule:"r", kind:"fqdn", value:"b"}; saved(); reloaded(); show("before-reply");`)
	for _, want := range []string{"alone -", "after-reply b", "draws 0", "before-reply b"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// Semantic paints the text selected in a field near-black on grey, and
// Zoraxy's dark sheet leaves it: in the dark theme every field of the panel
// must state its own pair, or a note opened for editing (selected whole)
// cannot be read.
func TestDarkSelectedFieldTextIsReadable(t *testing.T) {
	b, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "html body.darkTheme input::selection, html body.darkTheme textarea::selection { background-color: #2f5f9e; color: #ffffff; }") {
		t.Error("index.html leaves the dark theme's selected field text to Semantic")
	}
}

// A held route change puts the browser back on the settings entry
// instead of rewriting the entry it landed on. Each entry of the panel
// carries its index in history.state; one without it is new, made by a link.
func TestHeldRouteChangeReturnsToTheSettingsEntry(t *testing.T) {
	out := runSettingsScript(t, `
console.log(JSON.stringify([
  S.historyMove(3, null),
  S.historyMove(3, {}),
  S.historyMove(3, {fqdnIndex: 2}),
  S.historyMove(3, {fqdnIndex: 5}),
  S.historyMove(3, {fqdnIndex: 3}),
  S.historyMove(3, {fqdnIndex: "x"}),
]));`)
	want := `[{"index":4,"delta":1,"known":false},{"index":4,"delta":1,"known":false},{"index":2,"delta":-1,"known":true},` +
		`{"index":5,"delta":2,"known":true},{"index":3,"delta":0,"known":true},{"index":4,"delta":1,"known":false}]`
	if strings.TrimSpace(out) != want {
		t.Errorf("history moves:\n got %s\nwant %s", out, want)
	}

	// Run for real against a fake history: Back with unsaved settings.
	app := appJS(t)
	body := funcBody(t, app, "routeChangeAllowed")
	run := func(state, hash string) string {
		return strings.TrimSpace(runSettingsScript(t, `
const { leaveSettingsDecision, unsavedLabel } = S;
const calls = [];
const location = { h: "`+hash+`", get hash() { return this.h; }, set hash(v) { calls.push("hash " + v); } };
const history = { state: `+state+`, go: d => { calls.push("go " + d); location.h = "#settings"; }, replaceState: () => calls.push("replace") };
const window = { history };
const currentRoute = {kind: "settings"};
let settingsSaving = false, settingsLeaveAfterSave = null, confirm = null, historyUndo = null;
const parseRoute = h => ({kind: "rule", id: "a", tab: null}), routeHref = () => "#settings";
const settingsDirtyCount = () => 1, esc = s => s, notify = () => {}, closeDialog = () => {}, discardSettings = () => {};
function openDialog(t, b, l, ok) { confirm = ok; }
`+funcBody(t, app, "followHeldRoute")+body+`
const move = S.historyMove(3, history.state);
const allowed = routeChangeAllowed(move);
confirm(); // before the undo has landed: it waits
calls.push("landed");
const then = historyUndo.then;
historyUndo = null;
then();
console.log(JSON.stringify([allowed].concat(calls)));`))
	}
	if got := run(`{fqdnIndex: 2}`, "#rule/a"); got != `[false,"go 1","landed","go -1"]` {
		t.Errorf("Back held, then discarded: %s", got)
	}
	if got := run(`null`, "#rule/a"); got != `[false,"go -1","landed","hash #rule/a"]` {
		t.Errorf("a link held, then discarded: %s", got)
	}

	b, _ := content.ReadFile("www/router.js")
	router := string(b)
	start := funcBody(t, router, "startRouter")
	for _, want := range []string{"historyMove(historyIndex, history.state)", "routeChangeAllowed(move)", "historyIndex = move.index"} {
		if !strings.Contains(start, want) {
			t.Errorf("wiring: startRouter lacks %s", want)
		}
	}
	// Rewriting a hash in place keeps the entry's index.
	if strings.Contains(router, "history.replaceState(null") {
		t.Error("router.js drops the entry's index when it rewrites the hash")
	}
}

// A refused setting is explained once, under its field, and the field
// takes the focus so that it is on screen; no toast repeats it. toastFor
// returning null means the caller shows the error itself.
func TestARefusedSettingIsShownOnce(t *testing.T) {
	src := appJS(t)
	out := runNodeScript(t, jqStub+`
const said = [];
let answer = null;
function notify(m) { said.push(m); }
function ajaxBody(d) { return { data: d }; }
function apiError(r) { return r && r.error ? r.error : null; }
function apiErrorFromXHR(x) { return x.msg; }
$.cjax = o => answer(o);
$.extend = Object.assign;
`+funcBody(t, src, "apiPost")+`
const failed = [];
const fail = e => failed.push(e);
answer = o => o.error({ status: 400, msg: "bad value" }, "error");
apiPost("u", {}, () => {}, "Save failed", fail, () => null);
apiPost("u", {}, () => {}, "Save failed", fail);
apiPost("u", {}, () => {}, "Save failed", fail, e => "said: " + e);
answer = o => o.success({ error: "refused" });
apiPost("u", {}, () => {}, "Save failed", fail, () => null);
answer = o => o.error({ status: 0, msg: "no answer from the plugin" }, "error");
apiPost("u", {}, () => {}, "Save failed", fail, () => null);
apiPost("u", {}, () => {}, "Save failed", fail);
console.log(JSON.stringify({ said, failed: failed.length }));`)
	if want := `{"said":["bad value","said: bad value","Save failed"],"failed":6}`; strings.TrimSpace(out) != want {
		t.Errorf("toasts:\n got %s\nwant %s", strings.TrimSpace(out), want)
	}
	save := funcBody(t, src, "runSettingsSave")
	if !strings.Contains(save, "() => null") {
		t.Error("wiring: a refused setting is still said in a toast as well")
	}
	if !strings.Contains(save, "focusRefusedSetting(") {
		t.Error("wiring: a refused setting is not brought on screen")
	}
}

// settings.js shares one global scope with every other module.
func TestSettingsHelpersCarryTheModulesPrefix(t *testing.T) {
	b, _ := content.ReadFile("www/settings.js")
	for _, old := range []string{"function listItems(", "function normalSetting("} {
		if strings.Contains(string(b), old) {
			t.Errorf("settings.js declares the unprefixed global %s", old)
		}
	}
}

// A template row whose sources are ok but for one no cycle has checked
// yet is pending, not ok: the unchecked source must not hide.
func TestATemplateRowWithAnUncheckedSourceIsPending(t *testing.T) {
	out := runSourcesScript(t, `
const templates = [{id:"t1", name:"Home", fqdns:[{name:"ok.example"}], providers:["cf"]}];
const res = p => ({RuleID:"r", Resolved:{"ok.example":["1.1.1.1"]}, Providers:p});
console.log(S.templateRowModel("t1", templates, res([]), []).state);
console.log(S.templateRowModel("t1", templates, res([{id:"cf", prefixes:["8.8.8.0/24"]}]), []).state);`)
	if out != "pending\nok\n" {
		t.Errorf("states: %q", out)
	}
}

// One table says how each word of the status vocabulary looks, and every
// status cell is drawn from it.
func TestOneMappingDrawsEveryStatus(t *testing.T) {
	out := runNodeScript(t, `
const H = require("./www/html.js"), N = require("./www/nav.js");
console.log(JSON.stringify([Object.keys(N.STATE_LEVEL).sort(), Object.keys(H.STATE_CELL).sort()]));
console.log(JSON.stringify([H.stateCell("ok"), H.stateCell("failed", "not <found>")]));`)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var words [][]string
	if err := json.Unmarshal([]byte(lines[0]), &words); err != nil {
		t.Fatal(err)
	}
	// suspended is a rule's, shown in the header only: no source row has it.
	for _, w := range words[0] {
		if w != "suspended" && !slices.Contains(words[1], w) {
			t.Errorf("the state %q has no cell", w)
		}
	}
	want := `[{"cls":"status-ok","label":"<span class=\"statusLabel\"><i class=\"check circle icon\"></i> ok</span>"},` +
		`{"cls":"status-error","label":"<span class=\"statusLabel\"><i class=\"times circle icon\"></i> not &lt;found&gt;</span>"}]`
	if lines[1] != want {
		t.Errorf("cells:\n got %s\nwant %s", lines[1], want)
	}
	for _, f := range []string{"www/sources.js", "www/statics.js"} {
		b, _ := content.ReadFile(f)
		if strings.Contains(string(b), `"status-`) {
			t.Errorf("%s restates how a state looks", f)
		}
	}
}

// One plural for the whole panel.
func TestOnePluralHelper(t *testing.T) {
	entries, err := content.ReadDir("www")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, _ := content.ReadFile("www/" + e.Name())
		if n := strings.Count(string(b), `(n === 1 ? one : many)`); n != 0 && e.Name() != "html.js" {
			t.Errorf("%s has a plural helper of its own", e.Name())
		}
	}
}

// The header lists the first few sync messages and counts the rest;
// faults come before notes, so a note never hides a fault.
func TestSyncMessagesAreCapped(t *testing.T) {
	out := runSourcesScript(t, `
const m = n => Array.from({length: n}, (_, i) => ({text: "add 10.0.0." + i + ": 502", fault: true}));
console.log("twelve " + R.renderSyncMessages(m(12)));
console.log("five " + R.renderSyncMessages(m(5)));
console.log("mixed " + R.renderSyncMessages([{text:"a note", fault:false}].concat(m(5))));`)
	twelve, five, mixed := lineWith(out, "twelve "), lineWith(out, "five "), lineWith(out, "mixed ")
	if strings.Count(twelve, `class="mono"`) != 5 || !strings.Contains(twelve, "and 7 more") {
		t.Errorf("twelve messages: %s", twelve)
	}
	if strings.Count(five, `class="mono"`) != 5 || strings.Contains(five, "more") {
		t.Errorf("five messages: %s", five)
	}
	if strings.Contains(mixed, "a note") || !strings.Contains(mixed, "and 1 more") {
		t.Errorf("a note took a fault's place: %s", mixed)
	}
}

// The review calls a template already here by the name it has here, which is
// not always the file's: the id it matched can carry another name.
func TestImportReviewNamesAnIdenticalTemplateAsHere(t *testing.T) {
	out := runNodeScript(t, `const IO = require("./www/io.js");
const here = id => ({t_a: "Office (2)"})[id];
console.log(JSON.stringify(IO.importedTemplateNames([
  {id: "t_a", name: "Office", outcome: "identical"}, {id: "t_b", name: "Lab", outcome: "identical"},
  {id: "t_c", name: "Home", outcome: "copied", new_name: "Home (2)"}, {id: "t_d", name: "New", outcome: "added"}], here)));`)
	if want := `{"t_a":"Office (2)","t_b":"Lab","t_c":"Home (2)","t_d":"New"}`; strings.TrimSpace(out) != want {
		t.Errorf("names = %s, want %s", out, want)
	}
}

// Other DNS servers and rules gone from Zoraxy are said in the preview, and
// neither lets it promise more than it knows.
func TestPreviewSaysOtherServersAndGoneRules(t *testing.T) {
	out := runPreviewScript(t, `const show = (l, p) => console.log(l + " " + P.renderPreview(p, {op: "import", ruleName: id => "<" + id + ">"}).replace(/\n/g, " "));
const rule = {rule_id: "r", added: ["198.51.100.1/32"], removed: [], entries_after: 2};
show("servers", {resolvers_change: true, no_whitelist_change: false, rules: [Object.assign({}, rule, {added: []})]});
show("norules", {resolvers_change: true, no_whitelist_change: false, rules: []});
show("more", {resolvers_change: true, no_whitelist_change: false, rules: [rule]});
show("gone", {no_whitelist_change: true, rules: [], gone_rules: ["g"]});`)
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(l, " ")
		lines[k] = v
	}
	for k, want := range map[string]string{
		"servers": "The whitelist may change on the next cycle.", "norules": "The whitelist may change on the next cycle.",
		"more": "More may change: the FQDNs will be looked up", "gone": "&lt;g&gt; is no longer in Zoraxy: nothing changes there.",
	} {
		if !strings.Contains(lines[k], want) {
			t.Errorf("%s lacks %q:\n%s", k, want, lines[k])
		}
	}
	if strings.Contains(lines["servers"]+lines["norules"], "stays the same") || !strings.Contains(lines["gone"], "No rule gains or loses an address.") {
		t.Errorf("outcomes:\n%s", out)
	}
}

// Who else gets in, in both places: the tab's row with the countries and the
// one LAN and loopback item, and the marks after a rule's name in the list.
func TestAlsoAllowedShowsCountriesAndTheLocalNetwork(t *testing.T) {
	out := runEntriesScript(t, `
const v = {rule_id:"r", analysed:true, incomplete:false, entries:[], countries:[]};
console.log("NONE " + renderEntries(v, {}));
console.log("LAN " + renderEntries(v, {allowLocal:true}));
console.log("CC " + renderEntries({...v, countries:[{cc:"it", comment:""}]}, {}));`)
	none, rest, _ := strings.Cut(out, "LAN ")
	lan, cc, _ := strings.Cut(rest, "CC ")
	if strings.Contains(none, "Also allowed") {
		t.Errorf("a block with nothing to say:\n%s", none)
	}
	for _, want := range []string{"Also allowed", "sitemap icon", "Local network and loopback", "this server's own public IPv4"} {
		if !strings.Contains(lan, want) {
			t.Errorf("LAN alone lacks %q:\n%s", want, lan)
		}
	}
	if !strings.Contains(cc, "it flag") || strings.Contains(cc, "sitemap") || strings.Contains(cc, "public IPv4") {
		t.Errorf("countries alone:\n%s", cc)
	}
	if !strings.Contains(funcBody(t, appJS(t), "drawEntries"), "allow_local") {
		t.Error("wiring: the entries view is not told about the local network")
	}

	out = runNavScript(t, `
const rules = [
  {id:"many", name:"Many", whitelist_enabled:true, countries:["cz","de","fr","it"], allow_local:true},
  {id:"two", name:"Two", whitelist_enabled:true, countries:["fr","it"]},
  {id:"three", name:"Three", whitelist_enabled:true, countries:["cz","fr","it"]},
  {id:"odd", name:"Odd", whitelist_enabled:true, countries:['x" onclick="y']},
  {id:"off", name:"Off", whitelist_enabled:false, countries:["it"], allow_local:true},
  {id:"plain", name:"Plain", whitelist_enabled:true}];
const m = N.sidebarModel({rules: rules.map(r => ({rule_id:r.id, fqdns:[{name:"a.example.com"}]})), results:[], templates:[]}, rules, 0);
m.rules.forEach(r => console.log(r.id + " " + N.renderRuleItems({rules:[r], idle:[]}, null, false).replace(/^.*navRule/, "")));
console.log("idle " + N.renderRuleItems({rules:[], idle:[m.rules[1]]}, null, true).split("navIdle\"")[1]);
console.log("legend " + N.renderDotLegend());`)
	lines := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		k, v, _ := strings.Cut(l, " ")
		lines[k] = v
	}
	many := lines["many"]
	if !strings.Contains(many, `<i class="cz flag"></i><i class="de flag"></i><span class="navMore">+2</span><i class="sitemap icon navLocal"></i>`) ||
		!strings.Contains(many, `title="Also allowed: Czechia, Germany, France, Italy, local network and loopback"`) {
		t.Errorf("many:\n%s", many)
	}
	for _, k := range []string{"two", "idle"} {
		if strings.Count(lines[k], " flag") != 2 || strings.Contains(lines[k], "navMore") || strings.Contains(lines[k], "sitemap") {
			t.Errorf("%s:\n%s", k, lines[k])
		}
	}
	if strings.Count(lines["three"], " flag") != 3 || strings.Contains(lines["three"], "navMore") {
		t.Errorf("a +1 in the room of the third flag:\n%s", lines["three"])
	}
	if strings.Contains(lines["odd"], `" onclick`) || strings.Contains(lines["odd"], " flag") || !strings.Contains(lines["odd"], ">+1<") {
		t.Errorf("an odd code:\n%s", lines["odd"])
	}
	for _, k := range []string{"off", "plain"} {
		if lines[k] == "" || strings.Contains(lines[k], "navAllowed") {
			t.Errorf("%s is marked:\n%s", k, lines[k])
		}
	}
	if !strings.Contains(lines["legend"], "sitemap icon navLocal") {
		t.Error("the legend does not explain the network icon")
	}
}

// An FQDN's row says how far it reaches over IPv6: a router's own address must
// not be taken for the network behind it.
func TestSourceRowsSayHowFarAnFQDNReachesOverIPv6(t *testing.T) {
	out := runSourcesScript(t, `
const res = {
    Resolved: {"on.example.com": ["198.51.100.7", "2a00:1:2:3::1", "2a00:1:2:3::2"], "off.example.com": ["2a00:1:2:3::1"], "v4.example.com": ["198.51.100.8"], "else.example.com": ["2a00:1:2:3::1"]},
    Networks: {"on.example.com": {"2a00:1:2:3::1": "2a00:1:2:3::/64", "2a00:1:2:3::2": "2a00:1:2:3::/64"}, "else.example.com": {"2a00:1:2:3::1": "2a00:1:2:3::/64"}},
};
const cfg = {fqdns: [{name:"on.example.com", note:"<b>Home</b>", ipv6_network:true}, {name:"off.example.com"}, {name:"v4.example.com"}, {name:"else.example.com"}]};
const model = S.sourcesTableModel(cfg, res, [], []);
console.log("shown " + model.rows.map(r => r.status.addrs.join(" ")).join(" | "));
const html = S.renderSourcesTable(model, {});
console.log("subs " + (html.match(/<div class="graceNote">[^]*?<\/div>/g) || []).join(" | "));
console.log("items " + (html.match(/ipv6_network_(on|off)/g) || []).join(","));
console.log("pick " + JSON.stringify(S.rowMenuPick("ipv6_network_on")) + JSON.stringify(S.rowMenuPick("ipv6_network_off")));
const d = S.ipv6NetworkDialog("<i>x</i>", "ipv6_network_on", {name: "Sites", kind: "template"});
console.log("title " + d.title);
console.log("escaped " + (d.body().includes("&lt;i&gt;x") && !d.body().includes("<i>")));
const tpls = [{id:"A", fqdns:[{name:"on.example.com"}]}, {id:"B", fqdns:[{name:"on.example.com", ipv6_network:true}]}];
console.log("dups " + S.ownDuplicateCount(cfg, "A", tpls) + S.ownDuplicateCount(cfg, "B", tpls));`)
	for _, want := range []string{
		"shown 198.51.100.7 2a00:1:2:3::/64 | 2a00:1:2:3::1 | 198.51.100.8 | 2a00:1:2:3::/64",
		`subs <div class="graceNote">FQDN · &lt;b&gt;Home&lt;/b&gt; · whole IPv6 network (/64)</div> | ` +
			`<div class="graceNote">FQDN · IPv6: this address only</div> | ` +
			`<div class="graceNote">FQDN · whole IPv6 network (/64), set elsewhere</div>`,
		"items ipv6_network_off,ipv6_network_on,ipv6_network_on,ipv6_network_on",
		`pick {"run":"ipv6_network_on"}{"run":"ipv6_network_off"}`,
		"title Allow the whole IPv6 network of <i>x</i> on the template Sites?",
		"escaped true", "dups 01",
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// Every list of sources a dialog draws names the option.
func TestListsOfSourcesNameTheIPv6Network(t *testing.T) {
	out := runNodeScript(t, `
const C = require("./www/copy.js"), P = require("./www/preview.js");
const set = {fqdns: [{name:"a.example.com", note:"home", ipv6_network:true}, {name:"b.example.com"}]};
console.log("pick " + C.pickItems({added: set}).map(i => i.text + "[" + i.note + "]").join(","));
console.log("copy " + P.copySetItems(set, {}).map(i => i.text + "[" + i.note + "]").join(","));
console.log("forget " + P.renderForget({forget: set}, {}).includes("a.example.com · home · whole IPv6 network (/64), b.example.com"));`)
	list := "a.example.com[home · whole IPv6 network (/64)],b.example.com[]"
	for _, want := range []string{"pick " + list, "copy " + list, "forget true"} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}

// The dialog of the IPv6 switch says what the change does, not what the option
// usually does: the preview's report decides.
func TestIPv6NetworkDialogFollowsTheReport(t *testing.T) {
	out := runNodeScript(t, `
const P = require("./www/preview.js"), S = require("./www/sources.js");
const show = (label, run, report, change) => {
    const d = S.ipv6NetworkDialog("<i>x</i>", run, {name: "Home", kind: "rule"}, id => ({r1: "Home", r2: "<u>Lab</u>"})[id]);
    const p = {rules: [], no_whitelist_change: true, ipv6_network: report};
    const html = P.renderPreview(p, {op: "ipv6_network", ownerRuleName: "Home", intro: d.body(p), count: 1});
    console.log(label + " on=" + d.on + " raw=" + (html.includes("<i>x") || html.includes("<u>")) + " " +
        html.replace(/<[^>]+>/g, " ").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/\s+/g, " "));
};
const base = {rules: ["r1"], kept: [], refused: [], allowed: false, failing: false};
show("OFF", "ipv6_network_off", base);
show("KEPT", "ipv6_network_off", Object.assign({}, base, {kept: ["r1"]}));
show("SOME", "ipv6_network_off", Object.assign({}, base, {rules: ["r1", "r2"], kept: ["r2"]}));
show("ON", "ipv6_network_on", Object.assign({}, base, {allowed: true}));
show("REFUSED", "ipv6_network_on", Object.assign({}, base, {refused: ["fe80::1"]}));
show("PARTLY", "ipv6_network_on", Object.assign({}, base, {allowed: true, refused: ["fe80::1"]}));
show("FAILING", "ipv6_network_on", Object.assign({}, base, {allowed: true, failing: true}));
const reach = (n, a) => S.ipv6Reach(n, a) || "-";
console.log("REACH " + [reach(true, []), reach(true, ["2a00::/64"]), reach(true, ["10.0.0.1", "2a00::1"]), reach(true, ["2a00::/64", "fe80::1"]), reach(false, ["10.0.0.1"])].join(" | "));
console.log("TWICE " + JSON.stringify(S.sourcesTableModel({fqdns: [{name: "a.b"}, {name: "a.b", ipv6_network: true}]}, null, [], []).rows.map(r => r.network)));`)
	const everyone, alone, stays, future = "Every device on the same /64", "Only the device <i>x</i> points to", "The whole network stays allowed on", "from now on"
	for label, c := range map[string]struct{ has, lacks []string }{
		"OFF on=0 raw=false":     {[]string{alone, future}, []string{stays}},
		"KEPT on=0 raw=false":    {[]string{stays + " Home : the same name has this option on elsewhere"}, []string{alone, future}},
		"SOME on=0 raw=false":    {[]string{alone, stays + " <u>Lab</u> :"}, nil},
		"ON on=1 raw=false":      {[]string{everyone, future}, []string{"cannot be allowed", "DNS is failing"}},
		"REFUSED on=1 raw=false": {[]string{"The network around fe80::1 cannot be allowed", "Only the address gets in"}, []string{everyone, future}},
		"PARTLY on=1 raw=false":  {[]string{everyone, "The network around fe80::1 cannot be allowed"}, nil},
		"FAILING on=1 raw=false": {[]string{"added once the name resolves again"}, nil},
	} {
		line := lineWith(out, label)
		if line == "" {
			t.Errorf("no line %q:\n%s", label, out)
		}
		for _, w := range c.has {
			if !strings.Contains(line, w) {
				t.Errorf("%s lacks %q:\n%s", label, w, line)
			}
		}
		for _, w := range c.lacks {
			if strings.Contains(line, w) {
				t.Errorf("%s says %q:\n%s", label, w, line)
			}
		}
	}
	const whole = "whole IPv6 network (/64)"
	if want := "REACH " + strings.Join([]string{whole, whole, whole + " set, only the address in place", whole + " set, not in place for every address", "-"}, " | "); !strings.Contains(out, want+"\n") {
		t.Errorf("want %q:\n%s", want, out)
	}
	if !strings.Contains(out, "TWICE [true]") {
		t.Errorf("a name written twice:\n%s", out)
	}
}

// The template page says it too.
func TestTemplatePageSaysHowFarAnFQDNReachesOverIPv6(t *testing.T) {
	out := runTemplatePageScript(t, `
const tpl = {id: "t", name: "T", fqdns: [{name: "a.example.com", note: "<b>n</b>", ipv6_network: true}, {name: "b.example.com"}]};
const res = [{RuleID: "r", Resolved: {"a.example.com": ["2a00:1:2:3::1"], "b.example.com": ["2a00:9:9:9::1"]}, Networks: {"a.example.com": {"2a00:1:2:3::1": "2a00:1:2:3::/64"}}}];
console.log("PAGE " + P.renderTemplateSourcesTable(P.templatePageModel(tpl, [tpl], [], res), {}));`)
	for _, want := range []string{`<div class="graceNote">&lt;b&gt;n&lt;/b&gt; · whole IPv6 network (/64)</div>`, `<div class="graceNote">IPv6: this address only</div>`, "2a00:1:2:3::/64"} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
}
