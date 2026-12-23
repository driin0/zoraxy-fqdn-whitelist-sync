package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"os"
	"os/exec"
	"regexp"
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
	for _, name := range []string{"html.js", "entries.js", "statics.js"} {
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
	b, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	src := string(b)

	start := strings.Index(src, "status.blocked")
	if start < 0 {
		t.Fatal("app.js no longer branches on status.blocked — a revoked range renders as a failed refresh again")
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
	script := `const { renderEntries, renderEntriesError, renderEntriesLoading } = require("./www/entries.js");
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
	if out := render("true"); strings.Contains(out, "added by hand") || !strings.Contains(out, "(no owner)") {
		t.Errorf("managed entry with empty owner must not read as manual:\n%s", out)
	}
	if out := render("false"); !strings.Contains(out, "added by hand") {
		t.Errorf("unmanaged entry must read as added by hand:\n%s", out)
	}
}

func TestEntriesViewShowsCountryCodesUpperCase(t *testing.T) {
	out := runEntriesScript(t, `
console.log(renderEntries({rule_id:"r", analysed:true, incomplete:false, entries:[],
  countries:[{cc:"it", comment:"<b>"}]}));`)
	if !strings.Contains(out, "IT (&lt;b&gt;)") || strings.Contains(out, ">it") || strings.Contains(out, " it ") {
		t.Errorf("country code not shown upper case and escaped:\n%s", out)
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
	msg := funcBody(t, src, "renderStatusMsg")
	tooNew := strings.Index(msg, "if (stateCache && stateCache.schema_too_new)")
	rules := strings.Index(msg, "if (rulesUnavailable)")
	if tooNew < 0 || rules < 0 {
		t.Fatal("renderStatusMsg's branches were renamed; this guard no longer guards anything")
	}
	if tooNew > rules {
		t.Error("the access-rule warning outranks the schema-too-new banner")
	}
}

// Two <details> share the howto class for their styling. Selecting the how-to
// by that class picked the first one, the entries view, so the how-to's
// auto-open opened the entries list instead.
func TestPanelFindsTheHowtoByItsID(t *testing.T) {
	app, err := content.ReadFile("www/app.js")
	if err != nil {
		t.Fatalf("reading embedded app.js: %v", err)
	}
	page, err := content.ReadFile("www/index.html")
	if err != nil {
		t.Fatalf("reading embedded index.html: %v", err)
	}
	body := funcBody(t, string(app), "applyHowtoDefault")
	if !strings.Contains(body, `getElementById("howto")`) {
		t.Error("applyHowtoDefault does not find the how-to by its id")
	}
	if regexp.MustCompile(`querySelector(All)?\(\s*["'][^"']*\.howto`).MatchString(string(app)) {
		t.Error("app.js selects by the howto class, which the entries view shares")
	}
	if n := strings.Count(string(page), `id="howto"`); n != 1 {
		t.Errorf("index.html has %d elements with id=\"howto\", want 1", n)
	}
	if !regexp.MustCompile(`<details id="howto"[^>]*>\s*<summary><i class="info circle icon"></i>How the sync works`).MatchString(string(page)) {
		t.Error(`id="howto" is not on the "How the sync works" <details>`)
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
	script := `const { staticStatus, renderStaticRow } = require("./www/statics.js");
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
	for _, want := range []string{`203.0.113.0/24<div class="graceNote">&lt;b&gt;x&lt;/b&gt;</div>`, "map pin icon", "removeStaticBtn", `data-cidr="203.0.113.0/24"`, "status-ok"} {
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
// draws it: a quote in it must not close the remove button's data-cidr
// attribute and smuggle markup into the button.
func TestStaticRemoveButtonEscapesAQuoteInTheCIDR(t *testing.T) {
	out := runStaticsScript(t, `
console.log(renderStaticRow({cidr:'a"b onmouseover=x', note:""}, {Statics:[{cidr:'a"b onmouseover=x', error:"bad"}]}));`)
	if !strings.Contains(out, `data-cidr="a&quot;b onmouseover=x"`) {
		t.Errorf("data-cidr does not carry the escaped value:\n%s", out)
	}
	if strings.Contains(out, `a"b`) {
		t.Errorf("the raw quote reached the markup:\n%s", out)
	}
}
