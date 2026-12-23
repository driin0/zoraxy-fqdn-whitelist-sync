// FQDN Whitelist Sync — the navigation sidebar and the route grammar.
//
// Pure functions, like entries.js and templates.js: they take what /api/state
// and /api/rules answer and return plain data or HTML strings, touching
// neither the DOM nor jQuery, so node can run them from the Go tests. Rule and
// template names are operator text and ids are whatever Zoraxy or a
// hand-edited file holds: every one goes through esc(), and every id reaches a
// href URI-encoded.
//
// Routes, kept in location.hash so a reload stays in place:
//   #rule/<id>             a rule's page
//   #rule/<id>/whitelist   the same page, on its effective-whitelist tab
//   #template/<id>         a template's page
//   #rule, #template       the empty state of a section with nothing in it
//                          (id null): the page reads "No rules yet" /
//                          "No templates yet"
//   #settings              the settings page
//   #io                    the Import / export page

const escNav = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

// --- severity -------------------------------------------------------------
//
// The one place the order is written. Worst first: red (something failed),
// amber (degraded but holding), grey hollow (offline: the DDNS reports the
// device switched off, an expected state), green (ok), grey (no result yet).
// The rule page's aggregate status and the template page's chips rank by this
// same list instead of restating it.
const SEVERITY = ["red", "amber", "offline", "green", "pending"];

// The fixed status vocabulary, mapped onto SEVERITY.
const STATE_LEVEL = {
    error: "red", failed: "red",
    grace: "amber", stale: "amber", blocked: "amber", suspended: "amber",
    offline: "offline",
    ok: "green",
    pending: "pending",
};

function severityRank(state) {
    const i = SEVERITY.indexOf(stateLevel(state));
    return i < 0 ? SEVERITY.length : i;
}

// The SEVERITY level of a vocabulary word (a level is returned as given).
function stateLevel(state) {
    return Object.prototype.hasOwnProperty.call(STATE_LEVEL, state) ? STATE_LEVEL[state] : state;
}

// The worst of states, each a vocabulary word or a SEVERITY level, returned as
// given; null for none.
function worstState(states) {
    let worst = null;
    (states || []).forEach(s => {
        if (worst === null || severityRank(s) < severityRank(worst)) worst = s;
    });
    return worst;
}

function hasSources(cfg) {
    if (!cfg) return false;
    return ["fqdns", "providers", "static", "templates"].some(k => (cfg[k] || []).length > 0);
}

function anyNonEmpty(m) {
    return Object.keys(m || {}).some(k => {
        const v = m[k];
        return Array.isArray(v) ? v.length > 0 : !!v;
    });
}

// The source an Errors entry of a ReconcileResult belongs to, or null when no
// source accounts for it (an add or remove Zoraxy refused, a missing template,
// a cycle). The reconciler words them (reconciler.go):
//   "resolve <fqdn>: …"   an FQDN's lookup failed, in or out of its grace window
//   "provider <id>: …"    a provider's fetch failed or was blocked
//   a static's own error  the same text as its Statics entry
// Such an entry is already the state of its row (grace, stale, blocked, …),
// so it is counted there, and only there.
function errorOwner(msg, result) {
    const m = String(msg == null ? "" : msg);
    const r = result || {};
    let x = /^resolve (\S+): /.exec(m);
    if (x) return { kind: "fqdn", value: x[1] };
    x = /^provider (\S+): /.exec(m);
    if (x && (r.Providers || []).some(p => p.id === x[1])) return { kind: "provider", value: x[1] };
    const s = (r.Statics || []).find(st => st.error && st.error === m);
    if (s) return { kind: "static", value: s.cidr };
    return null;
}

// An Errors entry that reports rather than faults. The reconciler words the
// over-deep template chain "templates nested deeper than N (applied in
// full)" (reconciler.go flattenErrors): every template is still applied, so
// nothing is missing from the whitelist, and the entry is a note for the
// operator, not a failure. A cycle stays a fault: the graph itself is broken
// and only a hand edit can have made it.
const INFORMATIONAL_ERROR = /^templates nested deeper than \d+ \(applied in full\)$/;

// The Errors entries of a result that no source owns, in order, each
// {text, fault}: what the rule header lists under its summary. The one
// classification the sidebar dot and the header's "N sync errors" count
// share, so the two always agree.
function unownedErrors(result) {
    if (!result) return [];
    return (result.Errors || [])
        .filter(m => !errorOwner(m, result))
        .map(m => ({ text: String(m), fault: !INFORMATIONAL_ERROR.test(String(m)) }));
}

// Whether an FQDN with a failed lookup is still held: inside its grace window,
// or reported offline by its DDNS. Neither is red.
function fqdnHeld(fqdn, result) {
    const r = result || {};
    const resolved = (r.Resolved || {})[fqdn] || [];
    return !!(r.Grace || {})[fqdn] || (((r.Offline || {})[fqdn] || []).length > 0 && resolved.length === 0);
}

// The sidebar dot of a rule: the state of its sources only. Findings in the
// whitelist (manual entries, duplicates) never colour it. A rule with no
// sources has nothing to report, whatever its last result says. An Errors
// entry is red only when no held state accounts for it and it is a fault
// (unownedErrors: the depth note is not): the lookup error of an
// FQDN in grace or offline is that FQDN's amber or hollow dot, and a
// provider's or a static's error is its own state, counted below — so the dot,
// the rule header and the table rows read the same.
function ruleDotFromResult(result, cfgRule) {
    if (!result || !hasSources(cfgRule)) return "pending";
    const levels = [];
    if (result.ListFailed) levels.push("red");
    unownedErrors(result).forEach(e => { if (e.fault) levels.push("red"); });
    (result.Errors || []).forEach(m => {
        const owner = errorOwner(m, result);
        if (owner && owner.kind === "fqdn" && !fqdnHeld(owner.value, result)) levels.push("red");
    });
    (result.Providers || []).forEach(p => {
        if (p.blocked) levels.push("amber");
        else if (p.error) levels.push((p.prefixes || []).length > 0 ? "amber" : "red"); // stale : failed
    });
    if (result.IncompleteReason) levels.push("amber");
    if (anyNonEmpty(result.Grace)) levels.push("amber");
    (result.Statics || []).forEach(s => {
        if (s.blocked) levels.push("amber");
        else if (s.error) levels.push("red"); // cannot be read
    });
    if (anyNonEmpty(result.Offline)) levels.push("offline");
    return worstState(levels) || "green";
}

// --- routes -----------------------------------------------------------------

function decodeId(s) {
    try {
        return decodeURIComponent(s);
    } catch (e) {
        return null; // a malformed escape is no id at all
    }
}

// The route a hash names, or null when the grammar does not know it.
function parseRoute(hash) {
    const h = String(hash || "").replace(/^#/, "");
    if (h === "settings") return { kind: "settings" };
    if (h === "io") return { kind: "io" };
    if (h === "rule") return { kind: "rule", id: null, tab: null };
    if (h === "template") return { kind: "template", id: null };
    const parts = h.split("/");
    if (parts[0] === "rule" && (parts.length === 2 || (parts.length === 3 && parts[2] === "whitelist")) && parts[1] !== "") {
        const id = decodeId(parts[1]);
        return id === null ? null : { kind: "rule", id: id, tab: parts.length === 3 ? parts[2] : null };
    }
    if (parts[0] === "template" && parts.length === 2 && parts[1] !== "") {
        const id = decodeId(parts[1]);
        return id === null ? null : { kind: "template", id: id };
    }
    return null;
}

function routeHref(route) {
    if (!route || route.kind === "settings") return "#settings";
    if (route.kind === "io") return "#io";
    if (route.kind === "template") return route.id === null ? "#template" : "#template/" + encodeURIComponent(route.id);
    if (route.id === null) return "#rule";
    return "#rule/" + encodeURIComponent(route.id) + (route.tab ? "/" + route.tab : "");
}

// route, when what it names exists in the model; otherwise the first rule
// with sources, else the first rule, else settings.
function resolveRoute(route, model) {
    const rules = (model && model.rules) || [];
    const idle = (model && model.idle) || [];
    const templates = (model && model.templates) || [];
    if (route && (route.kind === "settings" || route.kind === "io")) return route;
    // The empty-state route holds only while its section is empty.
    if (route && route.kind === "rule" && route.id === null && !(rules[0] || idle[0])) return route;
    if (route && route.kind === "template" && route.id === null && templates.length === 0) return route;
    if (route && route.kind === "template" && route.id === null) return { kind: "template", id: templates[0].id };
    if (route && route.kind === "rule" && route.id !== null && rules.concat(idle).some(r => r.id === route.id)) return route;
    if (route && route.kind === "template" && route.id !== null && templates.some(t => t.id === route.id)) return route;
    const first = rules[0] || idle[0];
    return first ? { kind: "rule", id: first.id, tab: null } : { kind: "settings" };
}

// The line of an empty section's page (#rule, #template with no id): "No …
// yet" only once /api/state has answered (stateKnown); before it, the section
// is not known to be empty.
function emptyPageText(route, stateKnown) {
    if (!stateKnown) return "Loading…";
    return route && route.kind === "template" ? "No templates yet" : "No rules yet";
}

// What a tap on the compact switcher does. section is "rules", "templates",
// "settings" or "io"; lastVisited holds the id last shown per kind
// ({rule, template}); state is {model, route}: the sidebar model and the page
// on screen. Returns the route to open, or {listOnly:true} when the section is
// already the one open. A section with nothing in it routes to its empty
// state ({kind, id:null}): the page reads "No templates yet" / "No rules yet".
function switcherTarget(section, lastVisited, state) {
    const model = (state && state.model) || {};
    const cur = state && state.route;
    const last = lastVisited || {};
    if (section === "settings") return { kind: "settings" };
    if (section === "io") return { kind: "io" };
    if (section === "rules") {
        if (cur && cur.kind === "rule") return { listOnly: true };
        const r = resolveRoute({ kind: "rule", id: last.rule }, model);
        return { kind: "rule", id: r.kind === "rule" ? r.id : null, tab: null };
    }
    if (section === "templates") {
        if (cur && cur.kind === "template") return { listOnly: true };
        const templates = model.templates || [];
        const t = templates.find(x => x.id === last.template) || templates[0];
        return { kind: "template", id: t ? t.id : null };
    }
    return { listOnly: true };
}

// --- the sidebar model --------------------------------------------------------

// "N rules" for the rules that apply a template directly, else "in N" for the
// templates that nest it, else "unused".
function templateUsageLabel(id, templates, cfgRules) {
    const direct = (cfgRules || []).filter(r => (r.templates || []).includes(id)).length;
    if (direct > 0) return direct + (direct === 1 ? " rule" : " rules");
    const nesting = (templates || []).filter(t => t.id !== id && (t.templates || []).includes(id)).length;
    if (nesting > 0) return "in " + nesting;
    return "unused";
}

function pad2(n) { return (n < 10 ? "0" : "") + n; }

// state is /api/state (or null before it answers), rules is /api/rules (or
// null). Rules come in Zoraxy's order; a rule known only to the configuration
// (Zoraxy's rule API down, or the rule deleted there) follows, by its id, so
// the sidebar never hides a rule the plugin is still syncing. now is a
// timestamp in ms, for the footer's countdown.
function sidebarModel(state, rules, now) {
    const cfgRules = (state && state.rules) || [];
    const results = (state && state.results) || [];
    const templates = (state && state.templates) || [];
    const all = [];
    const seen = new Set();
    (Array.isArray(rules) ? rules : []).forEach(r => {
        if (seen.has(r.id)) return;
        seen.add(r.id);
        all.push({ id: r.id, name: r.name || r.id });
    });
    cfgRules.forEach(c => {
        if (seen.has(c.rule_id)) return;
        seen.add(c.rule_id);
        all.push({ id: c.rule_id, name: c.rule_id });
    });

    const model = { rules: [], idle: [], templates: [], lastRun: null, nextIn: null };
    all.forEach(r => {
        const cfg = cfgRules.find(c => c.rule_id === r.id);
        const res = results.find(x => x.RuleID === r.id);
        const item = {
            id: r.id, name: r.name,
            dot: ruleDotFromResult(res, cfg),
            count: res && !res.ListFailed ? Object.keys(res.Desired || {}).length : "",
        };
        (hasSources(cfg) ? model.rules : model.idle).push(item);
    });
    model.templates = templates.map(t => ({ id: t.id, name: t.name, usage: templateUsageLabel(t.id, templates, cfgRules) }));

    const t = state && state.last_run ? new Date(state.last_run) : null;
    if (t && !isNaN(t.getTime())) {
        model.lastRun = pad2(t.getHours()) + ":" + pad2(t.getMinutes());
        if (state.interval_seconds > 0) {
            const at = now === undefined ? Date.now() : now;
            model.nextIn = Math.max(0, Math.ceil((t.getTime() + state.interval_seconds * 1000 - at) / 1000));
        }
    }
    return model;
}

function footerText(model) {
    if (!model || !model.lastRun) return "No sync yet";
    return "Synced " + model.lastRun + (model.nextIn === null ? "" : " · next in " + model.nextIn + "s");
}

// --- rendering ------------------------------------------------------------------

// Semantic circular labels: filled for a state, basic (an outline) for
// offline, so the expected state does not read like the pending one.
const DOT_CLASS = {
    red: "red", amber: "orange", offline: "grey basic", green: "green", pending: "grey",
};
const DOT_TITLE = {
    red: "error", amber: "degraded", offline: "offline", green: "ok", pending: "pending",
};

function dotHTML(dot) {
    const cls = DOT_CLASS[dot] || DOT_CLASS.pending;
    const title = DOT_TITLE[dot] || DOT_TITLE.pending;
    return '<span class="ui ' + cls + ' empty circular mini label navDot" role="img" aria-label="' + title +
        '" title="' + title + '"></span>';
}

// Every link carries a data-focus key (its href), so a redraw puts the
// keyboard focus back where it was (app.js drawKeepingFocus).
function navItem(cls, href, active, lead, name, meta) {
    return '<a class="item ' + cls + (active ? " active" : "") + '" href="' + escNav(href) + '"' +
        ' data-focus="nav:' + escNav(href) + '"' +
        (active ? ' aria-current="page"' : "") + ">" + lead +
        '<span class="navName">' + escNav(name) + "</span>" +
        '<span class="navMeta muted">' + escNav(meta) + "</span></a>";
}

// The Rules menu: rules with sources, then the collapsible group of the
// others. The group opens on its own while the page shown is one of them.
function renderRuleItems(model, route, idleOpen) {
    const active = route && route.kind === "rule" ? route.id : null;
    const rules = (model && model.rules) || [];
    const idle = (model && model.idle) || [];
    const rule = r => navItem("navRule", routeHref({ kind: "rule", id: r.id }), r.id === active,
        dotHTML(r.dot), r.name, r.count);
    let html = '<div class="header item">Rules</div>';
    if (rules.length === 0) html += '<div class="item"><span class="muted">No rule has sources yet.</span></div>';
    html += rules.map(rule).join("");
    if (idle.length > 0) {
        const open = !!idleOpen || idle.some(r => r.id === active);
        html += '<a class="item navIdleToggle" href="#" role="button" data-focus="nav:idle" aria-expanded="' + open + '">' +
            '<i class="caret ' + (open ? "down" : "right") + ' icon"></i>' +
            '<span class="navName">Rules without sources (' + idle.length + ")</span></a>";
        if (open) {
            html += idle.map(r => navItem("navRule navIdle", routeHref({ kind: "rule", id: r.id }), r.id === active,
                "", r.name, "")).join("");
        }
    }
    return html;
}

function renderTemplateItems(model, route) {
    const active = route && route.kind === "template" ? route.id : null;
    const templates = (model && model.templates) || [];
    let html = '<div class="header item">Templates</div>';
    if (templates.length === 0) return html + '<div class="item"><span class="muted">No templates yet.</span></div>';
    return html + templates.map(t => navItem("navTemplate", routeHref({ kind: "template", id: t.id }), t.id === active,
        '<i class="violet clone outline icon"></i>', t.name, t.usage)).join("");
}

// The page shown, for the compact sidebar of a narrow frame: what kind of
// page, and its name with the mark the full sidebar gives it (a rule's dot, a
// template's icon). An empty section's page is named by its section: the
// page and the list item already say it has nothing in it. Empty until the
// route is known.
function renderNavCurrent(model, route) {
    if (!route) return "";
    let kicker, lead, name;
    if (route.kind === "rule") {
        const r = [].concat((model && model.rules) || [], (model && model.idle) || []).find(x => x.id === route.id);
        kicker = route.id === null ? "Section" : "Access rule";
        lead = r && r.dot && !((model && model.idle) || []).includes(r) ? dotHTML(r.dot) : "";
        name = route.id === null ? "Access rules" : r ? r.name : route.id;
    } else if (route.kind === "template") {
        const t = ((model && model.templates) || []).find(x => x.id === route.id);
        kicker = route.id === null ? "Section" : "Template";
        lead = '<i class="violet clone outline icon"></i>';
        name = route.id === null ? "Templates" : t ? t.name : route.id;
    } else if (route.kind === "io") {
        kicker = "Plugin";
        lead = '<i class="exchange icon"></i>';
        name = "Import / export";
    } else {
        kicker = "Plugin";
        lead = '<i class="cog icon"></i>';
        name = "Settings";
    }
    return '<div class="navCurrentKicker muted">' + kicker + "</div>" +
        '<div class="navCurrentName">' + lead + '<span class="navName">' + escNav(name) + "</span></div>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        SEVERITY, severityRank, stateLevel, worstState, errorOwner, unownedErrors, ruleDotFromResult, dotHTML,
        parseRoute, routeHref, resolveRoute, switcherTarget, emptyPageText,
        sidebarModel, footerText, renderRuleItems, renderTemplateItems, renderNavCurrent,
    };
}
