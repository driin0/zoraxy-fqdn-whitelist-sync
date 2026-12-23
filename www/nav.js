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
// This ranks rows: the rule page's summary sorts by it, and an offline row
// keeps its hollow dot. An aggregate does not take offline as worse than
// green (aggregateState, ruleDotFromResult): a phone switched off is the
// usual state of a rule, so one offline device leaves the aggregate green,
// and only a set whose every member is offline reads offline.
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

// The state of a set of states, as one aggregate shows it (a template row
// in a sources table): the worst of them, except that offline counts only
// when every state is offline, and pending wins over ok: a source no cycle
// has checked yet must not hide behind the ones that are fine. Returned as
// given; null for none.
function aggregateState(states) {
    const list = states || [];
    const others = list.filter(s => stateLevel(s) !== "offline");
    const worst = worstState(others.length > 0 ? others : list);
    if (worst !== null && stateLevel(worst) === "green") return others.find(s => stateLevel(s) === "pending") || worst;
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

// The errors of a result, as the reconciler describes them (reconciler.go
// ErrorDetail): text; kind ("fqdn", "provider", "static") and owner when a
// source accounts for it; note when it reports rather than faults (a template
// chain too deep, still applied in full); cycle, the templates of a cycle.
// An owned error is already the state of its source's row (grace, stale,
// blocked, …), so it is counted there, and only there.
function errorDetails(result) { return (result && result.ErrorDetails) || []; }

// The errors of a result that no source owns, in order, each {text, fault}:
// what the rule header lists under its summary. The one classification the
// sidebar dot and the header's "N sync errors" count share, so the two always
// agree.
function unownedErrors(result) {
    return errorDetails(result).filter(e => !e.kind).map(e => ({ text: String(e.text), fault: !e.note }));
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
// the rule header and the table rows read the same. An offline FQDN is no
// fault: it leaves the dot green, and the dot is offline only when every
// source of the rule, its own and its templates' (the result carries the
// flattened rule), is offline: no provider, no static, and no FQDN that
// resolved to an address it can authorise.
function everySourceOffline(result) {
    if (!anyNonEmpty(result.Offline)) return false;
    if ((result.Providers || []).length > 0 || (result.Statics || []).length > 0) return false;
    return !anyNonEmpty(result.Resolved);
}

function ruleDotFromResult(result, cfgRule) {
    if (!result || !hasSources(cfgRule)) return "pending";
    const levels = [];
    if (result.ListFailed) levels.push("red");
    unownedErrors(result).forEach(e => { if (e.fault) levels.push("red"); });
    errorDetails(result).forEach(e => {
        if (e.kind === "fqdn" && !fqdnHeld(e.owner, result)) levels.push("red");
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
    if (levels.length === 0 && everySourceOffline(result)) return "offline";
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
    if (parts[0] === "rule" && (parts.length === 2 || (parts.length === 3 && (parts[2] === "whitelist" || parts[2] === "sources"))) && parts[1] !== "") {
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

// --- the tab a rule opens on --------------------------------------------------
//
// Remembered per rule in the browser: one localStorage key holding a JSON
// object, rule id -> "sources" | "whitelist". storage is window.localStorage
// or anything with getItem/setItem; it may be missing or throw (a sandboxed
// frame, a full quota), and then every rule opens on Sources. The tab only
// ever follows the operator's choice: nothing here looks at the rule's state.
const RULE_TAB_KEY = "fqdnSync.ruleTab";

function readRuleTabs(storage) {
    try {
        const v = JSON.parse(storage.getItem(RULE_TAB_KEY) || "{}");
        return v && typeof v === "object" && !Array.isArray(v) ? v : {};
    } catch (e) {
        return {};
    }
}

function writeRuleTabs(storage, tabs) {
    try {
        storage.setItem(RULE_TAB_KEY, JSON.stringify(tabs));
    } catch (e) {
        // Not remembered; the page goes on.
    }
}

// "whitelist" or "sources": what the rule opens on without a tab in the route.
function rememberedRuleTab(storage, id) {
    const tabs = readRuleTabs(storage);
    return Object.prototype.hasOwnProperty.call(tabs, id) && tabs[id] === "whitelist" ? "whitelist" : "sources";
}

// The route to show: a rule route without a tab takes the remembered one,
// written out, so each tab has one address; an explicit tab wins and is
// remembered. Any other route is returned as it is.
function ruleRouteWithTab(route, storage) {
    if (!route || route.kind !== "rule" || route.id === null) return route;
    if (route.tab === null || route.tab === undefined) {
        return Object.assign({}, route, { tab: rememberedRuleTab(storage, route.id) });
    }
    const tab = route.tab === "whitelist" ? "whitelist" : "sources";
    const tabs = readRuleTabs(storage);
    if (!(Object.prototype.hasOwnProperty.call(tabs, route.id) && tabs[route.id] === tab)) {
        // defineProperty: a rule named "__proto__" is a key like any other.
        Object.defineProperty(tabs, route.id, { value: tab, enumerable: true, writable: true, configurable: true });
        writeRuleTabs(storage, tabs);
    }
    return route;
}

// Drops the remembered tab of every rule not in ids (the rules that exist),
// so the object stays small. Writes only when something went.
function pruneRuleTabs(storage, ids) {
    const keep = new Set(ids || []);
    const tabs = readRuleTabs(storage);
    const kept = {};
    let dropped = false;
    Object.keys(tabs).forEach(id => {
        if (keep.has(id)) Object.defineProperty(kept, id, { value: tabs[id], enumerable: true, writable: true, configurable: true });
        else dropped = true;
    });
    if (dropped) writeRuleTabs(storage, kept);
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
// null). Rules come in the order /api/rules gives, the default
// first and then by name; a rule known only to the configuration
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
        all.push({ id: r.id, name: r.name || r.id, info: r });
    });
    cfgRules.forEach(c => {
        if (seen.has(c.rule_id)) return;
        seen.add(c.rule_id);
        all.push({ id: c.rule_id, name: c.rule_id });
    });

    const model = Object.assign({ rules: [], idle: [], templates: [] }, syncTiming(state, now));
    all.forEach(r => {
        const cfg = cfgRules.find(c => c.rule_id === r.id);
        const res = results.find(x => x.RuleID === r.id);
        const item = {
            id: r.id, name: r.name, info: r.info || null,
            dot: ruleDotFromResult(res, cfg),
            // Every entry Zoraxy holds, as the rule's page and its tab count them.
            count: r.info && r.info.entries != null && !(res && res.ListFailed) ? r.info.entries : "",
        };
        (hasSources(cfg) ? model.rules : model.idle).push(item);
    });
    model.templates = templates.map(t => ({ id: t.id, name: t.name, usage: templateUsageLabel(t.id, templates, cfgRules) }));

    return model;
}

// When the last sync ran ("14:02", null before the first) and in how many
// seconds the next one is due (null without an interval). Apart from the
// model, because the footer's countdown asks for it every second.
function syncTiming(state, now) {
    const timing = { lastRun: null, nextIn: null };
    const t = state && state.last_run ? new Date(state.last_run) : null;
    if (!t || isNaN(t.getTime())) return timing;
    timing.lastRun = pad2(t.getHours()) + ":" + pad2(t.getMinutes());
    if (state.interval_seconds > 0) {
        const at = now === undefined ? Date.now() : now;
        timing.nextIn = Math.max(0, Math.ceil((t.getTime() + state.interval_seconds * 1000 - at) / 1000));
    }
    return timing;
}

function footerText(timing) {
    if (!timing || !timing.lastRun) return "No sync yet";
    return "Synced " + timing.lastRun + (timing.nextIn === null ? "" : " · next in " + timing.nextIn + "s");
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
function navItem(cls, href, active, lead, name, meta, marks) {
    return '<a class="item ' + cls + (active ? " active" : "") + '" href="' + escNav(href) + '"' +
        ' data-focus="nav:' + escNav(href) + '"' +
        (active ? ' aria-current="page"' : "") + ">" + lead +
        '<span class="navName">' + escNav(name) + "</span>" + (marks || "") +
        '<span class="navMeta muted">' + escNav(meta) + "</span></a>";
}

// Who else gets in on a rule (as /api/rules gives it): its flags, or max and
// "+N" for the others ("+1" would take the room of the flag it hides), and the
// local network's icon. The tooltip names them all. A code that is not two
// letters reaches no class, and counts among the others.
const NAV_FLAGS = 2;
const LOCAL_MARK = '<i class="sitemap icon navLocal"></i>';

// Given max, the caller has room: each mark also carries its letters.
function allowedMarks(rule, max) {
    // A rule whose whitelist is off lets everyone in: nothing to add.
    const on = !!rule && !!rule.whitelist_enabled, most = max || NAV_FLAGS;
    const codes = (on && rule.countries) || [];
    const local = on && !!rule.allow_local;
    if (codes.length === 0 && !local) return "";
    const flags = codes.filter(c => /^[a-z]{2}$/.test(c)).slice(0, codes.length > most + 1 ? most : codes.length);
    const names = codes.map(c => navCountryName(String(c).toUpperCase()) || String(c).toUpperCase())
        .concat(local ? ["local network and loopback"] : []);
    const mark = (icon, letters) => max ? '<span class="navMark">' + icon + letters + "</span>" : icon;
    const text = escNav("Also allowed: " + names.join(", "));
    return '<span class="navAllowed" role="img" aria-label="' + text + '" title="' + text + '">' +
        flags.map(c => mark('<i class="' + c + ' flag"></i>', c.toUpperCase())).join("") +
        (codes.length > flags.length ? '<span class="navMore">+' + (codes.length - flags.length) + "</span>" : "") +
        (local ? mark(LOCAL_MARK, "LAN") : "") + "</span>";
}

// The Rules menu: rules with sources, then the collapsible group of the
// others. The group opens on its own while the page shown is one of them.
function renderRuleItems(model, route, idleOpen) {
    const active = route && route.kind === "rule" ? route.id : null;
    const rules = (model && model.rules) || [];
    const idle = (model && model.idle) || [];
    const rule = r => navItem("navRule", routeHref({ kind: "rule", id: r.id }), r.id === active,
        dotHTML(r.dot), r.name, r.count, allowedMarks(r.info));
    let html = '<div class="header item navRulesHeader"><span class="navName">Rules</span>' + LEGEND_BUTTON + "</div>";
    if (rules.length === 0) html += '<div class="item"><span class="muted">No rule has sources yet.</span></div>';
    html += rules.map(rule).join("");
    if (idle.length > 0) {
        const open = !!idleOpen || idle.some(r => r.id === active);
        html += '<a class="item navIdleToggle" href="#" role="button" data-focus="nav:idle" aria-expanded="' + open + '">' +
            '<i class="caret ' + (open ? "down" : "right") + ' icon"></i>' +
            '<span class="navName">Rules without sources (' + idle.length + ")</span></a>";
        if (open) {
            html += idle.map(r => navItem("navRule navIdle", routeHref({ kind: "rule", id: r.id }), r.id === active,
                "", r.name, r.count || "", allowedMarks(r.info))).join("");
        }
    }
    return html;
}

// --- the legend of the dots ---------------------------------------------------

// The "?" beside the Rules heading: drawn by renderRuleItems, so the full
// sidebar and the compact switcher both have it. router.js opens the legend.
const LEGEND_BUTTON = '<button type="button" class="ui basic icon button navLegendBtn" aria-label="What the dots mean"' +
    ' title="What the dots mean" data-focus="nav:legend"><i class="question circle outline icon"></i></button>';

// entries.js draws the owner marks; in the browser it is loaded before this file.
const navOwnerDot = (typeof module !== "undefined" && module.exports)
    ? require("./entries.js").ownerDotHTML
    : e => ownerDotHTML(e);
const navCountryName = (typeof module !== "undefined" && module.exports)
    ? require("./entries.js").countryName
    : cc => countryName(cc);

// What every dot means: the five rule states through dotHTML, so each looks
// exactly like the sidebar's, and the effective whitelist's owner marks as
// entries.js draws them. Static text, escaped all the same.
function renderDotLegend() {
    const item = (mark, label, text) => '<li>' + mark + '<div><strong>' + escNav(label) + ":</strong> " + escNav(text) + "</div></li>";
    return '<div class="dotLegend">' +
        '<h4 class="ui header">Rules</h4>' +
        "<div>" + escNav("The state of a rule's sources only: manual entries and duplicates never colour it; " +
            "the worst state wins: red, amber, green, pending; an offline device leaves it green, and only a rule whose every source is offline is grey.") + "</div>" +
        '<ul class="dotLegendList">' +
        item(dotHTML("green"), "green — ok", "every source ok, or some only offline") +
        item(dotHTML("amber"), "amber — degraded, still authorised",
            "an FQDN in its DNS grace window, a provider on its previous ranges, a static or range on the never-authorise list, removals suspended") +
        item(dotHTML("red"), "red — error",
            "the rule's whitelist could not be read, an FQDN failing outside its grace, a provider failed with no ranges to fall back on, a static that cannot be read") +
        item(dotHTML("offline"), "hollow grey — offline", "every source is offline (devices switched off; an expected state)") +
        item(dotHTML("pending"), "filled grey — pending", "no cycle has checked the rule's sources yet, or the rule has no sources") +
        "</ul>" +
        "<div>" + escNav("The number is every entry Zoraxy holds on the rule, the manual ones included. Before it, who else Zoraxy lets in on the rule, whatever its entries:") + "</div>" +
        '<ul class="dotLegendList">' +
        item('<i class="globe icon"></i>', "flags", "the rule's countries; +N counts those not shown") +
        item(LOCAL_MARK, "network", "the local network and loopback") +
        "</ul>" +
        '<h4 class="ui header">Effective whitelist</h4>' +
        "<div>" + escNav("The dot before each entry's address.") + "</div>" +
        '<ul class="dotLegendList">' +
        item(navOwnerDot({ managed: true }), "filled accent dot", "managed by the plugin") +
        item(navOwnerDot({ managed: false, canonical: "x", static_candidate: true }), "dashed ring", "a manual entry that can be adopted") +
        item(navOwnerDot({ managed: false }), "no dot", "a manual entry the plugin leaves alone") +
        "</ul></div>";
}

function renderTemplateItems(model, route) {
    const active = route && route.kind === "template" ? route.id : null;
    const templates = (model && model.templates) || [];
    let html = '<div class="header item">Templates</div>';
    if (templates.length === 0) return html + '<div class="item"><span class="muted">No templates yet.</span></div>';
    return html + templates.map(t => navItem("navTemplate", routeHref({ kind: "template", id: t.id }), t.id === active,
        '<i class="violet clone outline icon"></i>', t.name, t.usage)).join("");
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        SEVERITY, severityRank, stateLevel, worstState, aggregateState, STATE_LEVEL, errorDetails, unownedErrors, ruleDotFromResult, dotHTML, allowedMarks,
        parseRoute, routeHref, resolveRoute, switcherTarget, emptyPageText,
        sidebarModel, syncTiming, footerText, renderRuleItems, renderTemplateItems, renderDotLegend,
        ruleRouteWithTab, rememberedRuleTab, pruneRuleTabs,
    };
}
