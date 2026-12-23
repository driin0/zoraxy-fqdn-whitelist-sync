// FQDN Whitelist Sync — the rule page: its header, the single add field and
// the two tabs.
//
// Pure functions, like nav.js: they take the configured rule and its last
// ReconcileResult and return plain data or HTML strings, so node can run them
// from the Go tests. The rule name is Zoraxy's and the id is anything: both go
// through esc(), and the id reaches a href URI-encoded through routeHref.
//
// In the browser html.js, nav.js and sources.js are globals loaded before this
// file; under node they are required.

const rpDeps = (typeof module !== "undefined" && module.exports)
    ? Object.assign({}, require("./html.js"), require("./nav.js"), require("./sources.js"))
    : null;
const rpEsc = s => (rpDeps ? rpDeps.esc : esc)(s);
const rpRank = s => (rpDeps ? rpDeps.severityRank : severityRank)(s);
const rpLevel = s => (rpDeps ? rpDeps.stateLevel : stateLevel)(s);
const rpDot = l => (rpDeps ? rpDeps.dotHTML : dotHTML)(l);
const rpHref = r => (rpDeps ? rpDeps.routeHref : routeHref)(r);
const rpEffective = (c, t) => (rpDeps ? rpDeps.effectiveSources : effectiveSources)(c, t);
const rpSourceStatus = (s, r) => (rpDeps ? rpDeps.sourceStatus : sourceStatus)(s, r, [], undefined);
// The header has room for more flags than the sidebar, and for their codes.
const rpAllowedMarks = info => (rpDeps ? rpDeps.allowedMarks : allowedMarks)(info, 8);
const rpUnowned = r => (rpDeps ? rpDeps.unownedErrors : unownedErrors)(r);

// --- the add field ------------------------------------------------------------

// What the one add field holds: "static" for an IPv4 address or CIDR (a
// dotted quad, optionally with /n) or anything with a colon (IPv6, with or
// without a prefix length); "fqdn" otherwise. This only picks the route: the
// server stays the validator, so "999.1.1.1" goes to statics and "exa mple" to
// FQDNs, and each is refused there with the server's own message.
const IPV4_OR_CIDR = /^\d{1,3}(\.\d{1,3}){3}(\/\d{1,2})?$/;

function classifySource(raw) {
    const v = String(raw == null ? "" : raw).trim();
    if (IPV4_OR_CIDR.test(v) || v.indexOf(":") >= 0) return "static";
    return "fqdn";
}

// A hostname and an address both take a note; an empty input has nothing to
// put one on.
function noteEnabled(raw) {
    return String(raw == null ? "" : raw).trim() !== "";
}

// The note field after the add input changes: raw is the input, shown what
// the note field holds, aside a note put aside earlier. The field never shows
// a note Add would not send: when the input is emptied the note is put aside
// and the field emptied (and disabled); when it holds something again, the
// note put aside comes back, unless something was typed meanwhile. So retyping
// the source does not lose its note. Returns {enabled, value, aside}.
function noteFieldAfterInput(raw, shown, aside) {
    const s = String(shown == null ? "" : shown);
    const a = String(aside == null ? "" : aside);
    if (!noteEnabled(raw)) return { enabled: false, value: "", aside: s !== "" ? s : a };
    return { enabled: true, value: s !== "" ? s : a, aside: "" };
}

// What Add sends for the input, the note and the page's target ({rule_id} or
// {template_id}), or null when there is nothing to send. On a rule the change
// goes straight to its route; on a template it is previewed first (preview:
// true) and confirmed against api/source/add.
function addRequest(value, note, target) {
    const v = String(value == null ? "" : value).trim();
    const t = target || {};
    if (!v || (!t.rule_id && !t.template_id)) return null;
    const isStatic = classifySource(v) === "static";
    const n = String(note == null ? "" : note).trim();
    if (t.template_id) {
        const params = { template_id: t.template_id, kind: isStatic ? "static" : "fqdn", value: v, note: n };
        return { preview: true, op: "source_add", endpoint: "./api/source/add", params: params };
    }
    return isStatic
        ? { preview: false, endpoint: "./api/static/add", params: { rule_id: t.rule_id, cidr: v, note: n } }
        : { preview: false, endpoint: "./api/fqdn/add", params: { rule_id: t.rule_id, fqdn: v, note: n } };
}

// The add box's secondary button, which the rule page and the template page
// share: a template or a provider is attached to a rule and included into a
// template.
function attachLabel(pageKind) {
    return pageKind === "template" ? "Include template or provider" : "Attach template or provider";
}

// The attach menu's line when there is nothing left to offer, in the same verb.
function attachEmptyLabel(pageKind) {
    return pageKind === "template" ? "Nothing left to include" : "Nothing left to attach";
}

// --- the header -----------------------------------------------------------------

const rpPlural = (n, one, many) => (rpDeps ? rpDeps.plural : plural)(n, one, many);

// The summary line under the rule's name.
//   sources    the rule's effective sources: its own FQDNs, providers and
//              statics and those its templates reach, each once (templates
//              is /api/state's list; without it only the rule's own count)
//   items      one per non-ok state present, worst first by nav.js's order
//   toReview   the entries view's count once it has loaded; null omits it
//
// Counts are the table's own: each effective source's state comes from
// sources.js, the function its row is drawn with. An Errors entry no source
// accounts for and that is a fault (nav.js unownedErrors) is a sync error, as
// the sidebar dot says; ruleSyncMessages lists their text.
function ruleHeaderSummary(cfg, result, toReview, templates) {
    const srcs = rpEffective(cfg, templates);
    const summary = { sources: srcs.length, items: [], toReview: toReview == null ? null : toReview };
    if (!result) return summary;
    if (result.ListFailed) {
        summary.items.push({ state: "error", text: ruleGoneFromZoraxy(result) ? RULE_GONE_TEXT : "whitelist unreadable" });
        return summary;
    }
    // A static that cannot be read is counted with the failed: both are red,
    // and neither authorises anything.
    const bucket = { error: "failed" };
    const n = { offline: 0, grace: 0, stale: 0, blocked: 0, failed: 0 };
    srcs.forEach(s => {
        const st = rpSourceStatus(s, result).state;
        const b = bucket[st] || st;
        if (Object.prototype.hasOwnProperty.call(n, b)) n[b]++;
    });
    const stray = rpUnowned(result).filter(e => e.fault).length;

    const items = [];
    ["offline", "grace", "stale", "blocked", "failed"].forEach(state => {
        if (n[state] > 0) items.push({ state: state, text: n[state] + " " + state });
    });
    if (stray > 0) items.push({ state: "error", text: rpPlural(stray, "sync error", "sync errors") });
    if (result.IncompleteReason) items.push({ state: "suspended", text: "removals suspended" });
    // Array.prototype.sort is stable, so states of one level keep the order above.
    summary.items = items.sort((a, b) => rpRank(a.state) - rpRank(b.state));
    return summary;
}

// A rule deleted in Zoraxy: every cycle fails to list it with Zoraxy's own
// words: the header's summary puts it as a sentence instead, and the raw line
// is not drawn. Any other listing error keeps its text.
const RULE_GONE_ERROR = /zoraxy api error: target access rule not exists/;
const RULE_GONE_TEXT = "whitelist unreadable: the rule no longer exists in Zoraxy";

function ruleGoneFromZoraxy(result) {
    return !!result && rpUnowned(result).some(e => RULE_GONE_ERROR.test(e.text));
}

// The banner of a rule the plugin holds and Zoraxy does not list: what
// happened, and the two ways out (app.js wires the buttons). n counts its
// sources, as the header does.
function ruleMissingHTML(n) {
    return '<i class="exclamation triangle icon"></i> This rule was not found in Zoraxy — it was probably deleted there. Its ' +
        n + (n === 1 ? " source authorises" : " sources authorise") + " nothing now." +
        '<div class="ruleMissingActions">' +
        '<button type="button" class="ui basic button ruleMissingSave" data-focus="missing:save">Save its sources as a template…</button>' +
        '<button type="button" class="ui basic red button ruleMissingForget" data-focus="missing:forget">Forget this rule</button></div>';
}

// The message above the page (#syncStatusMsg), as data: null hides it,
// otherwise {cls, html, keep}. keep marks the missing rule's banner, the one
// message with buttons, drawn keeping their focus across polls. s holds what
// app.js knows: unreachable (its text) and sessionExpired, schemaTooNew,
// rulesUnavailable (its text), onRulePage, ruleKnown (Zoraxy lists the
// rule), whitelistEnabled, missing ({sources} when the plugin still holds a
// rule Zoraxy does not list). In this order of priority.
function statusMessage(s) {
    const warn = '<i class="exclamation triangle icon"></i> ';
    if (s.unreachable) {
        return { cls: "ui negative message", html: warn + (s.sessionExpired
            ? "Your Zoraxy session has expired — reload the page to sign in again. Nothing on this panel is being saved."
            : "Cannot reach the plugin (" + rpEsc(s.unreachable) + "). These are the last values received — changes will not be saved.") };
    }
    // Every write fails server side while the stored schema is newer than
    // this build understands; above the access-rule warning, which leaves
    // syncing unaffected.
    if (s.schemaTooNew) {
        return { cls: "ui negative message", html: warn + "The configuration was written by a newer version of this plugin. " +
            "Nothing is revoked except addresses in the never-authorise list, and changes are refused until that version is reinstalled." };
    }
    // Zoraxy's own access-rule API did not answer: syncing continues.
    if (s.rulesUnavailable) {
        return { cls: "ui warning message", html: warn + "Zoraxy did not return its access rules (" + rpEsc(s.rulesUnavailable) +
            "). The rule list may be incomplete; syncing is unaffected." };
    }
    // What follows describes the selected rule.
    if (!s.onRulePage) return null;
    if (!s.ruleKnown) {
        return s.missing
            ? { cls: "ui warning message", html: ruleMissingHTML(s.missing.sources), keep: true }
            : { cls: "ui warning message", html: warn + "This rule was not found in Zoraxy." };
    }
    return s.whitelistEnabled
        ? { cls: "ui positive message", html: '<i class="check circle icon"></i> Whitelist mode is enabled on this rule.' }
        : { cls: "ui warning message", html: warn + "Whitelist mode is <b>disabled</b> — synced addresses and ranges are not enforced until you enable it in the Access Rules panel." };
}

// Draws msg (statusMessage) into el, a jQuery element. Only a kept message
// goes through drawKeeping (app.js drawKeepingFocus, which caches what it
// drew); every other one forgets that cache, or a banner drawn before an
// unreachable spell would count as already drawn and never come back.
function applyStatusMessage(el, msg, drawKeeping) {
    if (!msg) { el.removeData("drawn"); el.hide(); return; }
    el.attr("class", msg.cls);
    if (msg.keep) {
        drawKeeping(el, msg.html);
    } else {
        el.removeData("drawn");
        el.html(msg.html);
    }
    el.show();
}

// How many relabelled entries the header's note names; the rest are counted.
const RELABEL_NAMED = 5;

// The Errors entries of the rule's last result that no source owns, each
// {text, fault}: an add or a remove Zoraxy refused, a missing template, a
// cycle, the depth note. A source's own error is on its row instead. The
// header draws them under its summary, so "N sync errors" and a red dot can
// be read.
//
// The cycle's notes (Notes) follow, as notes. A cycle that relabelled
// entries (the marker rewritten to name the source that wants the address
// now) adds a note saying which, beside what the same cycle added and removed
// (the first RELABEL_NAMED by name, then a count): no fault, the entries
// never left the whitelist.
function ruleSyncMessages(result) {
    // A rule deleted in Zoraxy: the summary already says so (RULE_GONE_TEXT),
    // so its raw listing error is not repeated under it.
    const out = rpUnowned(result).filter(m => !RULE_GONE_ERROR.test(m.text));
    // The cycle's notes: facts worth saying, never a fault.
    ((result && result.Notes) || []).forEach(n => out.push({ text: String(n), fault: false }));
    const relabelled = (result && result.Relabelled) || [];
    if (relabelled.length > 0) {
        const n = relabelled.length;
        out.push({
            text: "Last cycle: " + rpPlural(n, "entry", "entries") + " relabelled to the source that wants " +
                (n === 1 ? "it" : "them") + " now (" + relabelled.slice(0, RELABEL_NAMED).join(", ") +
                (n > RELABEL_NAMED ? " and " + (n - RELABEL_NAMED) + " more" : "") + ") · " +
                ((result.Added || []).length) + " added · " + ((result.Removed || []).length) + " removed",
            fault: false,
        });
    }
    return out;
}

// "Access rule" or "Template" above the name, then the summary line (HTML,
// already escaped by its builder).
function renderPageHeading(kicker, name, summaryHTML, afterHTML) {
    return '<div class="pageKicker muted">' + rpEsc(kicker) + "</div>" +
        '<h2 class="ui header pageTitle">' + rpEsc(name) + "</h2>" +
        (summaryHTML ? '<div class="pageSummary">' + summaryHTML + "</div>" : "") + (afterHTML || "");
}

// How many sync messages the header lists; the rest are counted.
const SYNC_MESSAGES_SHOWN = 5;

// The messages under the summary: a fault with the red dot of the "sync
// errors" it explains, a note with an info icon and no colour of its own.
// Faults come first, so a note never takes the place of one.
function renderSyncMessages(messages) {
    if (!messages || messages.length === 0) return "";
    const all = messages.filter(m => m.fault).concat(messages.filter(m => !m.fault));
    const more = all.length - SYNC_MESSAGES_SHOWN;
    return '<div class="ui list pageMessages">' + all.slice(0, SYNC_MESSAGES_SHOWN).map(m =>
        '<div class="item">' + (m.fault ? rpDot("red") : '<i class="info circle icon"></i>') +
        '<span class="mono">' + rpEsc(m.text) + "</span></div>").join("") +
        (more > 0 ? '<div class="item"><span class="muted">and ' + more + " more</span></div>" : "") + "</div>";
}

// messages is ruleSyncMessages of the same result; omitted, none are drawn.
// info is the rule as /api/rules gives it, null when its whitelist cannot be
// read: every entry Zoraxy holds, how many are manual, and who else gets in.
function renderRuleHeading(name, ruleId, summary, messages, info) {
    const s = summary || { sources: 0, items: [], toReview: null };
    const parts = ["<span>" + rpPlural(s.sources, "source", "sources") + "</span>"];
    if (info && info.entries != null) {
        parts.push("<span>" + rpPlural(info.entries, "address", "addresses") + (info.manual > 0 ? ", " + rpEsc(info.manual) + " manual" : "") + "</span>");
    }
    const marks = rpAllowedMarks(info);
    if (marks) parts.push(marks);
    (s.items || []).forEach(it => {
        parts.push('<span class="summaryState">' + rpDot(rpLevel(it.state)) + rpEsc(it.text) + "</span>");
    });
    if (s.toReview) {
        parts.push('<a class="summaryState" href="' + rpEsc(rpHref({ kind: "rule", id: ruleId, tab: "whitelist" })) + '" data-focus="review">' +
            rpDot("amber") + rpPlural(s.toReview, "entry", "entries") + " to review</a>");
    }
    return renderPageHeading("Access rule", name, parts.join(""), renderSyncMessages(messages));
}

// --- the tabs -------------------------------------------------------------------

// Sources and Effective whitelist, each with its count; the tab is part of the
// route. The whitelist's is every entry Zoraxy holds (opts.entries, null when
// not known); beside it, amber, the entries to review, drawn only once the
// entries view has said and only when there is something to review.
// opts.gone: Zoraxy no longer lists the rule, so it has no whitelist: that
// tab is disabled (no link) and Sources is the one shown.
function renderRuleTabs(ruleId, tab, sources, toReview, opts) {
    const gone = !!(opts && opts.gone);
    const tabLink = (t, label, count, review) => {
        const active = (tab === "whitelist" && !gone ? "whitelist" : "sources") === t;
        if (gone && t === "whitelist") {
            return '<a class="item disabled" role="tab" aria-selected="false" aria-disabled="true">' + label + "</a>";
        }
        return '<a class="item' + (active ? " active" : "") + '" role="tab" aria-selected="' + active + '" href="' +
            rpEsc(rpHref({ kind: "rule", id: ruleId, tab: t })) + '" data-focus="tab:' + t + '">' + label +
            (count == null ? "" : ' <span class="ui mini label">' + rpEsc(count) + "</span>") +
            (review > 0 ? ' <span class="ui mini orange label" title="' + rpEsc(review) + ' to review">' + rpEsc(review) +
                '<span class="srOnly"> to review</span></span>' : "") + "</a>";
    };
    return '<div class="ui secondary pointing menu ruleTabs" role="tablist">' +
        tabLink("sources", "Sources", sources, 0) +
        tabLink("whitelist", "Effective whitelist", opts && opts.entries, toReview) +
        "</div>";
}

// --- how the sync works -----------------------------------------------------------

// The text the old "How the sync works" <details> held, unchanged; the help
// button in the header opens it in the dialog. Literals only.
function renderHowto() {
    return '<div class="ui bulleted list">' +
        '<div class="item">Each FQDN\'s A/AAAA records are resolved every interval and added to the whitelist, tagged <code>fqdn-sync:&lt;fqdn&gt;</code>.</div>' +
        '<div class="item">Fail-closed for FQDNs: if a name stops resolving, its IPs are removed once the grace window expires.</div>' +
        '<div class="item">An FQDN resolving into a never-authorise range (e.g. <code>192.0.2.1</code>) is treated as offline: nothing is whitelisted and its previous IP is removed at once. A provider prefix or a static address that overlaps one is refused and revoked, and the row is marked blocked.</div>' +
        '<div class="item">Manually-added whitelist entries are never touched.</div>' +
        '<div class="item">A provider\'s published ranges are refetched on their own slower timer and added the same way, tagged <code>fqdn-sync:&lt;provider&gt;</code>.</div>' +
        '<div class="item">A static address is authorised directly, with no lookup behind it, tagged <code>fqdn-sync:static</code>, and checked against the never-authorise list every cycle, so a range added to that list later blocks and revokes it too.</div>' +
        '<div class="item">If a provider list cannot be fetched, the ranges it already holds stay authorised and the row is marked stale — a fetch failure never revokes access. If none are held yet, the row is marked failed and nothing is authorised for it.</div>' +
        "</div>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        ruleMissingHTML, ruleGoneFromZoraxy, RULE_GONE_TEXT, statusMessage, applyStatusMessage,
        classifySource, noteEnabled, noteFieldAfterInput, addRequest, attachLabel, attachEmptyLabel, ruleHeaderSummary, ruleSyncMessages, renderPageHeading, renderSyncMessages, renderRuleHeading, renderRuleTabs, renderHowto,
    };
}
