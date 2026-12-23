// FQDN Whitelist Sync — the template page: laid out like the rule page, with
// the rules the template reaches in place of the rule's tabs.
//
// Pure functions, like rulepage.js: they take what /api/state and /api/rules
// answer and return plain data or HTML strings, so node can run them from the
// Go tests. Template and rule names, FQDNs, notes, ids and the server's
// refusals are drawn through esc(); ids reach a href URI-encoded through
// routeHref. Every focusable element carries a data-focus key, so app.js can
// put the focus back after the poll redraws (drawKeepingFocus).
//
// In the browser html.js, selection.js, nav.js, templates.js, sources.js and
// rulepage.js are globals loaded before this file; under node they are required.

const tpDeps = (typeof module !== "undefined" && module.exports)
    ? Object.assign({}, require("./html.js"), require("./selection.js"), require("./nav.js"), require("./templates.js"), require("./sources.js"), require("./rulepage.js"))
    : null;
const tpSelCell = (t, k, sel, c, n) => (tpDeps ? tpDeps.selCellHTML : selCellHTML)(t, k, sel, c, n);
const tpSelKey = (k, v) => (tpDeps ? tpDeps.sourceSelKey : sourceSelKey)(k, v);
const tpSelName = (k, n) => (tpDeps ? tpDeps.sourceSelName : sourceSelName)(k, n);
const tpEsc = s => (tpDeps ? tpDeps.esc : esc)(s);
const tpHref = r => (tpDeps ? tpDeps.routeHref : routeHref)(r);
const tpDot = l => (tpDeps ? tpDeps.dotHTML : dotHTML)(l);
const tpRuleDot = (res, cfg) => (tpDeps ? tpDeps.ruleDotFromResult : ruleDotFromResult)(res, cfg);
const tpById = (t, id) => (tpDeps ? tpDeps.templateById : templateById)(t, id);
const tpReachable = (ids, t) => (tpDeps ? tpDeps.reachableSources : reachableSources)(ids, t);
const tpReaches = (id, r, t) => (tpDeps ? tpDeps.templateReaches : templateReaches)(id, r, t);
const tpTemplateName = (id, t) => (tpDeps ? tpDeps.templateName : templateName)(id, t);
const tpProviderName = (id, a) => (tpDeps ? tpDeps.providerName : providerName)(id, a);
const tpSourceStatus = (s, r, a) => (tpDeps ? tpDeps.sourceStatus : sourceStatus)(s, r, a, undefined);
const tpAddressList = (k, i, n, e) => (tpDeps ? tpDeps.addressListHTML : addressListHTML)(k, i, n, e);
const tpRowMenu = r => (tpDeps ? tpDeps.rowMenuHTML : rowMenuHTML)(r);
const tpNoteEditor = (c, n) => (tpDeps ? tpDeps.noteEditorHTML : noteEditorHTML)(c, n);
const tpIcon = k => (tpDeps ? tpDeps.SOURCE_ICON : SOURCE_ICON)[k];
const tpNoun = k => (tpDeps ? tpDeps.SOURCE_NOUN : SOURCE_NOUN)[k];
const tpDupCount = (o, id, t) => (tpDeps ? tpDeps.ownDuplicateCount : ownDuplicateCount)(o, id, t);
const tpReachedBy = (o, t, self) => (tpDeps ? tpDeps.templatesReachedBy : templatesReachedBy)(o, t, self);
const tpUnowned = r => (tpDeps ? tpDeps.unownedErrors : unownedErrors)(r);
const tpSyncMessages = m => (tpDeps ? tpDeps.renderSyncMessages : renderSyncMessages)(m);

function tpPlural(n, one, many) { return n + " " + (n === 1 ? one : many); }

function tpRuleName(id, rules) {
    const r = (rules || []).find(x => x.id === id);
    return r && r.name ? r.name : id;
}

// --- what the template reaches ------------------------------------------------

// The Reaches chips: [{id, name, via, viaName, dot}] for every rule that
// reaches the template (templates.js templateReaches). name is Zoraxy's (the
// id when /api/rules does not know the rule); dot is the rule's sidebar dot,
// the same function the sidebar draws it with.
function templateReachChips(id, cfgRules, templates, results, rules) {
    return tpReaches(id, cfgRules, templates).map(r => {
        const cfg = (cfgRules || []).find(c => c.rule_id === r.ruleId);
        const res = (results || []).find(x => x.RuleID === r.ruleId);
        return {
            id: r.ruleId, name: tpRuleName(r.ruleId, rules),
            via: r.via, viaName: r.via ? tpTemplateName(r.via, templates) : null,
            dot: tpRuleDot(res, cfg),
        };
    });
}

// The last results of the rules that reach the template, those that say
// something: a rule with no result yet, or whose whitelist could not be read,
// has no addresses to tell.
function reachedResults(id, cfgRules, templates, results) {
    return tpReaches(id, cfgRules, templates)
        .map(r => (results || []).find(x => x.RuleID === r.ruleId))
        .filter(res => res && !res.ListFailed);
}

// The distinct addresses the sources hold across those results: what each
// rule's cycle resolved, fetched or authorised for them.
function sourcesAddresses(srcs, results, available) {
    const addrs = new Set();
    (results || []).forEach(res => {
        (srcs || []).forEach(s => tpSourceStatus(s, res, available).addrs.forEach(a => addrs.add(a)));
    });
    return Array.from(addrs);
}

// The summary line under the name: the sources the template reaches through
// any depth of nesting, each once (as the rule header counts them); their
// distinct addresses in the results of the rules it reaches, null when none
// of those rules has a result to tell (the count is then omitted, not 0); and
// how many rules it reaches.
function templateSummary(id, templates, cfgRules, results, available) {
    const srcs = tpReachable([id], templates);
    const reached = reachedResults(id, cfgRules, templates, results);
    return {
        sources: srcs.length,
        addresses: reached.length > 0 ? sourcesAddresses(srcs, reached, available).length : null,
        reaches: tpReaches(id, cfgRules, templates).length,
    };
}

// The faults under the heading: a cycle the reconciler reported on a rule
// that reaches the template, when the template is on it (the message names
// templates by name, reconciler.go flattenErrors), each once across rules.
// The depth note names no template and stays on the rules' pages, as does
// every other unowned fault.
const TP_CYCLE = /^templates form a cycle: (.+) \(each template applied once\)$/;

function templateSyncMessages(tpl, cfgRules, templates, results) {
    if (!tpl) return [];
    const seen = new Set();
    const out = [];
    tpReaches(tpl.id, cfgRules, templates).forEach(r => {
        const res = (results || []).find(x => x.RuleID === r.ruleId);
        tpUnowned(res).forEach(m => {
            const x = TP_CYCLE.exec(m.text);
            if (!x || seen.has(m.text) || x[1].split(" \u2192 ").indexOf(tpl.name) < 0) return;
            seen.add(m.text);
            out.push(m);
        });
    });
    return out;
}

// --- the heading ------------------------------------------------------------------

function renderTemplateSummary(s) {
    const parts = ["<span>" + tpPlural(s.sources, "source", "sources") + "</span>"];
    if (s.addresses !== null && s.addresses !== undefined) {
        parts.push("<span>" + tpPlural(s.addresses, "address", "addresses") + "</span>");
    }
    parts.push("<span>" + (s.reaches > 0 ? "reaches " + tpPlural(s.reaches, "rule", "rules") : "reaches no rule") + "</span>");
    return parts.join("");
}

// "Template", the name with its pencil (or, while renaming, a field with Save
// and Cancel), the summary, and the template's ⋯ (Rename, Delete). The field
// starts from the stored name; app.js leaves the heading alone while the
// operator types in it. opts.messages (templateSyncMessages) are listed under
// the summary, as a rule's are under its own.
function renderTemplateHeading(tpl, summary, opts) {
    const o = opts || {};
    const name = o.renaming
        ? '<div class="ui form tplRenameForm"><div class="intervalRow">' +
          '<input type="text" class="tplRenameInput" value="' + tpEsc(tpl.name) + '" aria-label="Template name" data-focus="tpl:renameInput">' +
          '<button class="ui basic button tplRenameSave" type="button" data-focus="tpl:renameSave"><i class="save icon"></i> Save</button>' +
          '<button class="ui basic button tplRenameCancel" type="button" data-focus="tpl:renameCancel">Cancel</button>' +
          "</div></div>"
        : '<div class="tplTitleRow"><h2 class="ui header pageTitle">' + tpEsc(tpl.name) + "</h2>" +
          '<button class="ui basic icon mini button tplRenameBtn" type="button" aria-label="Rename template" title="Rename" data-focus="tpl:rename">' +
          '<i class="pencil alternate icon"></i></button></div>';
    return '<div class="tplHead"><div class="tplHeadMain">' +
        '<div class="pageKicker muted">Template</div>' + name +
        '<div class="pageSummary">' + renderTemplateSummary(summary || { sources: 0, addresses: null, reaches: 0 }) + "</div>" +
        tpSyncMessages(o.messages) + "</div>" + tpRowMenu({ kind: "templatePage", value: tpl.id, name: tpl.name }) + "</div>";
}

// The Reaches block: one chip per rule, its sidebar dot, its name linking to
// its page, and "via <template>" when it reaches the template through another.
function renderReaches(chips) {
    const list = chips || [];
    const body = list.length === 0
        ? '<p class="muted">No rule reaches this template yet: attach it to a rule, or include it in a template a rule uses.</p>'
        : '<div class="reachChips">' + list.map(c =>
            '<a class="ui basic label reachChip" href="' + tpEsc(tpHref({ kind: "rule", id: c.id })) + '" data-focus="reach:' + tpEsc(c.id) + '">' +
            tpDot(c.dot) + tpEsc(c.name) +
            (c.viaName ? ' <span class="muted">via ' + tpEsc(c.viaName) + "</span>" : "") + "</a>").join("") + "</div>" +
          '<p class="muted">Every change here is previewed against these rules before it is saved.</p>';
    return '<div class="pageKicker muted">Reaches</div>' + body;
}

// The Reaches block before /api/state has answered: nothing to list yet.
function renderReachesLoading() {
    return '<div class="pageKicker muted">Reaches</div><p class="muted">Loading…</p>';
}

// --- the sources table ------------------------------------------------------------

// The rows: the templates it includes, then its FQDNs, providers and statics,
// each in config order, with the addresses they hold in results (the reached
// rules' results, reachedResults). A nested template's addresses are those of
// every source it reaches; a reference to one that no longer exists is
// missing, and can only be detached. As on a rule's table, a nested template
// says whether it brings one of the template's own sources (absorbable), and
// an own source whether there is a template to move it into (canMove).
function templatePageModel(tpl, templates, available, results) {
    const t = tpl || {};
    const rows = (t.templates || []).map(id => {
        const nested = tpById(templates, id);
        if (!nested) return { kind: "template", value: id, name: "unknown template " + id, missing: true, sources: 0, addrs: [] };
        const srcs = tpReachable([id], templates);
        return {
            kind: "template", value: id, name: nested.name, missing: false, sources: srcs.length, addrs: sourcesAddresses(srcs, results, available),
            absorbable: tpDupCount(t, id, templates) > 0,
        };
    });
    const canMove = tpReachedBy(t, templates, t.id).length > 0;
    const own = (kind, value, note) => rows.push({
        kind: kind, value: value, note: note || "",
        name: kind === "provider" ? tpProviderName(value, available) : value,
        addrs: sourcesAddresses([{ kind: kind, value: value, note: note }], results, available),
        canMove: canMove,
    });
    (t.fqdns || []).forEach(f => own("fqdn", f, ""));
    (t.providers || []).forEach(p => own("provider", p, ""));
    (t.static || []).forEach(s => own("static", s.cidr, s.note));
    return { id: t.id, rows: rows };
}

const TP_KIND = { fqdn: "FQDN", provider: "Provider", static: "Static" };

// The tbody: the selection cell / Source / Kind / Addresses / ⋯.
// opts.expanded holds the open address lists, keyed apart from the rule
// page's; opts.selected the keys selected (a Set), a box on the template's own
// sources and an empty cell on the templates it includes.
function renderTemplateSourcesTable(model, opts) {
    const o = opts || {};
    const rows = (model && model.rows) || [];
    const selected = o.selected || new Set();
    if (rows.length === 0) {
        return '<tr><td colspan="5"><span class="muted">This template is empty. Add an FQDN, a static address, a provider or another template above.</span></td></tr>';
    }
    return rows.map(row => {
        if (row.kind === "template") {
            const name = row.missing
                ? tpEsc(row.name) + '<div class="graceNote">No longer exists: detach it to repair the template.</div>'
                : '<a href="' + tpEsc(tpHref({ kind: "template", id: row.value })) + '" data-focus="link:' + tpEsc(row.value) + '">' + tpEsc(row.name) + "</a>";
            return '<tr class="srcRow tplRow">' + tpSelCell("template", "", false, false) +
                '<td><i class="violet clone outline icon"></i> ' + name + "</td>" +
                "<td>Template · " + (row.missing ? "not found" : tpPlural(row.sources, "source", "sources")) + "</td>" +
                "<td>" + (row.addrs.length > 0 ? tpPlural(row.addrs.length, "address", "addresses") : '<span class="muted">—</span>') + "</td>" +
                '<td class="rowActions">' + tpRowMenu(row) + "</td></tr>";
        }
        // The Kind column says Static: the line under it is the note alone.
        const editing = row.kind === "static" && o.noteEditing === row.value;
        const sub = editing ? '<div class="graceNote">' + tpNoteEditor(row.value, row.note) + "</div>"
            : row.note ? '<div class="graceNote">' + tpEsc(row.note) + "</div>" : "";
        const key = tpSelKey(row.kind, row.value);
        return '<tr class="srcRow">' + tpSelCell("template", key, true, selected.has(key), tpSelName(row.kind, row.name)) +
            '<td><i class="' + tpIcon(row.kind) + ' icon"></i> ' + tpEsc(row.name) + sub + "</td>" +
            "<td>" + TP_KIND[row.kind] + "</td>" +
            "<td>" + tpAddressList("page:" + (model.id || "") + ":" + row.kind + ":" + row.value, row.addrs, tpNoun(row.kind), o.expanded) + "</td>" +
            '<td class="rowActions">' + tpRowMenu(row) + "</td></tr>";
    }).join("");
}

// The preview a nested template row's Detach asks for: {op, params,
// endpoint, title}; null for any other row. A source's Remove goes through
// the multi-row removal (app.js openRemove), previewed too.
function templateRowRequest(kind, value, tpl, templates) {
    if (kind !== "template") return null;
    return {
        op: "detach", params: { template_id: tpl.id, id: value }, endpoint: "./api/template/detach",
        title: "Detach " + tpTemplateName(value, templates) + " from " + tpl.name,
    };
}

// --- delete -------------------------------------------------------------------------

// Who uses the template directly, as the server counts them when it refuses a
// delete (OpDeleteTemplate): the rules that apply it, then the templates that
// include it. [{kind, id, name}].
function templateReferrerItems(id, cfgRules, templates, rules) {
    return (cfgRules || []).filter(r => (r.templates || []).includes(id))
        .map(r => ({ kind: "rule", id: r.rule_id, name: tpRuleName(r.rule_id, rules) }))
        .concat((templates || []).filter(t => t.id !== id && (t.templates || []).includes(id))
            .map(t => ({ kind: "template", id: t.id, name: t.name })));
}

// The dialog of a refused delete: who uses the template, each linking to its
// page, where it can be detached; the dialog's button unpacks it instead.
// The server's in-use refusal names users by id, so when the panel can list
// them by name the list replaces it; any other refusal is shown as said.
function renderDeleteRefusal(err, referrers) {
    const refs = referrers || [];
    const inUse = /is still used/.test(String(err));
    if (refs.length === 0) return "<p>" + tpEsc(err) + "</p>";
    return (inUse ? "" : "<p>" + tpEsc(err) + "</p>") + "<p>It is still used directly by:</p><ul>" + refs.map(r =>
        '<li><a class="refusalLink" href="' + tpEsc(tpHref({ kind: r.kind, id: r.id })) + '" data-focus="ref:' + tpEsc(r.kind + ":" + r.id) + '">' +
        tpEsc(r.name) + '</a> <span class="muted">' + (r.kind === "rule" ? "rule" : "template") + "</span></li>").join("") +
        '</ul><p class="muted">Detach it from each of these, or unpack it everywhere: its sources become each one\'s own ' +
        "and it is deleted, with no whitelist change.</p>";
}

// Whether a failed delete preview is the plugin's refusal (a 4xx: in use,
// unknown), which the "Cannot delete" dialog explains, or a request that
// never got an answer from it (no answer, the proxy's 200 with an error, a
// 5xx), which the toast alone reports.
function deleteFailOpensDialog(status) {
    return status >= 400 && status < 500;
}

// The toast for the same refusal, as plain text (notify() escapes it): the
// server's in-use sentence names rules by id, so it is replaced by the names
// the dialog shows. Any other refusal, or no known user, is said as it came.
function deleteRefusalToast(err, referrers) {
    const refs = referrers || [];
    if (refs.length === 0 || !/is still used/.test(String(err))) return String(err);
    return "Cannot delete: still used by " + refs.map(r => r.name).join(", ") + ". Detach it from each, or unpack it everywhere.";
}

// Whether the poll must leave the template's heading alone: its ⋯ is open,
// or its name is being renamed. The whole rename counts, not only while the
// field has the focus: with the focus on Save or Cancel a redraw put the
// stored name back over the typed one.
// The template a rename is in progress on, after the route has changed to
// route: a rename belongs to its template's page, so leaving that page ends
// it. No route yet (null) changes nothing.
function renamingAfterRoute(renamingId, route) {
    if (!route) return renamingId;
    return route.kind === "template" && route.id === renamingId ? renamingId : null;
}

function templateHeadingBusy(s) {
    return !!s.menuOpen || (s.renamingId !== null && s.renamingId !== undefined && s.renamingId === s.tplId);
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        renamingAfterRoute, templateHeadingBusy, templateReachChips, reachedResults, templateSummary, renderTemplateHeading, renderReaches,
        templatePageModel, renderTemplateSourcesTable, templateRowRequest, templateReferrerItems, renderDeleteRefusal, deleteRefusalToast,
        deleteFailOpensDialog, templateSyncMessages, renderReachesLoading,
    };
}
