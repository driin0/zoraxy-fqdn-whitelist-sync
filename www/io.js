// FQDN Whitelist Sync — the Import / export page: the export URLs and the
// download, the three import steps and the report of an import's preview.
//
// Pure functions, like copy.js: they return plain data or HTML strings, so
// node can run them from the Go tests. ioDownload is the one exception, and it
// takes the window it works on, so node hands it a fake one.
//
// An import file is untrusted input. Every value drawn from it — names, ids,
// addresses, notes, the file's own name — goes through esc(), and the server
// validates it again: what this file reads of it only fills the pickers.
//
// In the browser html.js, preview.js and selects.js are globals loaded before
// this file; under node they are required.

const ioNode = typeof module !== "undefined" && module.exports;
const ioHtml = ioNode ? require("./html.js") : null;
const ioPrev = ioNode ? require("./preview.js") : null;
const ioSel = ioNode ? require("./selects.js") : null;
const ioSelectHTML = o => (ioSel ? ioSel.selectHTML : selectHTML)(o);
const ioEsc = s => (ioHtml ? ioHtml.esc : esc)(s);
const ioP = name => (ioPrev ? ioPrev[name] : globalThis[name]);
const ioSet = ioNode ? require("./settings.js") : null;
const ioCopy = ioNode ? require("./copy.js") : null;
const ioC = name => (ioCopy ? ioCopy[name] : globalThis[name]);

// --- export -----------------------------------------------------------------

// The export route of a scope: "all", "templates" (every template, or one and
// every template it reaches with template_id), "rule" (with rule_id).
function exportURL(scope, ids) {
    const x = ids || {};
    let url = "./api/export?scope=" + encodeURIComponent(scope);
    if (x.rule_id) url += "&rule_id=" + encodeURIComponent(x.rule_id);
    if (x.template_id) url += "&template_id=" + encodeURIComponent(x.template_id);
    return url;
}

// The rule ⋯'s Export this rule: only a rule the configuration holds can be
// exported (the server refuses any other), and a refused download in the
// parent document would only show a failed file, so it is said here instead.
function exportRuleRequest(ruleId, cfgRule) {
    if (!cfgRule) return { error: "this rule has no sources to export yet" };
    return { url: exportURL("rule", { rule_id: ruleId }) };
}

// What One rule… offers: the rules the configuration holds, named as Zoraxy
// names them, by id when it gives no name.
function exportRuleChoices(cfgRules, rules) {
    return (cfgRules || []).map(c => {
        const r = (rules || []).find(x => x.id === c.rule_id);
        return { id: c.rule_id, name: (r && r.name) || c.rule_id };
    });
}

// Zoraxy mounts the panel in a frame with
// sandbox="allow-scripts allow-same-origin" and no allow-downloads, so a
// download begun inside the frame is blocked, silently. allow-same-origin
// makes the parent document reachable, and it is not sandboxed: the link is
// made and clicked there. download="" keeps the server's filename and stops a
// refused export from navigating Zoraxy's own page. If the parent is out of
// reach the frame navigates instead, which at least fails visibly.
function ioDownload(url, win) {
    const w = win || window;
    const absolute = new URL(url, w.location.href).href;
    try {
        const doc = w.parent.document;
        const a = doc.createElement("a");
        a.href = absolute;
        a.setAttribute("download", "");
        a.style.display = "none";
        doc.body.appendChild(a);
        a.click();
        doc.body.removeChild(a);
        return true;
    } catch (e) {
        w.location.href = absolute;
        return false;
    }
}

// A refused export is said in the panel: a download through the parent
// document would only show a failed file there. get (apiGet) asks the same
// route with check=1, answered in JSON; download (ioDownload) runs only when
// the export would be given, report gets the server's refusal.
function exportChecked(url, get, download, report) {
    get(url + "&check=1", function () { download(url); }, function (err) {
        if (err) report(err);
    });
}

// --- import: the file -----------------------------------------------------------

// The server refuses a larger body; the panel refuses the file before it is
// read or sent, with a sentence that says what most likely happened.
const IMPORT_MAX_BYTES = 1048576;

function importFileRefusal(size) {
    if (!(size > IMPORT_MAX_BYTES)) return null;
    return "that file is " + Math.round(size / 1024) + " KB; an export is a few kilobytes, so this is very likely the wrong file";
}

// What the pickers need from the file: its scope and its rules ({id, name}).
// Only what cannot be an export at all is refused here, in the server's
// words; the version, the schema and every value are the server's to check
// at the preview.
function readImportInfo(text) {
    let f;
    try {
        f = JSON.parse(String(text == null ? "" : text).replace(/^\uFEFF/, ""));
    } catch (e) {
        return { error: "the file is not valid JSON" };
    }
    if (!f || typeof f !== "object" || Array.isArray(f) || f.format !== "fqdn-whitelist-sync-export") {
        return { error: "the file is not an fqdn-whitelist-sync export" };
    }
    const rules = (Array.isArray(f.rules) ? f.rules : [])
        .filter(r => r && typeof r.rule_id === "string" && r.rule_id !== "")
        .map(r => ({ id: r.rule_id, name: typeof r.name === "string" ? r.name : "" }));
    return { scope: typeof f.scope === "string" ? f.scope : "", rules: rules, error: null };
}

// The server imports the global settings only from a file of scope all, with
// either choice (templates or one rule): the checkbox is offered only then.
function importSettingsEnabled(info, scope) {
    return !!(info && info.scope === "all" && (scope === "rule" || scope === "templates"));
}

// What the preview sends for the steps' state, or null while it is
// incomplete. The target is always the operator's choice, never matched.
function importParams(st) {
    const s = st || {};
    let p;
    if (s.scope === "templates") p = { scope: "templates" };
    else if (s.scope === "rule" && s.fromRule && s.target) p = { scope: "rule", from_rule: s.fromRule, rule_id: s.target };
    else return null;
    if (s.withSettings && importSettingsEnabled(s.info, s.scope)) p.with_settings = "1";
    return p;
}

// The confirmation sends the preview's parameters with its revision, the
// hash of the file it analysed and the hash of the choices it was taken with
// (a confirmation with other choices is refused). The panel never computes
// either hash.
function importConfirmParams(params, preview) {
    return Object.assign({}, params, { revision: preview.revision, file_hash: preview.file_hash, params_hash: preview.params_hash });
}

// The form, as multipart: every field a string, the file's text last. FD is
// the FormData constructor (the global by default).
function importFormData(params, text, FD) {
    const F = FD || FormData;
    const fd = new F();
    Object.keys(params || {}).forEach(k => fd.append(k, String(params[k])));
    fd.append("file", String(text == null ? "" : text));
    return fd;
}

function setSize(s) {
    const x = s || {};
    return (x.templates || []).length + (x.fqdns || []).length + (x.providers || []).length + (x.static || []).length;
}

// Whether confirming would change anything: a template added or copied, a
// source added to the rule, or a setting that takes a different value.
// Import waits for one.
function importChanges(preview) {
    const r = preview && preview.import;
    if (!r) return false;
    if ((r.templates || []).some(t => t.outcome === "added" || t.outcome === "copied")) return true;
    if (r.rule && setSize(r.rule.added) > 0) return true;
    return (r.settings || []).some(s => !s.skipped && s.current !== s.file);
}

// --- import: the report -------------------------------------------------------------


const SETTING_LABELS = {
    interval_seconds: "Refresh every",
    dns_servers: "DNS servers",
    grace_seconds: "Keep last known IPs for",
    unroutable_cidrs: "Never authorise",
    provider_interval_seconds: "Refetch ranges every",
};

const LIST_SETTINGS = ["dns_servers", "unroutable_cidrs"];

// A setting's value: the periods are in seconds, as the settings page has them.
function settingValue(name, v) {
    if (v === "" || v == null) return '<span class="muted">(empty)</span>';
    return ioEsc(v) + (/_seconds$/.test(name) && /^\d+$/.test(v) ? (v === "1" ? " second" : " seconds") : "");
}

// What an imported setting changes: a period as before → after, a list as
// the values that come and go only (the never-authorise list is long, and
// two copies of it hid the one that differed).
function settingChangeHTML(s) {
    if (LIST_SETTINGS.indexOf(s.name) < 0) {
        const before = settingValue(s.name, s.current), after = settingValue(s.name, s.file);
        const unit = / seconds?$/;
        return (unit.test(after) ? before.replace(unit, "") : before) + " → " + after;
    }
    const values = v => String(v == null ? "" : v).split(", ").filter(x => x !== "");
    const was = values(s.current), will = values(s.file);
    const added = will.filter(v => was.indexOf(v) < 0), gone = was.filter(v => will.indexOf(v) < 0);
    // The order counts for DNS servers: the first one is asked first.
    if (added.length + gone.length === 0) return "same values, in this order: " + ioEsc(will.join(", "));
    return added.map(v => "+ " + ioEsc(v)).concat(gone.map(v => "− " + ioEsc(v))).join(", ") +
        (will.length === 0 ? ' <span class="muted">— left empty</span>' : "");
}

// The one line of a review with nothing to import. picks: the file's rule
// has sources to tick, and none of those ticked is new here.
function nothingToImportText(skipped, picks) {
    return "<b>Nothing to import.</b> " + (picks ? "No new source is ticked."
        : skipped ? "What the file adds was skipped: see below."
        : "Everything chosen from this file is already here.");
}

const ioPlural = (n, one, many) => (ioHtml ? ioHtml.plural : plural)(n, one, many);

const KIND_ROWS = [["FQDN", "FQDNs"], ["Static", "Statics"], ["Provider", "Providers"], ["Template", "Templates"]];

// One cell of the rule's table: the items of one kind, each on its line.
function kindCell(items, kind, mark) {
    return items.filter(i => i.kind === kind).map(i =>
        "<div>" + (mark ? mark + " " : "") + ioEsc(i.text) + (i.note ? ' <span class="muted">· ' + ioEsc(i.note) + "</span>" : "") + "</div>").join("");
}

// renderImportReport draws an import preview: the whitelist effect first
// (preview.js renderPreview), or one line when there is nothing to import;
// then only what the import changes: the templates added or copied, the
// rule's sources in three columns by kind, the note conflicts, the settings;
// then the skipped values and the notes shortened. What is identical is
// counted, and listed under a fold.
// opts: ruleName, templateName, providerName (as previewNames gives them),
// picks (nothingToImportText), and directTemplates, the file ids the imported
// rule names itself: any other template listed came because an imported
// template uses it, and says so.
function renderImportReport(preview, opts) {
    const o = opts || {};
    const rep = (preview && preview.import) || {};
    const templates = rep.templates || [];
    const settings = rep.settings || [];
    const rule = rep.rule;
    const skipped = (rep.skipped || []).concat((rule && rule.skipped) || []);
    // Templates by their id after the import: a copy's new id is not in the
    // state yet, so the report names it.
    const named = importedTemplateNames(templates, o.templateName);
    const names = Object.assign({}, o, { templateName: id => named[id] || (o.templateName ? o.templateName(id) : id) || id });
    // Emptying the never-authorise list comes before everything else, as the
    // settings page asks about it on its own.
    const unroutable = settings.find(s => s.name === "unroutable_cidrs");
    const clears = !!unroutable && !unroutable.skipped && unroutable.current !== "" && unroutable.file === "";
    const moves = ((preview && preview.rules) || []).length > 0;
    const nothing = !importChanges(preview) && !moves;
    let html = '<div class="importReport">' +
        (clears ? ioP("outcomeBox")("change", ioEsc(ioSet ? ioSet.CLEARING_UNROUTABLE_TEXT : CLEARING_UNROUTABLE_TEXT)) : "") +
        '<div class="importEffect">' + (o.noneTicked ? "" : nothing
        ? ioP("outcomeBox")("same", nothingToImportText(skipped.length > 0 || settings.some(s => s.skipped), o.picks))
        : ioP("renderPreview")(Object.assign({}, preview, { copy: null }), Object.assign({ op: "import" }, names))) + "</div>";

    const direct = Array.isArray(o.directTemplates) ? o.directTemplates : null;
    const pulledIn = t => direct && direct.indexOf(t.file_id) < 0 ? ' <span class="muted">· used by another imported template</span>' : "";
    const sameTemplates = templates.filter(t => t.outcome === "identical");
    const newTemplates = templates.filter(t => t.outcome !== "identical");
    if (newTemplates.length > 0) {
        html += "<div><b>Templates (" + newTemplates.length + ")</b>" +
            (direct ? ' <span class="muted">— the rule\'s, and every template they use</span>' : "") + "</div><ul>" +
            newTemplates.map(t => "<li>" + ioEsc(t.name) + ' <span class="muted">— ' +
                ioEsc(t.outcome + (t.new_name ? " as «" + t.new_name + "»" : "")) + "</span>" + pulledIn(t) + "</li>").join("") + "</ul>";
    }

    let sameTable = "";
    const ruleAdds = !!rule && setSize(rule.added) > 0;
    if (rule) {
        const items = set => ioP("copySetItems")(set, names);
        // In both: the target's note, which is the one kept (note_conflicts
        // says which of the file's was dropped).
        const keptNote = {};
        (rule.note_conflicts || []).forEach(c => { keptNote[c.kind + ":" + c.value] = c.kept; });
        const here = rule.already_present || {};
        const withKept = (kind, list, value) => (list || []).map(e => {
            const key = kind + ":" + value(e);
            return Object.prototype.hasOwnProperty.call(keptNote, key) ? Object.assign({}, e, { note: keptNote[key] }) : e;
        });
        const present = Object.assign({}, here, {
            fqdns: withKept("fqdn", here.fqdns, e => e.name), static: withKept("static", here.static, e => e.cidr),
        });
        const added = items(rule.added), kept = items(rep.kept), both = items(present);
        const table = '<div class="tableScroll"><table class="ui unstackable basic celled compact table importRuleTable"><thead><tr>' +
            '<th scope="col">Kind</th><th scope="col">Only in the file · added</th><th scope="col">Only here · kept</th><th scope="col">In both</th>' +
            "</tr></thead><tbody>" + KIND_ROWS.map(k =>
            "<tr><td><b>" + k[1] + "</b></td><td>" + kindCell(added, k[0], "+") + "</td><td>" + kindCell(kept, k[0], "") +
                "</td><td>" + kindCell(both, k[0], "") + "</td></tr>").join("") + "</tbody></table></div>";
        // With a pick list above, the table would only repeat what is ticked.
        if (added.length > 0 && !o.picks) html += table;
        else {
            if (added.length + kept.length + both.length > 0) sameTable = table;
            if (!nothing && added.length === 0) html += "<p><b>Nothing to add to the rule.</b></p>";
        }
        html += ioP("noteConflictsHTML")(rule.note_conflicts);
    }

    const label = s => ioEsc(SETTING_LABELS[s.name] || s.name);
    const sameSettings = settings.filter(s => !s.skipped && s.current === s.file);
    const shownSettings = settings.filter(s => s.skipped || s.current !== s.file);
    if (shownSettings.length > 0) {
        html += "<div><b>Global settings</b></div><ul>" + shownSettings.map(s => '<li class="importDiff">' + label(s) + ": " + (s.skipped
            ? '<span class="muted">not imported — ' + ioEsc(s.skipped) + "</span> (" + settingValue(s.name, s.file) + ")"
            : settingChangeHTML(s)) + "</li>").join("") + "</ul>";
    }

    html += ioP("skippedHTML")(skipped);
    html += ioP("shortenedHTML")((rep.shortened_notes || []).concat((rule && rule.shortened_notes) || []));

    const counts = [];
    if (sameTemplates.length > 0) counts.push(ioPlural(sameTemplates.length, "template", "templates"));
    if (sameSettings.length > 0) counts.push(ioPlural(sameSettings.length, "setting", "settings"));
    const same = sameTemplates.map(t => "<li>" + ioEsc(t.name) + pulledIn(t) + "</li>")
        .concat(sameSettings.map(s => '<li class="importDiff">' + label(s) + ": " + settingValue(s.name, s.current) + "</li>"));
    if (same.length > 0) html += importFold("same", "Already identical: " + counts.join(" and "), "<ul>" + same.join("") + "</ul>");
    if (sameTable) html += importFold("rule", ruleAdds ? "The file's rule and the one here, side by side" : "The rule's sources, unchanged", sameTable);
    return html + "</div>";
}

// What each template is called after the import, by its id here: a copy's new
// id is not in the state yet, so the report names it; one already identical
// here keeps the name it has here, which may not be the file's.
function importedTemplateNames(templates, templateName) {
    const named = {};
    (templates || []).forEach(t => {
        named[t.id] = (t.outcome === "identical" && templateName && templateName(t.id)) || t.new_name || t.name;
    });
    return named;
}

function importFold(key, summary, body) {
    return '<details class="importSame"><summary data-focus="io:fold-' + key + '">' + summary + "</summary>" + body + "</details>";
}

// The line beside Import: per rule whose whitelist moves, the addresses added
// and removed and the total before → after. A rule listed only because the
// settings touch every rule, with nothing added or removed, is left out.
// Empty when no rule changes: the report above already says so.
function importEffectSummary(preview, ruleName) {
    const rules = ((preview && preview.rules) || []).filter(r => (r.added || []).length + (r.removed || []).length > 0);
    if (rules.length === 0) return "";
    return rules.map(r => {
        const added = (r.added || []).length, removed = (r.removed || []).length;
        const after = r.entries_after == null ? 0 : r.entries_after;
        const name = (ruleName && ruleName(r.rule_id)) || r.rule_id;
        return name + ": +" + added + (added === 1 ? " address" : " addresses") + ", " +
            (removed === 0 ? "none removed" : removed + " removed") + ", " + (after - added + removed + (r.pending_removals || []).length) + " → " + after + " entries";
    }).join("; ");
}

// --- import: the steps' state -------------------------------------------------------------
//
// Each transition returns a new state; app.js keeps the current one. Every
// request carries the seq it was sent under, and an answer applies only while
// the seq is still the state's: any pick, Back or new file bumps it, so a late
// answer to an earlier choice is dropped, never shown under the new one.

// A changed pick in step 2 is a different import: any preview of the old one,
// in flight or answered, is gone.
function importPick(st, picks) {
    return Object.assign({}, st, picks, { seq: st.seq + 1, busy: false, preview: null, params: null, error: "", pick: null, pickPending: false, stale: false });
}

// Step 2 → 3 begins: null while the picks are incomplete or a request runs.
// The params are frozen here: the review and the confirmation use them, not
// the live picks.
function importPreviewStart(st) {
    const params = importParams(st);
    if (!params || st.busy) return null;
    const seq = st.seq + 1;
    return { st: Object.assign({}, st, { seq: seq, busy: true, error: "", pick: null, pickPending: false, stale: false }), seq: seq, params: params };
}

// The preview's answer, for the request sent under seq: the state unchanged
// when it is stale, step 3 with the params it was taken with otherwise. pick
// ({items, sel}, copy.js pickItems and pickDefault) lists a rule's sources
// to choose from; its ticks are previewed by importPickChanged and
// importPickAnswer.
function importPreviewAnswer(st, seq, params, preview, directTemplates, pick) {
    if (seq !== st.seq) return st;
    return Object.assign({}, st, { busy: false, step: 3, params: params, preview: preview, stale: false,
        directTemplates: params.scope === "rule" ? (directTemplates || []) : [],
        pick: params.scope === "rule" ? (pick || null) : null, pickPending: false });
}

// The ticks changed: the preview on screen no longer says what Import would
// save, so Import waits for the pick's own preview (a new seq drops any
// answer to an earlier pick).
function importPickChanged(st) {
    return Object.assign({}, st, { seq: st.seq + 1, pickPending: true, pickFailed: false, error: "" });
}

// The pick's preview failed: the review says why, and its button previews
// the pick again (never a dead Import).
function importPickFailed(st, err) {
    return Object.assign({}, st, { pickPending: false, pickFailed: true, error: err || "Preview failed" });
}

// What a 409 to Import means: the file itself changed ("restart", back to
// step 1), or the configuration moved under the preview ("review": Review
// again, with the same file and the same ticks).
const IMPORT_FILE_CHANGED = "the file changed since the preview — review it again";

function importConflict(err) {
    return err === IMPORT_FILE_CHANGED ? "restart" : "review";
}

// The review is stale: its Import becomes Review again, and the reason is
// said under it. A new seq drops any answer still in flight.
function importStale(st, err) {
    return Object.assign({}, st, { seq: st.seq + 1, busy: false, stale: true, pickPending: false, error: err || "" });
}

// The pick's preview, for the request sent under seq: Import now sends its
// params.
function importPickAnswer(st, seq, params, preview) {
    if (seq !== st.seq) return st;
    // A fresh preview of the pick is under the current revision: a stale
    // review is current again.
    return Object.assign({}, st, { params: params, preview: preview, pickPending: false, pickFailed: false, stale: false });
}

// --- import: the steps -------------------------------------------------------------------

// The options of a rule picker (selectHTML's): "name (id)" for each rule
// (names are not unique, ids are), the id alone when it has no other name.
function ruleOptions(choices) {
    return (choices || []).map(c => ({ value: c.id, text: c.name && c.name !== c.id ? c.name + " (" + c.id + ")" : c.id }));
}

// The export's rule picker, drawn into #exportRuleSlot by the poll (app.js
// renderIOPage) and read through #exportRuleSelect.
function exportRuleSelectHTML(choices, selected) {
    return ioSelectHTML({ id: "exportRuleSelect", cls: "exportRuleSelect", focus: "io:export-rule-pick", label: "Rule to export",
        placeholder: "Choose a rule…", options: ruleOptions(choices), value: selected });
}

// The three steps above the import's body: each done one with what was chosen.
function renderImportSteps(st) {
    const s = st || {};
    const step = s.step || 1;
    const chip = (n, label, done) => {
        const current = n === step;
        // Not a Semantic label: Zoraxy's dark sheet fills every .ui.basic.label
        // with its highlight, and the three chips looked alike.
        return '<li class="importStep' + (current ? " current" : "") + '"' + (current ? ' aria-current="step"' : "") + ">" +
            (n < step ? '<i class="check icon"></i>' : n + " ") + ioEsc(n < step ? done : label) + "</li>";
    };
    const scope = step === 3 && s.params ? s.params.scope : s.scope;
    return '<ol class="importSteps">' +
        chip(1, "File", s.fileName || "") +
        chip(2, "What to import", scope === "rule" ? "One rule" : "Templates") +
        chip(3, "Review", "") + "</ol>";
}

// The server's words start in lower case; the box starts a sentence.
function errorHTML(err) {
    if (!err) return "";
    const text = String(err);
    return '<div class="ui warning message importError" role="alert">' + ioEsc(text.charAt(0).toUpperCase() + text.slice(1)) + "</div>";
}

// The body of the step st.step. ctx: targets ([{id, name}], this instance's
// rules) for step 2; ruleName, templateName, providerName for step 3. Drawn
// on the operator's actions only, never by the poll.
function renderImportBody(st, ctx) {
    const s = st || {};
    const c = ctx || {};
    if (s.step === 2) return renderImportScope(s, c);
    if (s.step === 3) return renderImportReview(s, c);
    return '<p>Choose an export of this plugin. It is merged into this configuration: no source here is removed, ' +
        "the global settings change only if you tick them, and nothing is saved before you review it.</p>" +
        '<button class="ui basic button importChooseBtn" type="button" data-focus="io:choose"><i class="file outline icon"></i> Choose a file…</button>' +
        errorHTML(s.error);
}

function renderImportScope(s, c) {
    const info = s.info || { rules: [] };
    const hasRules = (info.rules || []).length > 0;
    const radio = (value, label, hint, disabled) =>
        '<div class="field"><label class="importChoice"><input type="radio" name="importScope" class="importScope" value="' + value + '"' +
        ' data-focus="io:scope-' + value + '"' + (s.scope === value ? " checked" : "") + (disabled || s.busy ? " disabled" : "") + "> " +
        label + ' <span class="muted">— ' + hint + "</span></label></div>";
    let html = '<div class="ui form importScopeForm">' +
        '<div class="muted">From <b>' + ioEsc(s.fileName) + "</b></div>" +
        '<div class="grouped fields"><label>What to import</label>' +
        radio("templates", "Templates", "every template in the file, merged by id", false) +
        radio("rule", "One rule", hasRules ? "onto a rule you choose; the templates it uses come with it" : "the file holds no rule", !hasRules) +
        "</div>";
    if (s.scope === "rule") {
        const fileRules = (info.rules || []).map(r => ({ id: r.id, name: r.name }));
        html += '<div class="field">' +
            ioSelectHTML({ id: "importFromRule", cls: "importFromRule", focus: "io:from-rule", label: "Rule from the file", withLabel: true,
                placeholder: "Choose a rule of the file…", options: ruleOptions(fileRules), value: s.fromRule, disabled: s.busy }) + "</div>" +
            '<div class="field">' +
            ioSelectHTML({ id: "importTarget", cls: "importTarget", focus: "io:target", label: "Onto this rule", withLabel: true,
                placeholder: "Choose a rule here…", options: ruleOptions(c.targets || []), value: s.target, disabled: s.busy }) +
            '<div class="muted">Merged: nothing on it is removed, and its notes are kept.</div></div>';
    }
    const enabled = importSettingsEnabled(info, s.scope);
    html += '<div class="field"><label class="importChoice"><input type="checkbox" class="importWithSettings" data-focus="io:settings"' +
        (enabled && s.withSettings ? " checked" : "") + (enabled && !s.busy ? "" : " disabled") + "> Also import global settings</label>" +
        '<div class="muted">Includes the never-authorise list, which decides what can ever be authorised.</div>' +
        (enabled ? "" : '<div class="muted">' + (info.scope === "all"
            ? "Choose what to import first."
            : "This file carries none: only a full export does.") + "</div>") + "</div>";
    html += '<div class="importActions">' +
        '<button class="ui basic button importBackBtn" type="button" data-focus="io:back"' + (s.busy ? " disabled" : "") + ">Back</button>" +
        '<button class="ui basic' + (s.busy ? " loading" : "") + ' button importPreviewBtn" type="button" data-focus="io:review"' + (importParams(s) ? "" : " disabled") +
        (s.busy ? " disabled" : "") + '><i class="eye icon"></i> Review</button></div></div>' + errorHTML(s.error);
    return html;
}

// The headline names what the preview was taken with (s.params), which is
// what Import sends: never the live picks.
function renderImportReview(s, c) {
    const p = s.preview;
    const info = s.info || { rules: [] };
    const params = s.params || {};
    let what;
    if (params.scope === "rule") {
        const fr = (info.rules || []).find(r => r.id === params.from_rule);
        const target = (c.ruleName && c.ruleName(params.rule_id)) || params.rule_id;
        what = "Rule <b>" + ioEsc((fr && fr.name) || params.from_rule) + "</b> from the file → onto <b>" + ioEsc(target) + "</b>" +
            ' <span class="muted">— merged, nothing on it is removed</span>';
    } else {
        what = "The templates of <b>" + ioEsc(s.fileName) + "</b>" + ' <span class="muted">— merged by id</span>';
    }
    const changes = importChanges(p);
    const listed = s.pick && s.pick.items && s.pick.items.length > 0 ? s.pick : null;
    // A rule with nothing to pick (every row already here, or coming with
    // it) shows no list, whose boxes would tick nothing, and Import's gate is
    // the change itself.
    const pick = listed && listed.items.some(ioC("pickable")) ? listed : null;
    const confirm = pick ? ioC("pickConfirm")("import", pick.items, pick.sel) : { label: "Import", enabled: true, reason: "" };
    // With nothing ticked the last preview is of sources no longer chosen.
    const noneTicked = !!pick && !confirm.enabled;
    const ready = changes && confirm.enabled && !s.pickPending && !s.busy;
    const pickHTML = pick
        ? '<div class="importPick"><div><b>Sources of the rule</b> <span class="muted">— untick what should not come over; ' +
            "the templates it uses always come with it</span></div>" + ioC("pickListHTML")("importpick", pick.items, pick.sel, !!s.busy) + "</div>"
        : "";
    return '<div class="importWhat">' + what + "</div>" + pickHTML +
        (s.pickPending ? '<div class="muted importPickPending">Previewing the selection…</div>' : "") +
        renderImportReport(p, Object.assign({}, c, { picks: !!pick, noneTicked: noneTicked,
            directTemplates: params.scope === "rule" ? (s.directTemplates || []) : null })) +
        '<div class="importFooter"><span>' + (noneTicked ? "" : ioEsc(importEffectSummary(p, c.ruleName))) + "</span>" +
        '<div class="importActions">' +
        '<button class="ui basic button importBackBtn" type="button" data-focus="io:back"' + (s.busy ? " disabled" : "") + ">Back</button>" +
        (s.pickFailed && !s.stale
            ? '<button class="ui basic button importPickRetryBtn" type="button" data-focus="io:pick-retry"' + (s.busy ? " disabled" : "") +
                '><i class="redo icon"></i>Preview again</button>'
            : s.stale
            ? '<button class="ui green' + (s.busy ? " loading" : "") + ' button importReviewAgainBtn" type="button" data-focus="io:review-again"' +
                (s.busy ? " disabled" : "") + ">Review again</button>"
            : '<button class="ui green' + (s.busy ? " loading" : "") + ' button importConfirmBtn" type="button" data-focus="io:import"' +
                (confirm.enabled ? "" : ' title="' + ioEsc(confirm.reason) + '"') +
                (ready ? "" : " disabled") + ">" + ioEsc(confirm.label) + "</button>") +
        "</div></div>" + errorHTML(s.error);
}

// The file rule's own template references, for the closure label: read from
// the file's text (the pickers' info keeps only ids and names).
function fileRuleTemplates(text, ruleId) {
    try {
        const f = JSON.parse(String(text == null ? "" : text).replace(/^\uFEFF/, ""));
        const r = (f && Array.isArray(f.rules) ? f.rules : []).find(x => x && x.rule_id === ruleId);
        return r && Array.isArray(r.templates) ? r.templates.filter(x => typeof x === "string") : [];
    } catch (e) {
        return [];
    }
}

if (ioNode) {
    module.exports = {
        exportURL, exportRuleRequest, exportRuleChoices, ioDownload, exportChecked,
        IMPORT_MAX_BYTES, importFileRefusal, readImportInfo, importSettingsEnabled, importParams, importConfirmParams,
        importFormData, importChanges, renderImportReport, importedTemplateNames, importEffectSummary,
        importPick, importPreviewStart, importPreviewAnswer, importPickChanged, importPickAnswer,
        IMPORT_FILE_CHANGED, importConflict, importStale, importPickFailed,
        ruleOptions, exportRuleSelectHTML, renderImportSteps, renderImportBody, fileRuleTemplates,
    };
}
