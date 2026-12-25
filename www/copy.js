// FQDN Whitelist Sync — the rule's ⋯ and the dialogs behind it: add sources
// from another rule, add another rule's manual entries as statics, save a rule
// as a template, unpack a template here or everywhere.
//
// Pure functions, like sources.js: they return plain data or HTML strings, so
// node can run them from the Go tests. Rule names and ids go through esc().
// app.js draws the HTML, runs the previews and confirms them; the report a
// preview carries is drawn by preview.js (renderCopyReport).
//
// The second half: adding or moving an owner's sources to a template, the
// removal of one source or many, absorbing the sources a template already
// brings, and the New template dialog, all in the panel's dialog.
//
// In the browser html.js, selects.js, templates.js and preview.js are globals
// loaded before this file; under node they are required.

const cpNode = typeof module !== "undefined" && module.exports;
const cpDeps = cpNode ? require("./html.js") : null;
const cpSel = cpNode ? require("./selects.js") : null;
const cpTpl = cpNode ? require("./templates.js") : null;
const cpPrev = cpNode ? require("./preview.js") : null;
const cpEsc = s => (cpDeps ? cpDeps.esc : esc)(s);
const cpRemark = f => (cpDeps ? cpDeps.fqdnRemark : fqdnRemark)(f);
const cpSelectHTML = o => (cpSel ? cpSel.selectHTML : selectHTML)(o);
const cpReachedBy = (o, t, self) => (cpTpl ? cpTpl.templatesReachedBy : templatesReachedBy)(o, t, self);
const cpSetItems = (set, o) => (cpPrev ? cpPrev.copySetItems : copySetItems)(set, o);
const cpNoteConflicts = c => (cpPrev ? cpPrev.noteConflictsHTML : noteConflictsHTML)(c);
const cpSkipped = s => (cpPrev ? cpPrev.skippedHTML : skippedHTML)(s);
const cpShortened = s => (cpPrev ? cpPrev.shortenedHTML : shortenedHTML)(s);
const cpRenderPreview = (p, o) => (cpPrev ? cpPrev.renderPreview : renderPreview)(p, o);
const cpSelMod = cpNode ? require("./selection.js") : null;
const cpS = name => (cpSelMod ? cpSelMod[name] : globalThis[name]);

// The three operations the rule's ⋯ starts: what each previews as, where its
// confirmation goes, its dialog's title and its Confirm button.
const COPY_OPS = {
    copy_sources: { endpoint: "./api/copy/sources", title: "Add sources from another rule", confirm: "Add sources" },
    copy_manual: { endpoint: "./api/copy/manual", title: "Add another rule's manual entries as statics", confirm: "Add statics" },
    template_from_rule: { endpoint: "./api/template/from-rule", title: "Save as template", confirm: "Save template" },
};

// The rule's ⋯, in the page header: Bring in (the two copies) and Reuse (save
// as template, Export this rule), as the design's Panel table places them.
// The same dropdown shell as a row's ⋯ (sources.js rowMenuHTML), so app.js
// opens and answers it the same way; its items open a dialog, never a
// confirmation inside the menu.
function ruleMenuHTML() {
    const item = (value, label, hint) => '<div class="item" data-value="' + value + '">' + cpEsc(label) +
        '<div class="muted ruleMenuHint">' + cpEsc(hint) + "</div></div>";
    return '<div class="ui icon basic floating dropdown button rowMenu ruleMenu" tabindex="0" role="button" aria-haspopup="true"' +
        ' aria-label="Rule actions" data-focus="menu:rulePage" data-kind="rulePage" data-value="" data-name="">' +
        '<i class="ellipsis horizontal icon"></i><div class="left menu">' +
        '<div class="header">Bring in</div>' +
        item("copy_sources", "Add sources from another rule…", "FQDNs, providers, statics and templates, merged") +
        item("copy_manual", "Add another rule's manual entries as statics…", "They stay manual on that rule") +
        '<div class="divider"></div><div class="header">Reuse</div>' +
        item("template_from_rule", "Save as template…", "Optionally with its manual entries") +
        item("export_rule", "Export this rule", "Its sources and the templates it uses, as a file") +
        "</div></div>";
}

// What a copy can come from: every Zoraxy rule except the one on screen
// ([{id, name}], the id when Zoraxy gives no name). Never a template: the
// panel copies between rules only.
function copyPickerChoices(rules, ruleId) {
    return (rules || []).filter(r => r.id !== ruleId).map(r => ({ id: r.id, name: r.name || r.id }));
}

// The picker of an op's dialog, then the area its preview is drawn in. A copy
// picks the source rule; Save as template a name and whether the rule's manual
// entries go with it. Preview asks api/preview; the dialog's Confirm waits for
// a preview it can confirm (copyConfirmable).
// opts.noManual leaves out Save as template's manual entries: a rule Zoraxy
// no longer has has no whitelist to read them from.
function copyDialogHTML(op, choices, opts) {
    let picker;
    if (op === "template_from_rule") {
        picker = '<div class="field"><label for="copyName">Template name</label>' +
            '<input type="text" id="copyName" class="copyName" autocomplete="off" data-focus="copy:name"></div>' +
            (opts && opts.noManual ? "" :
            '<div class="field"><label class="copyManualLabel"><input type="checkbox" class="copyWithManual" data-focus="copy:manual">' +
            " Include this rule's manual entries</label>" +
            '<div class="muted">As statics; they stay manual on this rule.</div></div>');
    } else if (!choices || choices.length === 0) {
        return '<p class="muted">No other rule to copy from.</p>';
    } else {
        picker = '<div class="field">' +
            cpSelectHTML({ id: "copyFrom", cls: "copyFrom", focus: "copy:from", label: "From", withLabel: true, placeholder: "Choose a rule…",
                options: choices.map(c => ({ value: c.id, text: c.name })), value: "" }) +
            '<div class="muted">' + (op === "copy_manual"
                ? "They stay manual there. Only addresses and CIDRs are taken, never a wildcard."
                : "Nothing is removed here, and that rule is not changed.") + "</div></div>";
    }
    return '<div class="ui form copyPicker">' + picker +
        '<button class="ui basic button copyPreviewBtn" type="button" data-focus="copy:preview"><i class="eye icon"></i> Preview</button></div>' +
        '<div class="copyPick"></div><div class="copyResult" aria-live="polite"></div>';
}

// What the preview and the confirmation of op send for the rule on screen and
// what the picker holds ({from}, or {name, withManual}); null while the
// picker is incomplete.
function copyParams(op, ruleId, picked) {
    const p = picked || {};
    if (op === "template_from_rule") {
        const name = String(p.name == null ? "" : p.name).trim();
        if (!name) return null;
        const params = { rule_id: ruleId, name: name };
        if (p.withManual) params.with_manual = "1";
        return params;
    }
    if (!p.from) return null;
    return { rule_id: ruleId, from_rule: p.from };
}

function copySetSize(s) {
    const x = s || {};
    return (x.templates || []).length + (x.fqdns || []).length + (x.providers || []).length + (x.static || []).length;
}

// Whether a preview can be confirmed: a change that would add nothing (a rule
// with no sources, manual entries all skipped) is said, never saved.
function copyConfirmable(preview) {
    return !!(preview && preview.copy) && copySetSize(preview.copy.added) > 0;
}

// The confirmation's parameters: the preview's, and the fingerprint of the
// manual entries it was built from, when it has one. revision is added by
// confirmOrReview.
function copyConfirmParams(params, preview) {
    const out = Object.assign({}, params);
    if (preview && preview.entries) out.entries = preview.entries;
    return out;
}

// Unpack here: the template's sources become the target's own (a rule,
// {rule_id}, or a parent template, {template_id}), and the target stops
// referencing it.
function unpackRequest(tplId, tplName, target, targetName) {
    return {
        op: "unpack", params: Object.assign({}, target, { id: tplId }), endpoint: "./api/template/unpack",
        title: "Unpack «" + tplName + "» into «" + targetName + "»",
    };
}

// Unpack everywhere: into every rule and template that uses it, then delete.
function unpackAllRequest(tpl) {
    return {
        op: "unpack_all", params: { id: tpl.id }, endpoint: "./api/template/unpack-all",
        title: "Unpack " + tpl.name + " everywhere",
    };
}

// A preview's Confirm says what it does when the title alone would not.
function previewConfirmLabel(op) {
    if (op === "unpack") return "Unpack here";
    if (op === "unpack_all") return "Unpack everywhere and delete";
    return "Confirm";
}

// The line above an unpack's preview: what happens to the template.
// targetName is where Unpack here moves its sources (a rule's or a parent
// template's name).
function unpackIntro(op, targetName) {
    if (op === "unpack_all") {
        return "<p>Its sources become the own sources of every rule and template that uses it, and the template is deleted.</p>";
    }
    const t = targetName ? "<b>" + cpEsc(targetName) + "</b>" : "this page";
    return "<p>Its sources become " + t + "'s own, and " + t + " stops referencing the template. " +
        "The template stays for its other users.</p>";
}

// --- sources to a template ------------------------------------------------------

// The picker's value for "make a new one": template ids are t_ and ten
// letters, so it names none.
const NEW_TEMPLATE_VALUE = "+new";

const SRC_KIND = { fqdn: "FQDN", provider: "Provider", static: "Static" };

const cpPlural = (n, one, many) => (cpDeps ? cpDeps.plural : plural)(n, one, many);

// The templates the dialog's picker offers ([{value, text}]). Add: every
// template but the owner itself (selfId, a template owner's id). Move: only
// those the owner reaches, at any depth, so its effective sources stay the
// same. Both end with New template…, after a divider. The icons are the
// sidebar's: the violet template icon, and the plus of its New template.
function templatePickerChoices(mode, owner, selfId, templates) {
    const list = mode === "move"
        ? cpReachedBy(owner, templates, selfId)
        : (templates || []).filter(t => t.id !== selfId).map(t => ({ id: t.id, name: t.name }));
    return list.map(t => ({ value: t.id, text: t.name, icon: "violet clone outline" }))
        .concat([{ value: NEW_TEMPLATE_VALUE, text: "New template…", icon: "add", divider: true }]);
}

// The refs the routes take from the dialog's sources ([{kind, value}]).
function sourceRefs(sources) {
    const out = { fqdns: [], providers: [], statics: [] };
    (sources || []).forEach(s => {
        if (s.kind === "fqdn") out.fqdns.push(s.value);
        else if (s.kind === "provider") out.providers.push(s.value);
        else if (s.kind === "static") out.statics.push(s.value);
    });
    return out;
}

function refsEmpty(refs) {
    const r = refs || {};
    return (r.fqdns || []).length + (r.providers || []).length + (r.statics || []).length === 0;
}

// The refs as form params: each list a JSON array.
function refsParams(refs) {
    const r = refs || {};
    return { fqdns: JSON.stringify(r.fqdns || []), providers: JSON.stringify(r.providers || []), statics: JSON.stringify(r.statics || []) };
}

// The sources a dialog acts on, one per line with its kind and its
// note, if it has one.
function sourceListHTML(sources) {
    return '<ul class="copyItems">' + (sources || []).map(s =>
        '<li><span class="muted">' + cpEsc(SRC_KIND[s.kind] || s.kind) + "</span> " + cpEsc(s.name) +
        (s.note ? ' <span class="muted">· ' + cpEsc(s.note) + "</span>" : "") + "</li>").join("") + "</ul>";
}

// Where a dialog acts, as its title names it: a rule by its name, a
// template as "the template <name>". owner: {name, kind}.
function ownerPhrase(owner) {
    const o = owner || {};
    return (o.kind === "template" ? "the template " : "") + (o.name || "");
}

// The dialog's title, plain text (openDialog sets it with .text()).
function toTemplateTitle(mode, sources, owner) {
    const list = sources || [];
    const what = list.length === 1 ? list[0].name : cpPlural(list.length, "source", "sources");
    return (mode === "move" ? "Move " : "Add ") + what + (owner ? " from " + ownerPhrase(owner) : "") + " to a template";
}

// The titles of the other dialogs that name where they act (plain text).
function copyTitle(op, ruleName) {
    if (op === "copy_sources") return "Add sources to " + ruleName + " from another rule";
    if (op === "copy_manual") return "Add another rule's manual entries to " + ruleName + " as statics";
    if (op === "template_from_rule") return "Save " + ruleName + " as a template";
    return (COPY_OPS[op] && COPY_OPS[op].title) || "";
}

function attachTitle(tplName, owner) {
    return owner && owner.kind === "template"
        ? "Include " + tplName + " in " + ownerPhrase(owner)
        : "Attach " + tplName + " to " + ownerPhrase(owner);
}

function absorbTitle(tplName, ownerName) {
    return "Remove from " + ownerName + " the sources " + tplName + " already brings";
}

// The New template name field: the sidebar's New template dialog and the
// picker's New template… share it, with its refusal under it (outside the
// form, which would hide a message of its own).
function newTemplateFieldHTML(value, err) {
    return '<div class="ui form newTemplateNameForm"><div class="field"><label for="newTemplateName">Template name</label>' +
        '<input type="text" id="newTemplateName" class="newTemplateName" autocomplete="off" value="' + cpEsc(value || "") + '"' +
        ' data-focus="newtemplate:name"></div></div>' +
        '<div class="newTemplateError" aria-live="polite">' + newTemplateErrorHTML(err) + "</div>";
}

// The server's refusal of a name (empty, taken, too long), escaped.
function newTemplateErrorHTML(err) {
    return err ? '<div class="ui warning message">' + cpEsc(err) + "</div>" : "";
}

// The dialog: what it does, the sources, the picker, the name field shown
// when New template… is picked (app.js shows it), and the area the report of
// Next goes in. ctx: {ownerName, sources, options}.
function toTemplateDialogHTML(mode, ctx) {
    const c = ctx || {};
    const owner = "<b>" + cpEsc(c.ownerName) + "</b>";
    const intro = mode === "move"
        ? "<p>Into a template " + owner + " uses: they leave its own list and keep applying here through the template.</p>"
        : "<p>Copied into a template: they stay in " + owner + " too, and every rule the template reaches gains them.</p>";
    return intro + sourceListHTML(c.sources) +
        '<div class="ui form toTplPicker"><div class="field">' +
        cpSelectHTML({ id: "toTplPick", cls: "toTplPick", focus: "totpl:pick", label: "Template", withLabel: true,
            placeholder: "Choose a template…", options: c.options || [], value: "" }) +
        "</div></div>" +
        '<div class="toTplNew" hidden>' + newTemplateFieldHTML("", "") +
        (mode === "move" ? '<p class="muted">A new template is attached to ' + cpEsc(c.ownerName) + ", so nothing changes here.</p>" : "") +
        "</div>" +
        '<div class="toTplResult" aria-live="polite"></div>';
}

// What Next previews and Confirm sends: {params}, {error} when New template…
// has no name (the server's own words for an empty name), or null while no
// template is picked. ownerParam is {rule_id} or {template_id}; picked is
// {to, name}.
function toTemplateParams(mode, ownerParam, sources, picked) {
    const p = picked || {};
    if (!p.to) return null;
    const params = Object.assign({}, ownerParam, { mode: mode }, refsParams(sourceRefs(sources)));
    if (p.to === NEW_TEMPLATE_VALUE) {
        const name = String(p.name == null ? "" : p.name).trim();
        if (!name) return { error: "template name is empty" };
        params.new_name = name;
    } else {
        params.to = p.to;
    }
    return { params: params };
}

// Whether a preview can be confirmed: an add that adds nothing saves
// nothing; a move always removes from the owner.
function toTemplateConfirmable(mode, preview) {
    const c = (preview && preview.copy) || null;
    if (!c) return false;
    const n = set => cpSetItems(set, {}).length;
    return mode === "move" ? n(c.added) + n(c.already_present) > 0 : n(c.added) > 0;
}

// The report Next shows. Per source: added or already there (Add), moved or
// removed here only (Move: the template had it, so it only leaves the
// owner's own list); what was skipped, and why. The statics the template
// already holds under another note, with both notes: the template's is kept,
// and a move makes it the note shown here. Then what every other rule gains
// or loses, or that none changes. ctx: {mode, ownerRule (the owner's rule id,
// null for a template), ruleName, providerName, templateName}.
function renderToTemplateReport(p, ctx) {
    const c = ctx || {};
    const rep = (p && p.copy) || {};
    const move = c.mode === "move";
    const line = (i, word) => '<li><span class="muted">' + cpEsc(i.kind) + "</span> " + cpEsc(i.text) +
        (i.note ? ' <span class="muted">· ' + cpEsc(i.note) + "</span>" : "") +
        ' <span class="toTplWord">— ' + word + "</span></li>";
    const items = cpSetItems(rep.added, c).map(i => line(i, move ? "moved" : "added"))
        .concat(cpSetItems(rep.already_present, c).map(i => line(i, move ? "removed here only" : "already there")));
    // The whitelist outcome on every rule but the owner (which keeps its
    // addresses through the template), first.
    const others = ((p && p.rules) || []).filter(r => r.rule_id !== c.ownerRule);
    const outcome = cpRenderPreview({ rules: others, no_whitelist_change: !others.some(r => (r.added || []).length + (r.removed || []).length > 0) },
        Object.assign({}, c, { op: "sources_to_template" }));
    let html = outcome + '<div class="copyReport">';
    if (items.length > 0) html += '<div><b>Sources</b></div><ul class="copyItems">' + items.join("") + "</ul>";
    html += cpSkipped(rep.skipped) + cpNoteConflicts(rep.note_conflicts) + cpShortened(rep.shortened_notes);
    return html + "</div>";
}

// --- removing one source or many ------------------------------------------------

// One confirmation for a single row and for a selection: the title names the
// source or counts them, and where they are removed from (owner: {name,
// kind}). Its preview's outcome leads the body; under it, for several
// sources, which ones (body, the preview's intro). One source has no body:
// the title already names it. {title, body, verb, count}.
function removeDialog(sources, owner) {
    const list = sources || [];
    const one = list.length === 1;
    const where = owner ? " from " + ownerPhrase(owner) : "";
    return {
        title: (one ? "Remove " + list[0].name : "Remove " + cpPlural(list.length, "source", "sources")) + where + "?",
        body: one ? "" : '<div class="outcomeLabel">The ' + list.length + " sources:</div>" + sourceListHTML(list),
        verb: "Remove",
        count: list.length,
    };
}

// --- absorbing the sources a template already brings ----------------------------

// A source in a list of notes that differ: its kind and value, since one
// value may be of two kinds only by accident and never the same source.
function noteKey(d) { return d.kind + ":" + d.value; }

// The owner's own sources the template already brings (dups, SourceRefs from
// the attach preview or api/template/duplicates) under one box, ticked: the
// whitelist does not change, the own list only gets shorter. The sources it
// brings under another note (noteDiffers) are listed apart, each with both
// notes and its own box, unticked: removing one here makes the template's
// note the one shown. listed: the plain duplicates are already listed above
// (a no-change preview's "Already a source of this rule"). ctx: {ownerName,
// templateName, providerName, listed}.
function absorbHTML(dups, noteDiffers, ctx) {
    const c = ctx || {};
    const nd = noteDiffers || [];
    const apart = new Set(nd.map(noteKey));
    const plain = (dups || []).filter(d => !apart.has(noteKey(d)));
    if (plain.length === 0 && nd.length === 0) return "";
    let html = '<div class="absorbChoices">';
    if (plain.length > 0) {
        html += '<label class="absorbChoice"><input type="checkbox" class="absorbAll" data-focus="absorb:all" checked> ' +
            "Also remove from " + cpEsc(c.ownerName) + " the " + cpPlural(plain.length, "source", "sources") + " " +
            cpEsc(c.templateName) + " already brings</label>";
        if (!c.listed) html += sourceListHTML(plain.map(d => dupSource(d, c)));
    }
    if (nd.length > 0) {
        html += "<div>Sources " + cpEsc(c.templateName) + " brings under another note: removed here, its note is the one shown.</div>" +
            nd.map(d => '<label class="absorbChoice"><input type="checkbox" class="absorbNote" data-key="' + cpEsc(noteKey(d)) + '"' +
                ' data-focus="absorb:note:' + cpEsc(noteKey(d)) + '"> ' + cpEsc(d.value) +
                ' <span class="muted">here «' + cpEsc(d.own_note) + "», in the template «" + cpEsc(d.template_note) + "»</span></label>").join("");
    }
    return html + '<p class="muted">The whitelist stays the same either way.</p></div>';
}

// A duplicate as the source lists name it.
function dupSource(d, ctx) {
    const name = d.kind === "provider" && ctx && ctx.providerName ? ctx.providerName(d.value) || d.value : d.value;
    return { kind: d.kind, value: d.value, name: name, note: "" };
}

// What the confirmation absorbs: the plain duplicates when their box is
// ticked, and each source with another note whose own box is (ticked, their
// noteKeys).
function absorbRefs(dups, noteDiffers, allTicked, ticked) {
    const apart = new Set((noteDiffers || []).map(noteKey));
    const pick = new Set(ticked || []);
    const chosen = (dups || []).filter(d => apart.has(noteKey(d)) ? pick.has(noteKey(d)) : !!allTicked);
    return sourceRefs(chosen);
}

// --- picking what to copy or import ---------------------------------------------
//
// Add sources from another rule, Add another rule's manual entries as statics
// and Import a rule list what would come over, from the preview of the whole
// copy (its report's added and already_present), with the selection column.
// What the target lacks is ticked by default; what it already has says
// "already here" and has no box, its first cell empty so the column holds.
// Each change of the ticks previews the pick (app.js, debounced), and Confirm
// sends the pick that preview was taken with.

const PICK_KINDS = ["template", "fqdn", "provider", "static"];
const PICK_KIND_LABEL = { template: "Template", fqdn: "FQDN", provider: "Provider", static: "Static" };

// The items, by kind (templates, FQDNs, providers, statics), each kind's
// added ones first: {key, kind, value, text, note, here, fixed}. key is the
// kind and the value; a static's value is its canonical CIDR, which the
// routes match in any spelling. opts: templateName, providerName, kinds (the
// kinds listed, every one by default) and fixed (kinds listed but never
// picked: an import's templates always come with its rule).
function pickItems(report, opts) {
    const o = opts || {};
    const kinds = o.kinds || PICK_KINDS;
    const fixed = o.fixed || [];
    const rep = report || {};
    const name = (fn, id) => (fn && fn(id)) || id;
    const listOf = (set, kind) => {
        const s = set || {};
        if (kind === "template") return (s.templates || []).map(v => ({ value: v, text: name(o.templateName, v), note: "" }));
        if (kind === "fqdn") return (s.fqdns || []).map(f => ({ value: f.name, text: f.name, note: cpRemark(f) }));
        if (kind === "provider") return (s.providers || []).map(v => ({ value: v, text: name(o.providerName, v), note: "" }));
        return (s.static || []).map(e => ({ value: e.cidr, text: e.cidr, note: e.note || "" }));
    };
    const out = [];
    const seen = new Set();
    PICK_KINDS.filter(k => kinds.indexOf(k) >= 0).forEach(kind => {
        [[rep.added, false], [rep.already_present, true]].forEach(([set, here]) => {
            listOf(set, kind).forEach(i => {
                const key = kind + ":" + i.value;
                if (seen.has(key)) return;
                seen.add(key);
                out.push(Object.assign({ key: key, kind: kind, here: here, fixed: !here && fixed.indexOf(kind) >= 0 }, i));
            });
        });
    });
    return out;
}

// Add another rule's manual entries as statics lists the entries by their
// stored form (preview.manual): two spellings of one address are two rows,
// picked apart, and what is sent names stored forms. One whose static the
// target already has is already here; a spelling that is not the canonical
// form shows the static it becomes.
function manualPickItems(preview) {
    const p = preview || {};
    const present = new Set((((p.copy || {}).already_present || {}).static || []).map(e => e.cidr));
    const seen = new Set();
    const out = [];
    (p.manual || []).forEach(m => {
        const key = "static:" + m.stored;
        if (seen.has(key)) return;
        seen.add(key);
        out.push({ key: key, kind: "static", value: m.stored, text: m.stored, note: m.note || "",
            becomes: m.cidr !== m.stored ? m.cidr : "", here: present.has(m.cidr), fixed: false });
    });
    return out;
}

// Whether an item can be picked: not already here, not one that comes anyway.
function pickable(i) { return !i.here && !i.fixed; }

// The rows selection.js walks.
function pickRows(items) {
    return (items || []).map(i => ({ key: i.key, selectable: pickable(i) }));
}

// The selection a list starts with: every item that can be picked. With the
// list it replaces (before) and its selection (beforeSel), a review keeps the
// operator's ticks: an item unticked there stays unticked, a new one comes
// ticked.
function pickDefault(items, before, beforeSel) {
    const sel = cpS("selNew")();
    const unticked = new Set();
    if (before && beforeSel) {
        before.filter(i => pickable(i) && !beforeSel.keys.has(i.key)).forEach(i => unticked.add(i.key));
    }
    (items || []).forEach(i => { if (pickable(i) && !unticked.has(i.key)) sel.keys.add(i.key); });
    return sel;
}

function pickChosen(items, sel) {
    return (items || []).filter(i => pickable(i) && sel && sel.keys.has(i.key));
}

// The list, in a table of its own: the header box, then one row per item
// (the box or the empty cell, the source with its note, its kind), and under
// it "Nothing selected" when nothing is ticked. frozen: a confirmation is in
// flight, so every box is drawn disabled and what is sent stays what the
// boxes show (app.js's one click handler ignores a disabled box).
function pickListHTML(table, items, sel, frozen) {
    const list = items || [];
    const rows = pickRows(list);
    const state = cpS("selHeaderState")(sel, rows);
    const noneSelectable = !rows.some(r => r.selectable);
    const body = list.map(i => "<tr>" + cpS("selCellHTML")(table, i.key, pickable(i), sel.keys.has(i.key), i.text) +
        "<td" + (i.fixed ? ' class="muted pickFixed"' : "") + ">" + cpEsc(i.text) +
        (i.becomes ? ' <span class="muted">→ ' + cpEsc(i.becomes) + "</span>" : "") +
        (i.note ? ' <span class="muted">· ' + cpEsc(i.note) + "</span>" : "") +
        (i.here ? ' <span class="muted pickHere">— already here</span>' : "") +
        (i.fixed ? ' <span class="muted pickHere">— comes with the rule</span>' : "") + "</td>" +
        '<td class="muted">' + cpEsc(PICK_KIND_LABEL[i.kind] || i.kind) + "</td></tr>").join("");
    const none = !noneSelectable && pickChosen(list, sel).length === 0;
    const freeze = html => frozen ? html.replace(/<input type="checkbox"(?![^>]* disabled)/g, '<input type="checkbox" disabled') : html;
    // A long address must scroll inside its own box, not widen the page.
    return freeze('<div class="tableScroll"><table class="ui unstackable basic compact table pickTable"><thead><tr><th class="selCell">' +
        cpS("selHeaderHTML")(table, state, noneSelectable) + '</th><th scope="col">Source</th><th scope="col">Kind</th></tr></thead>' +
        "<tbody>" + body + "</tbody></table></div>") +
        '<div class="pickStatus muted" aria-live="polite">' + (none ? "Nothing selected" : "") + "</div>";
}

// Confirm, for the pick: its label counts what is ticked (Add N sources, Add
// N statics, Import N sources); with nothing ticked it is disabled, and
// reason says why.
function pickConfirm(op, items, sel) {
    const n = pickChosen(items, sel).length;
    const label = op === "copy_manual" ? "Add " + cpPlural(n, "static", "statics")
        : (op === "import" ? "Import " : "Add ") + cpPlural(n, "source", "sources");
    return n > 0 ? { label: label, enabled: true, reason: "" } : { label: label, enabled: false, reason: "Nothing selected" };
}

// What the preview of the pick and its confirmation send: copy_sources the
// four lists, an import its rule's FQDNs, providers and statics (each a JSON
// array), copy_manual the statics as cidrs (comma-separated, as adopt takes
// them).
function pickParams(op, items, sel) {
    const chosen = pickChosen(items, sel);
    const of = kind => chosen.filter(i => i.kind === kind).map(i => i.value);
    if (op === "copy_manual") return { cidrs: of("static").join(",") };
    const out = op === "import" ? {} : { templates: JSON.stringify(of("template")) };
    out.fqdns = JSON.stringify(of("fqdn"));
    out.providers = JSON.stringify(of("provider"));
    out.statics = JSON.stringify(of("static"));
    return out;
}

// --- a stale preview -----------------------------------------------------------------

// What the dialog says when a confirmation answers 409: the configuration
// changed since the preview, whose Confirm would no longer save what it says.
function staleReviewHTML() {
    return '<div class="ui warning message staleNote">The configuration changed since this preview: review it again before confirming.</div>';
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        COPY_OPS, ruleMenuHTML, copyPickerChoices, copyDialogHTML, copyParams, copyConfirmable, copyConfirmParams,
        unpackRequest, unpackAllRequest, previewConfirmLabel, unpackIntro,
        NEW_TEMPLATE_VALUE, templatePickerChoices, sourceRefs, refsEmpty, refsParams, toTemplateTitle, ownerPhrase, copyTitle, attachTitle, absorbTitle, newTemplateFieldHTML,
        newTemplateErrorHTML, toTemplateDialogHTML, toTemplateParams, toTemplateConfirmable, renderToTemplateReport,
        removeDialog, absorbHTML, absorbRefs, staleReviewHTML,
        pickItems, manualPickItems, pickable, pickRows, pickDefault, pickListHTML, pickConfirm, pickParams,
    };
}
