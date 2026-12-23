// FQDN Whitelist Sync — the rule's ⋯ and the dialogs behind it: add sources
// from another rule, add another rule's manual entries as statics, save a rule
// as a template, dissolve a template here or everywhere.
//
// Pure functions, like sources.js: they return plain data or HTML strings, so
// node can run them from the Go tests. Rule names and ids go through esc().
// app.js draws the HTML, runs the previews and confirms them; the report a
// preview carries is drawn by preview.js (renderCopyReport).
//
// In the browser html.js is a global loaded before this file; under node it
// is required.

const cpDeps = (typeof module !== "undefined" && module.exports) ? require("./html.js") : null;
const cpEsc = s => (cpDeps ? cpDeps.esc : esc)(s);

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
        ' aria-label="Rule actions" title="Rule actions" data-focus="menu:rulePage" data-kind="rulePage" data-value="" data-name="">' +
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
function copyDialogHTML(op, choices) {
    let picker;
    if (op === "template_from_rule") {
        picker = '<div class="field"><label for="copyName">Template name</label>' +
            '<input type="text" id="copyName" class="copyName" autocomplete="off" data-focus="copy:name"></div>' +
            '<div class="field"><label class="copyManualLabel"><input type="checkbox" class="copyWithManual" data-focus="copy:manual">' +
            " Include this rule's manual entries</label>" +
            '<div class="muted">As statics; they stay manual on this rule.</div></div>';
    } else if (!choices || choices.length === 0) {
        return '<p class="muted">No other rule to copy from.</p>';
    } else {
        picker = '<div class="field"><label for="copyFrom">From</label>' +
            '<select id="copyFrom" class="copyFrom" data-focus="copy:from"><option value="">Choose a rule…</option>' +
            choices.map(c => '<option value="' + cpEsc(c.id) + '">' + cpEsc(c.name) + "</option>").join("") + "</select>" +
            '<div class="muted">' + (op === "copy_manual"
                ? "They stay manual there. Only addresses and CIDRs are taken, never a wildcard."
                : "Nothing is removed here, and that rule is not changed.") + "</div></div>";
    }
    return '<div class="ui form copyPicker">' + picker +
        '<button class="ui basic button copyPreviewBtn" type="button" data-focus="copy:preview"><i class="eye icon"></i> Preview</button></div>' +
        '<div class="copyResult" aria-live="polite"></div>';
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
// confirmChange.
function copyConfirmParams(params, preview) {
    const out = Object.assign({}, params);
    if (preview && preview.entries) out.entries = preview.entries;
    return out;
}

// Dissolve here: the template's sources become the target's own (a rule,
// {rule_id}, or a parent template, {template_id}), and the target stops
// referencing it.
function dissolveRequest(tplId, tplName, target, targetName) {
    return {
        op: "dissolve", params: Object.assign({}, target, { id: tplId }), endpoint: "./api/template/dissolve",
        title: "Dissolve " + tplName + " into " + targetName,
    };
}

// Dissolve everywhere: into every rule and template that uses it, then delete.
function dissolveAllRequest(tpl) {
    return {
        op: "dissolve_all", params: { id: tpl.id }, endpoint: "./api/template/dissolve-all",
        title: "Dissolve " + tpl.name + " everywhere",
    };
}

// A preview's Confirm says what it does when the title alone would not.
function previewConfirmLabel(op) {
    if (op === "dissolve") return "Dissolve here";
    if (op === "dissolve_all") return "Dissolve everywhere";
    return "Confirm";
}

// The line above a dissolve's preview: what happens to the template.
// targetName is where Dissolve here moves its sources (a rule's or a parent
// template's name).
function dissolveIntro(op, targetName) {
    if (op === "dissolve_all") {
        return "<p>Its sources become the own sources of every rule and template that uses it, and the template is deleted.</p>";
    }
    const t = targetName ? "<b>" + cpEsc(targetName) + "</b>" : "this page";
    return "<p>Its sources become " + t + "'s own, and " + t + " stops referencing the template. " +
        "The template stays for its other users.</p>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        COPY_OPS, ruleMenuHTML, copyPickerChoices, copyDialogHTML, copyParams, copyConfirmable, copyConfirmParams,
        dissolveRequest, dissolveAllRequest, previewConfirmLabel, dissolveIntro,
    };
}
