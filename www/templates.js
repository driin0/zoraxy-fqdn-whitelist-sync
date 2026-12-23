// FQDN Whitelist Sync — templates and Applied sets.
//
// Pure functions, like entries.js: they take what /api/state answers and
// return HTML strings or plain data, touching neither the DOM nor jQuery, so
// node can run them from the Go tests. Template names, FQDNs, notes and ids
// are operator text: every one goes through esc().

const escTpl = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

function templateById(templates, id) {
    return (templates || []).find(t => t.id === id);
}

// The template ids reachable from ids through any depth of nesting. A cycle
// or a dangling reference (both possible only in a hand-edited file) ends the
// walk instead of looping.
function reachableTemplates(ids, templates) {
    const seen = new Set();
    const queue = (ids || []).slice();
    while (queue.length > 0) {
        const id = queue.shift();
        if (seen.has(id)) continue;
        seen.add(id);
        const t = templateById(templates, id);
        if (t) queue.push(...(t.templates || []));
    }
    return seen;
}

// How many rules use each template, directly or through another template.
function templateUsage(templates, rules) {
    const usage = {};
    (templates || []).forEach(t => { usage[t.id] = 0; });
    (rules || []).forEach(r => {
        reachableTemplates(r.templates, templates).forEach(id => {
            if (Object.prototype.hasOwnProperty.call(usage, id)) usage[id]++;
        });
    });
    return usage;
}

function usageText(n) {
    if (n === 0) return "not used by any rule";
    return "used by " + n + (n === 1 ? " rule" : " rules");
}

// Items of a secondary vertical menu (#templateList): Zoraxy styles that menu
// in both themes, the active item as its own sidebar draws the current page,
// where a selection list's active background and icon colour vanish on the
// dark theme. The usage line is secondary text except on the active item,
// where it keeps the item's own colour to stay readable on the highlight.
function renderTemplateList(templates, rules, selectedId) {
    if (!templates || templates.length === 0) {
        return '<div class="muted">No templates yet.</div>';
    }
    const usage = templateUsage(templates, rules);
    return templates.map(t => {
        const active = t.id === selectedId;
        return '<a class="item templateItem' + (active ? " active" : "") + '" data-id="' + escTpl(t.id) + '">' +
            '<i class="clone outline icon"></i><b>' + escTpl(t.name) + "</b>" +
            '<div' + (active ? "" : ' class="muted"') + ">" + usageText(usage[t.id] || 0) + "</div></a>";
    }).join("");
}

function providerName(id, available) {
    const p = (available || []).find(a => a.id === id);
    return p ? p.name : id;
}

function templateName(id, templates) {
    const t = templateById(templates, id);
    return t ? t.name : "unknown template " + id;
}

// The Applied sets of a rule: its templates, as neutral labels (a basic
// label is painted in the theme's highlight blue on the dark theme). refs is
// the rule's config ({templates}). A rule's providers are not drawn here:
// each already has its row in the sources table, with its addresses, its
// status and its remove button, and one control per provider is enough. A
// reference to a template that no longer exists is drawn too, with its
// detach, which is how it is repaired.
function renderAppliedSets(refs, templates) {
    const tpls = (refs && refs.templates) || [];
    if (tpls.length === 0) {
        return '<span class="muted">No templates applied.</span>';
    }
    return tpls.map(id =>
        '<span class="ui label appliedSet"><i class="clone outline icon"></i>' + escTpl(templateName(id, templates)) +
        '<i class="delete icon detachSet" title="Detach" data-id="' + escTpl(id) + '"></i></span>'
    ).join("");
}

// What the attach control offers a target: the templates and providers it
// does not have yet, never the template being edited itself. value is
// "template:<id>" or "provider:<id>".
function attachChoices(refs, templates, available, selfId) {
    const tpls = (refs && refs.templates) || [];
    const provs = (refs && refs.providers) || [];
    return (templates || []).filter(t => t.id !== selfId && !tpls.includes(t.id))
        .map(t => ({ value: "template:" + t.id, name: t.name, kind: "template" }))
        .concat((available || []).filter(p => !provs.includes(p.id))
            .map(p => ({ value: "provider:" + p.id, name: p.name, kind: "provider" })));
}

function renderAttachMenu(choices) {
    return (choices || []).map(c =>
        '<div class="item" data-value="' + escTpl(c.value) + '"><i class="' +
        (c.kind === "template" ? "clone outline" : "cloud") + ' icon"></i>' + escTpl(c.name) + "</div>"
    ).join("");
}

// The rows of the template editor: nested templates, providers, statics (with
// their notes) and FQDNs, each with its remove button. kind and value are
// what api/source/remove (or api/template/detach for a template) needs.
function renderTemplateEditorRows(tpl, templates, available) {
    const row = (icon, label, note, kindText, kind, value) =>
        '<tr><td><i class="' + icon + ' icon"></i> ' + escTpl(label) +
        (note ? '<div class="graceNote">' + escTpl(note) + "</div>" : "") + "</td>" +
        '<td><span class="muted">' + kindText + "</span></td>" +
        '<td><button class="ui icon basic mini red button tplRemoveBtn" data-kind="' + kind +
        '" data-value="' + escTpl(value) + '"><i class="trash alternate icon"></i></button></td></tr>';
    const rows = []
        .concat(((tpl && tpl.templates) || []).map(id => row("clone outline", templateName(id, templates), "", "template", "template", id)))
        .concat(((tpl && tpl.providers) || []).map(id => row("cloud", providerName(id, available), "", "provider — built-in, auto-updated", "provider", id)))
        .concat(((tpl && tpl.static) || []).map(s => row("map pin", s.cidr, s.note, "static address", "static", s.cidr)))
        .concat(((tpl && tpl.fqdns) || []).map(f => row("globe", f, "", "FQDN", "fqdn", f)));
    if (rows.length === 0) {
        return '<tr><td colspan="3"><span class="muted">This template is empty. Add an FQDN, a static address, a provider or another template above.</span></td></tr>';
    }
    return rows.join("");
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        templateUsage, renderTemplateList, renderAppliedSets, attachChoices,
        renderAttachMenu, renderTemplateEditorRows, templateName,
    };
}
