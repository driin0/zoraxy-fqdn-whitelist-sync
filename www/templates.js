// FQDN Whitelist Sync — templates: what they reach and who reaches them.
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

// The sources reachable from the template ids, through any depth of nesting,
// each once: [{kind, value, note, via}], FQDNs first, then providers, then
// static addresses, each kind in the order the walk meets its templates. via
// is the id of the first template that brings the source. An FQDN that any of
// them authorises the IPv6 network of carries network: true, as the server
// joins them (flatten.go). A cycle or a dangling reference ends the walk, as
// in reachableTemplates.
function reachableSources(ids, templates) {
    const order = [];
    const seen = new Set();
    const queue = (ids || []).slice();
    while (queue.length > 0) {
        const id = queue.shift();
        if (seen.has(id)) continue;
        seen.add(id);
        const t = templateById(templates, id);
        if (!t) continue;
        order.push(t);
        queue.push(...(t.templates || []));
    }
    const out = [];
    const keys = new Set();
    const add = (kind, value, note, via) => {
        const key = kind + "\u0000" + value;
        if (keys.has(key)) return;
        keys.add(key);
        out.push({ kind: kind, value: value, note: note || "", via: via });
    };
    order.forEach(t => (t.fqdns || []).forEach(f => add("fqdn", f.name, f.note, t.id)));
    const networks = new Set();
    order.forEach(t => (t.fqdns || []).forEach(f => { if (f.ipv6_network) networks.add(f.name); }));
    out.forEach(s => { if (networks.has(s.value)) s.network = true; });
    order.forEach(t => (t.providers || []).forEach(p => add("provider", p, "", t.id)));
    order.forEach(t => (t.static || []).forEach(s => add("static", s.cidr, s.note, t.id)));
    return out;
}

// The rules that reach the template id, in the configuration's order:
// [{ruleId, via}], via null when the rule applies it directly, else the id of
// the first template the rule applies that reaches it through any depth of
// nesting. A direct use wins over a nested one; a cycle or a dangling
// reference ends the walk, as in reachableTemplates.
function templateReaches(id, cfgRules, templates) {
    const out = [];
    (cfgRules || []).forEach(r => {
        const applied = r.templates || [];
        if (applied.includes(id)) {
            out.push({ ruleId: r.rule_id, via: null });
            return;
        }
        const via = applied.find(t => reachableTemplates([t], templates).has(id));
        if (via !== undefined) out.push({ ruleId: r.rule_id, via: via });
    });
    return out;
}

function providerName(id, available) {
    const p = (available || []).find(a => a.id === id);
    return p ? p.name : id;
}

function templateName(id, templates) {
    const t = templateById(templates, id);
    return t ? t.name : "unknown template " + id;
}

// The templates an owner (a rule's config or a template) reaches through any
// depth of nesting, as [{id, name}] in the order of the walk: where a Move
// can send its sources without changing what it applies. A reference to a
// template that no longer exists is skipped, and so is selfId (a template
// owner reached back through a cycle).
function templatesReachedBy(owner, templates, selfId) {
    const out = [];
    reachableTemplates((owner && owner.templates) || [], templates).forEach(id => {
        const t = templateById(templates, id);
        if (t && id !== selfId) out.push({ id: t.id, name: t.name });
    });
    return out;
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
        (c.kind === "template" ? "violet clone outline" : "cloud") + ' icon" aria-hidden="true"></i>' + escTpl(c.name) + "</div>"
    ).join("");
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        attachChoices, reachableTemplates, reachableSources, templateReaches, templateById, providerName,
        renderAttachMenu, templateName, templatesReachedBy,
    };
}
