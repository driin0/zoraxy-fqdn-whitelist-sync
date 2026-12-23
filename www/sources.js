// FQDN Whitelist Sync — the rule's sources table: one row per attached
// template (expandable into the sources it reaches), then the rule's own
// FQDNs, providers and static addresses, each with its addresses, its status
// and a ⋯ menu.
//
// Pure functions, like nav.js: they take the configured rule, the templates
// and the rule's last ReconcileResult and return plain data or HTML strings,
// so node can run them from the Go tests. FQDNs, notes, template names, ids
// and the server's error texts are drawn through esc(); nothing here touches
// the DOM or jQuery. app.js draws the HTML and wires the menus.
//
// In the browser html.js, statics.js, templates.js and nav.js are globals
// loaded before this file; under node they are required.

const srcDeps = (typeof module !== "undefined" && module.exports)
    ? Object.assign({}, require("./html.js"), require("./statics.js"), require("./templates.js"), require("./nav.js"))
    : null;
const srcEsc = s => (srcDeps ? srcDeps.esc : esc)(s);
const srcStaticStatus = (c, r) => (srcDeps ? srcDeps.staticStatus : staticStatus)(c, r);
const srcStaticCells = (s, r) => (srcDeps ? srcDeps.staticCells : staticCells)(s, r);
const srcReachable = (ids, t) => (srcDeps ? srcDeps.reachableSources : reachableSources)(ids, t);
const srcTemplateById = (t, id) => (srcDeps ? srcDeps.templateById : templateById)(t, id);
const srcProviderName = (id, a) => (srcDeps ? srcDeps.providerName : providerName)(id, a);
const srcWorst = l => (srcDeps ? srcDeps.worstState : worstState)(l);
const srcHref = r => (srcDeps ? srcDeps.routeHref : routeHref)(r);

function srcPlural(n, one, many) { return n + " " + (n === 1 ? one : many); }

// An icon and its word are one unit: the Status column is narrow enough that
// "offline" and "unresolved" were breaking between the two, leaving the icon
// stranded on its own line. Anything appended after this (the stale age) is
// free to wrap. text is escaped though every caller passes a literal.
function statusLabel(icon, text) {
    return '<span class="statusLabel"><i class="' + icon + ' icon"></i> ' + srcEsc(text) + "</span>";
}

// --- addresses --------------------------------------------------------------

// A long IPv6 address keeps its first four groups and its last, with the
// middle elided; title carries the whole value ("" when nothing was cut). A
// prefix length stays on. IPv4 and short IPv6 are left alone, and so is any
// address written with "::": cut, it would carry both "::" and "…", or end in
// a bare "…:", and either reads as a different address.
const SHORTEN_ABOVE = 24;

function shortenAddress(a) {
    const v = String(a == null ? "" : a);
    const slash = v.indexOf("/");
    const addr = slash >= 0 ? v.slice(0, slash) : v;
    const prefix = slash >= 0 ? v.slice(slash) : "";
    if (addr.indexOf(":") < 0 || addr.indexOf("::") >= 0 || addr.length <= SHORTEN_ABOVE) return { text: v, title: "" };
    const groups = addr.split(":");
    const text = groups.slice(0, 4).join(":") + ":…:" + groups[groups.length - 1] + prefix;
    return text.length < v.length ? { text: text, title: v } : { text: v, title: "" };
}

// Above this many entries an address cell collapses to a count. The threshold
// is on the count, not on the kind of source: the problem is length. A
// provider publishing three ranges should not be hidden, and an FQDN fronted
// by a CDN that resolves to fifteen addresses should be. Eight is two wrapped
// lines at the panel's usual width.
const COLLAPSE_ABOVE = 8;

// The Addresses cell. key identifies the source across redraws, so a list the
// operator opened stays open (expanded holds the open keys); noun is what the
// entries are called: a provider's CIDR blocks are not an FQDN's addresses.
function addressListHTML(key, items, noun, expanded) {
    if (!items || items.length === 0) return '<span class="muted">—</span>';
    const list = '<div class="ipList mono">' + items.map(v => {
        const s = shortenAddress(v);
        return s.title
            ? '<span title="' + srcEsc(s.title) + '">' + srcEsc(s.text) + "</span>"
            : "<span>" + srcEsc(s.text) + "</span>";
    }).join("") + "</div>";
    if (items.length <= COLLAPSE_ABOVE) return list;
    const open = expanded && expanded.has(key) ? " open" : "";
    // The invitation disappears once it is open, where it would be telling the
    // operator to do something they have already done. The chevron stays and
    // turns, so the control still reads as a control.
    return '<details class="addrs" data-key="' + srcEsc(key) + '"' + open + ">" +
        '<summary data-focus="addrs:' + srcEsc(key) + '"><b>' + items.length + "</b> " + srcEsc(noun) +
        '<span class="hint"> — click to show</span>' +
        '<i class="chevron down icon"></i></summary>' +
        list + "</details>";
}

// --- the state of one source ----------------------------------------------------

// What the offline row says: the DDNS answered only with never-authorise
// addresses, which is how it reports a switched-off device. Plain text.
function offlineNote(ips) {
    return "The DDNS reports the device offline (" + (ips || []).join(", ") + "). Nothing authorised until it comes back.";
}

// The status of an FQDN in the rule's last result: {state, cls, label, note,
// addrs}. label and note are HTML. No result yet, or a cycle that could not
// read the whitelist, is pending: nothing was resolved for this rule.
function fqdnStatus(fqdn, res) {
    if (!res || res.ListFailed) {
        return { state: "pending", cls: "status-pending", label: statusLabel("clock outline", "pending"), note: "", addrs: [] };
    }
    const ips = (res.Resolved || {})[fqdn] || [];
    const graceLeft = (res.Grace || {})[fqdn];
    const offline = (res.Offline || {})[fqdn] || [];
    if (graceLeft) {
        // DNS is failing but the last known IPs are still whitelisted: neither
        // ok nor revoked, and the operator can tell for how long.
        return {
            state: "grace", cls: "status-grace",
            label: statusLabel("hourglass half", "grace") + " — " + srcEsc(graceLeft) + " left",
            note: '<div class="graceNote">DNS failing — last known IPs kept until the window closes.</div>',
            addrs: ips,
        };
    }
    if (offline.length > 0 && ips.length === 0) {
        // Checked before ok, so no routable address left never renders green.
        return {
            state: "offline", cls: "status-offline", label: statusLabel("power off", "offline"),
            note: '<div class="graceNote">' + srcEsc(offlineNote(offline)) + "</div>", addrs: [],
        };
    }
    if (ips.length > 0) {
        return { state: "ok", cls: "status-ok", label: statusLabel("check circle", "ok"), note: "", addrs: ips };
    }
    // Unresolved: the reason is the lookup error the reconciler wrote for this
    // name ("resolve <fqdn>: …", reconciler.go), so an NXDOMAIN says so.
    const prefix = "resolve " + fqdn + ": ";
    const err = (res.Errors || []).find(m => String(m).indexOf(prefix) === 0);
    return {
        state: "failed", cls: "status-error", label: statusLabel("times circle", "unresolved"),
        note: err ? '<div class="graceNote">' + srcEsc(String(err).slice(prefix.length)) + "</div>" : "", addrs: [],
    };
}

// A week of staleness turns the row red. Orange says "degraded but holding",
// which is true for hours or days; past that it is an authorisation nobody has
// checked, and it should stop looking survivable. The state stays "stale":
// the colour is the row's, the vocabulary is the sidebar's and the header's.
const STALE_ALARM_MS = 7 * 24 * 60 * 60 * 1000;

// The status of a provider: {state, cls, label, note, addrs, name}. available
// is /api/state's provider registry, for the name before a result has one; now
// is a timestamp in ms (the stale alarm).
function providerStatus(id, res, available, now) {
    const status = ((res && res.Providers) || []).find(p => p.id === id);
    const prefixes = (status && status.prefixes) || [];
    const name = (status && status.name) || srcProviderName(id, available);
    const out = (state, cls, label, note) => ({ state: state, cls: cls, label: label, note: note, addrs: prefixes, name: name });
    if (!status) {
        // handleProviderAdd only triggers a reconcile, it does not wait for
        // one, so the render right after Add lands before any cycle has looked
        // at this provider. Falling into ok would paint ranges as authorised
        // before anything was fetched.
        return out("pending", "status-pending", statusLabel("clock outline", "pending"), "");
    }
    if (status.blocked) {
        // The reconciler refused these ranges because they overlap the
        // never-authorise list, and revoked the ones already whitelisted. The
        // fetch-failure branch below would be false three times over here.
        return out("blocked", "status-blocked", statusLabel("ban", "blocked"),
            '<div class="graceNote">Ranges overlapping your never-authorise list were revoked (' +
            srcEsc(status.error) + ") — " +
            (prefixes.length ? "the ranges listed stay authorised." : "nothing is authorised for this provider.") +
            "</div>");
    } else if (!status.error) {
        return out("ok", "status-ok", statusLabel("check circle", "ok"), "");
    } else if (prefixes.length > 0) {
        // last_success empty is not "just refreshed": the provider cache is not
        // persisted across restarts, so these prefixes were carried forward
        // from what the whitelist already owned, never confirmed by this run.
        // That is the most stale a provider can be, so it reads as maximally
        // aged and says so.
        const confirmed = !!status.last_success;
        const at = now === undefined ? Date.now() : now;
        const age = confirmed ? at - new Date(status.last_success).getTime() : Infinity;
        const ageText = confirmed
            ? (status.stale_for ? " — " + srcEsc(status.stale_for) : "")
            : " — not confirmed since the plugin started";
        return out("stale", age > STALE_ALARM_MS ? "status-stale-long" : "status-stale",
            statusLabel("hourglass half", "stale") + ageText,
            '<div class="graceNote">Cannot refresh the list (' + srcEsc(status.error) +
            ") — the ranges it holds stay authorised.</div>");
    }
    return out("failed", "status-error", statusLabel("times circle", "failed"),
        '<div class="graceNote">' + srcEsc(status.error) + " — nothing is authorised for this provider.</div>");
}

// The status of a static address, in the same shape. Its addresses are the
// canonical form the cycle authorised, when it did.
function staticRowStatus(s, res) {
    const cells = srcStaticCells(s, res);
    const st = srcStaticStatus(s.cidr, res);
    return { state: cells.state, cls: cells.cls, label: cells.label, note: cells.note, addrs: st.state === "ok" ? [s.cidr] : [] };
}

// The status of a source {kind, value, note}.
function sourceStatus(src, res, available, now) {
    if (src.kind === "fqdn") return fqdnStatus(src.value, res);
    if (src.kind === "provider") return providerStatus(src.value, res, available, now);
    return staticRowStatus({ cidr: src.value, note: src.note }, res);
}

// --- what the rule reaches ------------------------------------------------------

// The rule's effective sources: its own FQDNs, providers and statics, then
// those its templates reach, each once ([{kind, value, note, via}], via null
// for the rule's own). This is what the reconciler syncs, so it is what the
// header counts.
function effectiveSources(cfg, templates) {
    const c = cfg || {};
    const out = [];
    const keys = new Set();
    const add = s => {
        const key = s.kind + "\u0000" + s.value;
        if (keys.has(key)) return;
        keys.add(key);
        out.push(s);
    };
    (c.fqdns || []).forEach(f => add({ kind: "fqdn", value: f, note: "", via: null }));
    (c.providers || []).forEach(p => add({ kind: "provider", value: p, note: "", via: null }));
    (c.static || []).forEach(s => add({ kind: "static", value: s.cidr, note: s.note || "", via: null }));
    srcReachable(c.templates, templates).forEach(add);
    return out;
}

// A template row: the sources it reaches (nested ones included, each once),
// each with the status this rule's result gives it; the number of distinct
// addresses they hold; and the worst of their states (nav.js's order), null
// for a template with no sources. A reference to a template that no longer
// exists is an error of its own: the row is how it is detached.
function templateRowModel(id, templates, res, available, now) {
    const t = srcTemplateById(templates, id);
    if (!t) return { kind: "template", value: id, name: "unknown template " + id, missing: true, sources: [], addresses: 0, state: "error" };
    const sources = srcReachable([id], templates).map(s => {
        // A source a nested template brings says which one.
        const via = s.via !== id ? srcTemplateById(templates, s.via) : null;
        return { src: s, status: sourceStatus(s, res, available, now), viaName: via ? via.name : null };
    });
    const addrs = new Set();
    sources.forEach(r => r.status.addrs.forEach(a => addrs.add(a)));
    return {
        kind: "template", value: id, name: t.name, missing: false, sources: sources,
        addresses: addrs.size, state: srcWorst(sources.map(r => r.status.state)),
    };
}

// The rows of the table, in order: attached templates, then the rule's own
// FQDNs, providers and statics, each in config order. Every row has a state in
// the fixed vocabulary (a template's is its aggregate).
function sourcesTableModel(cfg, res, templates, available, now) {
    const c = cfg || {};
    const rows = (c.templates || []).map(id => templateRowModel(id, templates, res, available, now));
    const own = (kind, value, note) => {
        const status = sourceStatus({ kind: kind, value: value, note: note }, res, available, now);
        rows.push({ kind: kind, value: value, note: note || "", name: kind === "provider" ? status.name : value, status: status, state: status.state });
    };
    (c.fqdns || []).forEach(f => own("fqdn", f, ""));
    (c.providers || []).forEach(p => own("provider", p, ""));
    (c.static || []).forEach(s => own("static", s.cidr, s.note));
    return { rows: rows };
}

// --- the row menu -----------------------------------------------------------------

// What a row's ⋯ offers: Remove for a source, and Edit note first for a static
// (the rule's own, or a template's on its page: a static a rule reaches through
// a template has no ⋯ at all); Open, Detach and Unpack here
// for a template (on a rule and on a parent template's page alike), Detach
// only for one that no longer exists. "templatePage" is the template page's
// own ⋯, next to its name: Rename, Export (the template and every template it
// reaches, io.js), Unpack everywhere and Delete.
function rowActions(kind, missing) {
    if (kind === "templatePage") {
        return [{ value: "rename", label: "Rename" }, { value: "export", label: "Export" },
            { value: "unpack_all", label: "Unpack everywhere and delete" },
            { value: "delete", label: "Delete" }];
    }
    if (kind === "template") {
        return missing ? [{ value: "detach", label: "Detach" }]
            : [{ value: "open", label: "Open" }, { value: "detach", label: "Detach" }, { value: "unpack", label: "Unpack here" }];
    }
    if (kind === "static") return [{ value: "edit_note", label: "Edit note" }, { value: "remove", label: "Remove" }];
    return [{ value: "remove", label: "Remove" }];
}

function rowMenuItemsHTML(actions) {
    return (actions || []).map(a => '<div class="item" data-value="' + srcEsc(a.value) + '">' + srcEsc(a.label) + "</div>").join("");
}

// The menu's own confirmation, which replaces its items: "Remove
// nb.example.net?" then the action and Cancel. No browser dialog (the sandbox
// has no allow-modals).
function rowConfirmItemsHTML(action, name) {
    const verb = action === "detach" ? "Detach" : "Remove";
    return '<div class="header">' + srcEsc(verb + " " + name + "?") + "</div>" +
        '<div class="item" data-value="confirm"><span class="ui red text">' + verb + "</span></div>" +
        '<div class="item" data-value="cancel">Cancel</div>';
}

// What picking value does, given the action awaiting confirmation (pending,
// or null): {confirm: action} shows the menu's confirmation, {run: action}
// does it, {close: true} closes the menu. Open, Rename and Delete need no
// confirmation in the menu: Delete is previewed, and so is every change on a
// template's page (previewed), where the preview is Remove's and Detach's
// confirmation and a second one in the menu would ask twice. The unpacks
// and the rule's ⋯ (copy.js) open their own dialog, which is the question.
// The two exports only download a file: nothing to ask.
const ROW_RUN_AT_ONCE = ["open", "rename", "delete", "unpack", "unpack_all", "copy_sources", "copy_manual", "template_from_rule",
    "export", "export_rule", "edit_note"];

function rowMenuPick(value, pending, previewed) {
    if (ROW_RUN_AT_ONCE.indexOf(value) >= 0) return { run: value };
    if (value === "remove" || value === "detach") return previewed ? { run: value } : { confirm: value };
    if (value === "confirm" && pending) return { run: pending };
    return { close: true };
}

// The request a confirmed Remove sends for a source of the rule; null for a
// template, which is detached through its preview instead.
function rowRemoveRequest(kind, value, ruleId) {
    if (kind === "fqdn") return { endpoint: "./api/fqdn/remove", params: { rule_id: ruleId, fqdn: value }, done: "FQDN removed" };
    if (kind === "provider") return { endpoint: "./api/provider/remove", params: { rule_id: ruleId, provider: value }, done: "Provider removed" };
    if (kind === "static") return { endpoint: "./api/static/remove", params: { rule_id: ruleId, cidr: value }, done: "Static address removed" };
    return null;
}

// The ⋯ of a row: a Semantic dropdown, reachable with Tab and operated with
// the arrow keys and Enter once app.js initialises it. Its label names the row.
// row is {kind, value, name, missing}.
function rowMenuHTML(row) {
    const label = (row.kind === "template" || row.kind === "templatePage" ? "template " : "") + row.name;
    return '<div class="ui icon basic mini floating dropdown button rowMenu" tabindex="0" role="button" aria-haspopup="true"' +
        ' aria-label="Actions for ' + srcEsc(label) + '" title="Actions"' +
        ' data-focus="menu:' + srcEsc(row.kind + ":" + row.value) + '"' +
        ' data-kind="' + srcEsc(row.kind) + '" data-value="' + srcEsc(row.value) + '" data-name="' + srcEsc(row.name) + '"' +
        (row.missing ? ' data-missing="true"' : "") + ">" +
        '<i class="ellipsis horizontal icon"></i>' +
        '<div class="left menu">' + rowMenuItemsHTML(rowActions(row.kind, row.missing)) + "</div></div>";
}

// --- rendering ----------------------------------------------------------------------

const SOURCE_ICON = { fqdn: "globe", provider: "cloud", static: "map pin" };
const SOURCE_NOUN = { fqdn: "addresses", provider: "ranges", static: "addresses" };

// The status cell of a template row: the word of its worst state.
const STATE_CELL = {
    ok: ["status-ok", "check circle", "ok"],
    grace: ["status-grace", "hourglass half", "grace"],
    stale: ["status-stale", "hourglass half", "stale"],
    blocked: ["status-blocked", "ban", "blocked"],
    failed: ["status-error", "times circle", "failed"],
    error: ["status-error", "times circle", "error"],
    offline: ["status-offline", "power off", "offline"],
    pending: ["status-pending", "clock outline", "pending"],
};

// One source row. sub is the secondary line under the name (HTML, escaped by
// its builder); actions the ⋯ cell (empty for a template's own sources, which
// are edited on the template's page); keyPrefix keeps a template's copy of a
// source apart from the rule's own when its address list is opened.
function sourceRowHTML(src, name, st, sub, actions, opts) {
    const o = opts || {};
    return '<tr class="srcRow' + (o.child ? " srcChild" : "") + '">' +
        '<td><i class="' + SOURCE_ICON[src.kind] + ' icon"></i> ' + srcEsc(name) +
        (sub ? '<div class="graceNote">' + sub + "</div>" : "") + st.note + "</td>" +
        "<td>" + addressListHTML((o.keyPrefix || "") + src.kind + ":" + src.value, st.addrs, SOURCE_NOUN[src.kind], o.expanded) + "</td>" +
        '<td class="' + st.cls + '">' + st.label + "</td>" +
        '<td class="rowActions">' + (actions || "") + "</td></tr>";
}

function staticSub(note, editing, cidr) {
    if (editing) return "Static · " + noteEditorHTML(cidr, note);
    return "Static" + (note ? " · " + srcEsc(note) : "");
}

// --- editing a static's note ------------------------------------------------------

// The note line of a static row while it is being edited: the input, prefilled
// with the stored note, and Save and Cancel. cidr is the stored canonical form,
// which the handlers send back. Everything through esc().
function noteEditorHTML(cidr, note) {
    const c = srcEsc(cidr);
    return '<span class="noteEditor">' +
        '<span class="ui mini input"><input type="text" class="noteInput" value="' + srcEsc(note || "") + '" data-cidr="' + c + '"' +
        ' aria-label="Note for ' + c + '" placeholder="Note" data-focus="note:input:' + c + '"></span>' +
        ' <button class="ui mini basic button noteSave" type="button" data-cidr="' + c + '" data-focus="note:save:' + c + '">Save</button>' +
        ' <button class="ui mini basic button noteCancel" type="button" data-cidr="' + c + '" data-focus="note:cancel:' + c + '">Cancel</button>' +
        "</span>";
}

// What a key does in the note input: Enter saves, Escape cancels.
function noteEditorKey(key) {
    return key === "Enter" ? "save" : key === "Escape" ? "cancel" : "";
}

// Whether the poll must leave a sources table alone: a row menu is open, or a
// note is being typed. A redraw would close the one and put the stored note
// back over the other.
function tableBusy(s) {
    return !!(s && (s.menuOpen || (s.noteEditing !== null && s.noteEditing !== undefined)));
}

function templateRowHTML(row, opts) {
    const o = opts || {};
    const open = !row.missing && row.sources.length > 0 && !!(o.expandedTemplates && o.expandedTemplates.has(row.value));
    const toggle = !row.missing && row.sources.length > 0
        ? '<button class="ui mini basic icon button tplToggle" type="button" aria-expanded="' + open + '"' +
          ' aria-label="' + (open ? "Hide" : "Show") + " the sources of template " + srcEsc(row.name) + '"' +
          ' data-id="' + srcEsc(row.value) + '" data-focus="toggle:' + srcEsc(row.value) + '">' +
          '<i class="caret ' + (open ? "down" : "right") + ' icon"></i></button>'
        : "";
    const name = row.missing
        ? srcEsc(row.name)
        : '<a href="' + srcEsc(srcHref({ kind: "template", id: row.value })) + '" data-focus="link:' + srcEsc(row.value) + '">' +
          srcEsc(row.name) + "</a>";
    const sub = row.missing
        ? "No longer exists: detach it to repair the rule."
        : "Template · " + srcPlural(row.sources.length, "source", "sources");
    let status;
    if (row.missing) {
        status = '<td class="status-error">' + statusLabel("times circle", "not found") + "</td>";
    } else if (row.state === null) {
        status = '<td class="status-pending"><span class="muted">empty</span></td>';
    } else {
        const c = STATE_CELL[row.state] || STATE_CELL.pending;
        status = '<td class="' + c[0] + '">' + statusLabel(c[1], c[2]) + "</td>";
    }
    let html = '<tr class="srcRow tplRow">' +
        "<td>" + toggle + '<i class="violet clone outline icon"></i> ' + name +
        '<div class="graceNote">' + sub + "</div></td>" +
        "<td>" + (row.addresses > 0 ? srcPlural(row.addresses, "address", "addresses") : '<span class="muted">—</span>') + "</td>" +
        status +
        '<td class="rowActions">' + rowMenuHTML(row) + "</td></tr>";
    if (open) {
        html += row.sources.map(r => {
            const parts = [];
            if (r.src.kind === "static") parts.push(staticSub(r.src.note));
            if (r.viaName) parts.push("via " + srcEsc(r.viaName));
            const name = r.src.kind === "provider" ? r.status.name : r.src.value;
            return sourceRowHTML(r.src, name, r.status, parts.join(" · "), "",
                { child: true, keyPrefix: "tpl:" + row.value + ":", expanded: o.expanded });
        }).join("");
    }
    return html;
}

// The whole tbody. opts: expandedTemplates (ids of open template rows),
// expanded (open address lists), unreachable (the plugin did not answer: an empty list is unknown, not empty).
function renderSourcesTable(model, opts) {
    const o = opts || {};
    const rows = (model && model.rows) || [];
    if (rows.length === 0) {
        // "Nothing configured" and "we cannot ask" look identical from here,
        // and only one of them is a green tick.
        return o.unreachable
            ? '<tr><td colspan="4"><i class="exclamation triangle icon"></i> Cannot reach the plugin — this list is unknown, not empty.</td></tr>'
            : '<tr><td colspan="4"><i class="green check circle icon"></i> Nothing synced for this rule yet. Add an FQDN, a provider, a static address or a template above.</td></tr>';
    }
    return rows.map(row => {
        if (row.kind === "template") return templateRowHTML(row, o);
        const sub = row.kind === "static" ? staticSub(row.note, o.noteEditing === row.value, row.value) : "";
        return sourceRowHTML(row, row.name, row.status, sub, rowMenuHTML(row), { expanded: o.expanded });
    }).join("");
}

// A static address's own row, as the table draws it.
function renderStaticRow(s, res) {
    const st = staticRowStatus(s, res);
    return sourceRowHTML({ kind: "static", value: s.cidr }, s.cidr, st, staticSub(s.note),
        rowMenuHTML({ kind: "static", value: s.cidr, name: s.cidr }), {});
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        statusLabel, shortenAddress, addressListHTML, offlineNote,
        fqdnStatus, providerStatus, sourceStatus, effectiveSources,
        templateRowModel, sourcesTableModel, renderSourcesTable, renderStaticRow,
        rowActions, noteEditorHTML, noteEditorKey, tableBusy, rowMenuItemsHTML, rowConfirmItemsHTML, rowMenuPick, rowRemoveRequest, rowMenuHTML,
        SOURCE_ICON, SOURCE_NOUN,
    };
}
