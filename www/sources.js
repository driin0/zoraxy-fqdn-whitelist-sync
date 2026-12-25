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
// In the browser html.js, selection.js, statics.js, templates.js and nav.js
// are globals loaded before this file; under node they are required.

const srcDeps = (typeof module !== "undefined" && module.exports)
    ? Object.assign({}, require("./html.js"), require("./selection.js"), require("./statics.js"), require("./templates.js"), require("./nav.js"))
    : null;
const srcSelCell = (t, k, sel, c, n) => (srcDeps ? srcDeps.selCellHTML : selCellHTML)(t, k, sel, c, n);
const srcEsc = s => (srcDeps ? srcDeps.esc : esc)(s);
const srcStaticStatus = (c, r) => (srcDeps ? srcDeps.staticStatus : staticStatus)(c, r);
const srcStaticCells = (s, r) => (srcDeps ? srcDeps.staticCells : staticCells)(s, r);
const srcCanonical = c => (srcDeps ? srcDeps.canonicalStatic : canonicalStatic)(c);
const srcReachable = (ids, t) => (srcDeps ? srcDeps.reachableSources : reachableSources)(ids, t);
const srcTemplateById = (t, id) => (srcDeps ? srcDeps.templateById : templateById)(t, id);
const srcProviderName = (id, a) => (srcDeps ? srcDeps.providerName : providerName)(id, a);
const srcWorst = l => (srcDeps ? srcDeps.aggregateState : aggregateState)(l);
const srcHref = r => (srcDeps ? srcDeps.routeHref : routeHref)(r);
const srcReachedBy = (o, t, self) => (srcDeps ? srcDeps.templatesReachedBy : templatesReachedBy)(o, t, self);

const srcPlural = (n, one, many) => (srcDeps ? srcDeps.plural : plural)(n, one, many);
const srcCell = (state, text) => (srcDeps ? srcDeps.stateCell : stateCell)(state, text);
const srcNetworkText = () => (srcDeps ? srcDeps.IPV6_NETWORK_TEXT : IPV6_NETWORK_TEXT);
const srcErrors = r => (srcDeps ? srcDeps.errorDetails : errorDetails)(r);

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
        return Object.assign({ state: "pending", note: "", addrs: [] }, srcCell("pending"));
    }
    // An address let in through its network is shown as the network, once.
    const networks = (res.Networks || {})[fqdn] || {};
    const ips = Array.from(new Set(((res.Resolved || {})[fqdn] || []).map(ip =>
        Object.prototype.hasOwnProperty.call(networks, ip) ? networks[ip] : ip)));
    const graceLeft = (res.Grace || {})[fqdn];
    const offline = (res.Offline || {})[fqdn] || [];
    if (graceLeft) {
        // DNS is failing but the last known IPs are still whitelisted: neither
        // ok nor revoked, and the operator can tell for how long.
        return {
            state: "grace", cls: srcCell("grace").cls,
            label: srcCell("grace").label + " — " + srcEsc(graceLeft) + " left",
            note: '<div class="graceNote">DNS failing — last known IPs kept until the window closes.</div>',
            addrs: ips,
        };
    }
    if (offline.length > 0 && ips.length === 0) {
        // Checked before ok, so no routable address left never renders green.
        return Object.assign({
            state: "offline", note: '<div class="graceNote">' + srcEsc(offlineNote(offline)) + "</div>", addrs: [],
        }, srcCell("offline"));
    }
    if (ips.length > 0) {
        return Object.assign({ state: "ok", note: "", addrs: ips }, srcCell("ok"));
    }
    // Unresolved: the reason is the lookup error the reconciler gave for this
    // name, so an NXDOMAIN says so.
    const err = srcErrors(res).find(e => e.kind === "fqdn" && e.owner === fqdn);
    return Object.assign({
        state: "failed", note: err && err.reason ? '<div class="graceNote">' + srcEsc(err.reason) + "</div>" : "", addrs: [],
    }, srcCell("failed", "unresolved"));
}

// The status of a provider: {state, cls, label, note, addrs, name}. available
// is /api/state's provider registry, for the name before a result has one.
// A stale provider is amber however long it has been stale: the row says
// what the dot and the header say, and the label carries the age (stale_for).
function providerStatus(id, res, available) {
    const status = ((res && res.Providers) || []).find(p => p.id === id);
    const prefixes = (status && status.prefixes) || [];
    const name = (status && status.name) || srcProviderName(id, available);
    const out = (state, note, after) => ({
        state: state, cls: srcCell(state).cls, label: srcCell(state).label + (after || ""), note: note, addrs: prefixes, name: name,
    });
    if (!status) {
        // handleProviderAdd only triggers a reconcile, it does not wait for
        // one, so the render right after Add lands before any cycle has looked
        // at this provider. Falling into ok would paint ranges as authorised
        // before anything was fetched.
        return out("pending", "");
    }
    if (status.blocked) {
        // The reconciler refused these ranges because they overlap the
        // never-authorise list, and revoked the ones already whitelisted. The
        // fetch-failure branch below would be false three times over here.
        return out("blocked",
            '<div class="graceNote">Ranges overlapping your never-authorise list were revoked (' +
            srcEsc(status.error) + ") — " +
            (prefixes.length ? "the ranges listed stay authorised." : "nothing is authorised for this provider.") +
            "</div>");
    } else if (!status.error) {
        return out("ok", "");
    } else if (prefixes.length > 0) {
        // last_success empty is not "just refreshed": the provider cache is not
        // persisted across restarts, so these prefixes were carried forward
        // from what the whitelist already owned, never confirmed by this run.
        // That is the most stale a provider can be, and the label says so.
        const confirmed = !!status.last_success;
        const ageText = confirmed
            ? (status.stale_for ? " — " + srcEsc(status.stale_for) : "")
            : " — not confirmed since the plugin started";
        return out("stale",
            '<div class="graceNote">Cannot refresh the list (' + srcEsc(status.error) +
            ") — the ranges it holds stay authorised.</div>", ageText);
    }
    return out("failed",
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
function sourceStatus(src, res, available) {
    if (src.kind === "fqdn") return fqdnStatus(src.value, res);
    if (src.kind === "provider") return providerStatus(src.value, res, available);
    return staticRowStatus({ cidr: src.value, note: src.note }, res);
}

// --- what the rule reaches ------------------------------------------------------

// The owner's own sources in the tables' order, each once: FQDNs, providers,
// statics. A hand-edited file can name one twice; the server keeps and edits
// the first, so the panel shows that one. [{kind, value, note}], an FQDN with
// network: true when it authorises the whole IPv6 network, in any entry naming
// it (flatten.go joins them).
function ownSources(owner) {
    const o = owner || {};
    const seen = new Set();
    const networks = new Set((o.fqdns || []).filter(f => f.ipv6_network).map(f => f.name));
    return (o.fqdns || []).map(f => Object.assign({ kind: "fqdn", value: f.name, note: f.note || "" }, networks.has(f.name) ? { network: true } : {}))
        .concat((o.providers || []).map(p => ({ kind: "provider", value: p, note: "" })))
        .concat((o.static || []).map(s => ({ kind: "static", value: s.cidr, note: s.note || "" })))
        .filter(s => {
            const key = sourceSelKey(s.kind, s.value);
            return seen.has(key) ? false : !!seen.add(key);
        });
}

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
    ownSources(c).forEach(s => add(Object.assign({ via: null }, s)));
    srcReachable(c.templates, templates).forEach(add);
    return out;
}

// A template row: the sources it reaches (nested ones included, each once),
// each with the status this rule's result gives it; the number of distinct
// addresses they hold; and their aggregate state (nav.js aggregateState: the
// worst, an offline source counting only when all are offline), null
// for a template with no sources. A reference to a template that no longer
// exists is an error of its own: the row is how it is detached.
function templateRowModel(id, templates, res, available) {
    const t = srcTemplateById(templates, id);
    if (!t) return { kind: "template", value: id, name: "unknown template " + id, missing: true, sources: [], addresses: 0, state: "error" };
    const sources = srcReachable([id], templates).map(s => {
        // A source a nested template brings says which one.
        const via = s.via !== id ? srcTemplateById(templates, s.via) : null;
        return { src: s, status: sourceStatus(s, res, available), viaName: via ? via.name : null };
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
// A template row also says whether it brings one of the rule's own sources
// (absorbable: its ⋯ offers to remove them here), and an own source whether
// the rule reaches a template to move it into (canMove).
function sourcesTableModel(cfg, res, templates, available) {
    const c = cfg || {};
    const rows = (c.templates || []).map(id => {
        const row = templateRowModel(id, templates, res, available);
        row.absorbable = !row.missing && ownDuplicateCount(c, id, templates) > 0;
        return row;
    });
    const canMove = srcReachedBy(c, templates, null).length > 0;
    ownSources(c).forEach(s => {
        const status = sourceStatus(s, res, available);
        rows.push(Object.assign({}, s, { name: s.kind === "provider" ? status.name : s.value, status: status, state: status.state, canMove: canMove }));
    });
    return { rows: rows };
}

// --- the row menu -----------------------------------------------------------------

// What a row's ⋯ offers. An own source (the rule's, or a template's on its
// page: a source a rule reaches through a template has no ⋯ at all): Add to
// template and Move to template, then Edit note for an FQDN or a static, for
// an FQDN the switch between its IPv6 address and the network around it
// (opts.network: which one it has now), then Remove.
// Move is disabled, saying why, when the owner reaches no template
// (opts.canMove false). A template (on a rule and on a parent template's page
// alike): Open, Detach and Unpack here, and Remove duplicates when it brings
// one of the owner's own sources (opts.absorbable); Detach only for one that
// no longer exists. "templatePage" is the template page's own ⋯, next to its
// name: Rename, Export (the template and every template it reaches, io.js),
// Unpack everywhere and Delete.
function rowActions(kind, missing, opts) {
    const o = opts || {};
    if (kind === "templatePage") {
        return [{ value: "rename", label: "Rename" }, { value: "export", label: "Export" },
            { value: "unpack_all", label: "Unpack everywhere and delete" },
            { value: "delete", label: "Delete" }];
    }
    if (kind === "template") {
        if (missing) return [{ value: "detach", label: "Detach" }];
        const acts = [{ value: "open", label: "Open" }, { value: "detach", label: "Detach" }, { value: "unpack", label: "Unpack here" }];
        if (o.absorbable) acts.push({ value: "absorb", label: "Remove duplicates of this template's sources" });
        return acts;
    }
    const move = { value: "move_to_template", label: "Move to template…" };
    if (o.canMove === false) { move.disabled = true; move.reason = NO_MOVE_TARGET; }
    const acts = [{ value: "add_to_template", label: "Add to template…" }, move];
    if (kind === "fqdn" || kind === "static") acts.push({ value: "edit_note", label: "Edit note" });
    if (kind === "fqdn") {
        acts.push(o.network ? { value: "ipv6_network_off", label: "Allow only its IPv6 address…" }
            : { value: "ipv6_network_on", label: "Allow its whole IPv6 network…" });
    }
    acts.push({ value: "remove", label: "Remove" });
    return acts;
}

// Why Move is unavailable: the bar's reason and the row menu's.
const NO_MOVE_TARGET = "no template to move into";

// A disabled item cannot be picked (Semantic skips it) and says why in its
// title.
function rowMenuItemsHTML(actions) {
    return (actions || []).map(a => a.disabled
        ? '<div class="disabled item" data-value="' + srcEsc(a.value) + '" title="' + srcEsc(a.reason || "") + '">' + srcEsc(a.label) + "</div>"
        : '<div class="item" data-value="' + srcEsc(a.value) + '">' + srcEsc(a.label) + "</div>").join("");
}

// What picking value does: {dialog: action} for Remove and Detach, which close
// the menu and ask in the panel's dialog (no confirmation inside
// a menu); {run: action} for every other item, each of which
// opens its own dialog or needs none; {close: true} for anything else.
const ROW_RUN_AT_ONCE = ["open", "rename", "delete", "unpack", "unpack_all", "copy_sources", "copy_manual", "template_from_rule",
    "export", "export_rule", "edit_note", "add_to_template", "move_to_template", "absorb", "ipv6_network_on", "ipv6_network_off"];

function rowMenuPick(value) {
    if (value === "remove" || value === "detach") return { dialog: value };
    if (ROW_RUN_AT_ONCE.indexOf(value) >= 0) return { run: value };
    return { close: true };
}

// The dialog Detach opens: its title (plain text: openDialog sets it with
// .text()) naming the template and where it is detached from (owner: {name,
// kind}), no body (its preview's outcome leads), the verb of its red button
// and how many objects it acts on. Remove's is copy.js removeDialog.
function detachDialog(name, owner) {
    const o = owner || {};
    const where = o.name ? " from " + (o.kind === "template" ? "the template " : "") + o.name : "";
    return { title: "Detach " + name + where + "?", body: "", verb: "Detach", count: 1 };
}

// The dialog of that switch, for the FQDN name of owner ({name, kind}) and
// the menu item picked (run): on is what the request sends, body(preview) what
// it lets in, true for what the preview found (preview.go NetworkReport).
// Everything in body through esc(). ruleName names a rule id.
function ipv6NetworkDialog(name, run, owner, ruleName) {
    const o = owner || {};
    const on = run === "ipv6_network_on";
    const where = o.name ? " on " + (o.kind === "template" ? "the template " : "") + o.name : "";
    const bold = (ids, f) => ids.map(v => "<b>" + srcEsc(f ? f(v) : v) + "</b>").join(", ");
    const report = p => Object.assign({ rules: [], kept: [], refused: [], allowed: false, failing: false }, (p && p.ipv6_network) || {});
    return on ? {
        title: "Allow the whole IPv6 network of " + name + where + "?", on: "1", verb: "Allow network", count: 1,
        body: p => {
            const n = report(p);
            const one = n.refused.length === 1;
            const refused = n.refused.length === 0 ? "" :
                "<p>The network around " + bold(n.refused) + " cannot be allowed: " +
                "it overlaps the never-authorise list, or it is not the network of one site. Only the " + (one ? "address" : "addresses") + " " + (one ? "gets" : "get") + " in.</p>";
            return (refused && !n.allowed ? "" :
                "<p>Every device on the same /64 network as <b>" + srcEsc(name) + "</b> gets in, not only the one the name points to. " +
                "Use it for the router of a home or an office. Do not use it for a phone, a laptop or a server: " +
                "it would let in the network they happen to be on, other people's devices included.</p>") +
                refused +
                (n.failing ? "<p>DNS is failing for this name now: its network is added once the name resolves again.</p>" : "") +
                "<p>IPv4 does not change. When the address changes, the network follows it.</p>";
        },
    } : {
        title: "Allow only the IPv6 address of " + name + where + "?", on: "0", verb: "Allow only the address", count: 1,
        body: p => {
            const n = report(p);
            const all = n.kept.length > 0 && n.kept.length === n.rules.length;
            const only = "<p>Only the device <b>" + srcEsc(name) + "</b> points to gets in over IPv6. The other devices on its network no longer do, unless another source allows them.</p>";
            if (n.kept.length === 0) return only;
            return (all ? "" : only) + "<p>The whole network stays allowed on " + bold(n.kept, ruleName) +
                ": the same name has this option on elsewhere there, in the rule itself or in a template it uses. Turn it off there too.</p>";
        },
    };
}

// The ⋯ of a row: a Semantic dropdown, reachable with Tab and operated with
// the arrow keys and Enter once app.js initialises it. Its label names the row.
// row is {kind, value, name, missing}.
function rowMenuHTML(row) {
    const label = (row.kind === "template" || row.kind === "templatePage" ? "template " : "") + row.name;
    return '<div class="ui icon basic mini floating dropdown button rowMenu" tabindex="0" role="button" aria-haspopup="true"' +
        ' aria-label="Actions for ' + srcEsc(label) + '"' +
        ' data-focus="menu:' + srcEsc(row.kind + ":" + row.value) + '"' +
        ' data-kind="' + srcEsc(row.kind) + '" data-value="' + srcEsc(row.value) + '" data-name="' + srcEsc(row.name) + '"' +
        (row.missing ? ' data-missing="true"' : "") + ">" +
        '<i class="ellipsis horizontal icon"></i>' +
        '<div class="left menu">' + rowMenuItemsHTML(rowActions(row.kind, row.missing, { absorbable: row.absorbable, canMove: row.canMove, network: row.network })) + "</div></div>";
}

// --- rendering ----------------------------------------------------------------------

const SOURCE_ICON = { fqdn: "globe", provider: "cloud", static: "map pin" };
const SOURCE_NOUN = { fqdn: "addresses", provider: "ranges", static: "addresses" };

// One source row. sub is the secondary line under the name (HTML, escaped by
// its builder); actions the ⋯ cell (empty for a template's own sources, which
// are edited on the template's page); keyPrefix keeps a template's copy of a
// source apart from the rule's own when its address list is opened; selCell
// the row's first cell (selCellHTML), empty when not given.
function sourceRowHTML(src, name, st, sub, actions, opts) {
    const o = opts || {};
    return '<tr class="srcRow' + (o.child ? " srcChild" : "") + '">' + (o.selCell || srcSelCell("", "", false, false)) +
        '<td><i class="' + SOURCE_ICON[src.kind] + ' icon"></i> ' + srcEsc(name) +
        (sub ? '<div class="graceNote">' + sub + "</div>" : "") + st.note + "</td>" +
        "<td>" + addressListHTML((o.keyPrefix || "") + src.kind + ":" + src.value, st.addrs, SOURCE_NOUN[src.kind], o.expanded) + "</td>" +
        '<td class="' + st.cls + '">' + st.label + "</td>" +
        '<td class="rowActions">' + (actions || "") + "</td></tr>";
}

// How far an FQDN reaches over IPv6: the whole network when it is set to, or
// this address only when it has one, so a router's address is not taken for
// the network behind it. A network it was not set to have comes from the same
// name elsewhere on the rule; one it was set to have and does not show was
// refused, or waits for DNS. "" with no IPv6 address and no option. Plain text.
function ipv6Reach(network, addrs) {
    const v6 = (addrs || []).filter(a => a.indexOf(":") >= 0);
    const nets = v6.filter(a => /\/64$/.test(a)).length;
    if (network) {
        return srcNetworkText() + (nets === v6.length ? "" : nets > 0 ? " set, not in place for every address" : " set, only the address in place");
    }
    if (v6.length === 0) return "";
    return nets > 0 ? srcNetworkText() + ", set elsewhere" : "IPv6: this address only";
}

// The line under a source's name: its kind and its note, or the note's
// editor, and an FQDN's reach over IPv6. An FQDN with neither has none (its
// name says what it is), nor has a provider, which takes no note. src is
// {kind, value, note, network}, addrs the addresses its row shows.
function sourceSub(src, addrs, editing) {
    const kind = src.kind;
    if (kind !== "fqdn" && kind !== "static") return "";
    const label = kind === "fqdn" ? "FQDN" : "Static";
    if (editing) return label + noteEditorHTML(kind, src.value, src.note);
    const parts = [src.note, kind === "fqdn" ? ipv6Reach(src.network, addrs) : ""].filter(t => t).map(srcEsc);
    return parts.length > 0 || kind === "static" ? [label].concat(parts).join(" · ") : "";
}

// --- editing a source's note ------------------------------------------------------

// The note line of an FQDN's or a static's row while it is being edited: the
// input, prefilled with the stored note, and Save and Cancel. What it edits is
// app.js noteEditing. Everything through esc().
function noteEditorHTML(kind, value, note) {
    const c = srcEsc(sourceSelKey(kind, value));
    return '<span class="noteEditor">' +
        '<span class="ui mini input"><input type="text" class="noteInput" value="' + srcEsc(note || "") + '"' +
        ' aria-label="Note for ' + srcEsc(value) + '" placeholder="Note" data-focus="note:input:' + c + '"></span>' +
        ' <button class="ui mini basic button noteSave" type="button" data-focus="note:save:' + c + '">Save</button>' +
        ' <button class="ui mini basic button noteCancel" type="button" data-focus="note:cancel:' + c + '">Cancel</button>' +
        "</span>";
}

// What a key does in the note input: Enter saves, Escape cancels; neither
// while an IME composition is open (composing, html.js keyComposing), where
// the key belongs to the composition.
function noteEditorKey(key, composing) {
    if (composing) return "";
    return key === "Enter" ? "save" : key === "Escape" ? "cancel" : "";
}

// The note editor after a route change: kept only on its own page (the rule
// it was opened on, either tab, or the template), cleared on any other. With
// no route yet it is left as it is.
function noteEditingAfterRoute(editing, route) {
    if (!editing) return null;
    if (!route) return editing;
    const here = route.kind === "template"
        ? !!editing.template && editing.template === route.id
        : route.kind === "rule" && !editing.template && !!editing.rule && editing.rule === route.id;
    return here ? editing : null;
}

// Whether the poll must leave a sources table alone: a row menu is open, or a
// note is being typed. A redraw would close the one and put the stored note
// back over the other.
function tableBusy(s) {
    return !!(s && (s.menuOpen || (s.noteEditing !== null && s.noteEditing !== undefined)));
}

// A template's row in either sources table (this one and the template page's):
// its name, linking to its page unless it is missing, the line under it, how
// many addresses it holds and its ⋯. What only one table has is given by it:
// p.toggle before the name, p.kind the Kind cell, p.status the Status cell;
// p.table names the selection the empty first cell belongs to.
function templateRowShell(row, p) {
    const name = row.missing
        ? srcEsc(row.name)
        : '<a href="' + srcEsc(srcHref({ kind: "template", id: row.value })) + '" data-focus="link:' + srcEsc(row.value) + '">' +
          srcEsc(row.name) + "</a>";
    return '<tr class="srcRow tplRow">' + srcSelCell(p.table || "", "", false, false) +
        "<td>" + (p.toggle || "") + '<i class="violet clone outline icon"></i> ' + name +
        (p.sub ? '<div class="graceNote">' + p.sub + "</div>" : "") + "</td>" + (p.kind || "") +
        "<td>" + (p.addresses > 0 ? srcPlural(p.addresses, "address", "addresses") : '<span class="muted">—</span>') + "</td>" +
        (p.status || "") +
        '<td class="rowActions">' + rowMenuHTML(row) + "</td></tr>";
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
    const sub = row.missing
        ? "No longer exists: detach it to repair the rule."
        : "Template · " + srcPlural(row.sources.length, "source", "sources");
    const cell = row.missing ? srcCell("error", "not found") : srcCell(row.state || "pending");
    const label = !row.missing && row.state === null ? '<span class="muted">empty</span>' : cell.label;
    let html = templateRowShell(row, {
        toggle: toggle, sub: sub, addresses: row.addresses, status: '<td class="' + cell.cls + '">' + label + "</td>",
    });
    if (open) {
        html += row.sources.map(r => {
            const parts = [];
            const sub = sourceSub(r.src, r.status.addrs);
            if (sub) parts.push(sub);
            if (r.viaName) parts.push("via " + srcEsc(r.viaName));
            const name = r.src.kind === "provider" ? r.status.name : r.src.value;
            return sourceRowHTML(r.src, name, r.status, parts.join(" · "), "",
                { child: true, keyPrefix: "tpl:" + row.value + ":", expanded: o.expanded });
        }).join("");
    }
    return html;
}

// --- the selection --------------------------------------------------------------

// A source's key in a sources table's selection: kind and value, since an FQDN
// and a provider id could be spelled alike.
function sourceSelKey(kind, value) { return kind + ":" + value; }

// What a source's box is read as: what its row shows, a provider said to be
// one ("Cloudflare (provider)"), since its name alone could be anything.
function sourceSelName(kind, name) { return kind === "provider" ? name + " (provider)" : String(name); }

// The rows a sources table's selection walks, in the table's order: the
// owner's templates first, never selectable, then its own FQDNs, providers
// and statics. owner is a rule's config or a template; both tables draw
// their rows in this order. The sources a template row expands into are not
// the owner's and have no key.
function sourceSelRows(owner) {
    const o = owner || {};
    return (o.templates || []).map(id => ({ key: sourceSelKey("template", id), selectable: false }))
        .concat(ownSources(o).map(s => ({ key: sourceSelKey(s.kind, s.value), selectable: true })));
}

// What the bar of a sources table offers on the selected sources. Move needs
// a template the owner reaches (canMove), and says so when there is none.
function sourcesSelActions(canMove) {
    const move = { id: "move_to_template", label: "Move to template", short: "Move…", icon: "share", enabled: !!canMove };
    if (!canMove) move.reason = NO_MOVE_TARGET;
    return [
        { id: "add_to_template", label: "Add to template", short: "Add…", icon: "plus", enabled: true },
        move,
        { id: "remove", label: "Remove", short: "Remove", icon: "trash alternate outline", enabled: true },
    ];
}

// The owner's own sources the keys select, in the table's order, as the
// dialogs list them: [{kind, value, note, name}], a provider by its name. A
// key the owner no longer has is dropped.
function selectedSources(keys, owner, available) {
    const has = k => (keys && typeof keys.has === "function") ? keys.has(k) : (keys || []).indexOf(k) >= 0;
    return ownSources(owner).filter(s => has(sourceSelKey(s.kind, s.value)))
        .map(s => Object.assign({}, s, { name: s.kind === "provider" ? srcProviderName(s.value, available) : s.value }));
}

// How many of the owner's own sources template id already brings, nested
// templates included: the panel's own count, from the state, which decides
// whether the template's ⋯ offers to remove them. Statics are compared by
// canonical form, as the server compares them. The dialog asks the server
// (api/template/duplicates) for the list it acts on.
function ownDuplicateCount(owner, id, templates) {
    const o = owner || {};
    const key = (kind, value) => kind + "\u0000" + (kind === "static" ? srcCanonical(value) : value);
    const reached = srcReachable([id], templates);
    const brought = new Set(reached.map(s => key(s.kind, s.value)));
    const networks = new Set(reached.filter(s => s.network).map(s => s.value));
    // An FQDN set to its IPv6 network here and not there is not the same source.
    const own = (o.fqdns || []).filter(f => !f.ipv6_network || networks.has(f.name)).map(f => key("fqdn", f.name))
        .concat((o.providers || []).map(p => key("provider", p)))
        .concat((o.static || []).map(st => key("static", st.cidr)));
    return own.filter(k => brought.has(k)).length;
}

// The whole tbody. opts: expandedTemplates (ids of open template rows),
// expanded (open address lists), unreachable (the plugin did not answer: an
// empty list is unknown, not empty), selected (the keys selected, a Set).
// Every row starts with the selection cell, a box on the rule's own sources.
function renderSourcesTable(model, opts) {
    const o = opts || {};
    const rows = (model && model.rows) || [];
    const selected = o.selected || new Set();
    if (rows.length === 0) {
        // "Nothing configured" and "we cannot ask" look identical from here,
        // and only one of them is a green tick.
        return o.unreachable
            ? '<tr><td colspan="5"><i class="exclamation triangle icon"></i> Cannot reach the plugin — this list is unknown, not empty.</td></tr>'
            : '<tr><td colspan="5"><i class="green check circle icon"></i> Nothing synced for this rule yet. Add an FQDN, a provider, a static address or a template above.</td></tr>';
    }
    return rows.map(row => {
        if (row.kind === "template") return templateRowHTML(row, o);
        const key = sourceSelKey(row.kind, row.value);
        const sub = sourceSub(row, row.status.addrs, o.noteEditing === key);
        return sourceRowHTML(row, row.name, row.status, sub, rowMenuHTML(row),
            { expanded: o.expanded, selCell: srcSelCell("rule", key, true, selected.has(key), sourceSelName(row.kind, row.name)) });
    }).join("");
}

// A static address's own row, as the table draws it, unselected.
function renderStaticRow(s, res) {
    const st = staticRowStatus(s, res);
    return sourceRowHTML({ kind: "static", value: s.cidr }, s.cidr, st, sourceSub({ kind: "static", value: s.cidr, note: s.note }),
        rowMenuHTML({ kind: "static", value: s.cidr, name: s.cidr }), { selCell: srcSelCell("rule", sourceSelKey("static", s.cidr), true, false, s.cidr) });
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        ownSources, templateRowShell, shortenAddress, addressListHTML, offlineNote,
        fqdnStatus, providerStatus, sourceStatus, effectiveSources,
        templateRowModel, sourcesTableModel, renderSourcesTable, renderStaticRow,
        sourceSelKey, sourceSelName, sourceSelRows, sourcesSelActions,
        selectedSources, ownDuplicateCount, NO_MOVE_TARGET,
        rowActions, noteEditorHTML, noteEditorKey, noteEditingAfterRoute, tableBusy, rowMenuItemsHTML, rowMenuPick, detachDialog, ipv6NetworkDialog, ipv6Reach, rowMenuHTML,
        SOURCE_ICON, SOURCE_NOUN,
    };
}
