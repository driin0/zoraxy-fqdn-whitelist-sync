// FQDN Whitelist Sync — the Effective whitelist tab: every entry Zoraxy holds
// on the rule, with a filter and the entries to review.
//
// Pure functions: they take the RuleView the API answers and return an HTML
// string, touching neither the DOM nor jQuery, so node can run them from the
// Go tests. Comments arrive already decoded (plain text); every value drawn
// here is escaped. Zoraxy stores country codes lower case; they are shown upper case.

// In the browser html.js has defined esc as a global; node needs the require.
const escapeHTML = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;
// selection.js: a global in the browser (loaded before this file), required
// under node.
const entSel = (typeof module !== "undefined" && module.exports) ? require("./selection.js") : null;
const entSelFn = name => entSel ? entSel[name] : window[name];

const FINDING_LABELS = {
    manual_duplicate: "also added by hand — removing it from the plugin will not revoke it",
    restored: "deleted outside the plugin and restored",
    contained: "already covered by",
    pending_removal: "no longer wanted — being removed",
    not_analysed: "not analysed",
    bare_ipv6: "Zoraxy does not match a bare IPv6 address — it needs /128",
};

// On a frozen rule 3b removes nothing it was not told to by the never-authorise
// list, so "being removed" would be false. Why it is frozen decides what the
// operator must do, so the header above the table and the pending_removal
// text both come from the server's incomplete_reason: one entry per reason.
const INCOMPLETE_REASONS = {
    schema_too_new: {
        header: "The configuration was written by a newer version of this plugin: " +
            "removals are suspended, except for addresses in the never-authorise list.",
        pending: "not wanted by what this version can read — removal suspended",
    },
    unparseable_static: {
        header: "Removals are suspended on this rule because a static address cannot be read: " +
            "remove or fix it. Addresses in the never-authorise list are still removed.",
        pending: "not wanted — removal suspended until the unreadable static is fixed",
    },
    unknown_template: {
        header: "Removals are suspended on this rule: a template this rule uses no longer exists — " +
            "attach another or remove the reference. Addresses in the never-authorise list are still removed.",
        pending: "not wanted — removal suspended (a template this rule uses no longer exists)",
    },
};
// A server without incomplete_reason predates it: a too-new config was then
// the only reason. An unknown reason says no more than what is certain.
const INCOMPLETE_UNKNOWN = {
    header: "Removals are suspended on this rule, except for addresses in the never-authorise list.",
    pending: "not wanted — removal suspended",
};

function incompleteText(view) {
    const reason = view.incomplete_reason || "schema_too_new";
    return Object.prototype.hasOwnProperty.call(INCOMPLETE_REASONS, reason)
        ? INCOMPLETE_REASONS[reason] : INCOMPLETE_UNKNOWN;
}

// The server says why a rule is not analysed; each state gets one line above a
// table that is drawn regardless, since the owners, the comments and the
// findings that need no cycle are true either way.
const STATE_NOTES = {
    before_first_cycle: "No sync cycle has run yet: duplicates, removals and restores are shown after the first one.",
    no_sources: "The plugin has no source on this rule, so nothing here is compared with what it wants.",
    list_failed: "The last cycle could not read this rule's whitelist: duplicates, removals and restores are not shown.",
};

// A readable local time for an RFC3339 stamp; anything unparseable as given.
function localTime(s) {
    const d = new Date(s);
    return Number.isNaN(d.getTime()) ? String(s) : d.toLocaleString();
}

function findingText(f, view) {
    const code = f && f.code;
    const detail = f && f.detail ? String(f.detail) : "";
    const known = Object.prototype.hasOwnProperty.call(FINDING_LABELS, code);
    let text;
    if (code === "pending_removal" && view && view.incomplete) {
        text = incompleteText(view).pending;
    } else if (code === "bare_ipv6" && detail) {
        text = "Zoraxy does not match a bare IPv6 address — it needs " + detail;
    } else if (!known) {
        text = String(code == null ? "" : code) + (detail ? " " + detail : "");
    } else if (!detail) {
        text = FINDING_LABELS[code];
    } else if (code === "manual_duplicate") {
        text = FINDING_LABELS[code] + " (wanted by " + detail + ")";
    } else if (code === "restored") {
        text = FINDING_LABELS[code] + " on " + localTime(detail);
    } else {
        text = FINDING_LABELS[code] + " " + detail;
    }
    return escapeHTML(text);
}

// The marker names the source an entry was added for. When that source no
// longer wants it and another source of the rule does, the server sets
// relabel_to (the loop's own test) and the next cycle rewrites the marker:
// the line says so. When the marker's source still wants the entry beside
// the first one, or its state is unknown this cycle (a failing FQDN), the
// marker stays and nothing is said.
function relabelNote(e) {
    if (!e || !e.managed || !e.relabel_to) return "";
    const name = s => s === "static" ? "a static address" : String(s);
    const from = e.owner ? "Added for " + name(e.owner) : "Added without a named source";
    const via = (e.via || []).length > 0 ? " via " + e.via.join(", ") : "";
    return '<div class="graceNote">' + escapeHTML(from + "; now kept for " + name(e.relabel_to) + via +
        ". The marker is updated on the next cycle.") + "</div>";
}

// The templates a managed entry's owner arrives through: "via A, B",
// "directly and via A" when the rule has the source itself too, "" when only
// the rule has it. The paths are the wanting source's (via) when the owner is
// that source, and the owner's own (owner_via) when it is not but still wants
// the address beside it (no relabel_to). Plain text.
function viaText(e) {
    const v = viaParts(e);
    return v ? v.lead + v.paths.join(", ") : "";
}

// viaText's parts: the lead ("via " or "directly and via ") and the paths,
// each "A → B" for a chain; null when there is nothing to say.
function viaParts(e) {
    if (!e || !e.managed || !e.wanted_by) return null;
    let via;
    if (e.owner === e.wanted_by) via = e.via || [];
    else if (!e.relabel_to) via = e.owner_via || [];
    else return null;
    const paths = via.filter(v => v !== "rule");
    if (paths.length === 0) return null;
    return { lead: via.indexOf("rule") >= 0 ? "directly and via " : "via ", paths: paths };
}

// viaText as HTML: each template on a path wears the template icon the
// sidebar and the sources table use, the arrows kept. The icons are
// aria-hidden and add no text, so the cell reads and copies as viaText.
// Each icon is held to its name (srcStep, no wrap): a narrow column broke the
// line between them, leaving the icon alone at a line's end.
// The server joins a chain with " → " (entries.go), split here.
const TEMPLATE_ICON = '<i class="violet clone outline icon" aria-hidden="true"></i>';
function viaHTML(e) {
    const v = viaParts(e);
    if (!v) return "";
    return escapeHTML(v.lead) + v.paths.map(p =>
        String(p).split(" → ").map(step => '<span class="srcStep">' + TEMPLATE_ICON + escapeHTML(step) + "</span>").join(" → ")).join(", ");
}

// The icon of each kind of source, the sources table's (sources.js
// SOURCE_ICON), aria-hidden.
const OWNER_KIND_ICON = { fqdn: "globe", provider: "cloud", static: "map pin" };

// The text a managed entry's comment adds to its marker ("fqdn-sync:<owner>
// <note>"): the note, or "" when the comment is the bare marker. A comment
// without the marker is shown whole.
const MARKER_PREFIX = "fqdn-sync:";
function commentNote(e) {
    const c = String((e && e.comment) == null ? "" : e.comment);
    if (!e || !e.managed || c.indexOf(MARKER_PREFIX) !== 0) return c;
    const m = /\s/.exec(c);
    return m ? c.slice(m.index).trim() : "";
}

// What the rule view offers on an entry. Adopt: a manual entry the server
// marks adoptable, by the adopt job's own test — a static of this rule wants
// it (only a static: an FQDN's address changes with the DNS, and an adopted
// one would be revoked when it does). Not wanted_by: that is the first
// provenance, and an FQDN on the same address hides the static. Release: a
// managed static, handed back as a manual entry. Both need the canonical
// form the job matches. adoptNew: a manual entry the server marks
// static_candidate, adopted as a new static of the rule in the same confirmed
// step (api/adopt-manual); it is named by its stored form, as the server
// lists it. The two say Adopt alike; only adoptNew can be selected for the
// bar's Adopt. They exclude each other: an entry already a static of the rule
// takes today's Adopt, whatever static_candidate says.
function entryActions(e) {
    const canonical = !!(e && e.canonical);
    const adopt = canonical && !e.managed && e.adoptable === true;
    return {
        adopt,
        adoptNew: !!e && !e.managed && !adopt && e.static_candidate === true,
        release: canonical && !!e.managed && e.owner_kind === "static",
    };
}

// busy: an adopt-as-static preview is in flight; its buttons are drawn
// disabled, so a redraw by the poll cannot make them clickable again.
function entryActionButtons(e, busy) {
    const a = entryActions(e);
    const cidr = escapeHTML(e.canonical);
    if (a.adopt) {
        return '<div class="entryActions"><button class="ui basic mini button adoptBtn" data-cidr="' + cidr +
            '" data-ip="' + escapeHTML(e.ip) + '" data-focus="adopt:' + cidr + '" title="Mark it as the plugin\'s: removing the static then revokes it"><i class="hand paper outline icon"></i> Adopt</button></div>';
    }
    if (a.release) {
        return '<div class="entryActions"><button class="ui basic mini button releaseBtn" data-cidr="' + cidr +
            '" data-focus="release:' + cidr + '" title="Hand it back as a manual entry: it stays authorised and is no longer synced"><i class="share square outline icon"></i> Release</button></div>';
    }
    if (a.adoptNew) {
        const ip = escapeHTML(e.ip);
        return '<div class="entryActions"><button class="ui basic mini button adoptNewBtn" data-ip="' + ip +
            '" data-focus="adoptnew:' + ip + '"' + (busy ? " disabled" : "") + ' title="Make it a static of this rule and the plugin\'s: removing the static then revokes it"><i class="hand paper outline icon"></i> Adopt</button></div>';
    }
    return "";
}

// --- the selection for the bar's Adopt -------------------------------------------

// The stored entries selected for the bar's Adopt that a view still offers to
// adopt as statics, in the view's order: an entry gone from the listing, or
// no longer a candidate (adopted, released, changed), drops out. selected is
// a Set or an array of stored entries.
function adoptSelection(view, selected) {
    const picked = new Set(selected || []);
    return ((view && view.entries) || [])
        .filter(e => picked.has(e.ip) && entryActions(e).adoptNew)
        .map(e => e.ip);
}

// The other manual spellings of the addresses chosen for an adoption that the
// adopt job removes once the adopted entry is listed as the plugin's, in the
// view's order: for each canonical form chosen, every adoptable spelling but
// the one kept — the canonical key itself when it is listed, otherwise the
// first chosen (the job is told which: keep in api/adopt, the chosen entries
// in api/adopt-manual). Every adopt sends these as remove (adoptRemoveParam):
// the job removes no other. Adoptable is either Adopt: a candidate for
// adopt-as-static, or a manual entry of an address already a static (plain
// Adopt); one address is never both. A spelling Zoraxy cannot match is
// neither, and the job keeps it too. Each is {ip, comment}.
function adoptDuplicateSpellings(view, ips) {
    const entries = (view && view.entries) || [];
    const chosen = new Set(ips || []);
    const adoptable = e => { const a = entryActions(e); return a.adopt || a.adoptNew; };
    const kept = new Map(); // canonical -> the stored entry the job keeps
    entries.forEach(e => {
        if (!chosen.has(e.ip) || !adoptable(e) || !e.canonical) return;
        if (!kept.has(e.canonical)) kept.set(e.canonical, e.ip);
    });
    entries.forEach(e => {
        if (kept.has(e.canonical) && e.ip === e.canonical && adoptable(e)) kept.set(e.canonical, e.ip);
    });
    return entries
        .filter(e => kept.has(e.canonical) && kept.get(e.canonical) !== e.ip && adoptable(e))
        .map(e => ({ ip: e.ip, comment: e.comment || "" }));
}

// remove as every adopt route takes it: the duplicate spellings a dialog
// named (adoptDuplicateSpellings, captured when it was drawn), as a JSON list
// of {ip, comment}, the comment as the dialog showed it. The job removes only
// those, and only with that comment.
function adoptRemoveParam(dupes) {
    return JSON.stringify((dupes || []).map(d => ({ ip: d.ip, comment: d.comment || "" })));
}

// What plain Adopt sends to api/adopt: keep is the stored spelling clicked,
// remove the duplicate spellings its dialog named; none on the one-click
// path. A spelling listed after the view loaded therefore survives.
function plainAdoptParams(rule, cidr, ip, dupes) {
    return { rule_id: rule, cidrs: cidr, keep: ip, remove: adoptRemoveParam(dupes) };
}

// The stored form of each address chosen for an adoption, keyed by its
// canonical form: what the adopt dialog keys each note input by (preview.js
// noteInputHTML). Read from the view the operator chose from, captured at the
// click: the view on screen when the preview answers may be another rule's or
// a later one, where the chosen entry is no longer listed.
function adoptStoredForms(view, ips) {
    const out = {};
    ((view && view.entries) || []).forEach(e => {
        if ((ips || []).indexOf(e.ip) >= 0 && e.canonical && !(e.canonical in out)) out[e.canonical] = e.ip;
    });
    return out;
}

// Whether the adopt-as-static buttons of rule are held back: a preview of an
// adoption on that rule is in flight (inFlight, a Set of rule ids). A preview
// on another rule holds nothing back here.
function adoptPreviewBusy(inFlight, rule) {
    return !!(inFlight && rule && inFlight.has(rule));
}

// The rows the selection walks under a filter, in the table's order: keyed by
// the stored entry, selectable when it is a candidate for adopt-as-static.
// One adoption takes one spelling of an address (the server refuses two):
// once picked (the selection's keys) holds a spelling, every other spelling
// of the same address is unselectable, with the reason its box shows.
function entriesSelRows(view, filter, picked) {
    const keys = picked || new Set();
    const taken = new Set();
    ((view && view.entries) || []).forEach(e => {
        if (keys.has(e.ip) && e.canonical && entryActions(e).adoptNew) taken.add(e.canonical);
    });
    return filterEntries(view, filter).map(e => {
        const candidate = entryActions(e).adoptNew;
        if (candidate && !keys.has(e.ip) && e.canonical && taken.has(e.canonical)) {
            return { key: e.ip, selectable: false, reason: "Another spelling of " + e.canonical + " is selected: an adoption takes one spelling per address" };
        }
        return { key: e.ip, selectable: candidate };
    });
}

// Keeps one spelling per address in a selection (select all, or a shift
// range, can pick two): the one adoptDuplicateSpellings keeps, the canonical
// key when it is picked, otherwise the first picked in the view's order.
function entriesSelNormalise(sel, view) {
    const kept = new Map(); // canonical -> the key kept
    const entries = ((view && view.entries) || []).filter(e => sel.keys.has(e.ip) && e.canonical && entryActions(e).adoptNew);
    entries.forEach(e => { if (!kept.has(e.canonical)) kept.set(e.canonical, e.ip); });
    entries.forEach(e => { if (e.ip === e.canonical) kept.set(e.canonical, e.ip); });
    entries.forEach(e => { if (kept.get(e.canonical) !== e.ip) sel.keys.delete(e.ip); });
    if (sel.anchor !== null && sel.anchor !== undefined && !sel.keys.has(sel.anchor)) {
        const a = entries.find(e => e.ip === sel.anchor);
        if (a) sel.anchor = kept.get(a.canonical);
    }
    return sel;
}

// Every key that can be selected in a view, whatever the filter: what the
// selection is pruned against on each load.
function entriesSelKeys(view) {
    return ((view && view.entries) || []).filter(e => entryActions(e).adoptNew).map(e => e.ip);
}

// --- to review and the filter ---------------------------------------------------

// An entry to review carries a finding that asks the operator something: a
// manual duplicate (adopt it, or it outlives its source), a pending removal,
// a bare IPv6 Zoraxy does not match, or an entry that cannot be read.
// Restored and contained are facts and ask nothing.
const REVIEW_CODES = ["manual_duplicate", "pending_removal", "bare_ipv6", "not_analysed"];

function entryToReview(e) {
    return ((e && e.findings) || []).some(f => f && REVIEW_CODES.indexOf(f.code) >= 0);
}

// The count the header and the tab badge show: null until a view has loaded,
// so "unknown" never reads as "nothing to review".
function entriesToReviewCount(view) {
    if (!view) return null;
    return (view.entries || []).filter(entryToReview).length;
}

const FILTERS = [
    { key: "all", label: "All", test: () => true },
    { key: "review", label: "To review", test: entryToReview },
    { key: "managed", label: "Managed", test: e => !!e.managed },
    { key: "manual", label: "Manual", test: e => !e.managed },
];

function filterOf(key) {
    return FILTERS.find(f => f.key === key) || FILTERS[0];
}

function entriesFilterCounts(view) {
    const entries = (view && view.entries) || [];
    const counts = {};
    FILTERS.forEach(f => { counts[f.key] = entries.filter(f.test).length; });
    return counts;
}

// The entries a filter shows, in the server's order; an unknown filter shows
// every entry rather than none.
function filterEntries(view, key) {
    return ((view && view.entries) || []).filter(filterOf(key).test);
}

function renderEntriesFilter(counts, active) {
    const current = filterOf(active).key;
    return '<div class="ui small buttons entriesFilter" role="group" aria-label="Filter the entries">' +
        FILTERS.map(f => {
            const on = f.key === current;
            return '<button type="button" class="ui ' + (on ? "blue" : "basic") + ' button" data-filter="' + f.key +
                '" data-focus="filter:' + f.key + '" aria-pressed="' + on + '">' + f.label +
                ' <span class="filterCount">' + escapeHTML(counts[f.key]) + "</span></button>";
        }).join("") + "</div>";
}

// --- the table ------------------------------------------------------------------

// Comes from: who the marker says owns the entry, after its kind's icon, with
// the template paths beside it, each template after its icon; a manual entry
// is tagged manual with its comment. Branch on
// managed, not on the owner string: a plugin-owned entry whose marker
// carries no owner is still the plugin's, not a manual one.
function comesFrom(e) {
    if (!e.managed) {
        const c = commentNote(e);
        return '<span class="ui basic mini label">manual</span>' +
            (c ? ' <span class="muted">“' + escapeHTML(c) + "”</span>" : "");
    }
    const who = e.owner_kind === "static" ? "static address"
        : e.owner ? escapeHTML(e.owner) : '<span class="muted">(no owner)</span>';
    let html = Object.prototype.hasOwnProperty.call(OWNER_KIND_ICON, e.owner_kind)
        ? '<span class="srcStep"><i class="' + OWNER_KIND_ICON[e.owner_kind] + ' icon" aria-hidden="true"></i>' + who + "</span>" : who;
    const via = viaHTML(e);
    if (via) html += ' <span class="muted">' + via + "</span>";
    const note = commentNote(e);
    if (note) html += '<div class="graceNote">“' + escapeHTML(note) + "”</div>";
    return html + relabelNote(e);
}

// picked is the set of stored entries selected; busy says an adopt-as-static
// preview is in flight. The first cell is the selection's, a box only on a
// candidate. A manual entry that cannot become a
// static says why (not_candidate) in place of the generic line. On a row to
// review it is drawn in the row's own ink: the secondary grey measures 3.82:1
// on the dark theme's amber tint, under 4.5.
// The owner dot before an entry's address: filled for an entry the plugin
// manages, a dashed ring for a manual entry that can be adopted (the row
// offers Adopt: plain, its address already a static, or as a new static, the
// rows the selection column can select), an empty spacer of
// the same size for any other manual entry, so the addresses line up. The
// dot is decorative; the hidden text says the same in words, and Comes from
// names the owner. Literals only: nothing from the entry reaches it.
function entryAdoptable(e) {
    const a = entryActions(e);
    return a.adopt || a.adoptNew;
}

function ownerDotHTML(e) {
    if (e && e.managed) return '<span class="ownerDot ownerManaged" aria-hidden="true"></span>';
    if (entryAdoptable(e)) return '<span class="ownerDot ownerAdoptable" aria-hidden="true"></span>';
    return '<span class="ownerDot" aria-hidden="true"></span>';
}

function ownerDotText(e) {
    if (e && e.managed) return '<span class="srOnly"> (managed by the plugin)</span>';
    if (entryAdoptable(e)) return '<span class="srOnly"> (can be adopted)</span>';
    return "";
}

function entryRow(e, view, picked, busy, row) {
    let findings = (e.findings || []).map(f => "<div>" + findingText(f, view) + "</div>").join("");
    if (!e.managed && e.not_candidate) {
        findings += (entryToReview(e) ? "<div>" : '<div class="muted">') +
            escapeHTML("Cannot be managed by the plugin: " + e.not_candidate) + "</div>";
    } else if (!e.managed && findings === "") {
        findings = '<div class="muted">Not managed by the plugin, left untouched.</div>';
    }
    const notes = '<div class="entryNotes"><div>' + findings + "</div>" + entryActionButtons(e, busy) + "</div>";
    const r = row || { selectable: entryActions(e).adoptNew };
    const cell = entSelFn("selCellHTML")("entries", e.ip, r.selectable, picked.has(e.ip), e.ip, r.reason);
    return "<tr" + (entryToReview(e) ? ' class="toReview"' : "") + ">" + cell + '<td class="mono">' + ownerDotHTML(e) + escapeHTML(e.ip) +
        ownerDotText(e) + "</td><td>" + comesFrom(e) + "</td><td>" + notes + "</td></tr>";
}

// The tab's content. opts.filter is the filter chosen (default all);
// opts.selected the stored entries selected (a Set or an array), of which
// only those the view still offers count; opts.busy that an adopt-as-static
// preview is in flight (its buttons drawn disabled); opts.refreshError the
// message of the last refresh, which failed: the view is the last one read,
// and a line above it says so. The state notes and the
// incomplete header stay above the filter and the table, since they qualify
// every row of it. The selection's bar sits above the table, outside its
// scroll box, and stays when the filter hides every row, to say so.
function renderEntries(view, opts) {
    if (!view) return renderEntriesLoading();
    const filter = filterOf(opts && opts.filter).key;
    const picked = new Set(adoptSelection(view, opts && opts.selected));
    const busy = !!(opts && opts.busy);
    const entries = view.entries || [];
    const countries = view.countries || [];
    // A server without "state" predates it: analysed was then the only signal.
    const state = view.state || (view.analysed ? "analysed" : "before_first_cycle");
    let html = "";
    if (opts && opts.refreshError) {
        html += '<div class="muted entriesStale"><i class="exclamation triangle icon"></i> ' +
            escapeHTML("The last refresh failed (" + opts.refreshError + "): these are the entries read before.") + "</div>";
    }
    if (view.incomplete) {
        html += '<div class="muted">' + escapeHTML(incompleteText(view).header) + "</div>";
    }
    if (state !== "analysed") {
        const note = Object.prototype.hasOwnProperty.call(STATE_NOTES, state) ? STATE_NOTES[state] : "Not analysed (" + state + ").";
        html += '<div class="muted">' + escapeHTML(note) + "</div>";
    }
    html += renderAlsoAllowed(countries, !!(opts && opts.allowLocal));
    if (entries.length === 0) {
        html += '<div class="muted">No IP entries on this rule.</div>';
    } else {
        html += '<div class="entriesBar"><span class="muted">Every entry Zoraxy holds on this rule.</span>' +
            renderEntriesFilter(entriesFilterCounts(view), filter) + "</div>";
        const shown = filterEntries(view, filter);
        const rows = entriesSelRows(view, filter, picked);
        const rowOf = new Map(rows.map(r => [r.key, r]));
        const sel = { keys: picked, anchor: null };
        const noRows = entriesSelKeys(view).length === 0;
        const bar = entSelFn("selBarHTML")("entries", picked.size, entSelFn("selHidden")(sel, rows),
            [{ id: "adopt", label: "Adopt", enabled: !busy, reason: "Waiting for the preview of the adoption" }], noRows);
        const header = entSelFn("selHeaderHTML")("entries", entSelFn("selHeaderState")(sel, rows), !rows.some(r => r.selectable));
        // The table in its own box: a narrow frame scrolls the table, not
        // the page. The bar stays outside it, so it stays in view.
        html += bar + (shown.length === 0
            ? '<div class="muted">No entries match this filter.</div>'
            : '<div class="tableScroll"><table class="ui unstackable basic celled compact table entriesTable"><thead><tr>' +
                '<th class="selCell">' + header + "</th><th>Entry</th><th>Comes from</th><th>Notes</th></tr></thead><tbody>" +
                shown.map(e => entryRow(e, view, picked, busy, rowOf.get(e.ip))).join("") + "</tbody></table></div>");
    }
    return html;
}

// The English name of a region code, or "" when the runtime does not know it
// (Intl answers the code itself, or undefined, or throws on an odd code, or
// names ZZ, the code for an unknown region, "Unknown Region").
let regionNames;
function countryName(cc) {
    try {
        if (regionNames === undefined) regionNames = new Intl.DisplayNames(["en"], {type: "region"});
        const n = regionNames.of(cc);
        return n && n !== cc && n !== "Unknown Region" ? n : "";
    } catch (_) {
        return "";
    }
}

// Who else Zoraxy lets in on this rule: a wrapping row with its countries, in
// the view's order, and its "Enable LAN and Loopback" (allowLocal, from
// api/rules), one switch there and so one item here. The plugin manages neither.
// A country is Fomantic's
// flag icon (the markup Zoraxy's own access page uses), the code, the English
// name, and the comment on its own line under them, quoted and muted, so it
// never reads as part of the name. The code reaches a class attribute only as two ASCII
// letters; anything else is drawn as text, escaped, without an icon.
function renderAlsoAllowed(countries, allowLocal) {
    if ((!countries || countries.length === 0) && !allowLocal) return "";
    const items = (countries || []).map(c => {
        const raw = String(c.cc == null ? "" : c.cc);
        const lower = raw.toLowerCase();
        const valid = /^[a-z]{2}$/.test(lower);
        const name = valid ? countryName(raw.toUpperCase()) : "";
        return '<span class="countryItem">' + (valid ? '<i class="' + lower + ' flag"></i>' : "") +
            '<strong class="countryCode">' + escapeHTML(raw.toUpperCase()) + "</strong>" +
            (name ? ' <span class="countryName">' + escapeHTML(name) + "</span>" : "") +
            (c.comment ? '<span class="countryComment muted">“' + escapeHTML(c.comment) + "”</span>" : "") + "</span>";
    });
    if (allowLocal) {
        items.push('<span class="countryItem localItem"><i class="sitemap icon" aria-hidden="true"></i>' +
            '<strong class="countryCode">LAN</strong> <span class="countryName">Local network and loopback</span></span>');
    }
    return '<div class="countriesBlock"><div class="countriesHead">Also allowed</div>' +
        '<div class="countriesRow">' + items.join("") + "</div>" +
        '<div class="countriesNote muted">Anyone connecting from here gets in, even without an entry below.' +
        (allowLocal ? " Loopback includes this server's own public IPv4." : "") + "</div></div>";
}

// The rule whose entries the page shows: the rule in the route, and none on a
// template or the settings page, where nothing is fetched.
function entriesRuleFor(route) {
    return route && route.kind === "rule" && route.id ? route.id : null;
}

// The entries are fetched once per poll cycle, by the poll. A render fetches
// them only when the page's rule is not the one they were last drawn for
// (shownFor): a switch shows the new rule's entries at once instead of five
// seconds later, and a render of the same rule adds no fetch of its own.
function entriesFetchOnRender(route, shownFor) {
    const rule = entriesRuleFor(route);
    return rule !== null && rule !== shownFor;
}

// Whether an answer may be drawn: it is for the rule on screen (current), and
// its request (seq, numbered as sent) is newer than the one already drawn
// (drawnSeq). Two fetches in flight can answer in either order; the older
// one, arriving last, would otherwise put stale entries back on screen.
function entriesAnswerApplies(rule, seq, current, drawnSeq) {
    return rule === current && seq > drawnSeq;
}

// Drawn while a rule's entries are being fetched, so the previous rule's table
// never sits under the new rule's title.
function renderEntriesLoading() {
    return '<div class="muted">Loading the entries of this rule…</div>';
}

// What a failed fetch does to the tab: with a view of the rule already drawn,
// the view stays (renderEntries opts.refreshError says the refresh failed), so
// a transient error never blanks the table under the operator; with none yet,
// the error is the tab (renderEntriesError).
function entriesKeepOnFailure(view) {
    return !!view;
}

// A failed fetch is "unknown", never an empty list: an empty table would read
// as "nothing is whitelisted on this rule".
function renderEntriesError(message) {
    return '<div class="muted"><i class="exclamation triangle icon"></i> Cannot read the entries of this rule (' +
        escapeHTML(message) + ").</div>";
}

// A rule Zoraxy no longer lists has no whitelist to read: once the rule list
// is known (known: loaded, and its last read did not fail), a rule missing
// from it is not fetched. While the list is unknown, it is.
function entriesRuleGone(rule, known, rules) {
    return !!known && !(rules || []).some(r => r.id === rule);
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        renderEntries, renderEntriesError, renderEntriesLoading, comesFrom, entryActions, adoptSelection, adoptDuplicateSpellings, adoptRemoveParam, plainAdoptParams, entriesSelRows, entriesSelNormalise, entriesSelKeys,
        entryToReview, entriesToReviewCount, entriesFilterCounts, filterEntries, entriesRuleFor, entriesFetchOnRender, entriesAnswerApplies,
        adoptStoredForms, adoptPreviewBusy, entriesKeepOnFailure, countryName, ownerDotHTML, entriesRuleGone,
    };
}
