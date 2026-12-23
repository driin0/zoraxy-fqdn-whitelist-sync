// FQDN Whitelist Sync — the "All entries on this rule" view.
//
// Pure functions: they take the RuleView the API answers and return an HTML
// string, touching neither the DOM nor jQuery, so node can run them from the
// Go tests. Comments arrive already decoded (plain text); every value drawn
// here is escaped. Zoraxy stores country codes lower case; they are shown upper case.

// In the browser html.js has defined esc as a global; node needs the require.
const escapeHTML = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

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

// Who wants the entry now, apart from who the marker says owns it: after a
// source moves between templates the two differ until the next cycle. Drawn
// only when it adds something — the owner differs, or the source arrives
// through a template — since "wanted by X via rule" under owner X is noise. A
// manual entry's duplicate finding already names who wants it.
function wantedBy(e) {
    if (!e.wanted_by) return "";
    const throughTemplate = (e.via || []).some(v => v !== "rule");
    const ownerDiffers = e.managed && e.owner !== e.wanted_by;
    if (!throughTemplate && !ownerDiffers) return "";
    const who = e.wanted_by === "static" ? "static address" : e.wanted_by;
    const via = (e.via || []).length > 0 ? " via " + e.via.join(", ") : "";
    let html = '<div class="graceNote">wanted by ' + escapeHTML(who + via) + "</div>";
    if (e.managed && e.owner !== e.wanted_by) {
        html += '<div class="graceNote">marked as ' + (e.owner ? escapeHTML(e.owner) : "(no owner)") +
            ", not the one that now wants it</div>";
    }
    return html;
}

// What the rule view offers on an entry. Adopt: a manual entry the server
// marks adoptable, by the adopt job's own test — a static of this rule wants
// it (only a static: an FQDN's address changes with the DNS, and an adopted
// one would be revoked when it does). Not wanted_by: that is the first
// provenance, and an FQDN on the same address hides the static. Release: a
// managed static, handed back as a manual entry. Both need the canonical
// form the job matches.
function entryActions(e) {
    const canonical = !!(e && e.canonical);
    return {
        adopt: canonical && !e.managed && e.adoptable === true,
        release: canonical && !!e.managed && e.owner_kind === "static",
    };
}

function entryActionButtons(e) {
    const a = entryActions(e);
    if (a.adopt) {
        return '<div><button class="ui basic mini button adoptBtn" data-cidr="' + escapeHTML(e.canonical) +
            '" title="Mark it as the plugin\'s: removing the static then revokes it"><i class="hand paper outline icon"></i> Adopt</button></div>';
    }
    if (a.release) {
        return '<div><button class="ui basic mini button releaseBtn" data-cidr="' + escapeHTML(e.canonical) +
            '" title="Hand it back as a manual entry: it stays authorised and is no longer synced"><i class="share square outline icon"></i> Release</button></div>';
    }
    return "";
}

function entryRow(e, view) {
    const findings = (e.findings || []).map(f => "<div>" + findingText(f, view) + "</div>").join("") + entryActionButtons(e);
    // Branch on managed, not on the owner string: a plugin-owned entry whose
    // marker carries no owner is still the plugin's, not a manual one.
    const owner = !e.managed ? '<span class="muted">added by hand</span>'
        : e.owner_kind === "static" ? "static address"
        : e.owner ? escapeHTML(e.owner) : '<span class="muted">(no owner)</span>';
    return "<tr><td>" + escapeHTML(e.ip) + "</td><td>" + owner + wantedBy(e) + "</td><td>" +
        escapeHTML(e.comment) + "</td><td>" + findings + "</td></tr>";
}

function renderEntries(view) {
    if (!view) return renderEntriesLoading();
    const entries = view.entries || [];
    const countries = view.countries || [];
    // A server without "state" predates it: analysed was then the only signal.
    const state = view.state || (view.analysed ? "analysed" : "before_first_cycle");
    let html = "";
    if (view.incomplete) {
        html += '<div class="muted">' + escapeHTML(incompleteText(view).header) + "</div>";
    }
    if (state !== "analysed") {
        const note = Object.prototype.hasOwnProperty.call(STATE_NOTES, state) ? STATE_NOTES[state] : "Not analysed (" + state + ").";
        html += '<div class="muted">' + escapeHTML(note) + "</div>";
    }
    if (entries.length === 0) {
        html += '<div class="muted">No IP entries on this rule.</div>';
    } else {
        html += '<table class="ui unstackable basic celled compact table"><thead><tr>' +
            "<th>Entry</th><th>Owner</th><th>Comment</th><th>Notes</th></tr></thead><tbody>" +
            entries.map(e => entryRow(e, view)).join("") + "</tbody></table>";
    }
    if (countries.length > 0) {
        html += '<div class="muted">Countries: ' +
            countries.map(c => escapeHTML(String(c.cc == null ? "" : c.cc).toUpperCase()) + (c.comment ? " (" + escapeHTML(c.comment) + ")" : "")).join(", ") +
            "</div>";
    }
    return html;
}

// Drawn while a rule's entries are being fetched, so the previous rule's table
// never sits under the new rule's title.
function renderEntriesLoading() {
    return '<div class="muted">Loading the entries of this rule…</div>';
}

// A failed fetch is "unknown", never an empty list: an empty table would read
// as "nothing is whitelisted on this rule".
function renderEntriesError(message) {
    return '<div class="muted"><i class="exclamation triangle icon"></i> Cannot read the entries of this rule (' +
        escapeHTML(message) + ").</div>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = { renderEntries, renderEntriesError, renderEntriesLoading, entryActions };
}
