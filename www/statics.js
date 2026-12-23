// FQDN Whitelist Sync — the static rows of the rule table.
//
// Pure functions, like entries.js: they take the configured static and the
// rule's ReconcileResult and return an HTML string, so node can run them from
// the Go tests. The note is the operator's text and the error is the server's:
// both go through esc().

const escapeStatic = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

// Same markup as app.js's statusLabel; repeated because this file must load
// under node without app.js (which needs jQuery and the DOM).
function staticLabel(icon, text) {
    return '<span class="statusLabel"><i class="' + icon + ' icon"></i> ' + escapeStatic(text) + "</span>";
}

// The state of one configured static given the rule's last result:
//   pending  no result yet, the cycle did not list the whitelist, or the cycle
//            has no entry for it (just added)
//   error    the value cannot be read: the rule's removals are suspended
//   blocked  overlaps the never-authorise list or is wider than the floor
//   ok       authorised
// When the whitelist could not be listed the static pass never ran and
// Statics is EMPTY, so an absent entry must not be read as "nothing wrong".
function staticStatus(cidr, res) {
    if (!res || res.ListFailed) return { state: "pending", error: "" };
    const entry = (res.Statics || []).find(s => s.cidr === cidr);
    if (!entry) return { state: "pending", error: "" };
    if (entry.blocked) return { state: "blocked", error: entry.error || "" };
    if (entry.error) return { state: "error", error: entry.error };
    return { state: "ok", error: "" };
}

function renderStaticRow(s, res) {
    const st = staticStatus(s.cidr, res);
    let cls, label, note = "";
    if (st.state === "ok") {
        cls = "status-ok"; label = staticLabel("check circle", "ok");
    } else if (st.state === "blocked") {
        cls = "status-blocked"; label = staticLabel("ban", "blocked");
        // The server's text usually says "not authorised" already; say it once.
        const text = st.error || "Overlaps the never-authorise list or is wider than the floor";
        note = '<div class="graceNote">' + escapeStatic(text) +
            (text.indexOf("not authorised") >= 0 ? " — revoked if it was." : " — not authorised, and revoked if it was.") + "</div>";
    } else if (st.state === "error") {
        // The server's text already says the rule's removals are suspended;
        // repeating it around the message said everything twice.
        cls = "status-error"; label = staticLabel("times circle", "cannot be read");
        note = '<div class="graceNote">' + escapeStatic(st.error) + "</div>";
    } else {
        cls = "status-pending"; label = staticLabel("clock outline", "pending");
    }
    return "<tr>" +
        '<td><i class="map pin icon"></i> ' + escapeStatic(s.cidr) +
        // The note on a line of its own, like the status notes: inline, the
        // dark theme painted it in the address's colour and the two read as one.
        (s.note ? '<div class="graceNote">' + escapeStatic(s.note) + "</div>" : "") + note + "</td>" +
        '<td><span class="muted">static address</span></td>' +
        '<td class="' + cls + '">' + label + "</td>" +
        '<td><button class="ui icon basic mini red button removeStaticBtn" data-cidr="' + escapeStatic(s.cidr) +
        '"><i class="trash alternate icon"></i></button></td></tr>';
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = { staticStatus, renderStaticRow };
}
