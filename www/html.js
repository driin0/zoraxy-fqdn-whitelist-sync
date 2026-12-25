// FQDN Whitelist Sync — HTML escaping for every value the panel draws.
//
// The panel builds HTML strings, so anything that is not a literal of ours
// (FQDNs, comments, owners, error text) goes through esc() first. It lives in
// its own file so entries.js can be run by node in the Go tests.

function esc(s) {
    return String(s == null ? "" : s)
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#39;");
}

// noteText is what a note input posts: every control character (a pasted tab
// or newline) and every line or paragraph separator (U+2028, U+2029) becomes
// a space, as noteFromComment does server side, so the note is not refused,
// nor drawn on two lines, for a character the operator cannot see.
function noteText(s) {
    return String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, " ");
}

// Whether a key event belongs to an IME composition: the Enter (or Escape)
// that ends one commits (or drops) the composed text, and must not also save,
// add or submit. jQuery's event carries the native one as originalEvent;
// keyCode 229 is what an engine without isComposing sends instead.
function keyComposing(ev) {
    const e = ev && ev.originalEvent ? ev.originalEvent : ev;
    return !!(e && (e.isComposing || e.keyCode === 229));
}

function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }

// What a list of sources says beside an FQDN: its note, and that it lets in
// the whole IPv6 network around its address (ipv6_network). Plain text.
const IPV6_NETWORK_TEXT = "whole IPv6 network (/64)";

function fqdnRemark(f) {
    return [f.note, f.ipv6_network ? IPV6_NETWORK_TEXT : ""].filter(t => t).join(" · ");
}

// How each word of the status vocabulary (nav.js STATE_LEVEL) looks in a
// Status cell: the class that colours it, its icon, and what it says.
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

// {cls, label} of a state; text, when given, says it in other words. An icon
// and its word are one unit: the Status column is narrow enough that
// "offline" and "unresolved" were breaking between the two, leaving the icon
// stranded on its own line. Anything appended after the label (the stale
// age) is free to wrap.
function stateCell(state, text) {
    const c = STATE_CELL[state] || STATE_CELL.pending;
    return { cls: c[0], label: '<span class="statusLabel"><i class="' + c[1] + ' icon"></i> ' + esc(text || c[2]) + "</span>" };
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = { esc, IPV6_NETWORK_TEXT, fqdnRemark, noteText, keyComposing, plural, STATE_CELL, stateCell };
}
