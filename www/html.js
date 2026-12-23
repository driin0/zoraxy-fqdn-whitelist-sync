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

if (typeof module !== "undefined" && module.exports) {
    module.exports = { esc, noteText, keyComposing };
}
