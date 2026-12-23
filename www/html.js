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
// or newline) becomes a space, as noteFromComment does server side, so the
// note is not refused for a character the operator cannot see.
function noteText(s) {
    return String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f-\u009f]/g, " ");
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = { esc, noteText };
}
