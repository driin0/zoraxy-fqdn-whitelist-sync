// FQDN Whitelist Sync — the state of a static address in the rule table.
//
// Pure functions, like entries.js: they take the configured static and the
// rule's ReconcileResult and return an HTML string, so node can run them from
// the Go tests. The note is the operator's text and the error is the server's:
// both go through esc().

const escapeStatic = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

// Same markup as sources.js's statusLabel; repeated because sources.js loads
// after this file and requires it.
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

// The status cell and the notes of a static's row: {state, cls, label, note}
// (label and note are HTML, escaped here). sources.js draws the row around
// them, with the address and the row menu.
function staticCells(s, res) {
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
    return { state: st.state, cls: cls, label: label, note: note };
}

// --- the canonical form of a static ---------------------------------------------
//
// What the server compares statics by (flatten.go staticOriginKey, through
// canonical.go canonicalPrefix): the masked prefix, an address alone as its
// full-length prefix, an IPv4-mapped IPv6 as its IPv4 form, IPv6 written as
// Go writes it (RFC 5952). Anything it cannot parse -- a zone, an IPv4-mapped
// prefix shorter than /96, text -- is compared as written, trimmed.

function parseIPv4(s) {
    const parts = s.split(".");
    if (parts.length !== 4) return null;
    const out = [];
    for (const p of parts) {
        if (!/^(0|[1-9][0-9]{0,2})$/.test(p) || Number(p) > 255) return null;
        out.push(Number(p));
    }
    return out;
}

// Eight 16-bit groups, or null.
function parseIPv6(s) {
    if (s.indexOf("%") >= 0) return null;
    let tail = [];
    let head = s;
    const lastColon = s.lastIndexOf(":");
    if (s.indexOf(".") >= 0) {
        const v4 = parseIPv4(s.slice(lastColon + 1));
        if (!v4 || lastColon < 0) return null;
        tail = [(v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]];
        head = s.slice(0, lastColon + 1);
        if (head.endsWith(":") && !head.endsWith("::")) head = head.slice(0, -1);
    }
    const halves = head.split("::");
    if (halves.length > 2) return null;
    const groups = h => (h === "" ? [] : h.split(":"));
    const conv = list => {
        const out = [];
        for (const g of list) {
            if (!/^[0-9a-fA-F]{1,4}$/.test(g)) return null;
            out.push(parseInt(g, 16));
        }
        return out;
    };
    const left = conv(groups(halves[0]));
    const right = halves.length === 2 ? conv(groups(halves[1])) : [];
    if (!left || !right) return null;
    const known = left.length + right.length + tail.length;
    if (halves.length === 1) return known === 8 ? left.concat(tail) : null;
    if (known > 7) return null;
    return left.concat(new Array(8 - known).fill(0), right, tail);
}

function formatIPv6(g) {
    let best = -1, bestLen = 0;
    for (let i = 0; i < 8;) {
        if (g[i] !== 0) { i++; continue; }
        let j = i;
        while (j < 8 && g[j] === 0) j++;
        if (j - i > bestLen && j - i >= 2) { best = i; bestLen = j - i; }
        i = j;
    }
    const hex = list => list.map(x => x.toString(16)).join(":");
    if (best < 0) return hex(g);
    return hex(g.slice(0, best)) + "::" + hex(g.slice(best + bestLen));
}

function maskGroups(g, bits, width) {
    return g.map((v, i) => {
        const keep = Math.max(0, Math.min(width, bits - i * width));
        return keep === 0 ? 0 : v & (((1 << width) - 1) ^ ((1 << (width - keep)) - 1));
    });
}

function canonicalStatic(cidr) {
    const raw = String(cidr == null ? "" : cidr).trim();
    const slash = raw.indexOf("/");
    const addr = slash >= 0 ? raw.slice(0, slash) : raw;
    let bits = null;
    if (slash >= 0) {
        const b = raw.slice(slash + 1);
        if (!/^(0|[1-9][0-9]{0,2})$/.test(b)) return raw;
        bits = Number(b);
    }
    const v4 = parseIPv4(addr);
    if (v4) {
        if (bits === null) bits = 32;
        if (bits > 32) return raw;
        return maskGroups(v4, bits, 8).join(".") + "/" + bits;
    }
    const v6 = parseIPv6(addr);
    if (!v6) return raw;
    if (bits === null) bits = 128;
    if (bits > 128) return raw;
    if (v6.slice(0, 5).every(x => x === 0) && v6[5] === 0xffff) {
        // IPv4-mapped: its IPv4 form, or as written below /96.
        if (bits < 96) return raw;
        const m = [v6[6] >> 8, v6[6] & 255, v6[7] >> 8, v6[7] & 255];
        return maskGroups(m, bits - 96, 8).join(".") + "/" + (bits - 96);
    }
    return formatIPv6(maskGroups(v6, bits, 16)) + "/" + bits;
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = { staticStatus, staticCells, canonicalStatic };
}
