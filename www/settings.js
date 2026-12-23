// FQDN Whitelist Sync — the settings page: one form, one Save.
//
// Every setting keeps its own route (no batch route: the backend does not
// change). Save works out which fields changed (savePlan) and sends them one
// after the other in the page's order (runSavePlan); the first refusal stops
// the run, so what the operator reads afterwards is exact: the fields before
// it are saved, the refused one carries the server's error, the rest were
// never sent. The decisions are pure and run under node from ui_test.go;
// app.js wires them to the page.

const stEsc = s => ((typeof module !== "undefined" && module.exports) ? require("./html.js").esc : esc)(s);

// In the page's order, which is the order a plan runs in.
//   input     the field's element id
//   param     the name the existing route reads the value from
//   list      a comma-separated list: spacing and blanks do not count as a change
//   fromState how /api/state carries the value
const SETTINGS_FIELDS = [
    { key: "interval", input: "intervalInput", endpoint: "./api/interval", param: "seconds", label: "Refresh interval",
      fromState: s => s.interval_seconds },
    { key: "dns_servers", input: "dnsServersInput", endpoint: "./api/dns-servers", param: "servers", label: "DNS servers", list: true,
      fromState: s => s.dns_servers },
    { key: "grace", input: "graceInput", endpoint: "./api/grace", param: "seconds", label: "Keep last known IPs",
      fromState: s => s.grace_seconds },
    { key: "provider_interval", input: "providerIntervalInput", endpoint: "./api/provider-interval", param: "seconds", label: "Provider refetch interval",
      fromState: s => s.provider_interval_seconds },
    { key: "unroutable", input: "unroutableInput", endpoint: "./api/unroutable", param: "cidrs", label: "Never authorise", list: true,
      fromState: s => s.unroutable_cidrs },
];

// A list field is a textarea for the never-authorise list: a line break is
// read as a comma, which is what the operator meant by it. The server's
// ParseCIDRList splits on commas and drops blanks.
function settingsListItems(v) {
    return String(v == null ? "" : v).split(/[,\n]/).map(s => s.trim()).filter(s => s !== "");
}

function settingsNormal(f, v) {
    return f.list ? settingsListItems(v).join(", ") : String(v == null ? "" : v).trim();
}

// The form's values from an /api/state answer, as the fields show them.
function settingsFromState(state) {
    const s = state || {};
    const out = {};
    SETTINGS_FIELDS.forEach(f => {
        const v = f.fromState(s);
        out[f.key] = f.list ? (Array.isArray(v) ? v.join(", ") : "") : (v == null ? "" : String(v));
    });
    return out;
}

// The fields whose edited value differs from the stored one, in page order.
function dirtyFields(initial, edited) {
    return SETTINGS_FIELDS
        .filter(f => settingsNormal(f, (edited || {})[f.key]) !== settingsNormal(f, (initial || {})[f.key]))
        .map(f => f.key);
}

// [{field, endpoint, payload}] for the changed fields, in page order. The
// payload is the value as typed; a list field sends its items, without the
// blanks and line breaks between them.
function savePlan(initial, edited) {
    const changed = dirtyFields(initial, edited);
    return SETTINGS_FIELDS.filter(f => changed.includes(f.key)).map(f => {
        const raw = String(edited[f.key] == null ? "" : edited[f.key]);
        const payload = {};
        payload[f.param] = f.list ? settingsListItems(raw).join(",") : raw;
        return { field: f.key, endpoint: f.endpoint, payload: payload };
    });
}

// Runs the plan one step at a time. run(step, cb) sends one step and calls
// cb(null) when it is saved or cb(error) with the server's text. done gets
// one result per step, in order: saved, failed (with the error), or unsaved
// for every step after a failure, which is never sent.
function runSavePlan(plan, run, done) {
    const results = [];
    const next = i => {
        if (i >= plan.length) { done(results); return; }
        run(plan[i], err => {
            if (err) {
                results.push({ field: plan[i].field, status: "failed", error: String(err) });
                plan.slice(i + 1).forEach(s => results.push({ field: s.field, status: "unsaved" }));
                done(results);
                return;
            }
            results.push({ field: plan[i].field, status: "saved" });
            next(i + 1);
        });
    };
    next(0);
}

// Clearing a non-empty never-authorise list authorises every resolved
// address, sentinels included: it is confirmed first. Mirrors ParseCIDRList,
// so separator-only input counts as empty.
// The import's review says the same (io.js).
const CLEARING_UNROUTABLE_TEXT = "This clears the never-authorise list. Every address a name resolves to and every range a provider publishes, " +
    "sentinel addresses like 192.0.2.1 included, will be authorised.";

function clearingUnroutableNeedsConfirmation(stored, edited) {
    return (stored || []).length > 0 && settingsListItems(edited).length === 0;
}

// Whether a route change away from the settings page must ask first.
function leavingWithUnsavedChangesAsks(from, to, dirtyCount) {
    if (!from || from.kind !== "settings" || !(dirtyCount > 0)) return false;
    return !to || to.kind !== "settings";
}

// What a route change from `from` to `to` does: "go", "ask" (leaving the
// settings page with unsaved changes) or "wait" (leaving it while a save is
// in flight: its remaining steps would still send what a Discard had
// reverted on screen, so the change is followed once the save ends, and asks
// then if a refused field is left unsaved). The hash change and the poll's
// syncRoute both decide through it.
function leaveSettingsDecision(from, to, dirtyCount, saving) {
    if (saving && from && from.kind === "settings" && (!to || to.kind !== "settings")) return "wait";
    return leavingWithUnsavedChangesAsks(from, to, dirtyCount) ? "ask" : "go";
}

// Where a hash change moved in the browser's history. Every entry the router
// has settled on carries its index in history.state (fqdnIndex); here is the
// index of the entry on screen. An entry without one is new: a link made it,
// right after this one, dropping whatever was ahead. Anything else is Back or
// Forward. delta is how far it moved, so going back by it undoes the move.
function historyMove(here, state) {
    const at = state && Number.isInteger(state.fqdnIndex) ? state.fqdnIndex : null;
    return at === null
        ? { index: here + 1, delta: 1, known: false }
        : { index: at, delta: at - here, known: true };
}

// What the form holds after a poll. The polled state becomes the baseline; a
// field the operator changed, or the one they are in, keeps what is on
// screen; every other field shows the polled value.
function settingsAfterPoll(initial, edited, fresh, focusedKey) {
    const changed = dirtyFields(initial, edited);
    const next = {};
    SETTINGS_FIELDS.forEach(f => {
        next[f.key] = changed.includes(f.key) || focusedKey === f.key ? edited[f.key] : fresh[f.key];
    });
    return { initial: fresh, edited: next };
}

function unsavedLabel(n) {
    if (!n) return "";
    return n === 1 ? "1 unsaved change" : n + " unsaved changes";
}

// Restore built-in ranges: the built-in list added to what the field holds,
// keeping the operator's own ranges first. It fills, never saves.
function withBuiltInRanges(current, defaults) {
    const have = settingsListItems(current);
    const add = (defaults || []).filter(d => !have.includes(d));
    return { value: have.concat(add).join(", "), added: add.length };
}

// The line under a field after a Save.
function settingResultHTML(r) {
    if (!r) return "";
    if (r.status === "saved") return '<div class="muted settingResultLine"><i class="check icon"></i> Saved</div>';
    if (r.status === "unsaved") return '<div class="muted settingResultLine"><i class="pause circle outline icon"></i> Not saved: an earlier field was refused</div>';
    return '<div class="ui tiny negative message settingResultLine"><i class="exclamation triangle icon"></i> Not saved: ' + stEsc(r.error || "refused") + "</div>";
}

// The long help each field used to show in full, now behind its More link.
const SETTINGS_HELP = {
    dns_servers: {
        title: "DNS servers",
        text: "Comma-separated, tried in order. Empty = system resolver. Used for FQDN lookups only — provider lists are always downloaded through the system resolver.",
    },
    grace: {
        title: "Keep last known IPs",
        text: "FQDNs only, and only when a lookup fails without an answer — a timeout, a server failure — a provider whose list cannot be fetched keeps its ranges regardless. 0 = remove at once. " +
            "A name that no longer exists is always removed at once. Restarting the plugin restarts this window.",
    },
    provider_interval: {
        title: "Provider refetch interval",
        text: "How often published CDN ranges are refetched. They change about twice a year, so twelve hours is the default; the one-hour minimum is a politeness floor towards the endpoint. " +
            "A saved value takes effect from the next fetch; \"Refresh now\" forces one immediately, at most once a minute.",
    },
    unroutable: {
        title: "Never authorise",
        text: "Comma-separated CIDRs; a bare address is taken as a single host. An FQDN resolving only into these is shown as offline and its previous IP is revoked at once; " +
            "a provider prefix or a static address overlapping them is refused and revoked the same way. Empty = nothing is blocked here; provider lists are still refused if over-broad or too long.",
    },
};

function settingHelpHTML(key) {
    const h = SETTINGS_HELP[key];
    return h ? "<p>" + stEsc(h.text) + "</p>" : "";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        SETTINGS_FIELDS, SETTINGS_HELP, settingsFromState, dirtyFields, savePlan, runSavePlan,
        clearingUnroutableNeedsConfirmation, CLEARING_UNROUTABLE_TEXT, leavingWithUnsavedChangesAsks, leaveSettingsDecision, historyMove, settingsAfterPoll,
        unsavedLabel, withBuiltInRanges, settingResultHTML, settingHelpHTML,
    };
}
