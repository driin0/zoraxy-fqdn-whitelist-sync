// FQDN Whitelist Sync — the preview of a change, job outcomes and the
// prepare-rollback confirmation.
//
// Pure functions, like entries.js: they take what api/preview and api/job
// answer and return HTML strings, so node can run them from the Go tests.
// Every address, name, comment and detail goes through esc().

const escPrev = (typeof module !== "undefined" && module.exports)
    ? require("./html.js").esc
    : esc;

// A Zoraxy rule name when the panel knows it, the id otherwise.
function previewRuleName(id, opts) {
    const name = opts && opts.ruleName ? opts.ruleName(id) : null;
    return name || id;
}

function addrList(items) {
    return "<ul>" + items.map(v => "<li>" + escPrev(v) + "</li>").join("") + "</ul>";
}

// "provider:cloudflare" and "fqdn:dyn.example.com" as the operator names them.
function unpredictableText(s) {
    const str = String(s == null ? "" : s);
    if (str.indexOf("provider:") === 0) return str.slice(9) + " (provider)";
    if (str.indexOf("fqdn:") === 0) return str.slice(5);
    return str;
}

const PENDING_TEXT = "already due, not caused by this change — the next cycle removes them anyway";

// The changes that take something away: when they leave the whitelist as it
// is, nothing was brought, so the sentence says what stays.
const REMOVING_OPS = ["sources_remove", "source_remove", "detach", "absorb", "template_delete"];

// A change that leaves the whitelist as it is, said positively
// (no "No" in a preview). Then, when the preview has them, the
// sources the owner already has (an attach's duplicates; the statics with
// another note are left to the absorb boxes below). opts.ownerKind
// ("template" or "rule", the default) names the owner.
function noChangeHTML(p, opts) {
    const o = opts || {};
    const rules = (p && p.rules) || [];
    const where = rules.length === 1 ? previewRuleName(rules[0].rule_id, o) : "every rule it reaches";
    let html;
    if (rules.length === 0 && o.op === "absorb") {
        // The template is attached, so it reaches the owner: what absorb
        // takes from the own list the template still brings.
        html = "<p><b>✓ Whitelist unchanged.</b> The template still brings every source removed here: nothing to add or remove.</p>";
    } else if (rules.length === 0) {
        html = "<p><b>✓ Whitelist unchanged.</b> This reaches no rule yet: nothing to add or remove.</p>";
    } else if (REMOVING_OPS.indexOf(o.op) >= 0) {
        html = "<p><b>✓ Whitelist unchanged.</b> Every address stays on " + escPrev(where) + ": another source still wants it.</p>";
    } else {
        html = "<p><b>✓ Already authorised.</b> Every address this " + (o.op === "attach" ? "template" : "change") +
            " brings is already on " + escPrev(where) + ": nothing to add or remove.</p>";
    }
    const apart = new Set(((p && p.note_differs) || []).map(d => d.cidr));
    const dups = ((p && p.duplicates) || []).filter(d => !(d.kind === "static" && apart.has(d.value)));
    if (dups.length > 0) {
        html += "<div>Already a source of this " + (o.ownerKind === "template" ? "template" : "rule") + ":</div>" + addrList(dups.map(d =>
            d.kind === "provider" && o.providerName ? (o.providerName(d.value) || d.value) + " (provider)" : d.value));
    }
    return html;
}

// renderPreview draws a Preview. opts.ruleName maps a rule id to its Zoraxy
// name; opts.op words a change that leaves the whitelist as it is
// (noChangeHTML); opts.adoption ({templateName}) is set only for an attach to
// a rule, the one change api/adopt can confirm together with its adoption.
function renderPreview(p, opts) {
    const rules = (p && p.rules) || [];
    let html = "";
    if (p && p.no_whitelist_change) {
        html += noChangeHTML(p, opts);
        // Beside the sentence, so it cannot read as "nothing will go".
        const due = [];
        rules.forEach(r => (r.pending_removals || []).forEach(c => due.push(c + " — " + previewRuleName(r.rule_id, opts))));
        if (due.length > 0) {
            html += '<div class="graceNote">Removals ' + escPrev(PENDING_TEXT) + ":</div>" + addrList(due);
        }
    }
    rules.forEach(r => {
        const added = r.added || [], removed = r.removed || [];
        html += '<div class="previewRule"><h5 class="ui header">' + escPrev(previewRuleName(r.rule_id, opts)) + "</h5>";
        if (r.removals_suspended) {
            html += '<div class="graceNote"><i class="pause circle icon"></i> removals suspended on this rule: nothing it holds is removed</div>';
        }
        if (added.length > 0) html += "<div>Added (" + added.length + "):</div>" + addrList(added);
        if (removed.length > 0) html += "<div>Removed (" + removed.length + "):</div>" + addrList(removed);
        if (added.length === 0 && removed.length === 0 && !(p && p.no_whitelist_change)) {
            html += '<div class="muted">Unchanged.</div>';
        }
        const after = r.entries_after == null ? 0 : r.entries_after;
        html += '<div class="muted">' + escPrev(String(after)) + (after === 1 ? " entry after" : " entries after") + "</div>";
        const unresolved = r.unresolved_fqdns || [];
        if (unresolved.length > 0) {
            html += '<div class="graceNote">Not resolved yet — resolved on first cycle:</div>' + addrList(unresolved);
        }
        const unpredictable = r.unpredictable || [];
        if (unpredictable.length > 0) {
            html += '<div class="graceNote"><i class="exclamation triangle icon"></i> Outcome unknown until the next cycle (no recent result to predict from):</div>' +
                addrList(unpredictable.map(unpredictableText));
        }
        const grace = r.held_by_grace || [];
        if (grace.length > 0) {
            html += '<div class="graceNote"><i class="hourglass half icon"></i> Kept only by a DNS grace window — removed when it ends:</div>' + addrList(grace);
        }
        const pending = r.pending_removals || [];
        if (pending.length > 0 && !(p && p.no_whitelist_change)) {
            html += '<div class="graceNote">Removals ' + escPrev(PENDING_TEXT) + ":</div>" + addrList(pending);
        }
        const adoptable = r.adoptable || [];
        if (opts && opts.adoption && adoptable.length > 0) {
            html += '<div class="previewAdoption"><div><b>Already present as manual entries (' + adoptable.length + ")</b> — " +
                "once adopted they belong to the plugin: if you remove them from " + escPrev(opts.adoption.templateName) +
                " or detach it, they are revoked. Untick any you want to keep as manual entries.</div>" +
                // A plain label wrapping its box: clicking the text toggles it
                // with no Semantic JS (a .ui.checkbox needs .checkbox() for that).
                adoptable.map(a =>
                    '<label class="adoptChoice" style="display:block;margin:0.3em 0;cursor:pointer;"><input type="checkbox" class="adoptCidr" data-cidr="' +
                    escPrev(a.cidr) + '" checked> ' + escPrev(a.cidr) +
                    (a.comment ? ' <span class="muted">' + escPrev(a.comment) + "</span>" : "") + "</label>"
                ).join("") +
                // Every box starts ticked; app.js redraws this on a tick.
                '<div class="attachDupes">' + attachDupesHTML(adoptable, adoptable.map(a => a.cidr)) + "</div></div>";
        }
        html += "</div>";
    });
    if (p && p.copy) html += renderCopyReport(p.copy, opts);
    return html;
}

// --- the copy report ----------------------------------------------------------
//
// What a copy, a save as template or an unpack does to the config
// (api/preview's copy, a CopyReport), in this order: what will be added, by
// kind; what is already there; the statics whose two notes differ, where the
// target's note is kept; what was skipped, with its reason; the notes cut to
// fit. Template ids are named through opts.templateName, providers through
// opts.providerName, when given.

// A source set's entries, one per line, each with its kind:
// [{kind, text, note}].
function copySetItems(set, opts) {
    const s = set || {};
    const o = opts || {};
    const name = (fn, id) => (fn && fn(id)) || id;
    return (s.templates || []).map(id => ({ kind: "Template", text: name(o.templateName, id), note: "" }))
        .concat((s.fqdns || []).map(f => ({ kind: "FQDN", text: f, note: "" })))
        .concat((s.providers || []).map(id => ({ kind: "Provider", text: name(o.providerName, id), note: "" })))
        .concat((s.static || []).map(st => ({ kind: "Static", text: st.cidr, note: st.note || "" })));
}

// opts.noteInputs (the adopt dialog) replaces a static's note text by an
// input holding it (in a Fomantic ui input, which Zoraxy's dark theme styles),
// keyed by the stored form opts.stored gives for the
// canonical one. The input has no handler: Adopt reads it (app.js).
function noteInputHTML(i, opts) {
    const ip = (opts.stored && opts.stored[i.text]) || i.text;
    return ' <span class="ui mini input"><input type="text" class="adoptNote" data-ip="' + escPrev(ip) + '" data-focus="adopt-note:' + escPrev(ip) +
        '" aria-label="Note for ' + escPrev(i.text) + '" maxlength="200" placeholder="add a description" value="' + escPrev(i.note) + '"></span>';
}

function copyItemsList(items, opts) {
    const inputs = !!(opts && opts.noteInputs);
    return '<ul class="copyItems">' + items.map(i =>
        '<li><span class="muted">' + escPrev(i.kind) + "</span> " + escPrev(i.text) +
        (inputs && i.kind === "Static" ? noteInputHTML(i, opts)
            : i.note ? ' <span class="muted">· ' + escPrev(i.note) + "</span>" : "") +
        (i.times > 1 ? ' <span class="muted">— to ' + i.times + " users</span>" : "") + "</li>").join("") + "</ul>";
}

// What each operation's report calls its groups: the sources it brings, the
// sentence when it brings none, and what the target already holds. The
// whitelist diff above it says "Added" for addresses, so the sources are
// named differently. Without an op, the generic wording.
const COPY_WORDS = {
    copy_sources: { added: "Sources to add", none: "<b>Nothing to add.</b> Every source of that rule is already here.", present: "Already here" },
    copy_manual: { added: "Statics to add", none: "<b>Nothing to add.</b> Every manual entry of that rule is already here, or was skipped.", present: "Already here" },
    template_from_rule: { added: "Saved in the template", none: "<b>Nothing to save.</b> The rule has no sources, and none of its manual entries could be taken.", present: "Already there" },
    unpack: { added: "Moving here", none: "<b>Nothing to move.</b> Every source of the template is already here: only the reference goes.", present: "Already here" },
    adopt_manual: { added: "Statics to add", none: "<b>Nothing to add.</b> None of the chosen entries can become a static.", present: "Already statics",
        nonePresent: "<b>Nothing to add.</b> The chosen entries are already statics of this rule: adopt them with Adopt." },
    unpack_all: { added: "Moving to its users", none: "<b>Nothing to move.</b> Every user already holds its sources: only the references go.", present: "Already there" },
};
const COPY_WORDS_DEFAULT = { added: "Will be added", none: "<b>Nothing to add.</b> Everything it holds is already there, or was skipped.", present: "Already there" };

// Unpack everywhere reports each user's outcome in one list, so the same
// source appears once per user: drawn once, with how many users get it.
function collapseItems(items) {
    const out = [];
    const seen = new Map();
    items.forEach(i => {
        const key = i.kind + "\u0000" + i.text + "\u0000" + i.note;
        if (seen.has(key)) { seen.get(key).times++; return; }
        const c = Object.assign({ times: 1 }, i);
        seen.set(key, c);
        out.push(c);
    });
    return out;
}

// The sentence for a report that adds nothing. Two operations over-claimed:
// Save as template without its "with manual entries" box never looks at
// manual entries (opts.withManual), and unpacking a template that holds no
// sources (opts.templateEmpty) has none "already here" -- only the reference
// goes.
function copyNoneText(words, anyPresent, opts) {
    const o = opts || {};
    if (anyPresent && words.nonePresent) return words.nonePresent;
    if (o.op === "template_from_rule" && !o.withManual) return "<b>Nothing to save.</b> The rule has no sources.";
    if (o.op === "unpack" && o.templateEmpty && !anyPresent) return "<b>Nothing to move.</b> The template has no sources: only the reference goes.";
    return words.none;
}

function renderCopyReport(report, opts) {
    if (!report) return "";
    const words = COPY_WORDS[(opts && opts.op) || ""] || COPY_WORDS_DEFAULT;
    const perUser = !!(opts && opts.op === "unpack_all");
    let added = copySetItems(report.added, opts);
    let present = copySetItems(report.already_present, opts);
    if (perUser) { added = collapseItems(added); present = collapseItems(present); }
    const conflicts = report.note_conflicts || [];
    const skipped = report.skipped || [];
    const shortened = report.shortened_notes || [];
    let html = '<div class="copyReport">';
    html += added.length > 0
        ? "<div><b>" + words.added + " (" + added.length + ")</b></div>" + copyItemsList(added, opts)
        // Nothing added because everything is there already is not the
        // same as nothing that could be added (nonePresent, when an op has it).
        : "<p>" + copyNoneText(words, present.length > 0, opts) + "</p>";
    if (present.length > 0) {
        html += '<div class="muted">' + words.present + " (" + present.length + ")</div>" + copyItemsList(present);
    }
    html += noteConflictsHTML(conflicts) + skippedHTML(skipped) + shortenedHTML(shortened);
    return html + "</div>";
}

// The groups a copy report and an import report share (io.js
// renderImportReport): each empty string when it has nothing to say.
function noteConflictsHTML(conflicts) {
    if (!conflicts || conflicts.length === 0) return "";
    return "<div>Different notes on the same address — the target's note is kept:</div><ul>" + conflicts.map(c =>
        "<li>" + escPrev(c.cidr) + " — kept «" + escPrev(c.kept) + "», dropped «" + escPrev(c.discarded) + "»</li>").join("") + "</ul>";
}

function skippedHTML(skipped) {
    if (!skipped || skipped.length === 0) return "";
    return '<div class="graceNote">Skipped (' + skipped.length + "):</div><ul>" + skipped.map(s =>
        "<li>" + escPrev(s.entry) + ' <span class="muted">— ' + escPrev(s.reason) + "</span></li>").join("") + "</ul>";
}

function shortenedHTML(shortened) {
    if (!shortened || shortened.length === 0) return "";
    return '<div class="muted">Notes shortened (' + shortened.length + ") — cut to 200 characters:</div>" + addrList(shortened);
}

// --- adopting manual entries as statics (api/adopt-manual) ------------------

// The dialog's headline, plain text: openDialog sets the title with .text().
function adoptManualTitle(n, ruleName) {
    return n === 1
        ? "Adopt 1 entry as a static of «" + ruleName + "»"
        : "Adopt " + n + " entries as statics of «" + ruleName + "»";
}

// The dialog's body for an adopt_manual preview: the statics to add with their
// notes, then what happens to the whitelist. The addresses are already
// authorised, so the expected answer is no whitelist change; any other
// answer is drawn whole, so the operator reads what would change.
// opts.duplicates ({ip, comment}, entries.js adoptDuplicateSpellings) are the
// other manual spellings the adopt job removes: the address stays
// authorised, but those entries go, so the sentence says so and lists them.
function renderAdoptManual(p, opts) {
    let html = renderCopyReport(p && p.copy, Object.assign({}, opts, { op: "adopt_manual", noteInputs: true }));
    const dupes = (opts && opts.duplicates) || [];
    const dupesHTML = duplicateSpellingsHTML(dupes);
    if (!(p && p.no_whitelist_change)) {
        return html + dupesHTML + renderPreview(Object.assign({}, p, { copy: null }), opts);
    }
    html += dupes.length === 0
        ? "<p><b>✓ Already authorised.</b> The addresses stay on the whitelist; from now on they belong to the plugin.</p>"
        : "<p><b>✓ Every address keeps its authorisation.</b> The addresses stay on the whitelist; from now on they belong to the plugin.</p>" + dupesHTML;
    const due = [];
    ((p && p.rules) || []).forEach(r => (r.pending_removals || []).forEach(c => due.push(c + " — " + previewRuleName(r.rule_id, opts))));
    if (due.length > 0) {
        html += '<div class="graceNote">Removals ' + escPrev(PENDING_TEXT) + ":</div>" + addrList(due);
    }
    return html;
}

// The duplicate spellings an adoption removes ({ip, comment}, entries.js
// adoptDuplicateSpellings), each with its comment: "" when there are none.
function duplicateSpellingsHTML(dupes) {
    if (!dupes || dupes.length === 0) return "";
    return "<div>Duplicate spellings removed once the adopted entry is listed as the plugin's (" + dupes.length + "):</div><ul>" +
        dupes.map(d => "<li>" + escPrev(d.ip) + (d.comment ? ' <span class="muted">“' + escPrev(d.comment) + "”</span>" : "") + "</li>").join("") +
        "</ul>";
}

// --- the attach dialog's adoption ---------------------------------------------
//
// An attach to a rule can adopt, in the same confirmation, the manual entries
// equal to the template's statics (the preview's adoptable, each
// {cidr, stored, comment, duplicates}). stored is the spelling the job keeps,
// duplicates the other manual spellings it would remove: the dialog lists
// those of the adoptions ticked, and Confirm sends them as remove, with the
// kept spellings as keep, so the job removes no other.

// The adoptions the preview offers on ruleId.
function attachAdoptable(preview, ruleId) {
    const r = ((preview && preview.rules) || []).find(x => x.rule_id === ruleId);
    return (r && r.adoptable) || [];
}

function attachTickedDupes(adoptable, ticked) {
    const on = new Set(ticked || []);
    const out = [];
    (adoptable || []).forEach(a => { if (on.has(a.cidr)) (a.duplicates || []).forEach(d => out.push(d)); });
    return out;
}

// The list of the duplicate spellings the ticked adoptions remove ("" when
// none), drawn under the boxes.
function attachDupesHTML(adoptable, ticked) {
    return duplicateSpellingsHTML(attachTickedDupes(adoptable, ticked));
}

// What Confirm adds to api/adopt for the ticked adoptions: keep, the spellings
// kept, and remove, their duplicates with the comments shown, as JSON.
function attachAdoptParams(adoptable, ticked) {
    const on = new Set(ticked || []);
    return {
        keep: (adoptable || []).filter(a => on.has(a.cidr)).map(a => a.stored).join(","),
        remove: JSON.stringify(attachTickedDupes(adoptable, ticked).map(d => ({ ip: d.ip, comment: d.comment || "" }))),
    };
}

// Plain Adopt of cidr, an address already a static, goes straight to the job
// unless the job will also remove other manual spellings of it (dupes, from
// adoptDuplicateSpellings): then it asks first, since those entries and their
// comments go for good. null means no dialog.
function plainAdoptDialog(cidr, dupes) {
    if (!dupes || dupes.length === 0) return null;
    return "<p>Adopting <b>" + escPrev(cidr) + "</b> also deletes the other spellings of the same address below, with their comments. " +
        "<b>The address stays authorised:</b> the adopted entry, now the plugin's, covers it.</p>" + duplicateSpellingsHTML(dupes);
}

const RESULT_ICONS = { done: "green check circle", skipped: "grey minus circle", failed: "red times circle" };

// renderJobOutcomes draws a JobStatus. opts.asked, when given, is what the
// panel asked for — canonical forms, like the outcomes — and any of them with
// no outcome is said rather than dropped.
function renderJobOutcomes(status, opts) {
    if (!status || status.state !== "done") {
        return '<div class="muted"><i class="clock outline icon"></i> Waiting for the sync loop to run the job…</div>';
    }
    const outcomes = (status.outcomes || []).slice();
    const seen = new Set(outcomes.map(o => o.cidr));
    ((opts && opts.asked) || []).forEach(c => {
        if (!seen.has(c)) outcomes.push({ cidr: c, result: "skipped", detail: "no outcome reported" });
    });
    if (outcomes.length === 0) return '<div class="muted">Nothing to do.</div>';
    const count = r => outcomes.filter(o => o.result === r).length;
    const withRule = outcomes.some(o => o.rule_id);
    const rows = outcomes.map(o => {
        const icon = RESULT_ICONS[o.result] || "question circle";
        return "<tr>" + (withRule ? "<td>" + escPrev(o.rule_id ? previewRuleName(o.rule_id, opts) : "") + "</td>" : "") +
            "<td>" + (o.cidr ? escPrev(o.cidr) : '<span class="muted">the whole rule</span>') + "</td>" +
            '<td><i class="' + icon + ' icon"></i> ' + escPrev(o.result) + "</td><td>" + escPrev(o.detail) + "</td></tr>";
    }).join("");
    return "<p>" + count("done") + " done, " + count("skipped") + " skipped, " + count("failed") + " failed.</p>" +
        '<table class="ui unstackable basic celled compact table"><thead><tr>' + (withRule ? "<th>Rule</th>" : "") +
        "<th>Entry</th><th>Result</th><th>Detail</th></tr></thead><tbody>" + rows + "</tbody></table>";
}

function renderRollbackConfirm() {
    return "<p>Prepare rollback releases every entry v1.2.x would not recognise — static addresses, and addresses " +
        "that reach a rule through a template — by removing the plugin's marker from its comment.</p>" +
        "<p><b>The cost:</b> after the downgrade those entries stay authorised as manual entries and are no longer synced. " +
        "In particular, template-provided DNS addresses are frozen at their current value.</p>" +
        "<p><b>Before installing v1.2.x</b>, copy <code>config.json</code> (next to the plugin binary) somewhere safe: " +
        "v1.2.x drops templates and static addresses from it on its first save.</p>" +
        "<p>A rule that is incomplete is left untouched and reported as failed: fix it, then prepare again.</p>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        renderPreview, renderCopyReport, renderJobOutcomes, renderRollbackConfirm, adoptManualTitle, renderAdoptManual, plainAdoptDialog,
        copySetItems, noteConflictsHTML, skippedHTML, shortenedHTML,
        attachAdoptable, attachDupesHTML, attachAdoptParams,
    };
}
