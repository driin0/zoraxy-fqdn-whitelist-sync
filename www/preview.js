// FQDN Whitelist Sync — the preview of a change and job outcomes.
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
// is, it is because another source still wants the addresses.
const REMOVING_OPS = ["sources_remove", "source_remove", "detach", "absorb", "template_delete"];

const prevRemark = f => ((typeof module !== "undefined" && module.exports) ? require("./html.js").fqdnRemark : fqdnRemark)(f);
const prevPlural = (n, one, many) => ((typeof module !== "undefined" && module.exports) ? require("./html.js").plural : plural)(n, one, many);

// --- the outcome --------------------------------------------------------------
//
// Every preview opens with one boxed line saying what happens to the
// whitelist (lead with the outcome; no generic sentence
// the outcome can contradict, no orphan rule name, no count of entries
// without a before). A ✓ box (outcomeSame) when nothing changes, with one
// clause on why; a ! box (outcomeChange) naming the rule and what it gains or
// loses, before → after, then the addresses; for several rules a count, a
// compact table and the addresses folded under <details>. The icon is
// aria-hidden: the words carry the meaning, the colour only repeats it.
//
// The server's preview has no "before": it is computed as
// entries_after − added + removed + pending_removals, since entries_after
// counts both the change's removals and the removals already due out
// (preview.go RuleDiff), as io.js importEffectSummary does.

function entriesBefore(r) {
    const after = r.entries_after == null ? 0 : r.entries_after;
    return after - (r.added || []).length + (r.removed || []).length + (r.pending_removals || []).length;
}

function ruleChanges(r) { return (r.added || []).length + (r.removed || []).length > 0; }

// The box: kind "same" or "change", its text already escaped.
function outcomeBox(kind, textHTML) {
    const same = kind === "same";
    return '<div class="fqdnOutcome ' + (same ? "outcomeSame" : "outcomeChange") + '" data-outcome="' + (same ? "same" : "change") +
        '" role="note"><span class="outcomeIcon" aria-hidden="true">' + (same ? "✓" : "!") + "</span>" +
        '<span class="outcomeText">' + textHTML + "</span></div>";
}

function outcomeAddrs(items) {
    return '<ul class="outcomeAddrs">' + items.map(v => "<li>" + escPrev(v) + "</li>").join("") + "</ul>";
}

// Whether the rule has sources whose addresses no result tells yet: it may
// still change on the next cycle, or not (a name can never resolve).
function ruleUnknown(r) { return (r.unresolved_fqdns || []).length + (r.unpredictable || []).length > 0; }

// Why nothing changes, one clause. opts.count is how many objects the change
// acts on (Its / Their), opts.op the operation.
function sameClause(p, o) {
    const rules = (p && p.rules) || [];
    const removing = REMOVING_OPS.indexOf(o.op) >= 0;
    const many = (o.count || 1) > 1;
    // The name may have no IPv6 address now, or another source may already
    // want the same: either way it shows when an address changes. Where the
    // option changes nothing at all, the dialog's text says why.
    if (o.op === "ipv6_network") {
        const n = (p && p.ipv6_network) || {};
        const kept = (n.kept || []).length;
        if (kept > 0 && kept === (n.rules || []).length) return "";
        if ((n.refused || []).length > 0 && !n.allowed) return "";
        return "It applies to every IPv6 address the name resolves to from now on.";
    }
    if (rules.length === 0) {
        // The preview lists only the rules whose sources change: a change on
        // a rule (o.ownerRuleName) that lists none leaves that rule as it is.
        if (o.op === "absorb") return "The template still brings every source removed here, so nothing is added or removed.";
        // Every rule it reaches is gone from Zoraxy: a note names them.
        if (((p && p.gone_rules) || []).length > 0) return "No rule gains or loses an address.";
        if (o.ownerRuleName) {
            const r = escPrev(o.ownerRuleName);
            return removing
                ? r + " keeps the same sources, so nothing is added or removed."
                : r + " already has everything it brings, so nothing is added or removed.";
        }
        if (o.op === "unpack_all") return "Every rule and template that uses it keeps the same sources, so nothing is added or removed.";
        if (o.op === "template_delete") return "No rule uses the template, so nothing is added or removed.";
        if (o.ownerTemplate || o.op === "sources_to_template" || o.op === "import") return "No rule gains or loses an address.";
        return "This reaches no rule yet, so nothing is added or removed.";
    }
    // An import's settings re-evaluate every rule: it need not bring any
    // address to them.
    if (o.op === "import") return "No rule gains or loses an address.";
    if (rules.length > 1) {
        const where = "each of the " + rules.length + " rules it reaches.";
        if (removing) return "No entry depends only on " + (many ? "them" : "it") + ", on " + where;
        return "Every address " + (o.op === "attach" ? "this template brings" : many ? "they bring" : "it brings") + " is already on " + where;
    }
    const r = rules[0];
    const name = escPrev(previewRuleName(r.rule_id, o));
    const after = r.entries_after == null ? 0 : r.entries_after;
    const keeps = (r.pending_removals || []).length > 0
        ? "so this change adds and removes nothing there."
        : after === 1 ? "so the rule keeps its 1 entry." : "so the rule keeps all " + after + " entries.";
    if (o.op === "absorb") return "The template still brings every source removed here, " + keeps;
    if (removing) {
        // Not "its addresses are wanted by another source": it may have none
        // (a name that never resolved), and the preview does not say which.
        return "No entry on " + name + " depends only on " + (many ? "them" : "it") + ", " + keeps;
    }
    return "Every address " + (o.op === "attach" ? "this template brings" : many ? "they bring" : "it brings") + " is already on " + name + ", " + keeps;
}

// One rule that gains, loses or both: its sentence and its addresses.
function oneRuleOutcome(r, o) {
    const name = escPrev(previewRuleName(r.rule_id, o));
    const added = r.added || [], removed = r.removed || [];
    // The removals already due are in before and not in after: said, so the
    // headline adds up.
    const due = (r.pending_removals || []).length;
    const span = " (" + entriesBefore(r) + " → " + (r.entries_after == null ? 0 : r.entries_after) + " entries" +
        (due > 0 ? ", and " + due + " already due" : "") + "):";
    if (added.length > 0 && removed.length > 0) {
        return outcomeBox("change", "<b>" + name + " gains " + prevPlural(added.length, "address", "addresses") + " and loses " + removed.length +
            "</b> on the next cycle" + span) +
            '<div class="outcomeLabel">Gains:</div>' + outcomeAddrs(added) + '<div class="outcomeLabel">Loses:</div>' + outcomeAddrs(removed);
    }
    if (removed.length > 0) {
        return outcomeBox("change", "<b>" + name + " loses " + prevPlural(removed.length, "address", "addresses") + "</b> on the next cycle" + span) +
            outcomeAddrs(removed);
    }
    return outcomeBox("change", "<b>" + name + " gains " + prevPlural(added.length, "address", "addresses") + "</b>" + span) + outcomeAddrs(added);
}

// Several rules: how many change and which way, a table, the addresses folded.
function severalRulesOutcome(rules, o) {
    const changed = rules.filter(ruleChanges);
    const gain = changed.some(r => (r.added || []).length > 0), lose = changed.some(r => (r.removed || []).length > 0);
    const one = changed.length === 1;
    const head = changed.length + " of " + rules.length + " rules ";
    const text = gain && lose ? "<b>" + head + (one ? "changes" : "change") + "</b> on the next cycle."
        : lose ? "<b>" + head + (one ? "loses" : "lose") + " addresses</b> on the next cycle."
        : "<b>" + head + (one ? "gains" : "gain") + " addresses.</b>";
    const lists = changed.map(r => {
        const name = escPrev(previewRuleName(r.rule_id, o));
        return ((r.added || []).length ? '<div class="outcomeLabel">' + name + " gains:</div>" + outcomeAddrs(r.added) : "") +
            ((r.removed || []).length ? '<div class="outcomeLabel">' + name + " loses:</div>" + outcomeAddrs(r.removed) : "");
    }).join("");
    return outcomeBox("change", text) + outcomeTableHTML(rules, o) +
        '<details class="outcomeMore"><summary data-focus="outcome:addresses">Show the addresses</summary>' + lists + "</details>";
}

// Rule | Change | Entries, one row per rule the preview lists, changed or
// not. A rule's removals already due are said beside its change, so its
// before → after adds up.
function outcomeTableHTML(rules, o) {
    const rows = rules.map(r => {
        const added = (r.added || []).length, removed = (r.removed || []).length, due = (r.pending_removals || []).length;
        const change = [];
        if (added > 0) change.push('<span class="outcomePlus">+ ' + added + "</span>");
        if (removed > 0) change.push('<span class="outcomeMinus">− ' + removed + "</span>");
        let cell;
        if (change.length) cell = change.join(" ") + (due > 0 ? ' <span class="muted">(and ' + due + " already due)</span>" : "");
        else cell = '<span class="muted">' + (ruleUnknown(r) && !REMOVING_OPS.includes(o.op) ? "not known yet" : "unchanged") + (due > 0 ? " (" + due + " already due)" : "") + "</span>";
        const before = entriesBefore(r), after = r.entries_after == null ? 0 : r.entries_after;
        return "<tr><td>" + escPrev(previewRuleName(r.rule_id, o)) + "</td><td>" + cell + '</td><td class="outcomeNum">' +
            (before === after ? String(after) : before + " → " + after) + "</td></tr>";
    }).join("");
    return '<table class="ui very basic compact unstackable table outcomeTable"><thead><tr>' +
        '<th scope="col">Rule</th><th scope="col">Change</th><th scope="col">Entries</th></tr></thead><tbody>' + rows + "</tbody></table>";
}

// An import can change the DNS servers: what they answer is not known, so no
// preview can promise that nothing changes.
const RESOLVERS_CHANGE_TEXT = "The FQDNs will be looked up on the DNS servers of the file, whose answers are not known yet.";

// The outcome: the box, and the addresses or the table under it. Several
// rules are named in the table even when none changes.
function previewOutcomeHTML(p, opts) {
    if (!p) return "";
    const o = opts || {};
    const rules = p.rules || [];
    if (p.no_whitelist_change || !rules.some(ruleChanges)) {
        const servers = !!p.resolvers_change;
        const pending = servers || !REMOVING_OPS.includes(o.op) &&
            rules.some(ruleUnknown);
        // Not a ✓: the addresses may arrive a few seconds after Confirm.
        return outcomeBox(pending ? "change" : "same", pending
            ? "<b>The whitelist may change on the next cycle.</b> " + (servers ? RESOLVERS_CHANGE_TEXT : "Some addresses are not known yet: see below.")
            : "<b>The whitelist stays the same.</b> " + sameClause(p, o)) +
            // An import's settings reach every rule: with none changed, the
            // sentence has said it.
            (rules.length > 1 && (pending || o.op !== "import") ? outcomeTableHTML(rules, o) : "");
    }
    return rules.length === 1 ? oneRuleOutcome(rules[0], o) : severalRulesOutcome(rules, o);
}

// What the preview has besides the outcome, as short lines under it: per
// rule, suspended removals, FQDNs not resolved yet, outcomes no result can
// predict, entries held by grace, removals already due. With several rules
// each line names its rule.
function previewNotesHTML(p, opts) {
    const o = opts || {};
    const rules = (p && p.rules) || [];
    const multi = rules.length > 1;
    let html = "";
    if (p && p.resolvers_change && rules.some(ruleChanges)) {
        html += '<div class="graceNote">More may change: ' + RESOLVERS_CHANGE_TEXT.charAt(0).toLowerCase() + RESOLVERS_CHANGE_TEXT.slice(1) + "</div>";
    }
    ((p && p.gone_rules) || []).forEach(id => {
        html += '<div class="graceNote">' + escPrev(previewRuleName(id, o)) + " is no longer in Zoraxy: nothing changes there.</div>";
    });
    rules.forEach(r => {
        const name = escPrev(previewRuleName(r.rule_id, o));
        const on = multi ? " on " + name : "";
        if (r.removals_suspended) {
            html += '<div class="graceNote"><i class="pause circle icon"></i> Removals suspended on ' + name + ": nothing it holds is removed.</div>";
        }
        const unresolved = r.unresolved_fqdns || [];
        if (unresolved.length > 0) html += '<div class="graceNote">Not resolved yet' + on + " — looked up on the next cycle:</div>" + outcomeAddrs(unresolved);
        const unpredictable = r.unpredictable || [];
        if (unpredictable.length > 0) {
            html += '<div class="graceNote"><i class="exclamation triangle icon"></i> Outcome unknown' + on +
                " until the next cycle (no recent result to predict from):</div>" + addrList(unpredictable.map(unpredictableText));
        }
        const grace = r.held_by_grace || [];
        if (grace.length > 0) {
            html += '<div class="graceNote"><i class="hourglass half icon"></i> Kept' + on + " only by a DNS grace window — removed when it ends:</div>" + outcomeAddrs(grace);
        }
        const pending = r.pending_removals || [];
        if (pending.length > 0) html += '<div class="graceNote">Removals' + on + " " + escPrev(PENDING_TEXT) + ":</div>" + outcomeAddrs(pending);
    });
    return html;
}

// The sources the owner already has, when a change leaves the whitelist as
// it is (an attach's duplicates; the statics with another note are left to
// the absorb boxes). opts.ownerKind ("template" or "rule", the default)
// names the owner.
function previewDuplicatesHTML(p, o) {
    if (!(p && p.no_whitelist_change)) return "";
    const apart = new Set((p.note_differs || []).map(d => d.kind + ":" + d.value));
    const dups = (p.duplicates || []).filter(d => !apart.has(d.kind + ":" + d.value));
    if (dups.length === 0) return "";
    return "<div>Already a source of this " + (o.ownerKind === "template" ? "template" : "rule") + ":</div>" + addrList(dups.map(d =>
        d.kind === "provider" && o.providerName ? (o.providerName(d.value) || d.value) + " (provider)" : d.value));
}

// renderPreview draws a Preview: the outcome first; opts.intro (HTML, already
// escaped) right under it; then the preview's other lines, the owner's
// duplicates, the adoption group and the copy report. opts.ruleName maps a
// rule id to its Zoraxy name; opts.op and opts.count word the outcome;
// opts.adoption ({templateName}) is set only for an attach to a rule, the one
// change api/adopt can confirm together with its adoption.
function renderPreview(p, opts) {
    const o = opts || {};
    const rules = (p && p.rules) || [];
    let html = previewOutcomeHTML(p, o) + (o.intro || "") + previewNotesHTML(p, o) + previewDuplicatesHTML(p, o);
    rules.forEach(r => {
        const adoptable = r.adoptable || [];
        if (!(o.adoption && adoptable.length > 0)) return;
        html += '<div class="previewAdoption"><div><b>Already present as manual entries (' + adoptable.length + ")</b> — " +
            "once adopted they belong to the plugin: if you remove them from " + escPrev(o.adoption.templateName) +
            " or detach it, they are revoked. Untick any you want to keep as manual entries.</div>" +
            // A plain label wrapping its box: clicking the text toggles it
            // with no Semantic JS (a .ui.checkbox needs .checkbox() for that).
            adoptable.map(a =>
                '<label class="adoptChoice" style="display:block;margin:0.3em 0;cursor:pointer;"><input type="checkbox" data-focus="adopt:' + escPrev(a.cidr) + '" class="adoptCidr" data-cidr="' +
                escPrev(a.cidr) + '" checked> ' + escPrev(a.cidr) +
                (a.comment ? ' <span class="muted">' + escPrev(a.comment) + "</span>" : "") + "</label>"
            ).join("") +
            // Every box starts ticked; app.js redraws this on a tick.
            '<div class="attachDupes">' + attachDupesHTML(adoptable, adoptable.map(a => a.cidr)) + "</div></div>";
    });
    if (p && p.copy) html += renderCopyReport(p.copy, o);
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
        .concat((s.fqdns || []).map(f => ({ kind: "FQDN", text: f.name, note: prevRemark(f) })))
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
    return "<div>Different notes on the same source — the target's note is kept:</div><ul>" + conflicts.map(c =>
        "<li>" + escPrev(c.value) + " — kept «" + escPrev(c.kept) + "», dropped «" + escPrev(c.discarded) + "»</li>").join("") + "</ul>";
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

// The dialog's body for an adopt_manual preview: what happens to the
// whitelist first, then the statics to add with their note inputs, then the
// duplicate spellings the job removes. The addresses are already authorised,
// so the expected answer is no whitelist change; any other answer is drawn
// whole, so the operator reads what would change.
// opts.duplicates ({ip, comment}, entries.js adoptDuplicateSpellings) are the
// other manual spellings the adopt job removes: the address stays
// authorised, but those entries go, so the sentence says so and lists them.
function renderAdoptManual(p, opts) {
    const report = renderCopyReport(p && p.copy, Object.assign({}, opts, { op: "adopt_manual", noteInputs: true }));
    const dupes = (opts && opts.duplicates) || [];
    const dupesHTML = duplicateSpellingsHTML(dupes);
    const rest = Object.assign({}, p, { copy: null });
    if (!(p && p.no_whitelist_change)) {
        return renderPreview(rest, Object.assign({}, opts, { op: "adopt_manual" })) + report + dupesHTML;
    }
    return outcomeBox("same", dupes.length === 0
        ? "<b>The whitelist stays the same.</b> The addresses are already authorised; from now on they belong to the plugin."
        : "<b>The whitelist stays the same.</b> Every address keeps its authorisation: from now on the plugin's entry covers it, and the other spellings below go.") +
        previewNotesHTML(rest, opts) + report + dupesHTML;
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
    return outcomeBox("same", "<b>The whitelist stays the same.</b> " + escPrev(cidr) + " stays authorised: the adopted entry, now the plugin's, covers it.") +
        "<p>Adopting it also deletes the other spellings of the same address, with their comments:</p>" + duplicateSpellingsHTML(dupes);
}

// --- forgetting a rule deleted in Zoraxy (api/rule/forget) -------------------

// The dialog's title, plain text: openDialog sets it with .text().
function forgetTitle(ruleName) {
    return "Forget " + ruleName + " in the plugin?";
}

// The dialog's body for a rule_forget preview: nothing changes in Zoraxy,
// then what the plugin's configuration drops. opts.providerName and
// opts.templateName name ids.
function renderForget(p, opts) {
    const o = opts || {};
    const f = (p && p.forget) || {};
    const name = (fn, id) => (fn && fn(id)) || id;
    const groups = [
        [f.fqdns || [], "FQDN", "FQDNs", f => [f.name, prevRemark(f)].filter(t => t).join(" · ")],
        [f.providers || [], "provider", "providers", v => name(o.providerName, v)],
        [f.static || [], "static", "statics", s => s.cidr + (s.note ? " · " + s.note : "")],
        [f.templates || [], "template detached", "templates detached", v => name(o.templateName, v)],
    ].filter(g => g[0].length > 0);
    let html = outcomeBox("same", "<b>Nothing changes in Zoraxy:</b> the rule no longer exists there.");
    if (groups.length === 0) return html + "<p>It holds no sources of its own: only its entry goes.</p>";
    return html + "<div>Dropped from the plugin's configuration:</div><ul>" + groups.map(g =>
        "<li>" + g[0].length + " " + (g[0].length === 1 ? g[1] : g[2]) + ": " + g[0].map(v => escPrev(g[3](v))).join(", ") + "</li>").join("") +
        "</ul><p>Its templates stay for their other users.</p>";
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
    const rows = outcomes.map(o => {
        const icon = RESULT_ICONS[o.result] || "question circle";
        return "<tr><td>" + escPrev(o.cidr) + "</td>" +
            '<td><i class="' + icon + ' icon"></i> ' + escPrev(o.result) + "</td><td>" + escPrev(o.detail) + "</td></tr>";
    }).join("");
    return "<p>" + count("done") + " done, " + count("skipped") + " skipped, " + count("failed") + " failed.</p>" +
        '<table class="ui unstackable basic celled compact table"><thead><tr>' +
        "<th>Entry</th><th>Result</th><th>Detail</th></tr></thead><tbody>" + rows + "</tbody></table>";
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        outcomeBox, forgetTitle, renderForget,
        renderPreview, previewOutcomeHTML, previewNotesHTML, renderCopyReport, renderJobOutcomes, adoptManualTitle, renderAdoptManual, plainAdoptDialog,
        copySetItems, noteConflictsHTML, skippedHTML, shortenedHTML,
        attachAdoptable, attachDupesHTML, attachAdoptParams,
    };
}
