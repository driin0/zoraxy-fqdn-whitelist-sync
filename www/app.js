// FQDN Whitelist Sync — GUI logic.
// Native-Zoraxy look: rule selector dropdown + per-rule FQDN table.
// GETs use plain $.getJSON; POSTs use $.cjax (CSRF token from the meta tag).
// $.cjax fires the request but returns nothing, so success/error handlers go
// inside the payload. Chaining .done()/.fail() onto it throws a TypeError
// before either is registered: the write still reaches the server and the 5s
// poll repaints the panel, so only the reporting is lost — silently, which is
// worse. Guarded by TestPanelDoesNotChainOnCjax.

let rulesCache = [];   // Zoraxy access rules: [{id,name,whitelist_enabled}]
let stateCache = null; // {interval_seconds,last_run,rules,results}
let currentRule = "default";
// The template being edited, or null for the rule view. While it is set the
// right column is the template editor and every change is previewed first.
let currentTemplate = null;
// Two different failures, two flags. /api/state is served from the plugin's
// own memory, so it failing means the plugin is gone; /api/rules proxies to
// Zoraxy's access API and answers 502 when *that* is down (httpapi.go), with
// the plugin perfectly healthy and every write still persisting. One flag for
// both would put "changes will not be saved" on screen while they are being
// saved, and the next /api/state tick would wipe it half a second later.
let unreachable = null;      // /api/state did not answer: the plugin is gone
let rulesUnavailable = null; // /api/rules did not answer: Zoraxy's rule API is

// Zoraxy's msgbox writes its message with .html() into the parent admin
// page, which is not sandboxed. Server texts carry operator input (a refused
// template name, an address), so the message is escaped here, once: every
// caller passes plain text.
function notify(msg, ok) {
    if (window.parent && window.parent.msgbox) {
        window.parent.msgbox(esc(msg), ok !== false);
    }
}

// --- talking to the plugin ----------------------------------------------
// Everything goes through these two, so every response — success or failure —
// is read by apiError/apiErrorFromXHR (api.js) instead of by its HTTP status.
// TestPanelHasOneWayToCallTheAPI counts the call sites, so it holds for
// $.cjax and $.getJSON; a raw $.ajax or fetch would slip past it.

// The 5s poll calls these on every tick; re-render only on a change.
function setUnreachable(err) {
    if (unreachable === err) return;
    unreachable = err;
    renderCurrent();
}

function setRulesUnavailable(err) {
    if (rulesUnavailable === err) return;
    rulesUnavailable = err;
    renderCurrent();
}

// On failure the caller's handler is not run, so the panel keeps displaying
// the last values it actually received rather than blanking itself from an
// error body. onFail owns one flag, so each endpoint reports its own failure
// and cannot clear the other's.
function apiGet(url, onOk, onFail) {
    return $.getJSON(url).done(function (resp) {
        const err = apiError(resp);
        if (err) { onFail(err); return; }
        onFail(null);
        onOk(resp);
    }).fail(function (xhr, textStatus) {
        onFail(apiErrorFromXHR(xhr, textStatus));
    });
}

// The failure branch goes through apiErrorFromXHR for the same reason apiGet
// does: an expired session answers the login page, jQuery reports
// "parsererror", and reading xhr.responseJSON directly turns that into the
// caller's generic failMsg. The operator was told "Save failed" and left to
// wonder, when the fix is to reload the page.
// onFail, when given, runs after the failure is reported: the confirmation
// panel closes on it, so a refused or stale confirmation never stays on screen
// looking as though it could still be confirmed.
function apiPost(url, data, onOk, failMsg, onFail) {
    $.cjax({
        url: url, method: "POST", data: data,
        success: function (resp) {
            const err = apiError(resp);
            if (err) { notify(err, false); if (onFail) onFail(err); return; }
            onOk(resp);
        },
        error: function (xhr, textStatus) {
            const err = apiErrorFromXHR(xhr, textStatus);
            notify(err === "no answer from the plugin" ? failMsg : err, false);
            if (onFail) onFail(err);
        },
    });
}

function ruleInfo(id) { return rulesCache.find(r => r.id === id); }
function cfgRule(id) { return ((stateCache && stateCache.rules) || []).find(r => r.rule_id === id); }
function resultFor(id) { return ((stateCache && stateCache.results) || []).find(r => r.RuleID === id); }
function stateTemplates() { return (stateCache && stateCache.templates) || []; }
function stateProviders() { return (stateCache && stateCache.available_providers) || []; }
function editedTemplate() { return currentTemplate ? stateTemplates().find(t => t.id === currentTemplate) : null; }
// What a change applies to: the template being edited, or the selected rule.
function editTarget() { return currentTemplate ? { template_id: currentTemplate } : { rule_id: currentRule }; }

// Match Zoraxy's native rule icons: yellow star = default, green filter = whitelist-only.
function ruleIcon(r) {
    if (r.id === "default") return '<i class="ui yellow star icon"></i>';
    if (r.whitelist_enabled) return '<i class="ui green filter icon"></i>';
    return '<i class="ui grey filter icon"></i>';
}

function populateRuleDropdown() {
    const $menu = $("#ruleMenu").empty();
    rulesCache.forEach(r => {
        $menu.append(`<div class="item" data-value="${esc(r.id)}">${ruleIcon(r)} ${esc(r.name)}</div>`);
    });
    $("#ruleSelector").dropdown({
        onChange: function (val) {
            if (val) { currentRule = val; currentTemplate = null; renderCurrent(); }
        }
    });
    const ids = rulesCache.map(r => r.id);
    if (!ids.includes(currentRule)) {
        currentRule = ids.includes("default") ? "default" : (ids[0] || "default");
    }
    $("#ruleSelector").dropdown("set selected", currentRule);
}

function renderStatusMsg() {
    const $m = $("#syncStatusMsg");
    // Takes priority: while the plugin is unreachable nothing else on the
    // panel can be trusted, including the rule this message would describe.
    if (unreachable) {
        $m.attr("class", "ui negative message")
            .html('<i class="exclamation triangle icon"></i> ' + (unreachable === SESSION_EXPIRED
                ? 'Your Zoraxy session has expired — reload the page to sign in again. Nothing on this panel is being saved.'
                : 'Cannot reach the plugin (' + esc(unreachable) +
                  '). These are the last values received — changes will not be saved.')).show();
        return;
    }
    // Every write fails server side while the stored schema is newer than this
    // build understands; say why once, instead of a generic error per edit.
    // Above the access-rule warning: that one leaves syncing unaffected, this
    // one is the plugin refusing every change.
    if (stateCache && stateCache.schema_too_new) {
        $m.attr("class", "ui negative message")
            .html('<i class="exclamation triangle icon"></i> The configuration was written by a newer version of this plugin. ' +
                'Nothing is revoked except addresses in the never-authorise list, and changes are refused until that version is reinstalled.').show();
        return;
    }
    // The plugin is fine here: it is Zoraxy's own access-rule API that did not
    // answer. Syncing continues and writes persist, so this must not say the
    // things the unreachable message says.
    if (rulesUnavailable) {
        $m.attr("class", "ui warning message")
            .html('<i class="exclamation triangle icon"></i> Zoraxy did not return its access rules (' +
                esc(rulesUnavailable) + '). The rule list may be incomplete; syncing is unaffected.').show();
        return;
    }
    const info = ruleInfo(currentRule);
    if (!info) {
        $m.attr("class", "ui warning message")
            .html('<i class="exclamation triangle icon"></i> This rule was not found in Zoraxy.').show();
        return;
    }
    if (info.whitelist_enabled) {
        $m.attr("class", "ui positive message")
            .html('<i class="check circle icon"></i> Whitelist mode is enabled on this rule.').show();
    } else {
        $m.attr("class", "ui warning message")
            .html('<i class="exclamation triangle icon"></i> Whitelist mode is <b>disabled</b> — synced addresses and ranges are not enforced until you enable it in the Access Rules panel.').show();
    }
}

// A week of staleness turns the row red. Orange says "degraded but holding",
// which is true for hours or days; past that it is an authorisation nobody has
// checked, and it should stop looking survivable.
const STALE_ALARM_MS = 7 * 24 * 60 * 60 * 1000;

// An icon and its word are one unit: the Status column is narrow enough that
// "offline" and "unresolved" were breaking between the two, leaving the icon
// stranded on its own line. Anything appended after this — the stale age — is
// free to wrap.
// icon is a Semantic class name and text a fixed label, both literals at every
// call site. text is escaped anyway: this function has no way to tell a literal
// from something a future caller derives from the API, and that is exactly how
// the escaping discipline elsewhere in this file gets quietly broken.
function statusLabel(icon, text) {
    return '<span class="statusLabel"><i class="' + icon + ' icon"></i> ' + esc(text) + "</span>";
}

// Above this many entries an address cell collapses to a count. The threshold
// is on the count, not on the kind of source: the problem is length, and the
// kind is only a proxy for it. A provider publishing three ranges should not be
// hidden, and an FQDN fronted by a CDN that resolves to fifteen addresses
// should be — Cloudflare's twenty-two happens to be the case that made this
// visible, not the case the rule is written for. Eight is two wrapped lines at
// the panel's usual width.
const COLLAPSE_ABOVE = 8;

// Which sources the operator has opened. renderTable rebuilds every row from
// scratch on the five-second poll, so without this a list opened by hand would
// snap shut a few seconds later, repeatedly, while being read.
const expandedSources = new Set();

// "How the sync works" explains what the plugin is about to do, which is worth
// a lot before anything is configured and nothing afterwards. So it opens
// itself on a rule with no sources — there is no table to read there and this
// is the only thing worth showing — and closes once sources exist, leaving the
// summary as the way back to it.
//
// The default is applied only when the rule or its emptiness actually changes,
// never on every render. Re-asserting it each cycle would slam the panel shut
// five seconds after an operator opened it, which is the same defect the
// address lists have to avoid.
// Keyed per rule, not a single last-applied value. With one scalar, switching
// to another rule and back re-applied the default to the first one and closed a
// panel the operator had opened by hand — the same defect this memo exists to
// prevent, reached by a different route.
const howtoAppliedTo = new Map();
function applyHowtoDefault(ruleID, isEmpty) {
    // loadRules() paints once before loadState() has answered, so the config is
    // not merely empty, it is unknown — and opening on that flashes the panel
    // open for one tick on every load. Same distinction renderTable already
    // draws for the table body.
    if (!stateCache) return;
    if (howtoAppliedTo.get(ruleID) === isEmpty) return;
    howtoAppliedTo.set(ruleID, isEmpty);
    // By id: the class is styling, shared with the entries view above it.
    const el = document.getElementById("howto");
    if (el) el.open = isEmpty;
}

// addressCell renders the Addresses column for one source. key identifies the
// source across re-renders; noun is what its entries are called, because a
// provider's CIDR blocks and an FQDN's resolved addresses are not the same
// thing and the summary should not pretend otherwise.
function addressCell(key, items, noun) {
    if (!items || items.length === 0) return '<span class="muted">—</span>';
    const list = '<div class="ipList">' + items.map(v => "<span>" + esc(v) + "</span>").join("") + "</div>";
    if (items.length <= COLLAPSE_ABOVE) return list;
    const open = expandedSources.has(key) ? " open" : "";
    // The invitation disappears once it is open, where it would be telling the
    // operator to do something they have already done. The chevron stays and
    // turns, so the control still reads as a control.
    return '<details class="addrs" data-key="' + esc(key) + '"' + open + ">" +
        "<summary><b>" + items.length + "</b> " + esc(noun) +
        '<span class="hint"> — click to show</span>' +
        '<i class="chevron down icon"></i></summary>' +
        list + "</details>";
}

function renderProviderRow($t, id, status) {
    const prefixes = (status && status.prefixes) || [];
    // "ranges", not "published ranges": when the provider is blocked, or its
    // first fetch after a restart failed, this list is what the whitelist
    // already held rather than anything the provider is currently known to
    // publish. The row's note says which case it is.
    const listText = addressCell("provider:" + id, prefixes, "ranges");

    let statusCls, statusTxt, note = "";
    if (!status) {
        // handleProviderAdd only triggers a reconcile, it does not wait for
        // one, so the render right after clicking Add lands before any cycle
        // has looked at this provider — there is no ProviderStatus for it
        // yet. Grey and "pending", the FQDN table's own never-run state:
        // falling into the ok branch below would paint ranges as authorised
        // before anything has actually been fetched.
        statusCls = "status-pending";
        statusTxt = statusLabel("clock outline", "pending");
    } else if (status.blocked) {
        // The reconciler refused these ranges because they overlap the
        // never-authorise list, and revoked the ones already whitelisted. The
        // stale branch below would be false three times over here — the list
        // is fresh, nothing failed to refresh, and a range was revoked rather
        // than kept — and false at the exact moment the operator is looking to
        // see whether their edit took effect.
        statusCls = "status-blocked";
        statusTxt = statusLabel("ban", "blocked");
        note = '<div class="graceNote">Ranges overlapping your never-authorise list were revoked (' +
               esc(status.error) + ') — ' +
               (prefixes.length
                   ? "the ranges listed stay authorised."
                   : "nothing is authorised for this provider.") +
               "</div>";
    } else if (!status.error) {
        statusCls = "status-ok";
        statusTxt = statusLabel("check circle", "ok");
    } else if (prefixes.length > 0) {
        // last_success empty is not "just refreshed" (age zero) — the
        // provider cache is not persisted across restarts (reconciler.go),
        // so after a restart whose first fetch fails these prefixes are
        // carried forward from what the whitelist already owned, never
        // confirmed by this run at all. That is the most stale a provider
        // can be, so it reads as maximally aged (red) and says so, rather
        // than showing the same orange and a blank age as a fetch that
        // merely failed five minutes ago.
        const confirmed = !!status.last_success;
        const age = confirmed ? Date.now() - new Date(status.last_success).getTime() : Infinity;
        statusCls = age > STALE_ALARM_MS ? "status-stale-long" : "status-stale";
        const ageText = confirmed
            ? (status.stale_for ? " — " + esc(status.stale_for) : "")
            : " — not confirmed since the plugin started";
        statusTxt = statusLabel("hourglass half", "stale") + ageText;
        // "the ranges it holds", not "below": above the collapse threshold the
        // list is behind a summary rather than printed underneath.
        note = '<div class="graceNote">Cannot refresh the list (' + esc(status.error) +
               ') — the ranges it holds stay authorised.</div>';
    } else {
        statusCls = "status-error";
        statusTxt = statusLabel("times circle", "failed");
        note = '<div class="graceNote">' + esc(status.error) + ' — nothing is authorised for this provider.</div>';
    }

    $t.append(`
        <tr>
            <td><i class="cloud icon"></i> ${esc((status && status.name) || id)}${note}</td>
            <td>${listText}</td>
            <td class="${statusCls}">${statusTxt}</td>
            <td><button class="ui icon basic mini red button removeProviderBtn" data-provider="${esc(id)}"><i class="trash alternate icon"></i></button></td>
        </tr>`);
}

function renderTable() {
    const tpl = editedTemplate();
    if (tpl) {
        $("#templateTable").html(renderTemplateEditorRows(tpl, stateTemplates(), stateProviders()));
        return;
    }
    const cfg = cfgRule(currentRule);
    $("#appliedSets").html(renderAppliedSets(cfg || {}, stateTemplates()));
    const appliedTemplates = (cfg && cfg.templates) || [];
    const res = resultFor(currentRule) || {};
    const resolved = res.Resolved || {};
    const grace = res.Grace || {};
    const offline = res.Offline || {};
    const providers = res.Providers || [];
    const $t = $("#fqdnTable").empty();
    const fqdns = (cfg && cfg.fqdns) || [];
    const configuredProviders = (cfg && cfg.providers) || [];
    const statics = (cfg && cfg.static) || [];

    const noOwnSources = fqdns.length === 0 && configuredProviders.length === 0 && statics.length === 0;
    applyHowtoDefault(currentRule, noOwnSources && appliedTemplates.length === 0);

    if (noOwnSources) {
        // "Nothing configured" and "we cannot ask" look identical from here,
        // and only one of them is a green tick.
        $t.append(unreachable
            ? '<tr><td colspan="4"><i class="exclamation triangle icon"></i> Cannot reach the plugin — this list is unknown, not empty.</td></tr>'
            : appliedTemplates.length > 0
                ? '<tr><td colspan="4"><span class="muted">No sources of its own: this rule\'s whitelist comes from its applied templates — see All entries on this rule below.</span></td></tr>'
                : '<tr><td colspan="4"><i class="green check circle icon"></i> Nothing synced for this rule yet. Add an FQDN, a provider, a static address or a template above.</td></tr>');
        return;
    }

    configuredProviders.forEach(id => renderProviderRow($t, id, providers.find(p => p.id === id)));
    // A rule whose result is not in yet has no res: renderStaticRow reads that
    // as pending. resultFor can be undefined, `res` above is already defaulted.
    statics.forEach(s => $t.append(renderStaticRow(s, resultFor(currentRule))));

    fqdns.forEach(fqdn => {
        const ips = resolved[fqdn];
        const ok = ips && ips.length > 0;
        const ipText = ok ? addressCell("fqdn:" + fqdn, ips, "addresses") : '<span class="muted">—</span>';
        const graceLeft = grace[fqdn];
        const offlineIPs = offline[fqdn];
        let statusCls, statusTxt;
        if (graceLeft) {
            // DNS is failing but the last known IPs are still whitelisted:
            // neither ok nor revoked. Show it, so the operator can tell that
            // access is preserved and for how long.
            statusCls = "status-grace";
            statusTxt = statusLabel("hourglass half", "grace") + " — " + esc(graceLeft) + " left";
        } else if (offlineIPs && offlineIPs.length > 0 && !ok) {
            // The DDNS positively reports the device unreachable (sentinel-only
            // answer): checked before ok, so no routable address left never
            // renders green.
            statusCls = "status-offline";
            statusTxt = statusLabel("power off", "offline");
        } else if (ok) {
            statusCls = "status-ok"; statusTxt = statusLabel("check circle", "ok");
        } else if (stateCache && stateCache.last_run) {
            statusCls = "status-error"; statusTxt = statusLabel("times circle", "unresolved");
        } else {
            statusCls = "status-pending"; statusTxt = statusLabel("clock outline", "pending");
        }
        $t.append(`
            <tr>
                <td><i class="globe icon"></i> ${esc(fqdn)}${graceLeft ? '<div class="graceNote">DNS failing — last known IPs kept until the window closes.</div>' : ""}${(offlineIPs && offlineIPs.length > 0 && !ok) ? '<div class="graceNote">Resolved only into a never-authorise range (' + esc(offlineIPs.join(", ")) + ') — not authorised.</div>' : ""}</td>
                <td>${ipText}</td>
                <td class="${statusCls}">${statusTxt}</td>
                <td><button class="ui icon basic mini red button removeBtn" data-fqdn="${esc(fqdn)}"><i class="trash alternate icon"></i></button></td>
            </tr>`);
    });
}

// The rule view or the template editor, the templates list and the attach
// control: everything that depends on which of the two is selected.
function renderMode() {
    const tpl = editedTemplate();
    $(".ruleOnly").toggle(!tpl);
    $(".templateOnly").toggle(!!tpl);
    if (tpl) {
        $("#ruleTitle").text("Template: " + tpl.name);
        if (!$("#templateNameInput").is(":focus")) $("#templateNameInput").val(tpl.name);
    } else {
        const info = ruleInfo(currentRule);
        $("#ruleTitle").text(info ? info.name : currentRule);
    }
    const rules = (stateCache && stateCache.rules) || [];
    $("#templateList").html(renderTemplateList(stateTemplates(), rules, tpl ? tpl.id : null));
    const refs = tpl || cfgRule(currentRule) || {};
    populateAttachDropdown(attachChoices(refs, stateTemplates(), stateProviders(), tpl ? tpl.id : null));
}

function renderCurrent() {
    renderMode();
    renderStatusMsg();
    renderTable();
    loadEntries();
}

// "All entries on this rule" is fetched only while its <details> is open, so a
// closed panel costs the plugin nothing. The height follows through the
// existing syncFrameHeight observers; nothing here sizes the frame.
// entriesShownFor is the rule #entriesBody was last drawn for: on a switch the
// old table is replaced by a placeholder at once, never left under the new
// rule's title until the fetch answers.
let entriesShownFor = null;
function loadEntries() {
    if (!$("#entriesView").prop("open")) return;
    const rule = currentRule;
    if (entriesShownFor !== rule) {
        entriesShownFor = rule;
        $("#entriesBody").html(renderEntriesLoading());
    }
    apiGet("./api/entries?rule_id=" + encodeURIComponent(rule), function (view) {
        if (rule !== currentRule) return;
        $("#entriesBody").html(renderEntries(view));
    }, function (err) {
        if (err && rule === currentRule) $("#entriesBody").html(renderEntriesError(err));
    });
}

function loadRules() {
    return apiGet("./api/rules", function (rules) {
        rulesCache = Array.isArray(rules) ? rules : [];
        populateRuleDropdown();
        renderCurrent();
    }, setRulesUnavailable);
}

function loadState() {
    return apiGet("./api/state", function (state) {
        stateCache = state;
        if (!$("#intervalInput").is(":focus")) {
            $("#intervalInput").val(state.interval_seconds);
        }
        if (!$("#dnsServersInput").is(":focus")) {
            $("#dnsServersInput").val((state.dns_servers || []).join(", "));
        }
        if (!$("#graceInput").is(":focus")) {
            $("#graceInput").val(state.grace_seconds);
        }
        if (!$("#unroutableInput").is(":focus")) {
            $("#unroutableInput").val((state.unroutable_cidrs || []).join(", "));
        }
        if (!$("#providerIntervalInput").is(":focus")) {
            $("#providerIntervalInput").val(state.provider_interval_seconds);
        }
        // A template deleted elsewhere (or by this panel) leaves the editor.
        if (currentTemplate && !editedTemplate()) currentTemplate = null;
        $("#lastRun").text(state.last_run ? "Last sync: " + new Date(state.last_run).toLocaleString() : "No sync yet");
        // The first paint (loadRules) precedes this answer, so a message that
        // depends on the state — the schema-too-new banner — is drawn here.
        renderMode();
        renderStatusMsg();
        renderTable();
    }, setUnreachable);
}

// The attach control lists the templates and providers the selected rule or
// template does not have yet; the provider registry comes from /api/state, so
// the panel knows no provider by name of its own.
//
// Unlike populateRuleDropdown, this runs on every 5s poll (loadState), not
// once at startup, so it cannot unconditionally tear the control down and
// rebuild it the way that one does: the guard below turns every poll whose
// choices did not change into a no-op comparison instead of an init call that
// would fight the operator for a menu they currently have open or a value
// they just picked.
let attachDropdownValues = [];
let attachDropdownReady = false;

function populateAttachDropdown(choices) {
    const values = choices.map(c => c.value + "\u0000" + c.name);
    if (attachDropdownReady && values.length === attachDropdownValues.length &&
        values.every((v, i) => v === attachDropdownValues[i])) {
        return; // nothing to offer has changed since the last draw
    }
    attachDropdownValues = values;

    const current = attachDropdownReady ? $("#attachSelect").dropdown("get value") : null;
    $("#attachMenu").html(renderAttachMenu(choices));

    if (!attachDropdownReady) {
        $("#attachSelect").dropdown();
        attachDropdownReady = true;
    } else {
        // The menu items changed under an already-initialised dropdown:
        // resync Semantic's internal item list instead of reinitialising,
        // which would reset any menu the operator has open right now.
        $("#attachSelect").dropdown("refresh");
    }
    if (current && choices.some(c => c.value === current)) {
        $("#attachSelect").dropdown("set selected", current);
    } else {
        $("#attachSelect").dropdown("clear");
    }
}

// --- confirmation panel and previews ------------------------------------
//
// Drawn in the page rather than as a modal: the frame is floored to the
// panel's own height, so a fixed overlay centres itself in a box thousands of
// pixels tall, and the sandbox (no allow-modals) silently answers confirm()
// with false. The panel grows the content, and the existing floor follows.
let dialogConfirm = null;
let dialogSeq = 0; // which content the panel shows: a job's poll stops when it changes

function openDialog(title, bodyHTML, confirmLabel, onConfirm) {
    dialogSeq++;
    $("#dialogTitle").text(title);
    $("#dialogBody").html(bodyHTML);
    dialogConfirm = onConfirm || null;
    $("#dialogConfirmBtn").text(confirmLabel || "Confirm").toggle(!!onConfirm).prop("disabled", false);
    $("#dialogCancelBtn").text(onConfirm ? "Cancel" : "Close");
    $("#dialogPanel").show();
    const el = document.getElementById("dialogPanel");
    if (el && el.scrollIntoView) el.scrollIntoView({ block: "start" });
}

function closeDialog() {
    dialogSeq++;
    dialogConfirm = null;
    $("#dialogPanel").hide();
    $("#dialogBody").empty();
}

// Every template-target change, attach, detach and template delete goes
// through here: preview first, then confirm with the preview's revision, so
// what is saved is what the operator read. A rule-target single source change
// keeps the direct flow.
function previewChange(op, params, endpoint, title, done) {
    apiPost("./api/preview", $.extend({ op: op }, params), function (preview) {
        openPreview(op, params, endpoint, title, preview, done);
    }, "Preview failed");
}

function ruleNameOf(id) { const r = ruleInfo(id); return r ? r.name : null; }

// An attach to a rule can adopt the manual entries equal to the template's
// statics in the same confirmation: api/adopt saves the attach under the
// preview's revision first, then queues the adoption. Any other change, or an
// attach with nothing ticked, is saved as itself.
function openPreview(op, params, endpoint, title, preview, done) {
    const adoption = op === "attach" && params.rule_id ? { templateName: templateName(params.id, stateTemplates()) } : null;
    openDialog(title, renderPreview(preview, { ruleName: ruleNameOf, adoption: adoption }), "Confirm", function () {
        const cidrs = adoption
            ? $("#dialogBody .adoptCidr:checked").map(function () { return $(this).attr("data-cidr"); }).get()
            : [];
        if (cidrs.length === 0) {
            confirmChange(endpoint, params, preview.revision, done);
            return;
        }
        apiPost("./api/adopt", { rule_id: params.rule_id, cidrs: cidrs.join(","), attach_template: params.id, revision: preview.revision },
            function (resp) {
                if (done) done();
                loadState();
                followJob(resp.job, "Attached and adopting on " + (ruleNameOf(params.rule_id) || params.rule_id),
                    { ruleName: ruleNameOf, asked: cidrs });
            }, "Save failed", closeDialog);
    });
}

// A job runs on the sync loop between cycles; its outcomes are polled into
// the panel until it is done. Outcomes name canonical forms, and so does
// what the panel sends (the preview's and the rule view's canonical CIDRs),
// so an asked CIDR missing from them is reported as such.
const JOB_POLL_MS = 1000;
const JOB_POLL_LIMIT = 120;
// A failed read of api/job is retried this many times before the panel gives
// up on it: one dropped request must not end the follow of a job that runs.
const JOB_READ_RETRIES = 3;

function followJob(id, title, opts) {
    openDialog(title, renderJobOutcomes(null, opts), null, null);
    const seq = dialogSeq;
    let tries = 0;
    let readFailures = 0;
    const tick = function () {
        if (seq !== dialogSeq) return; // the panel now shows something else
        apiGet("./api/job?id=" + encodeURIComponent(id), function (st) {
            if (seq !== dialogSeq) return;
            readFailures = 0;
            $("#dialogBody").html(renderJobOutcomes(st, opts));
            if (st.state === "done") { loadState(); loadEntries(); return; }
            if (++tries < JOB_POLL_LIMIT) {
                setTimeout(tick, JOB_POLL_MS);
            } else {
                $("#dialogBody").append('<div class="muted">Still not run after two minutes: it runs before the next sync cycle; check the rule view then.</div>');
            }
        }, function (err) {
            if (!err || seq !== dialogSeq) return;
            if (++readFailures <= JOB_READ_RETRIES) {
                setTimeout(tick, JOB_POLL_MS);
            } else {
                $("#dialogBody").html('<div class="muted"><i class="exclamation triangle icon"></i> Cannot read the job (' + esc(err) + ").</div>");
            }
        });
    };
    setTimeout(tick, 300);
}

function confirmChange(endpoint, params, revision, done) {
    apiPost(endpoint, $.extend({}, params, { revision: revision }), function () {
        closeDialog();
        notify("Saved", true);
        if (done) done();
        loadState();
    }, "Save failed", closeDialog);
}

$(function () {
    $("#addFqdnBtn").on("click", function () {
        const fqdn = $("#fqdnInput").val().trim();
        if (!currentRule || !fqdn) { notify("Enter a FQDN", false); return; }
        if (currentTemplate) {
            previewChange("source_add", { template_id: currentTemplate, kind: "fqdn", value: fqdn }, "./api/source/add",
                "Add " + fqdn + " to " + editedTemplate().name, () => $("#fqdnInput").val(""));
            return;
        }
        apiPost("./api/fqdn/add", { rule_id: currentRule, fqdn: fqdn },
            () => { $("#fqdnInput").val(""); notify("FQDN added", true); loadState(); }, "Add failed");
    });

    $("#fqdnTable").on("click", ".removeBtn", function () {
        const fqdn = $(this).attr("data-fqdn");
        apiPost("./api/fqdn/remove", { rule_id: currentRule, fqdn: fqdn },
            () => { notify("FQDN removed", true); loadState(); }, "Remove failed");
    });

    $("#saveIntervalBtn").on("click", function () {
        apiPost("./api/interval", { seconds: $("#intervalInput").val() },
            () => notify("Interval saved", true), "Save failed");
    });

    $("#saveDnsServersBtn").on("click", function () {
        apiPost("./api/dns-servers", { servers: $("#dnsServersInput").val() },
            () => { notify("DNS servers saved", true); loadState(); }, "Save failed");
    });

    $("#saveGraceBtn").on("click", function () {
        apiPost("./api/grace", { seconds: $("#graceInput").val() },
            () => { notify("Grace window saved", true); loadState(); }, "Save failed");
    });

    $("#saveUnroutableBtn").on("click", function () {
        const cidrs = $("#unroutableInput").val();
        const stored = (stateCache && stateCache.unroutable_cidrs) || [];
        // Mirrors ParseCIDRList (config.go): split on commas, trim, drop
        // blanks. A trim()==="" check alone misses separator-only input like
        // "," — that also parses down to an empty list server-side, so it
        // would clear the blocklist with no confirmation.
        const willBeEmpty = cidrs.split(",").every(part => part.trim() === "");
        // Blanking this field is the only one-click control on this panel that
        // can turn off an access-control protection: it authorises every
        // resolved address, sentinels included. Only confirm the case that
        // actually changes something — clearing a list that was non-empty.
        // In the page, not with confirm(): the sandboxed frame has no
        // allow-modals, so confirm() answered false and the list could never
        // be cleared at all.
        const save = () => apiPost("./api/unroutable", { cidrs: cidrs },
            () => { closeDialog(); notify("Never-authorise list saved", true); loadState(); }, "Save failed", closeDialog);
        if (willBeEmpty && stored.length > 0) {
            openDialog("Clear the never-authorise list?",
                "<p>This clears the never-authorise list. Every address a name resolves to and every range a provider publishes, " +
                "sentinel addresses like 192.0.2.1 included, will be authorised.</p>", "Clear the list", save);
            return;
        }
        save();
    });

    // Fill the field with the built-in list, keeping any custom range the
    // operator already typed. It deliberately does not save: an access-control
    // change stays reviewed before it takes effect.
    $("#restoreUnroutableBtn").on("click", function () {
        const defaults = (stateCache && stateCache.unroutable_defaults) || [];
        if (defaults.length === 0) {
            notify("Built-in list not available yet — wait for the next refresh", false);
            return;
        }
        const current = $("#unroutableInput").val().split(",")
            .map(s => s.trim()).filter(s => s !== "");
        const merged = current.concat(defaults.filter(d => !current.includes(d)));
        $("#unroutableInput").val(merged.join(", "));
        notify(merged.length === current.length
            ? "The built-in ranges were already in the list"
            : "Built-in ranges filled in — review, then Save", true);
    });

    $("#attachBtn").on("click", function () {
        // A native <select> reads with .val(); this control is the same
        // selection-dropdown markup as #ruleSelector, so its value comes
        // from Semantic's own API instead.
        const value = $("#attachSelect").dropdown("get value");
        if (!currentRule || !value) { notify("Choose a template or a provider", false); return; }
        const sep = value.indexOf(":");
        const kind = value.slice(0, sep), id = value.slice(sep + 1);
        const clear = () => $("#attachSelect").dropdown("clear");
        if (kind === "provider" && !currentTemplate) {
            apiPost("./api/provider/add", { rule_id: currentRule, provider: id },
                () => { clear(); notify("Provider added", true); loadState(); }, "Add failed");
            return;
        }
        const target = editedTemplate() ? editedTemplate().name : (ruleInfo(currentRule) || { name: currentRule }).name;
        if (kind === "provider") {
            previewChange("source_add", { template_id: currentTemplate, kind: "provider", value: id }, "./api/source/add",
                "Add " + id + " to " + target, clear);
            return;
        }
        previewChange("attach", $.extend(editTarget(), { id: id }), "./api/template/attach",
            "Attach " + templateName(id, stateTemplates()) + " to " + target, clear);
    });

    // Detaching a template from a rule is previewed. A provider is removed
    // from its row in the sources table.
    $("#appliedSets").on("click", ".detachSet", function () {
        const id = $(this).attr("data-id");
        previewChange("detach", { rule_id: currentRule, id: id }, "./api/template/detach",
            "Detach " + templateName(id, stateTemplates()) + " from " + (ruleInfo(currentRule) || { name: currentRule }).name);
    });

    // --- templates ---
    $("#templateList").on("click", ".templateItem", function () {
        currentTemplate = $(this).attr("data-id");
        renderCurrent();
    });

    $("#closeTemplateBtn").on("click", function () {
        currentTemplate = null;
        renderCurrent();
    });

    $("#newTemplateBtn").on("click", function () {
        const name = $("#newTemplateInput").val().trim();
        if (!name) { notify("Enter a template name", false); return; }
        // Creating an empty template changes no whitelist: no preview.
        apiPost("./api/template/create", { name: name }, resp => {
            $("#newTemplateInput").val("");
            notify("Template created", true);
            loadState().done(() => { if (resp && resp.id) { currentTemplate = resp.id; renderCurrent(); } });
        }, "Create failed");
    });

    $("#renameTemplateBtn").on("click", function () {
        const name = $("#templateNameInput").val().trim();
        if (!currentTemplate || !name) { notify("Enter a template name", false); return; }
        // Rules reference a template by id: a rename moves no address.
        apiPost("./api/template/rename", { id: currentTemplate, name: name },
            () => { notify("Template renamed", true); loadState(); }, "Rename failed");
    });

    // A template still in use is refused by the preview itself, naming who
    // uses it; that refusal is what the operator reads.
    $("#deleteTemplateBtn").on("click", function () {
        const tpl = editedTemplate();
        if (!tpl) return;
        previewChange("template_delete", { id: tpl.id }, "./api/template/delete", "Delete template " + tpl.name,
            () => { currentTemplate = null; });
    });

    $("#templateTable").on("click", ".tplRemoveBtn", function () {
        const tpl = editedTemplate();
        if (!tpl) return;
        const kind = $(this).attr("data-kind"), value = $(this).attr("data-value");
        if (kind === "template") {
            previewChange("detach", { template_id: tpl.id, id: value }, "./api/template/detach",
                "Detach " + templateName(value, stateTemplates()) + " from " + tpl.name);
            return;
        }
        previewChange("source_remove", { template_id: tpl.id, kind: kind, value: value }, "./api/source/remove",
            "Remove " + value + " from " + tpl.name);
    });

    $("#dialogConfirmBtn").on("click", function () {
        if (!dialogConfirm) return;
        // One confirmation per preview: a double click must not send it twice.
        $(this).prop("disabled", true);
        dialogConfirm();
    });
    $("#dialogCancelBtn").on("click", closeDialog);

    // Adopt and Release in the rule view: each queues a job on the sync loop.
    $("#entriesBody").on("click", ".adoptBtn, .releaseBtn", function () {
        const adopt = $(this).hasClass("adoptBtn");
        const cidr = $(this).attr("data-cidr");
        const rule = currentRule;
        const $btn = $(this).prop("disabled", true);
        // Re-enabled on a refusal, so the operator can try again; on success
        // the next repaint of the view replaces the button anyway.
        apiPost(adopt ? "./api/adopt" : "./api/release", { rule_id: rule, cidrs: cidr },
            resp => followJob(resp.job, (adopt ? "Adopt " : "Release ") + cidr + " on " + (ruleNameOf(rule) || rule),
                { ruleName: ruleNameOf, asked: [cidr] }),
            adopt ? "Adopt failed" : "Release failed",
            () => $btn.prop("disabled", false));
    });

    $("#prepareRollbackBtn").on("click", function () {
        openDialog("Prepare a rollback to v1.2.x", renderRollbackConfirm(), "Prepare rollback", function () {
            apiPost("./api/prepare-rollback", {},
                resp => followJob(resp.job, "Prepare rollback to v1.2.x", { ruleName: ruleNameOf }),
                "Prepare rollback failed", closeDialog);
        });
    });

    $("#addStaticBtn").on("click", function () {
        const cidr = $("#staticCidrInput").val().trim();
        if (!currentRule || !cidr) { notify("Enter an address or a CIDR", false); return; }
        if (currentTemplate) {
            previewChange("source_add", { template_id: currentTemplate, kind: "static", value: cidr, note: $("#staticNoteInput").val().trim() },
                "./api/source/add", "Add " + cidr + " to " + editedTemplate().name,
                () => { $("#staticCidrInput").val(""); $("#staticNoteInput").val(""); });
            return;
        }
        apiPost("./api/static/add", { rule_id: currentRule, cidr: cidr, note: $("#staticNoteInput").val().trim() },
            resp => {
                $("#staticCidrInput").val(""); $("#staticNoteInput").val("");
                // The server stores the canonical form; say so when it is not
                // what was typed, or the row would look like a different entry.
                notify(resp && resp.cidr && resp.cidr !== cidr ? "saved as " + resp.cidr : "Static address added", true);
                loadState();
            }, "Add failed");
    });

    $("#fqdnTable").on("click", ".removeStaticBtn", function () {
        const cidr = $(this).attr("data-cidr");
        apiPost("./api/static/remove", { rule_id: currentRule, cidr: cidr },
            () => { notify("Static address removed", true); loadState(); }, "Remove failed");
    });

    // Remember which address lists are open, so the next repaint restores them.
    // Delegated because renderTable replaces every row on the five-second poll,
    // which would otherwise close a list the operator is in the middle of
    // reading. "toggle" does not bubble, hence the capture phase.
    document.getElementById("fqdnTable").addEventListener("toggle", function (ev) {
        const el = ev.target;
        if (!el.classList || !el.classList.contains("addrs")) return;
        const key = el.getAttribute("data-key");
        if (el.open) { expandedSources.add(key); } else { expandedSources.delete(key); }
    }, true);

    $("#fqdnTable").on("click", ".removeProviderBtn", function () {
        const provider = $(this).attr("data-provider");
        apiPost("./api/provider/remove", { rule_id: currentRule, provider: provider },
            () => { notify("Provider removed", true); loadState(); }, "Remove failed");
    });

    $("#saveProviderIntervalBtn").on("click", function () {
        apiPost("./api/provider-interval", { seconds: $("#providerIntervalInput").val() },
            () => { notify("Provider refresh interval saved", true); loadState(); }, "Save failed");
    });

    $("#refreshBtn").on("click", function () {
        // /api/refresh has no application error path of its own — it always
        // answers 200. What it can still hit is an unreachable plugin or an
        // expired session, and apiPost is what notices those.
        apiPost("./api/refresh", {},
            () => { notify("Refresh triggered", true); loadRules(); setTimeout(loadState, 600); }, "Refresh failed");
    });

    $("#entriesView").on("toggle", loadEntries);

    loadRules().always(loadState);
    setInterval(loadState, 5000);
    setInterval(loadEntries, 5000);
    startFrameHeightSync();
});

// --- iframe height ------------------------------------------------------
//
// Zoraxy sizes the plugin iframe from the viewport, not from its content, and
// never recomputes it when the content grows. A plugin taller than that box
// scrolls inside the panel, unlike Zoraxy's own pages, which sit in the normal
// document flow and simply extend the window.
//
// The formula in components/plugincontext.html has changed once, and this code
// is deliberately indifferent to which one is running:
//
//   up to v3.3.3     height = mainMenuHeight (the sidebar), falling back to
//                    innerHeight - 198 when the sidebar measures 0
//   from v3.3.4-rc1  height = max(mainMenuHeight, innerHeight - 198)
//                    (upstream PR #1211)
//
// Both derive the height from the viewport or the surrounding chrome, never
// from the content. We reimplement neither. We write **min-height**, which
// Zoraxy never touches, and let the layout engine take the maximum: whatever
// it puts in `height`, the frame cannot end up shorter than the content.
//
// Taking the maximum in JavaScript instead -- reading the frame back, keeping
// the host's value as a floor and overwriting `height` -- is what this used to
// do, and it loses a race it cannot win on a phone. Below 748px main.css hides
// .toolbar, so #mainmenu measures 0 and the formula degenerates to
// innerHeight - 198; and innerHeight is precisely the number that changes when
// the mobile browser's toolbar hides or reappears, which is every time the
// scroll direction changes. Measured at 390x844 with this panel needing
// 2781px, every toggle rewrote the frame to 586px: the document collapsed from
// 2862px to 844px, the browser clamped the scroll offset to 0, and the
// operator was thrown back to the top of the panel -- then a poll put it back,
// half a second later, for the whole thing to happen again on the way up. A
// floor is applied in the same layout pass as Zoraxy's own write, so there is
// no window to be caught in and the frame never collapses at all.
//
// Two upstream details are load-bearing. Re-verified against v3.3.3, main and
// the v3.3.4 branch on 2026-08-09:
//
//   1. the iframe is sandboxed "allow-scripts allow-same-origin", so
//      window.frameElement is readable at all. Losing this one breaks the
//      mechanism outright rather than degrading it.
//   2. inactive tabs are hidden with display:none (.functiontab in main.css)
//      and no ancestor of the iframe is position:fixed. Together those are
//      what make offsetParent a reliable "am I on screen" question, and being
//      on screen is what makes a measurement worth anything.
//
// Note what is no longer on that list: *how* Zoraxy writes the height. Inline,
// through a class, from a stylesheet -- a floor outranks all three.
//
// The phone is the sharp case, not the only one. Measured in the official
// Docker image on 2026-08-09, on both v3.3.3 and v3.3.4-rc2, with this panel
// needing 940px on a desktop viewport: with the sidebar expanded Zoraxy's own
// height is 1122px, the panel already fits and the floor changes nothing;
// collapsed, it drops to 642px and 298px of the panel would be cut off.
// Collapsing the menu groups is enough to reach that on any version.
//
// The host could do this properly -- resizeIframe() carrying a height the
// plugin reports as one more term in its max(), which would fix it for every
// plugin rather than this one. That needs a message format upstream has not
// agreed to, so the panel does not invent one: a floor needs no cooperation
// from the host, and works on the version already installed.
//
// The frame is shared by every plugin -- Zoraxy swaps the iframe's src and
// nothing else -- so the floor is released when this document goes away.
// Without that, the next plugin opened would inherit ours.

const FRAME_HEIGHT_SLACK = 12;          // absorbs sub-pixel rounding at the bottom edge
const FRAME_RESYNC_INTERVAL_MS = 2000;  // safety net; the observer does the real work

function pluginFrame() {
    try {
        return window.frameElement; // null, or throws, if not embedded
    } catch (e) {
        return null;
    }
}

function syncFrameHeight() {
    const frame = pluginFrame();
    if (!frame || !frame.style) return;
    // Zoraxy hides the plugin tab with CSS rather than unloading the iframe.
    // Measuring a hidden element yields zeroes, which would drop the floor to
    // nothing in the moment before the tab is shown again.
    if (!frame.offsetParent) return;

    // Measure the container, not document.body: the rule selector's Semantic
    // dropdown is an absolutely-positioned overlay, which the root scrolling
    // area counts but an ancestor's border box does not. Measuring the body
    // would inflate the whole admin page whenever that menu is opened.
    const content = document.querySelector(".standardContainer");
    if (!content) return;

    const needed = Math.ceil(content.getBoundingClientRect().bottom + window.scrollY)
        + FRAME_HEIGHT_SLACK;

    // Compared against the live value rather than a remembered one, so that a
    // floor cleared by anything at all is re-asserted rather than assumed.
    if (frame.style.minHeight !== needed + "px") {
        frame.style.minHeight = needed + "px";
    }
}

// Giving the floor back is for a document that is really being replaced. It is
// not what pagehide always means: the event also fires with `persisted` set for
// a document on its way into the back/forward cache, and on iOS for one whose
// app is merely being backgrounded -- both of which come back, with this same
// panel in them. Clearing the floor there would leave the frame collapsed until
// the next tick, which is the failure this whole mechanism exists to remove,
// reached by switching apps instead of by scrolling.
function releaseFrameHeight(e) {
    if (e && e.persisted) return;
    const frame = pluginFrame();
    if (frame && frame.style) frame.style.minHeight = "";
}

function startFrameHeightSync() {
    syncFrameHeight();
    const content = document.querySelector(".standardContainer");
    if (content && window.ResizeObserver) {
        // The content is the only thing the floor depends on, so it is the one
        // thing worth watching -- and the callback runs before paint, so a rule
        // that gains twenty FQDNs never shows a scrollbar on the way to fitting.
        new ResizeObserver(syncFrameHeight).observe(content);
    }
    // Insurance for the one case an observer cannot see: a tab switch that
    // re-shows a frame whose content never changed while it was hidden.
    setInterval(syncFrameHeight, FRAME_RESYNC_INTERVAL_MS);
    window.addEventListener("pagehide", releaseFrameHeight);
    // The two ways a document that was put away comes back. Re-asserting here
    // costs one comparison when nothing changed, and closes the window in which
    // the frame would sit at Zoraxy's height waiting for the timer.
    window.addEventListener("pageshow", syncFrameHeight);
    document.addEventListener("visibilitychange", syncFrameHeight);
}
