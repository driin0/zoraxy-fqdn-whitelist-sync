// FQDN Whitelist Sync — GUI logic.
// Native-Zoraxy look: navigation sidebar (nav.js, router.js) + per-rule sources table (sources.js).
// GETs use plain $.getJSON; POSTs use $.cjax (CSRF token from the meta tag).
// $.cjax fires the request but returns nothing, so success/error handlers go
// inside the payload. Chaining .done()/.fail() onto it throws a TypeError
// before either is registered: the write still reaches the server and the 5s
// poll repaints the panel, so only the reporting is lost — silently, which is
// worse. Guarded by TestPanelDoesNotChainOnCjax.

let rulesCache = [];   // Zoraxy access rules: [{id,name,whitelist_enabled}]
let stateCache = null; // {interval_seconds,last_run,rules,results}
let currentRule = "default";
// The template whose page is shown, or null on a rule or the settings page
// (router.js sets both from the route). On a template every change is
// previewed first.
let currentTemplate = null;
// The template whose name is being edited in its heading, or null.
let renamingTemplate = null;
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
// data is an object (urlencoded) or a FormData (multipart, ajaxBody). onFail
// also receives the HTTP status of a refusal, so a caller can tell a 409 (the
// configuration or the file changed since the preview) from the rest.
// toastFor, when given, maps the error to the text the toast shows (a refused
// delete names rules, not their ids).
function apiPost(url, data, onOk, failMsg, onFail, toastFor) {
    $.cjax($.extend({
        url: url, method: "POST",
        success: function (resp) {
            const err = apiError(resp);
            if (err) { notify(err, false); if (onFail) onFail(err, 200); return; }
            onOk(resp);
        },
        error: function (xhr, textStatus) {
            const err = apiErrorFromXHR(xhr, textStatus);
            notify(err === "no answer from the plugin" ? failMsg : (toastFor ? toastFor(err) : err), false);
            if (onFail) onFail(err, xhr ? xhr.status : 0);
        },
    }, ajaxBody(data)));
}

function ruleInfo(id) { return rulesCache.find(r => r.id === id); }
function cfgRule(id) { return ((stateCache && stateCache.rules) || []).find(r => r.rule_id === id); }
function resultFor(id) { return ((stateCache && stateCache.results) || []).find(r => r.RuleID === id); }
function stateTemplates() { return (stateCache && stateCache.templates) || []; }
function stateProviders() { return (stateCache && stateCache.available_providers) || []; }
function cfgRules() { return (stateCache && stateCache.rules) || []; }
function stateResults() { return (stateCache && stateCache.results) || []; }
function editedTemplate() { return currentTemplate ? stateTemplates().find(t => t.id === currentTemplate) : null; }
// What a change applies to: the template being edited, or the selected rule.
function editTarget() { return currentTemplate ? { template_id: currentTemplate } : { rule_id: currentRule }; }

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
    // What follows describes the selected rule: on any other page it would
    // describe a rule the operator is not looking at.
    if (currentRoute && (currentRoute.kind !== "rule" || currentRoute.id === null)) {
        $m.hide();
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

// Which address lists the operator has opened. The table is redrawn whenever
// the poll brings a change, so without this a list opened by hand would snap
// shut while being read.
const expandedSources = new Set();
// Which template rows are expanded, per rule (rule id, NUL, template id).
const expandedTemplates = new Set();

// The sources table (sources.js), drawn only when its HTML changes, so an
// unchanged poll leaves the focus, an opened address list and an expanded
// template row alone. An open row menu is the operator in the middle of a
// choice, perhaps confirming a removal: a redraw would close it, so the
// drawing waits for the next poll. The focused control is found again after
// a redraw by its data-focus key.
function renderTable(force) {
    if (currentRoute && currentRoute.kind === "template") {
        renderTemplateTable(force);
        return;
    }
    const $t = $("#fqdnTable");
    if (!force && tableBusy({ menuOpen: $t.find(".rowMenu.active").length > 0, noteEditing: noteEditingCidr() })) return;
    const prefix = currentRule + "\u0000";
    const openTemplates = new Set(Array.from(expandedTemplates)
        .filter(k => k.indexOf(prefix) === 0).map(k => k.slice(prefix.length)));
    const model = sourcesTableModel(cfgRule(currentRule), resultFor(currentRule), stateTemplates(), stateProviders());
    const html = renderSourcesTable(model, { expanded: expandedSources, expandedTemplates: openTemplates, unreachable: !!unreachable, noteEditing: noteEditingCidr() });
    if (drawKeepingFocus($t, html)) initRowMenus($t);
}

// The template page's sources table, under the same rules as the rule's: drawn
// only when its HTML changes, never while one of its menus is open, the focus
// found again by its data-focus key. Addresses are those of the rules the
// template reaches.
function renderTemplateTable(force) {
    const tpl = editedTemplate();
    const $t = $("#templateTable");
    if (!tpl) return;
    if (!force && tableBusy({ menuOpen: $t.find(".rowMenu.active").length > 0, noteEditing: noteEditingCidr() })) return;
    const results = reachedResults(tpl.id, cfgRules(), stateTemplates(), stateResults());
    const html = renderTemplateSourcesTable(templatePageModel(tpl, stateTemplates(), stateProviders(), results), { expanded: expandedSources, noteEditing: noteEditingCidr() });
    if (drawKeepingFocus($t, html)) initRowMenus($t);
}

// --- editing a static's note ---
// The static whose note is open in the table: {rule, template, cidr}, one of
// rule/template set, the page it belongs to. It ends with the page: on any
// other page it reads as null, and the table is not busy.
let noteEditing = null;

function noteEditingCidr() {
    if (!noteEditing) return null;
    const here = currentRoute && currentRoute.kind === "template"
        ? noteEditing.template === currentTemplate && currentTemplate
        : noteEditing.rule === currentRule && currentRule && !noteEditing.template;
    if (!here) { noteEditing = null; return null; }
    return noteEditing.cidr;
}

function noteTable() { return $(currentRoute && currentRoute.kind === "template" ? "#templateTable" : "#fqdnTable"); }

// The stored note of a static the current page owns.
function storedNote(cidr) {
    const owner = currentRoute && currentRoute.kind === "template" ? editedTemplate() : cfgRule(currentRule);
    const s = ((owner && owner.static) || []).find(x => x.cidr === cidr);
    return s ? s.note || "" : null;
}

function startNoteEdit(cidr) {
    if (storedNote(cidr) === null) return;
    noteEditing = currentRoute && currentRoute.kind === "template"
        ? { template: currentTemplate, cidr: cidr } : { rule: currentRule, cidr: cidr };
    renderTable(true);
    noteTable().find(".noteInput").first().trigger("focus").trigger("select");
}

function endNoteEdit(cidr) {
    noteEditing = null;
    renderTable(true);
    noteTable().find("[data-focus]").filter(function () { return this.getAttribute("data-focus") === "menu:static:" + cidr; }).first().trigger("focus");
}

// Posts the note through the existing endpoint. On failure the input stays,
// with what was typed, and the toast carries the server's message.
let noteSaving = false; // a Save is in flight: Enter then a click must not post twice

function saveNoteEdit($row) {
    if (!noteEditing || noteSaving) return;
    noteSaving = true;
    const cidr = noteEditing.cidr;
    const params = noteEditing.template ? { template_id: noteEditing.template } : { rule_id: noteEditing.rule };
    params.cidr = cidr;
    params.note = noteText($row.find(".noteInput").first().val());
    apiPost("./api/static/note", params, () => {
        notify("Note saved", true);
        noteEditing = null;
        noteSaving = false;
        // Closed after the reload whatever it answers: a failed GET must not
        // leave a stale editor behind.
        loadState().always(() => endNoteEdit(cidr));
    }, "Saving the note failed", () => { noteSaving = false; });
}

// Each row's ⋯ is a Semantic dropdown. Remove and Detach ask inside the menu
// first (rowMenuPick); closing the menu, however it closes, puts its items
// back.
function initRowMenus($t) {
    $t.find(".rowMenu").each(function () {
        const $dd = $(this);
        $dd.data("items", $dd.find(".menu").html());
        // Semantic opens a closed dropdown from the keyboard on ArrowDown only;
        // with showOnFocus off (below) Enter and Space must open it too. Bound
        // before Semantic's own handler, and stopped there, so the key that
        // opens the menu does not also pick its first item.
        $dd.on("keydown", function (ev) {
            if ((ev.key === "Enter" || ev.key === " ") && !$dd.hasClass("visible")) {
                ev.preventDefault();
                ev.stopImmediatePropagation();
                $dd.dropdown("show");
            }
        });
        // In a narrow frame a table scrolls inside its box, and the box clips
        // whatever leaves it: a last row's menu opened downward was cut off
        // (seen at 400 px). Measured against that box instead of the window,
        // Semantic opens such a menu upward, inside the table.
        const $box = $dd.closest(".tableScroll");
        $dd.dropdown({
            context: $box.length ? $box : window,
            action: function (text, value) { rowMenuChoice($dd, value); },
            // The dialog gives the focus back to the ⋯ that opened it; opening
            // on focus would reopen the menu then, and an open menu holds off
            // every redraw of its table or heading. Enter, Space and the
            // arrow keys still open it.
            showOnFocus: false,
            // Opened from the keyboard, Enter acts on the first item at once.
            onShow: function () {
                if ($dd.find(".menu .item.selected").length === 0) $dd.find(".menu .item").first().addClass("selected");
            },
            onHide: function () {
                if (!$dd.data("pending")) return;
                $dd.removeData("pending");
                $dd.find(".menu").html($dd.data("items"));
                $dd.dropdown("refresh");
            },
        });
    });
}

function rowMenuChoice($dd, value) {
    // On a template's page every change is previewed: the preview is the
    // confirmation, so the menu asks nothing of its own.
    const onTemplate = !!currentRoute && currentRoute.kind === "template";
    const pick = rowMenuPick(value, $dd.data("pending") || null, onTemplate);
    const kind = $dd.attr("data-kind"), id = $dd.attr("data-value"), name = $dd.attr("data-name");
    if (pick.confirm) {
        $dd.data("pending", pick.confirm);
        $dd.find(".menu").html(rowConfirmItemsHTML(pick.confirm, name));
        $dd.dropdown("refresh");
        // The question is taller than the menu it replaces: choose the
        // direction again, or the confirmation can leave the table's box.
        $dd.dropdown("set direction");
        // The keyboard's place in the menu: on the action, Enter confirms.
        $dd.find(".menu .item").removeClass("selected").first().addClass("selected");
        return;
    }
    $dd.dropdown("hide");
    if (!pick.run) return;
    const rule = currentRule;
    if (pick.run === "open") {
        navigateTo({ kind: "template", id: id });
        return;
    }
    if (pick.run === "edit_note") { startNoteEdit(id); return; }
    if (pick.run === "rename") { startRename(id); return; }
    if (pick.run === "delete") { deleteTemplate(); return; }
    if (pick.run === "unpack_all") { unpackEverywhere(); return; }
    // The exports (io.js): a file, downloaded through the parent document.
    if (pick.run === "export") { ioDownload(exportURL("templates", { template_id: id })); return; }
    if (pick.run === "export_rule") {
        const req = exportRuleRequest(rule, cfgRule(rule));
        if (req.error) { notify(req.error, false); return; }
        ioDownload(req.url);
        return;
    }
    // The rule's ⋯ (copy.js): each opens its dialog with a picker.
    if (COPY_OPS[pick.run]) { openCopyDialog(pick.run); return; }
    if (pick.run === "unpack") {
        // Into the page the row is on: the rule, or the parent template.
        const parent = onTemplate ? editedTemplate() : null;
        if (onTemplate && !parent) return;
        const req = parent
            ? unpackRequest(id, templateName(id, stateTemplates()), { template_id: parent.id }, parent.name)
            : unpackRequest(id, templateName(id, stateTemplates()), { rule_id: rule }, ruleNameOf(rule) || rule);
        previewChange(req.op, req.params, req.endpoint, req.title);
        return;
    }
    if (onTemplate) {
        const tpl = editedTemplate();
        if (!tpl) return;
        const req = templateRowRequest(kind, id, tpl, stateTemplates(), stateProviders());
        previewChange(req.op, req.params, req.endpoint, req.title);
        return;
    }
    if (pick.run === "detach") {
        // Detaching a template moves addresses: previewed, as before.
        previewChange("detach", { rule_id: rule, id: id }, "./api/template/detach",
            "Detach " + name + " from " + (ruleInfo(rule) || { name: rule }).name);
        return;
    }
    const req = rowRemoveRequest(kind, id, rule);
    if (req) apiPost(req.endpoint, req.params, () => { notify(req.done, true); loadState(); }, "Remove failed");
}

// A part is redrawn only when its HTML changes: the poll renders the page
// every five seconds, and a link the operator has focused with the keyboard
// keeps its focus across an unchanged poll.
function drawIfChanged($el, html) {
    if ($el.data("drawn") === html) return;
    $el.data("drawn", html);
    $el.html(html);
}

// drawIfChanged for a part the operator works in: when the HTML did change,
// the focused control is found again after the redraw by its data-focus key
// (every focusable element the renderers draw carries one). Returns whether it
// drew, so the caller initialises what the new HTML holds. The one
// focus-keeping redraw: the page's parts and the sidebar's (router.js) both
// go through it.
function drawKeepingFocus($el, html) {
    if ($el.data("drawn") === html) return false;
    const active = document.activeElement;
    const focusKey = active && $el[0] && $.contains($el[0], active) ? active.getAttribute("data-focus") : null;
    drawIfChanged($el, html);
    if (focusKey) {
        $el.find("[data-focus]").filter(function () { return this.getAttribute("data-focus") === focusKey; }).first().trigger("focus");
    }
    return true;
}

// The page the route names (router.js shows its parts), the sidebar, and the
// add box's secondary button: what it offers and what it is called.
// The empty state of a section (#rule, #template with no id): nothing to draw
// but the sidebar; syncRoute shows #pageEmpty.
function onEmptySection() {
    return !!currentRoute && (currentRoute.kind === "rule" || currentRoute.kind === "template") && currentRoute.id === null;
}

function renderPage() {
    if (onEmptySection()) {
        renderNav();
        return;
    }
    const onTemplate = !!currentRoute && currentRoute.kind === "template";
    if (onTemplate) {
        renderTemplatePage();
    } else {
        renderRulePage();
    }
    renderNav();
    const tpl = editedTemplate();
    const refs = (onTemplate ? tpl : cfgRule(currentRule)) || {};
    $("#attachSelect > .text").text(attachLabel(onTemplate ? "template" : "rule"));
    populateAttachDropdown(attachChoices(refs, stateTemplates(), stateProviders(), tpl ? tpl.id : null));
    if (currentRoute && currentRoute.kind === "io") renderIOPage();
}

// The template's heading (name, rename, summary, its ⋯) and the rules it
// reaches. The heading is left alone while its menu is open or a rename is in
// progress (templateHeadingBusy): a redraw would close the one and put the
// stored name back over the typed one. force draws it anyway, once: the
// rename's own opening and closing.
function renderTemplatePage(force) {
    const tpl = editedTemplate();
    if (!tpl) {
        // The route names a template the state has not confirmed yet.
        drawIfChanged($("#pageHeading"), renderPageHeading("Template", currentTemplate || "", ""));
        return;
    }
    if (renamingTemplate !== null && renamingTemplate !== tpl.id) renamingTemplate = null;
    const $h = $("#pageHeading");
    const busy = templateHeadingBusy({ menuOpen: $h.find(".rowMenu.active").length > 0, renamingId: renamingTemplate, tplId: tpl.id });
    if (force || !busy) {
        const summary = templateSummary(tpl.id, stateTemplates(), cfgRules(), stateResults(), stateProviders());
        if (drawKeepingFocus($h, renderTemplateHeading(tpl, summary, { renaming: renamingTemplate === tpl.id }))) initRowMenus($h);
    }
    drawKeepingFocus($("#templateReaches"),
        renderReaches(templateReachChips(tpl.id, cfgRules(), stateTemplates(), stateResults(), rulesCache)));
}

function startRename(id) {
    renamingTemplate = id;
    renderTemplatePage(true);
    $("#pageHeading .tplRenameInput").trigger("focus").trigger("select");
}

function endRename() {
    renamingTemplate = null;
    renderTemplatePage();
    $("#pageHeading .tplRenameBtn").trigger("focus");
}

function saveRename() {
    const tpl = editedTemplate();
    const name = String($("#pageHeading .tplRenameInput").val() || "").trim();
    if (!tpl || !name) { notify("Enter a template name", false); return; }
    // Rules reference a template by id: a rename moves no address.
    apiPost("./api/template/rename", { id: tpl.id, name: name }, () => {
        notify("Template renamed", true);
        renamingTemplate = null;
        // The field is gone once the state brings the new name: the focus
        // goes back to the pencil that opened it.
        loadState().done(() => $("#pageHeading .tplRenameBtn").trigger("focus"));
    }, "Rename failed");
}

// Delete is previewed like any template change. A template still in use is
// refused by the preview itself; the refusal, with who uses the template
// linked to their pages, is shown in the dialog. Once it is gone the next
// state answer moves the route to the fallback page.
function deleteTemplate() {
    const tpl = editedTemplate();
    if (!tpl) return;
    previewChange("template_delete", { id: tpl.id }, "./api/template/delete", "Delete template " + tpl.name, null, function (err) {
        // The way out of a refusal: its sources move into every user, then
        // it is deleted. The button opens that preview.
        openDialog("Cannot delete " + tpl.name,
            renderDeleteRefusal(err, templateReferrerItems(tpl.id, cfgRules(), stateTemplates(), rulesCache)),
            "Unpack everywhere and delete", unpackEverywhere, "Close");
    }, err => deleteRefusalToast(err, templateReferrerItems(tpl.id, cfgRules(), stateTemplates(), rulesCache)));
}

// Unpack the template shown into every rule and template that uses it, then
// delete it: previewed, like any template change. Once it is gone the next
// state answer moves the route to the fallback page.
function unpackEverywhere() {
    const tpl = editedTemplate();
    if (!tpl) { closeDialog(); return; }
    const req = unpackAllRequest(tpl);
    previewChange(req.op, req.params, req.endpoint, req.title, null, closeDialog);
}

// The rule's header, its tabs and which tab's pane is shown. Until /api/state
// answers there is nothing to count, so the header holds only the name. The
// count to review comes from the entries view once it has loaded for this
// rule (null until then, which omits it).
function renderRulePage() {
    const info = ruleInfo(currentRule);
    const name = info ? info.name : currentRule;
    const tab = currentRoute && currentRoute.kind === "rule" ? currentRoute.tab : null;
    const toReview = entriesShownFor === currentRule ? entriesToReviewCount(entriesViewCache) : null;
    const summary = ruleHeaderSummary(cfgRule(currentRule), resultFor(currentRule), toReview, stateTemplates());
    drawKeepingFocus($("#pageHeading"), stateCache
        ? renderRuleHeading(name, currentRule, summary, ruleSyncMessages(resultFor(currentRule)))
        : renderPageHeading("Access rule", name, ""));
    drawKeepingFocus($("#ruleTabs"), renderRuleTabs(currentRule, tab, stateCache ? summary.sources : null, toReview));
    const onWhitelist = tab === "whitelist";
    $("#tabSources").toggle(!onWhitelist);
    $("#tabWhitelist").toggle(onWhitelist);
}

// The entries are fetched by the poll (pollTick); a render fetches them only
// when the page's rule is not the one they were last drawn for.
function renderCurrent() {
    renderPage();
    renderStatusMsg();
    if (onEmptySection()) return;
    renderTable();
    if (entriesFetchOnRender(currentRoute, entriesShownFor)) loadEntries();
}

// The entries of the rule in the route are fetched while a rule page is shown,
// on either tab: their count to review is in the header and on the tab badge.
// Never on a template or the settings page (entriesRuleFor). The height
// follows through the existing syncFrameHeight observers.
// entriesShownFor is the rule #entriesBody was last drawn for: on a switch the
// old table is replaced by a placeholder at once, never left under the new
// rule's title until the fetch answers, and the filter goes back to All.
let entriesShownFor = null;
let entriesViewCache = null;     // the last view loaded for entriesShownFor
let entriesFilterChoice = "all"; // the filter the operator picked on this rule
// The stored entries picked for Adopt selected on this rule. It outlives the
// poll's redraws: each answer keeps only the entries still offered
// (adoptSelection), and a rule switch empties it.
let entriesSelection = new Set();
// An adopt-as-static preview is in flight: Adopt and Adopt selected are drawn
// disabled until it answers (drawEntries passes it as busy), so neither a
// double click nor a redraw by the poll can start a second one.
let adoptPreviewInFlight = false;
// Each request is numbered as it is sent; an answer older than the one drawn
// (two in flight, answering out of order) is dropped (entriesAnswerApplies).
let entriesSeq = 0;
let entriesDrawnSeq = 0;
function loadEntries() {
    const rule = entriesRuleFor(currentRoute);
    if (!rule) return;
    if (entriesShownFor !== rule) {
        entriesShownFor = rule;
        entriesViewCache = null;
        entriesFilterChoice = "all";
        entriesSelection = new Set();
        drawIfChanged($("#entriesBody"), renderEntriesLoading());
    }
    const seq = ++entriesSeq;
    const applies = () => entriesAnswerApplies(rule, seq, entriesRuleFor(currentRoute), entriesDrawnSeq);
    apiGet("./api/entries?rule_id=" + encodeURIComponent(rule), function (view) {
        if (!applies()) return;
        entriesDrawnSeq = seq;
        entriesViewCache = view;
        entriesSelection = new Set(adoptSelection(view, entriesSelection));
        drawEntries();
        renderRulePage();
    }, function (err) {
        if (!err || !applies()) return;
        entriesDrawnSeq = seq;
        entriesViewCache = null;
        drawIfChanged($("#entriesBody"), renderEntriesError(err));
        renderRulePage();
    });
}

// The entries view, drawn only when its HTML changes, so an unchanged poll
// leaves the focus, the chosen filter and the picked boxes alone; after a
// redraw the focused control (a filter, a box, Adopt, Release) is found again
// by its data-focus key.
function drawEntries() {
    drawKeepingFocus($("#entriesBody"), renderEntries(entriesViewCache, { filter: entriesFilterChoice, selected: entriesSelection, busy: adoptPreviewInFlight }));
}

function loadRules() {
    return apiGet("./api/rules", function (rules) {
        rulesCache = Array.isArray(rules) ? rules : [];
        syncRoute();
        renderCurrent();
    }, setRulesUnavailable);
}

function loadState() {
    return apiGet("./api/state", function (state) {
        stateCache = state;
        syncSettingsFromState(state);
        // The route is checked against the state on every answer: a template
        // deleted elsewhere, or a missing route on the first answer, moves the
        // page to the fallback, and that page is drawn whole.
        if (syncRoute()) { renderCurrent(); return; }
        // The first paint (loadRules) precedes this answer, so a message that
        // depends on the state — the schema-too-new banner — is drawn here.
        renderPage();
        renderStatusMsg();
        renderTable();
    }, setUnreachable);
}

// The attach control lists the templates and providers the selected rule or
// template does not have yet; the provider registry comes from /api/state, so
// the panel knows no provider by name of its own.
//
// This runs on every 5s poll (loadState), not once at startup, so it cannot
// unconditionally tear the control down and rebuild it: the guard below turns every poll whose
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

    $("#attachMenu").html(choices.length > 0
        ? renderAttachMenu(choices)
        : '<div class="disabled item">Nothing left to attach</div>');

    if (!attachDropdownReady) {
        // A button that opens a menu: picking an item attaches it at once, and
        // the button keeps its own label (a custom action replaces Semantic's,
        // which would write the item's text into the button).
        $("#attachSelect").dropdown({
            action: function (text, value) {
                $("#attachSelect").dropdown("hide");
                attachChoice(value);
            },
        });
        attachDropdownReady = true;
    } else {
        // The menu items changed under an already-initialised dropdown:
        // resync Semantic's internal item list instead of reinitialising,
        // which would reset any menu the operator has open right now.
        $("#attachSelect").dropdown("refresh");
    }
}

// Attaches the "template:<id>" or "provider:<id>" picked in the attach menu to
// the rule or template shown. A provider on a rule is added directly; every
// other attach is previewed first.
function attachChoice(value) {
    if (!value || value.indexOf(":") < 0) return;
    if (!currentTemplate && !currentRule) return;
    const sep = value.indexOf(":");
    const kind = value.slice(0, sep), id = value.slice(sep + 1);
    if (kind === "provider" && !currentTemplate) {
        apiPost("./api/provider/add", { rule_id: currentRule, provider: id },
            () => { notify("Provider added", true); loadState(); }, "Add failed");
        return;
    }
    const target = editedTemplate() ? editedTemplate().name : (ruleInfo(currentRule) || { name: currentRule }).name;
    if (kind === "provider") {
        previewChange("source_add", { template_id: currentTemplate, kind: "provider", value: id }, "./api/source/add",
            "Add " + id + " to " + target);
        return;
    }
    previewChange("attach", $.extend(editTarget(), { id: id }), "./api/template/attach",
        currentTemplate
            ? "Include " + templateName(id, stateTemplates()) + " in " + target
            : "Attach " + templateName(id, stateTemplates()) + " to " + target);
}

// --- the settings page --------------------------------------------------
//
// The page is static HTML; what changes is the fields' values, which are
// outlined while they differ from the stored ones, the unsaved count, and the
// line under each field after a Save. The 5s poll goes through
// settingsAfterPoll: a field the operator changed or is in keeps what is on
// screen. While a Save runs the poll leaves the form alone; the run ends with
// a fresh state.
let settingsInitial = null; // the stored values, from the last state answer
let settingsResults = {};   // field -> what the last Save did with it
let settingsSaving = false;

function settingsEdited() {
    const out = {};
    SETTINGS_FIELDS.forEach(f => { out[f.key] = String($("#" + f.input).val() || ""); });
    return out;
}

function focusedSettingKey() {
    const a = document.activeElement;
    const f = a ? SETTINGS_FIELDS.find(x => x.input === a.id) : null;
    return f ? f.key : null;
}

function setSettingValues(values) {
    SETTINGS_FIELDS.forEach(f => {
        const $el = $("#" + f.input);
        if ($el.val() !== values[f.key]) $el.val(values[f.key]);
    });
}

function syncSettingsFromState(state) {
    if (settingsSaving) return;
    const fresh = settingsFromState(state);
    const r = settingsAfterPoll(settingsInitial || settingsEdited(), settingsEdited(), fresh, focusedSettingKey());
    settingsInitial = r.initial;
    setSettingValues(r.edited);
    renderSettings();
}

function settingsDirtyCount() {
    return settingsInitial ? dirtyFields(settingsInitial, settingsEdited()).length : 0;
}

function renderSettings() {
    const dirty = settingsInitial ? dirtyFields(settingsInitial, settingsEdited()) : [];
    SETTINGS_FIELDS.forEach(f => {
        const $field = $('#pageSettings .settingField[data-field="' + f.key + '"]');
        $field.toggleClass("settingDirty", dirty.includes(f.key));
        const html = settingResultHTML(settingsResults[f.key] || null);
        const $res = $field.find(".settingResult");
        if ($res.data("drawn") !== html) { $res.data("drawn", html); $res.html(html); }
    });
    $("#settingsUnsaved").text(settingsSaving ? "Saving…" : unsavedLabel(dirty.length));
    $("#saveSettingsBtn").prop("disabled", settingsSaving || dirty.length === 0).toggleClass("loading", settingsSaving);
    $("#discardSettingsBtn").prop("disabled", settingsSaving || dirty.length === 0);
}

// Runs the plan through the existing routes, one at a time. A saved field
// becomes the stored value at once, so it stops counting as unsaved even
// before the state answers; a refused one keeps what the operator typed.
function runSettingsSave(plan, edited) {
    settingsSaving = true;
    settingsResults = {};
    renderSettings();
    runSavePlan(plan, function (step, cb) {
        apiPost(step.endpoint, step.payload, function () {
            settingsInitial = Object.assign({}, settingsInitial, { [step.field]: edited[step.field] });
            cb(null);
        }, "Save failed", function (err) { cb(err || "Save failed"); });
    }, function (results) {
        settingsSaving = false;
        results.forEach(r => { settingsResults[r.field] = r; });
        renderSettings();
        if (results.every(r => r.status === "saved")) notify(results.length === 1 ? "Setting saved" : "Settings saved", true);
        loadState();
        // A route change made during the save waited for it: follow it now,
        // through the guard again (a refused field still asks).
        const target = settingsLeaveAfterSave;
        settingsLeaveAfterSave = null;
        if (target !== null && target !== location.hash) location.hash = target;
    });
}

// Never while a save runs: its remaining steps would still send the values
// the form had just been put back from.
function discardSettings() {
    if (!settingsInitial || settingsSaving) return;
    settingsResults = {};
    setSettingValues(settingsInitial);
    renderSettings();
}

// Called by the router before it follows a hash change (a sidebar link, a
// link in a page, the address bar). Leaving the settings page with unsaved
// changes asks first: the hash is put back to the settings page, without a
// history entry, and the dialog offers Stay or Discard; Discard goes on to
// where the operator was going. Nothing is asked when the whole page
// unloads: the sandbox has no modals.
// While a save is in flight the change waits for it (leaveSettingsDecision):
// the hash goes back to the settings page and runSettingsSave follows the
// target once the save has ended.
let settingsLeaveAfterSave = null;
function routeChangeAllowed() {
    const next = parseRoute(location.hash);
    const n = settingsDirtyCount();
    const decision = leaveSettingsDecision(currentRoute, next, n, settingsSaving);
    if (decision === "go") return true;
    const target = location.hash;
    if (window.history && history.replaceState) history.replaceState(null, "", routeHref(currentRoute));
    if (decision === "wait") {
        settingsLeaveAfterSave = target;
        notify("Saving the settings — the page changes once the save ends", true);
        return false;
    }
    openDialog("Leave the settings page?",
        "<p>" + esc(unsavedLabel(n)) + " will be lost. Save them first, or discard them.</p>",
        "Discard", function () {
            discardSettings();
            closeDialog();
            location.hash = target;
        }, "Stay");
    return false;
}

// --- the dialog and previews -------------------------------------------
//
// One dialog for every confirmation, preview and job: dialog.js shows it in
// the band of the frame the operator can see (the frame is floored to the
// panel's height, so a fixed overlay would centre itself far from them), and
// the sandbox (no allow-modals) silently answers confirm() with false.
// Escape and a click on the overlay are Cancel.
let dialogConfirm = null;
let dialogSeq = 0; // which content the dialog shows: a job's poll stops when it changes

function openDialog(title, bodyHTML, confirmLabel, onConfirm, cancelLabel) {
    dialogSeq++;
    $("#dialogTitle").text(title);
    $("#dialogBody").html(bodyHTML);
    dialogConfirm = onConfirm || null;
    $("#dialogConfirmBtn").text(confirmLabel || "Confirm").toggle(!!onConfirm).prop("disabled", false);
    $("#dialogCancelBtn").text(cancelLabel || (onConfirm ? "Cancel" : "Close"));
    showDialog(closeDialog);
}

function closeDialog() {
    dialogSeq++;
    dialogConfirm = null;
    copyFlow = null;
    hideDialog();
    $("#dialogBody").empty();
}

// Every template-target change, attach, detach and template delete goes
// through here: preview first, then confirm with the preview's revision, so
// what is saved is what the operator read. A rule-target single source change
// keeps the direct flow.
// onFail, when given, is called with a refused preview's error (a template
// delete in use shows it in the dialog).
function previewChange(op, params, endpoint, title, done, onFail, toastFor) {
    apiPost("./api/preview", $.extend({ op: op }, params), function (preview) {
        openPreview(op, params, endpoint, title, preview, done);
    }, "Preview failed", onFail, toastFor);
}

function ruleNameOf(id) { const r = ruleInfo(id); return r ? r.name : null; }

// How a preview names rules, templates and providers; op words a copy
// report for the operation it previews.
function previewNames(op) {
    return {
        op: op,
        ruleName: ruleNameOf,
        templateName: id => templateName(id, stateTemplates()),
        providerName: id => providerName(id, stateProviders()),
    };
}

// An attach to a rule can adopt the manual entries equal to the template's
// statics in the same confirmation: api/adopt saves the attach under the
// preview's revision first, then queues the adoption. Any other change, or an
// attach with nothing ticked, is saved as itself.
function openPreview(op, params, endpoint, title, preview, done) {
    const adoption = op === "attach" && params.rule_id ? { templateName: templateName(params.id, stateTemplates()) } : null;
    // Unpack here names where the sources go: the rule, or the parent template.
    const target = params.rule_id ? (ruleNameOf(params.rule_id) || params.rule_id)
        : params.template_id ? templateName(params.template_id, stateTemplates()) : "";
    const intro = op === "unpack" || op === "unpack_all" ? unpackIntro(op, target) : "";
    openDialog(title, intro + renderPreview(preview, $.extend(previewNames(op), { adoption: adoption })), previewConfirmLabel(op), function () {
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

// done receives the answer: Save as template opens the template it made. A
// refusal closes the dialog with the server's words -- a stale revision, or
// manual entries changed since the preview -- and the operator previews again.
function confirmChange(endpoint, params, revision, done) {
    apiPost(endpoint, $.extend({}, params, { revision: revision }), function (resp) {
        closeDialog();
        notify("Saved", true);
        if (done) done(resp);
        loadState();
    }, "Save failed", closeDialog);
}

// Adopt on a static candidate, and Adopt selected: the stored entries ips of
// rule become statics of the rule and the plugin's, in one confirmed step.
// Preview first; Adopt confirms with the preview's revision and the
// fingerprint of the entries it read, then the panel follows the adopt job.
// A refusal is toasted with the server's words. A 409 (the configuration or
// the rule's entries changed since the preview) closes the dialog; any other
// keeps it open, with the notes typed in it, and Adopt usable again. While the
// preview is in flight Adopt and Adopt selected are drawn disabled
// (adoptPreviewInFlight); a refusal, e.g. an entry no longer a candidate, is
// toasted with its reason. The dialog names the duplicate spellings the job
// will remove, read from the view the operator chose from.
function adoptManual(rule, ips) {
    if (adoptPreviewInFlight) return;
    const duplicates = adoptDuplicateSpellings(entriesViewCache, ips);
    adoptPreviewInFlight = true;
    drawEntries();
    const settled = function () {
        adoptPreviewInFlight = false;
        drawEntries();
    };
    apiPost("./api/preview", { op: "adopt_manual", rule_id: rule, cidrs: ips.join(",") }, function (preview) {
        settled();
        const ruleName = ruleNameOf(rule) || rule;
        const added = (preview.copy && preview.copy.added && preview.copy.added.static) || [];
        // Each note input is keyed by the stored form the operator picked.
        const stored = {};
        ((entriesViewCache && entriesViewCache.entries) || []).forEach(e => {
            if (ips.indexOf(e.ip) >= 0 && e.canonical && !(e.canonical in stored)) stored[e.canonical] = e.ip;
        });
        const opts = Object.assign({}, previewNames("adopt_manual"), { duplicates, stored });
        openDialog(adoptManualTitle(ips.length, ruleName), renderAdoptManual(preview, opts), "Adopt", function () {
            apiPost("./api/adopt-manual", { rule_id: rule, cidrs: ips.join(","), revision: preview.revision, entries: preview.entries, notes: adoptNotesJSON() },
                function (resp) {
                    ips.forEach(ip => entriesSelection.delete(ip));
                    loadState();
                    followJob(resp.job, adoptManualTitle(ips.length, ruleName),
                        { ruleName: ruleNameOf, asked: added.map(st => st.cidr) });
                }, "Adopt failed", function (err, status) {
                    // Stale preview: close, the operator starts again. Any
                    // other refusal (a note refused, say) keeps the dialog and
                    // what was typed in it, with Adopt usable again.
                    if (status === 409) { closeDialog(); return; }
                    $("#dialogConfirmBtn").prop("disabled", false);
                });
        });
    }, "Preview failed", settled);
}

// The adopt dialog's note inputs, as the JSON adopt_manual takes: every
// entry's current value, keyed by its stored form. Read when Adopt is
// clicked, so typing never touches the preview.
function adoptNotesJSON() {
    const notes = {};
    $("#dialogBody .adoptNote").each(function () {
        notes[this.getAttribute("data-ip")] = noteText($(this).val());
    });
    return JSON.stringify(notes);
}

// --- the rule's ⋯: copy and save as template (copy.js) ---------------------
//
// One dialog: a picker, Preview, then Confirm. Confirm waits for a preview
// that adds something (copyConfirmable), and any change to the picker takes
// the preview back. The dialog is drawn once on opening; the poll never
// touches #dialogBody, so the picker keeps what the operator chose. copyFlow
// is the dialog's own state, null when another dialog is shown.
let copyFlow = null; // {op, rule, dialog, seq, params, preview}

function openCopyDialog(op) {
    const rule = currentRule;
    const choices = copyPickerChoices(rulesCache, currentRule);
    openDialog(COPY_OPS[op].title, copyDialogHTML(op, choices), COPY_OPS[op].confirm, copyConfirm);
    $("#dialogConfirmBtn").prop("disabled", true);
    copyFlow = { op: op, rule: rule, dialog: dialogSeq, seq: 0, params: null, preview: null };
    $("#dialogBody").find(".copyFrom, .copyName").first().trigger("focus");
}

function copyPicked() {
    return {
        from: String($("#dialogBody .copyFrom").val() || ""),
        name: String($("#dialogBody .copyName").val() || ""),
        withManual: $("#dialogBody .copyWithManual").prop("checked") === true,
    };
}

// A changed choice is a different change: the old preview no longer says
// what Confirm would save.
function copyPickerChanged() {
    if (!copyFlow || copyFlow.dialog !== dialogSeq) return;
    copyFlow.seq++;
    copyFlow.preview = null;
    copyFlow.params = null;
    $("#dialogBody .copyResult").empty();
    $("#dialogConfirmBtn").prop("disabled", true);
}

function copyRunPreview() {
    if (!copyFlow || copyFlow.dialog !== dialogSeq) return;
    const flow = copyFlow;
    const params = copyParams(flow.op, flow.rule, copyPicked());
    if (!params) {
        notify(flow.op === "template_from_rule" ? "Enter a template name" : "Choose a rule", false);
        return;
    }
    copyPickerChanged();
    const seq = flow.seq;
    $("#dialogBody .copyResult").html('<div class="muted">Previewing…</div>');
    apiPost("./api/preview", $.extend({ op: flow.op }, params), function (preview) {
        // An answer to an older choice, or to a dialog since closed, is dropped.
        if (flow !== copyFlow || seq !== copyFlow.seq || flow.dialog !== dialogSeq) return;
        flow.params = params;
        flow.preview = preview;
        $("#dialogBody .copyResult").html(renderPreview(preview, previewNames(flow.op)));
        $("#dialogConfirmBtn").prop("disabled", !copyConfirmable(preview));
    }, "Preview failed", function (err) {
        if (flow !== copyFlow || seq !== copyFlow.seq || flow.dialog !== dialogSeq) return;
        $("#dialogBody .copyResult").html('<div class="ui warning message">' + esc(err) + "</div>");
    });
}

function copyConfirm() {
    const flow = copyFlow;
    if (!flow || !flow.preview || !copyConfirmable(flow.preview)) return;
    const preview = flow.preview;
    const done = flow.op === "template_from_rule"
        // After the state that knows it, or the route would not resolve.
        ? function (resp) { if (resp && resp.id) loadState().done(() => navigateTo({ kind: "template", id: resp.id })); }
        : null;
    confirmChange(COPY_OPS[flow.op].endpoint, copyConfirmParams(flow.params, preview), preview.revision, done);
}

// --- the Import / export page (io.js) ------------------------------------
//
// The poll only refreshes the export's rule picker, and only when its
// choices change and it is not in use. The import's steps live in ioImport
// and are drawn into #importBody on the operator's actions alone, so a poll
// never resets a step or a pick.
function renderIOPage() {
    const $sel = $("#exportRuleSelect");
    if ($sel.is(":focus")) return;
    const html = ruleOptionsHTML(exportRuleChoices(cfgRules(), rulesCache), String($sel.val() || ""), "Choose a rule…");
    drawIfChanged($sel, html);
}

function newImportState() {
    return { step: 1, fileName: "", text: "", info: null, scope: "", fromRule: "", target: "", withSettings: false,
        directTemplates: [], preview: null, params: null, error: "", busy: false, seq: 0 };
}
let ioImport = newImportState();

// What step 2 offers as targets: this instance's rules, as Zoraxy lists them.
function importTargets() {
    return rulesCache.map(r => ({ id: r.id, name: r.name || r.id }));
}

function drawImport() {
    const ctx = $.extend({ targets: importTargets() }, previewNames("import"));
    drawKeepingFocus($("#importSteps"), renderImportSteps(ioImport));
    drawKeepingFocus($("#importBody"), renderImportBody(ioImport, ctx));
}

// Back to step 1, with a message when there is one to say (a refusal, a 409).
// Every caller is the operator's own action on this page (or its answer):
// the control that had the focus is gone with its step, so the focus goes to
// Choose a file, where the message is. A hidden page takes no focus.
function importRestart(err) {
    const seq = ioImport.seq + 1;
    ioImport = newImportState();
    ioImport.seq = seq;
    ioImport.error = err || "";
    drawImport();
    $("#importBody .importChooseBtn:visible").trigger("focus");
}

// Step 1: the file. One too large is refused before it is read; one that is
// not an export at all, as soon as it is.
function importFilePicked(file) {
    if (!file) return;
    const refusal = importFileRefusal(file.size);
    if (refusal) { importRestart(refusal); return; }
    const seq = ++ioImport.seq;
    const reader = new FileReader();
    reader.onerror = function () { if (seq === ioImport.seq) importRestart("the file could not be read"); };
    reader.onabort = function () { if (seq === ioImport.seq) importRestart("reading the file was interrupted"); };
    reader.onload = function () {
        if (seq !== ioImport.seq) return;
        const text = String(reader.result);
        const info = readImportInfo(text);
        if (info.error) { importRestart(info.error); return; }
        ioImport = $.extend(newImportState(), {
            seq: seq, step: 2, fileName: file.name, text: text, info: info,
            // A file of one rule is most likely meant as that rule.
            scope: info.scope === "rule" && info.rules.length > 0 ? "rule" : "templates",
            fromRule: info.rules.length === 1 ? info.rules[0].id : "",
        });
        drawImport();
    };
    reader.readAsText(file);
}

// A changed pick in step 2 is a different import: its preview, if any, is gone.
function importPicked() {
    const $b = $("#importBody");
    const picks = {
        scope: String($b.find(".importScope:checked").val() || ioImport.scope),
        withSettings: $b.find(".importWithSettings").prop("checked") === true,
    };
    if ($b.find(".importFromRule").length) picks.fromRule = String($b.find(".importFromRule").val() || "");
    if ($b.find(".importTarget").length) picks.target = String($b.find(".importTarget").val() || "");
    // A new seq: a preview still in flight for the old picks is dropped.
    ioImport = importPick(ioImport, picks);
    drawImport();
}

// Step 2 → 3: the preview, which writes nothing. The pickers are disabled
// while it runs, and any pick, Back or new file bumps the seq
// (importPick, importBack, importRestart), so an answer to an older choice
// is dropped (importPreviewAnswer). The review and Import use the params the
// preview was taken with.
function importRunPreview() {
    const start = importPreviewStart(ioImport);
    if (!start) return;
    const seq = start.seq, params = start.params;
    ioImport = start.st;
    drawImport();
    apiPost("./api/import/preview", importFormData(params, ioImport.text), function (preview) {
        if (seq !== ioImport.seq) return;
        ioImport = importPreviewAnswer(ioImport, seq, params, preview,
            params.scope === "rule" ? fileRuleTemplates(ioImport.text, params.from_rule) : []);
        drawImport();
        const $go = $("#importBody .importConfirmBtn:enabled");
        ($go.length ? $go : $("#importBody .importBackBtn")).first().trigger("focus");
    }, "Preview failed", function (err) {
        if (seq !== ioImport.seq) return;
        ioImport.busy = false;
        ioImport.error = err || "Preview failed";
        drawImport();
    });
}

// Step 3: Import, bound to the preview's revision and to the hash of the file
// it analysed. A 409 (the configuration or the file changed since the
// preview) goes back to step 1 with its words; any other refusal stays on
// the review, and Import can be pressed again.
function importConfirm() {
    const preview = ioImport.preview;
    if (!preview || !importChanges(preview) || ioImport.busy) return;
    const seq = ++ioImport.seq;
    ioImport.busy = true;
    drawImport();
    apiPost("./api/import", importFormData(importConfirmParams(ioImport.params, preview), ioImport.text), function () {
        if (seq !== ioImport.seq) return;
        notify("Imported", true);
        importRestart("");
        loadRules();
        loadState();
    }, "Import failed", function (err, status) {
        if (seq !== ioImport.seq) return;
        if (status === 409) { importRestart(err); return; }
        ioImport.busy = false;
        ioImport.error = err || "Import failed";
        drawImport();
    });
}

// Never while a request runs (Back is disabled then): an Import's answer,
// success or 409, would be dropped unseen.
function importBack() {
    if (ioImport.busy) return;
    if (ioImport.step <= 2) { importRestart(""); return; }
    ioImport.seq++;
    ioImport.step = 2;
    ioImport.preview = null;
    ioImport.params = null;
    ioImport.busy = false;
    ioImport.error = "";
    drawImport();
}

$(function () {
    // One field for FQDNs and static addresses. classifySource picks the
    // route; the server validates, so anything it refuses comes back with its
    // own message. A template target is previewed first, as before.
    $("#sourceInput").on("input", function () {
        $("#sourceNoteInput").prop("disabled", !noteEnabled($(this).val()));
    });

    $("#addSourceBtn").on("click", function () {
        const value = $("#sourceInput").val().trim();
        const req = addRequest(value, $("#sourceNoteInput").val(), editTarget());
        if (!req) { notify("Enter a hostname, an address or a CIDR", false); return; }
        const clear = () => {
            $("#sourceInput").val("");
            $("#sourceNoteInput").val("").prop("disabled", true);
        };
        if (req.preview) {
            previewChange(req.op, req.params, req.endpoint, "Add " + value + " to " + (editedTemplate() || { name: currentTemplate }).name, clear);
            return;
        }
        apiPost(req.endpoint, req.params, resp => {
            clear();
            // The server stores a static address in canonical form; say so
            // when it is not what was typed, or the row would look like a
            // different entry.
            notify(req.params.cidr
                ? (resp && resp.cidr && resp.cidr !== value ? "saved as " + resp.cidr : "Static address added")
                : "FQDN added", true);
            loadState();
        }, "Add failed");
    });

    $("#sourceInput, #sourceNoteInput").on("keydown", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); $("#addSourceBtn").trigger("click"); }
    });

    $("#howtoBtn").on("click", function () {
        openDialog("How the sync works", renderHowto(), null, null);
    });

    // A template row's disclosure: its sources, indented under it.
    $("#fqdnTable").on("click", ".tplToggle", function () {
        const key = currentRule + "\u0000" + $(this).attr("data-id");
        if (expandedTemplates.has(key)) expandedTemplates.delete(key); else expandedTemplates.add(key);
        renderTable();
    });

    // --- the settings page (settings.js) ---
    // One Save: the changed fields, through their own routes, in page order.
    // Clearing a non-empty never-authorise list is the only change here that
    // can turn an access-control protection off: it authorises every resolved
    // address, sentinels included. It is confirmed in the dialog first (not
    // with confirm(): the sandboxed frame has no allow-modals, so confirm()
    // answered false and the list could never be cleared at all).
    $("#saveSettingsBtn").on("click", function () {
        if (settingsSaving || !settingsInitial) return;
        const edited = settingsEdited();
        const plan = savePlan(settingsInitial, edited);
        if (plan.length === 0) return;
        const stored = (stateCache && stateCache.unroutable_cidrs) || [];
        if (plan.some(step => step.field === "unroutable") && clearingUnroutableNeedsConfirmation(stored, edited.unroutable)) {
            openDialog("Clear the never-authorise list?",
                "<p>This clears the never-authorise list. Every address a name resolves to and every range a provider publishes, " +
                "sentinel addresses like 192.0.2.1 included, will be authorised.</p>", "Clear the list",
                function () { closeDialog(); runSettingsSave(plan, edited); });
            return;
        }
        runSettingsSave(plan, edited);
    });

    $("#discardSettingsBtn").on("click", discardSettings);

    // An edit clears what the last Save said about that field.
    $("#pageSettings").on("input", "input, textarea", function () {
        const f = SETTINGS_FIELDS.find(x => x.input === this.id);
        if (f) delete settingsResults[f.key];
        renderSettings();
    });

    // The long help of a field, in the dialog.
    $("#pageSettings").on("click", ".settingMore", function (ev) {
        ev.preventDefault();
        const key = $(this).attr("data-help");
        const help = SETTINGS_HELP[key];
        if (help) openDialog(help.title, settingHelpHTML(key), null, null);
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
        const merged = withBuiltInRanges($("#unroutableInput").val(), defaults);
        $("#unroutableInput").val(merged.value).trigger("input");
        notify(merged.added === 0
            ? "The built-in ranges were already in the list"
            : "Built-in ranges filled in — review, then Save", true);
    });

    // --- templates ---
    // A template is opened from the sidebar, which links to its route.
    $("#newTemplateBtn").on("click", function () {
        const name = $("#newTemplateInput").val().trim();
        if (!name) { notify("Enter a template name", false); return; }
        // Creating an empty template changes no whitelist: no preview.
        apiPost("./api/template/create", { name: name }, resp => {
            $("#newTemplateInput").val("");
            showNewTemplateForm(false);
            notify("Template created", true);
            // After the state that knows it, or the route would not resolve.
            loadState().done(() => { if (resp && resp.id) navigateTo({ kind: "template", id: resp.id }); });
        }, "Create failed");
    });

    // The template's name, edited in its heading: the pencil (or Rename in
    // its ⋯) opens the field, Save or Enter renames, Cancel or Escape puts
    // the name back.
    $("#pageHeading").on("click", ".tplRenameBtn", function () {
        if (currentTemplate) startRename(currentTemplate);
    });
    $("#pageHeading").on("click", ".tplRenameSave", saveRename);
    $("#pageHeading").on("click", ".tplRenameCancel", endRename);
    $("#pageHeading").on("keydown", ".tplRenameInput", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); saveRename(); }
        if (ev.key === "Escape") { ev.preventDefault(); endRename(); }
    });

    // A link in the dialog (a refused delete names who uses the template)
    // goes to that page, and the dialog is done.
    $("#dialogBody").on("click", "a[href^='#']", closeDialog);

    // The copy dialogs' picker (copy.js copyDialogHTML).
    $("#dialogBody").on("change input", ".copyFrom, .copyName, .copyWithManual", copyPickerChanged);
    $("#dialogBody").on("click", ".copyPreviewBtn", copyRunPreview);
    $("#dialogBody").on("keydown", ".copyName", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); copyRunPreview(); }
    });

    // The rule's ⋯ in the header: drawn once, opened and answered like a
    // row's ⋯ (initRowMenus, rowMenuChoice).
    $("#ruleMenuSlot").html(ruleMenuHTML());
    initRowMenus($("#ruleMenuSlot"));

    $("#dialogConfirmBtn").on("click", function () {
        if (!dialogConfirm) return;
        // One confirmation per preview: a double click must not send it twice.
        $(this).prop("disabled", true);
        dialogConfirm();
    });
    $("#dialogCancelBtn").on("click", closeDialog);

    // The filter of the effective whitelist: client-side over the loaded view.
    $("#entriesBody").on("click", "[data-filter]", function () {
        entriesFilterChoice = $(this).attr("data-filter");
        drawEntries();
    });

    // Adopt and Release in the rule view: each queues a job on the sync loop.
    // Adopt names the stored spelling clicked (keep), so the job keeps it;
    // when the job will also delete other spellings of the address, Adopt
    // asks first (plainAdoptDialog), else it is one click.
    $("#entriesBody").on("click", ".adoptBtn, .releaseBtn", function () {
        const adopt = $(this).hasClass("adoptBtn");
        const cidr = $(this).attr("data-cidr");
        const ip = $(this).attr("data-ip") || cidr;
        const rule = entriesShownFor;
        const title = (adopt ? "Adopt " : "Release ") + cidr + " on " + (ruleNameOf(rule) || rule);
        const $btn = $(this);
        // Re-enabled on a refusal, so the operator can try again; on success
        // the next repaint of the view replaces the button anyway.
        const send = function () {
            $btn.prop("disabled", true);
            apiPost(adopt ? "./api/adopt" : "./api/release", adopt ? { rule_id: rule, cidrs: cidr, keep: ip } : { rule_id: rule, cidrs: cidr },
                resp => followJob(resp.job, title, { ruleName: ruleNameOf, asked: [cidr] }),
                adopt ? "Adopt failed" : "Release failed",
                () => { $btn.prop("disabled", false); if (ask) closeDialog(); });
        };
        const ask = adopt ? plainAdoptDialog(cidr, adoptDuplicateSpellings(entriesViewCache, [ip])) : null;
        if (ask) openDialog(title, ask, "Adopt", send); else send();
    });

    // Adopt on a static candidate, and the boxes that pick candidates for
    // Adopt selected (adoptManual).
    $("#entriesBody").on("change", ".adoptPick", function () {
        const ip = $(this).attr("data-ip");
        if (this.checked) entriesSelection.add(ip); else entriesSelection.delete(ip);
        drawEntries();
    });
    // Both are drawn disabled until the preview answers (adoptManual): a
    // double click previews once, and a dialog cancelled leaves them usable.
    $("#entriesBody").on("click", ".adoptNewBtn", function () {
        adoptManual(entriesShownFor, [$(this).attr("data-ip")]);
    });
    $("#entriesBody").on("click", ".adoptSelectedBtn", function () {
        const ips = adoptSelection(entriesViewCache, entriesSelection);
        if (ips.length === 0) return;
        adoptManual(entriesShownFor, ips);
    });

    $("#prepareRollbackBtn").on("click", function () {
        openDialog("Prepare a rollback to v1.2.x", renderRollbackConfirm(), "Prepare rollback", function () {
            apiPost("./api/prepare-rollback", {},
                resp => followJob(resp.job, "Prepare rollback to v1.2.x", { ruleName: ruleNameOf }),
                "Prepare rollback failed", closeDialog);
        });
    });

    // Remember which address lists are open, so a redraw restores them; the
    // redraw that follows at once makes the drawn HTML say so too, or the next
    // changed poll would find it stale. "toggle" does not bubble, hence the
    // capture phase.
    const rememberAddrs = function (ev) {
        const el = ev.target;
        if (!el.classList || !el.classList.contains("addrs")) return;
        const key = el.getAttribute("data-key");
        if (el.open) { expandedSources.add(key); } else { expandedSources.delete(key); }
        renderTable();
    };
    document.getElementById("fqdnTable").addEventListener("toggle", rememberAddrs, true);
    document.getElementById("templateTable").addEventListener("toggle", rememberAddrs, true);

    // A static's note, edited in its row: Save or Enter posts it, Cancel or
    // Escape puts the stored note back.
    $("#fqdnTable, #templateTable").on("click", ".noteSave", function () { saveNoteEdit($(this).closest(".noteEditor")); });
    $("#fqdnTable, #templateTable").on("click", ".noteCancel", function () { endNoteEdit($(this).attr("data-cidr")); });
    $("#fqdnTable, #templateTable").on("keydown", ".noteInput", function (ev) {
        const act = noteEditorKey(ev.key);
        if (act === "save") { ev.preventDefault(); saveNoteEdit($(this).closest(".noteEditor")); }
        if (act === "cancel") { ev.preventDefault(); endNoteEdit($(this).attr("data-cidr")); }
    });

    $("#refreshBtn").on("click", function () {
        // /api/refresh has no application error path of its own — it always
        // answers 200. What it can still hit is an unreachable plugin or an
        // expired session, and apiPost is what notices those.
        apiPost("./api/refresh", {},
            () => { notify("Refresh triggered", true); loadRules(); setTimeout(loadState, 600); }, "Refresh failed");
    });

    // The Import / export page (io.js).
    $("#exportAllBtn").on("click", function () { ioDownload(exportURL("all")); });
    $("#exportTemplatesBtn").on("click", function () { ioDownload(exportURL("templates")); });
    $("#exportRuleToggle").on("click", function () {
        const open = !$("#exportRuleForm").is(":visible");
        $("#exportRuleForm").toggle(open);
        $(this).attr("aria-expanded", open ? "true" : "false");
        if (open) { renderIOPage(); $("#exportRuleSelect").trigger("focus"); }
    });
    $("#exportRuleBtn").on("click", function () {
        const id = String($("#exportRuleSelect").val() || "");
        if (!id) { notify("Choose a rule", false); return; }
        ioDownload(exportURL("rule", { rule_id: id }));
    });
    $("#importBody").on("click", ".importChooseBtn", function () { $("#importFileInput").trigger("click"); });
    $("#importFileInput").on("change", function () {
        const file = this.files && this.files[0];
        // Cleared, so choosing the same file again still fires a change.
        this.value = "";
        importFilePicked(file);
    });
    $("#importBody").on("change", ".importScope, .importFromRule, .importTarget, .importWithSettings", importPicked);
    $("#importBody").on("click", ".importPreviewBtn", importRunPreview);
    $("#importBody").on("click", ".importConfirmBtn", importConfirm);
    $("#importBody").on("click", ".importBackBtn", importBack);
    drawImport();

    startRouter();
    loadRules().always(loadState);
    setInterval(pollTick, 5000);
    startFrameHeightSync();
    startTableScrollMarks();
});

// The poll: the state, and the entries of the rule on screen (none on a
// template or the settings page), one fetch of each per cycle.
function pollTick() {
    loadState();
    loadEntries();
}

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

// A table scrolls sideways inside its own box (.tableScroll), and only while
// it is wider than the box: a box that scrolls also clips, and a row's ⋯ menu
// opens below its row, so a box that fits stays unclipped.
function markScrollingTables() {
    document.querySelectorAll(".tableScroll").forEach(function (box) {
        const table = box.querySelector("table");
        box.classList.toggle("overflowing", !!table && table.scrollWidth > box.clientWidth + 1);
    });
}

// Re-measured when a page or a tab is drawn or shown (the router shows them
// through their style attribute) and when the frame is resized.
function startTableScrollMarks() {
    let queued = false;
    const queue = function () {
        if (queued) return;
        queued = true;
        requestAnimationFrame(function () { queued = false; markScrollingTables(); });
    };
    const main = document.getElementById("pageMain");
    if (main && window.MutationObserver) {
        new MutationObserver(queue).observe(main, { childList: true, subtree: true, attributes: true, attributeFilter: ["style"] });
    }
    window.addEventListener("resize", queue);
    queue();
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
