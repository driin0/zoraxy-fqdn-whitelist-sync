// FQDN Whitelist Sync — GUI logic.
// Native-Zoraxy look: navigation sidebar (nav.js, router.js) + per-rule sources table (sources.js).
// GETs use plain $.getJSON; POSTs use $.cjax (CSRF token from the meta tag).
// $.cjax fires the request but returns nothing, so success/error handlers go
// inside the payload. Chaining .done()/.fail() onto it throws a TypeError
// before either is registered: the write still reaches the server and the 5s
// poll repaints the panel, so only the reporting is lost — silently, which is
// worse. Guarded by TestPanelDoesNotChainOnCjax.

let rulesLoaded = false; // /api/rules has answered once: rulesCache is Zoraxy's list
let rulesCache = [];   // Zoraxy access rules, as /api/rules gives them
let rulesRun = null;   // the cycle (last_run) the rule list was read after; null until the first state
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
// toastFor, when given, maps the error and its HTTP status to the text the
// toast shows (a refused delete names rules, not their ids), or to null for no
// toast at all: the caller shows the error itself (a refused setting, under
// its field; a refused delete, in its dialog).
function apiPost(url, data, onOk, failMsg, onFail, toastFor) {
    const say = (err, status) => {
        const text = toastFor ? toastFor(err, status) : err;
        if (text !== null) notify(err === "no answer from the plugin" ? failMsg : text, false);
    };
    $.cjax($.extend({
        url: url, method: "POST",
        success: function (resp) {
            const err = apiError(resp);
            if (err) { say(err, 200); if (onFail) onFail(err, 200); return; }
            onOk(resp);
        },
        error: function (xhr, textStatus) {
            const err = apiErrorFromXHR(xhr, textStatus);
            const status = xhr ? xhr.status : 0;
            say(err, status);
            if (onFail) onFail(err, status);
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
    // Priority and wording: rulepage.js statusMessage; drawing, so that the
    // missing rule's banner survives any other message: applyStatusMessage.
    const onRulePage = !(currentRoute && (currentRoute.kind !== "rule" || currentRoute.id === null));
    const info = ruleInfo(currentRule);
    const cfg = cfgRule(currentRule);
    applyStatusMessage($("#syncStatusMsg"), statusMessage({
        unreachable: unreachable, sessionExpired: unreachable === SESSION_EXPIRED,
        schemaTooNew: !!(stateCache && stateCache.schema_too_new), rulesUnavailable: rulesUnavailable,
        onRulePage: onRulePage, ruleKnown: !!info, whitelistEnabled: !!(info && info.whitelist_enabled),
        missing: !info && cfg ? { sources: ruleHeaderSummary(cfg, null, null, stateTemplates()).sources } : null,
    }), drawKeepingFocus);
}

// Which address lists the operator has opened. The table is redrawn whenever
// the poll brings a change, so without this a list opened by hand would snap
// shut while being read.
const expandedSources = new Set();
// Which template rows are expanded, per rule (rule id, NUL, template id).
const expandedTemplates = new Set();

// --- the selection of each table (selection.js) ---
// One selection per table, belonging to the owner whose rows it lists: the
// rule, the template, the rule whose entries are shown. Asked for another
// owner (a switch of rule or template), it starts empty. The poll keeps it:
// each load prunes it against the fresh rows, and the rows redraw with it.
const tableSel = {
    rule: { owner: null, s: selNew() },
    template: { owner: null, s: selNew() },
    entries: { owner: null, s: selNew() },
};

function selOf(table, owner) {
    const t = tableSel[table];
    if (t.owner !== owner) { t.owner = owner; selClear(t.s); }
    return t.s;
}

// The selection of a table and the rows it walks, as the table shows them;
// null when the table has nothing on screen.
function selContext(table) {
    if (table === "rule") return { sel: selOf("rule", currentRule), rows: sourceSelRows(cfgRule(currentRule)) };
    if (table === "template") {
        const tpl = editedTemplate();
        return tpl ? { sel: selOf("template", currentTemplate), rows: sourceSelRows(tpl) } : null;
    }
    if (table === "entries") {
        // One spelling per address: the rows follow the selection, and after
        // select all or a shift range the normaliser keeps one (entries.js).
        if (!entriesViewCache) return null;
        const sel = selOf("entries", entriesShownFor);
        return { sel: sel, rows: entriesSelRows(entriesViewCache, entriesFilterChoice, sel.keys),
            after: s => entriesSelNormalise(s, entriesViewCache) };
    }
    // The pick lists (copy.js): the copy dialog's, and the import review's.
    if (table === "pick") {
        return copyFlow && copyFlow.pick && copyFlow.dialog === dialogSeq ? { sel: copyFlow.pick.sel, rows: pickRows(copyFlow.pick.items) } : null;
    }
    if (table === "importpick") {
        return ioImport.pick && ioImport.step === 3 ? { sel: ioImport.pick.sel, rows: pickRows(ioImport.pick.items) } : null;
    }
    return null;
}

// The bar and the header box of a sources table: their own elements, drawn
// whatever holds the rows back (an open menu, a note being typed), so a
// selection never waits for the poll and never holds the rows back either.
const SEL_SLOTS = {
    rule: { bar: "#fqdnSelBar", head: "#fqdnSelHead" },
    template: { bar: "#templateSelBar", head: "#templateSelHead" },
};

function drawSelChrome(table, sel, rows) {
    const slots = SEL_SLOTS[table];
    drawKeepingFocus($(slots.bar), selBarHTML(table, sel.keys.size, selHidden(sel, rows), sourcesSelActions(canMoveFrom(table)), !rows.some(r => r.selectable)));
    drawKeepingFocus($(slots.head), selHeaderHTML(table, selHeaderState(sel, rows), !rows.some(r => r.selectable)));
    markIndeterminate($(slots.head));
}

// HTML has no attribute for a box's third state: the header box asks for it
// with data-indeterminate, and it is set here after every draw.
function markIndeterminate($el) {
    $el.find("input[data-indeterminate]").prop("indeterminate", true);
}

// After a click the table is redrawn; the boxes are then set from the model
// once more, after the click's own default has been undone, so a table whose
// rows are held back (busy) still shows what is selected.
function redrawSelection(table) {
    if (table === "entries") drawEntries();
    else if (table === "pick") copyPickChanged();
    else if (table === "importpick") importPickToggled();
    else renderTable();
    setTimeout(function () { syncSelBoxes(table); }, 0);
}

function syncSelBoxes(table) {
    const ctx = selContext(table);
    if (!ctx) return;
    $(".selHit").filter(function () { return this.getAttribute("data-sel") === table; }).each(function () {
        const input = $(this).find("input")[0];
        if (!input) return;
        if (this.getAttribute("data-all") === "true") {
            const state = selHeaderState(ctx.sel, ctx.rows);
            input.checked = state === "all";
            input.indeterminate = state === "some";
        } else {
            input.checked = ctx.sel.keys.has(this.getAttribute("data-key"));
        }
    });
}

// focusSelBox gives the focus to the box drawn with this data-focus key,
// unless it already has it.
function focusSelBox(key) {
    if (!key) return;
    const $box = $("[data-focus]").filter(function () { return this.getAttribute("data-focus") === key; }).first();
    if ($box.length > 0 && document.activeElement !== $box[0]) $box.trigger("focus");
}

// toHeader: the focus goes to the table's header box afterwards (Clear, which
// the redraw takes away). Otherwise only a focus the redraw lost goes there.
function clearSelection(table, toHeader) {
    const ctx = selContext(table);
    if (!ctx) return;
    selClear(ctx.sel);
    redrawSelection(table);
    const active = document.activeElement;
    if (toHeader || !active || active === document.body || !document.contains(active)) {
        $("[data-focus]").filter(function () { return this.getAttribute("data-focus") === "sel:" + table + ":*"; }).first().trigger("focus");
    }
}

// Esc empties the selection of the table holding the focus, unless it is
// meant for something open: the dialog, a row menu, a note being edited.
function escClearsSelection(ev) {
    // An Escape that ends an IME composition drops the composed text only.
    if (ev.key !== "Escape" || ev.isDefaultPrevented() || keyComposing(ev)) return;
    if (dialogState.isOpen() || $(".rowMenu.active").length > 0) return;
    if ($(ev.target).closest(".rowMenu, .noteEditor, .dropdown").length > 0) return;
    const $box = $(document.activeElement).closest("[data-sel-table]");
    if ($box.length === 0) return;
    clearSelection($box.attr("data-sel-table"));
}

// The bar's actions. A sources table's add or move the selected sources to a
// template, or remove them, each in one dialog and one change; the effective
// whitelist's Adopt is the adopt-as-static flow with every selected entry the
// view still offers, hidden by the filter or not.
function selAction(table, act) {
    if (table === "rule" || table === "template") {
        const ctx = selContext(table);
        if (!ctx || ctx.sel.keys.size === 0) return;
        const keys = Array.from(ctx.sel.keys);
        if (act === "add_to_template") openToTemplate("add", table, keys);
        else if (act === "move_to_template" && canMoveFrom(table)) openToTemplate("move", table, keys);
        else if (act === "remove") openRemove(table, keys);
        return;
    }
    if (table !== "entries" || act !== "adopt") return;
    const keys = selOf("entries", entriesShownFor).keys;
    if (adoptSelection(entriesViewCache, keys).length === 0) return;
    adoptManual(entriesShownFor, adoptSelection(entriesViewCache, keys));
}

// The sources table (sources.js), drawn only when its HTML changes, so an
// unchanged poll leaves the focus, an opened address list and an expanded
// template row alone. An open row menu is the operator in the middle of a
// choice, perhaps confirming a removal: a redraw would close it, so the
// drawing waits for the next poll. The focused control is found again after
// a redraw by its data-focus key. The selection's bar and header box are
// drawn first, whatever holds the rows back.
function renderTable(force) {
    if (currentRoute && currentRoute.kind === "template") {
        renderTemplateTable(force);
        return;
    }
    const $t = $("#fqdnTable");
    const sel = selOf("rule", currentRule);
    const selRows = sourceSelRows(cfgRule(currentRule));
    if (stateCache) selPrune(sel, selRows.filter(r => r.selectable).map(r => r.key));
    drawSelChrome("rule", sel, selRows);
    if (!force && tableBusy({ menuOpen: $t.find(".rowMenu.active").length > 0, noteEditing: noteEditingKey() })) return;
    const prefix = currentRule + "\u0000";
    const openTemplates = new Set(Array.from(expandedTemplates)
        .filter(k => k.indexOf(prefix) === 0).map(k => k.slice(prefix.length)));
    const model = sourcesTableModel(cfgRule(currentRule), resultFor(currentRule), stateTemplates(), stateProviders());
    const html = renderSourcesTable(model, { expanded: expandedSources, expandedTemplates: openTemplates, unreachable: !!unreachable, noteEditing: noteEditingKey(), selected: sel.keys });
    if (drawKeepingFocus($t, html)) initRowMenus($t);
}

// The template page's sources table, under the same rules as the rule's: drawn
// only when its HTML changes, never while one of its menus is open, the focus
// found again by its data-focus key, the selection's bar and header box drawn
// first. Addresses are those of the rules the template reaches.
function renderTemplateTable(force) {
    const tpl = editedTemplate();
    const $t = $("#templateTable");
    // Not confirmed by the state yet: no rows, rather than another page's,
    // and no selection bar or header box an earlier template page drew.
    if (!tpl) {
        drawIfChanged($t, "");
        drawIfChanged($(SEL_SLOTS.template.bar), "");
        drawIfChanged($(SEL_SLOTS.template.head), "");
        return;
    }
    const sel = selOf("template", currentTemplate);
    const selRows = sourceSelRows(tpl);
    selPrune(sel, selRows.filter(r => r.selectable).map(r => r.key));
    drawSelChrome("template", sel, selRows);
    if (!force && tableBusy({ menuOpen: $t.find(".rowMenu.active").length > 0, noteEditing: noteEditingKey() })) return;
    const results = reachedResults(tpl.id, cfgRules(), stateTemplates(), stateResults());
    const html = renderTemplateSourcesTable(templatePageModel(tpl, stateTemplates(), stateProviders(), results), { expanded: expandedSources, noteEditing: noteEditingKey(), selected: sel.keys });
    if (drawKeepingFocus($t, html)) initRowMenus($t);
}

// --- editing a source's note ---
// The FQDN or static whose note is open in the table: {rule, template, kind,
// value}, one of rule/template set, the page it belongs to. It ends with the page: a route
// change to any other page clears it (router.js syncRoute, through
// noteEditingAfterRoute), so coming back does not find it open, and the
// table is not busy meanwhile.
let noteEditing = null;

function noteEditingKey() {
    noteEditing = noteEditingAfterRoute(noteEditing, currentRoute);
    return noteEditing ? sourceSelKey(noteEditing.kind, noteEditing.value) : null;
}

function noteTable() { return $(currentRoute && currentRoute.kind === "template" ? "#templateTable" : "#fqdnTable"); }

// The stored note of a source the current page owns; null when it has none by
// that kind and value.
function storedNote(kind, value) {
    const owner = currentRoute && currentRoute.kind === "template" ? editedTemplate() : cfgRule(currentRule);
    const s = kind === "fqdn" ? ((owner && owner.fqdns) || []).find(x => x.name === value)
        : kind === "static" ? ((owner && owner.static) || []).find(x => x.cidr === value) : null;
    return s ? s.note || "" : null;
}

function startNoteEdit(kind, value) {
    if (storedNote(kind, value) === null) return;
    noteEditing = currentRoute && currentRoute.kind === "template"
        ? { template: currentTemplate, kind: kind, value: value } : { rule: currentRule, kind: kind, value: value };
    renderTable(true);
    noteTable().find(".noteInput").first().trigger("focus").trigger("select");
}

// Closes the editor and gives the focus back to the ⋯ of its row (key, its
// sourceSelKey).
function endNoteEdit(key) {
    noteEditing = null;
    renderTable(true);
    noteTable().find("[data-focus]").filter(function () { return this.getAttribute("data-focus") === "menu:" + key; }).first().trigger("focus");
}

// Posts the note through the existing endpoint. On failure the input stays,
// with what was typed, and the toast carries the server's message.
let noteSaving = false; // a Save is in flight: Enter then a click must not post twice

function saveNoteEdit($row) {
    if (!noteEditing || noteSaving) return;
    noteSaving = true;
    const ed = noteEditing;
    const params = ed.template ? { template_id: ed.template } : { rule_id: ed.rule };
    params.kind = ed.kind;
    params.value = ed.value;
    params.note = noteText($row.find(".noteInput").first().val());
    apiPost("./api/source/note", params, () => {
        notify("Note saved", true);
        noteSaving = false;
        // Another row's note may have been opened while this one was being
        // saved: that editor is not this save's to close.
        if (noteEditing === ed) noteEditing = null;
        // Closed after the reload whatever it answers: a failed GET must not
        // leave a stale editor behind.
        loadState().always(() => { if (!noteEditing) endNoteEdit(sourceSelKey(ed.kind, ed.value)); });
    }, "Saving the note failed", () => { noteSaving = false; });
}

// One current item in a menu: the item under the pointer becomes the one
// the keyboard's arrows move from (Fomantic's .selected), so the menu never
// shows two items as current.
$(document).on("mouseenter", ".ui.dropdown > .menu > .item:not(.disabled)", function () {
    $(this).addClass("selected").siblings(".item.selected").removeClass("selected");
});

// Each row's ⋯ is a Semantic dropdown. Every item closes it: Remove and
// Detach ask in the panel's dialog (rowMenuPick), never inside the menu.
function initRowMenus($t) {
    $t.find(".rowMenu").each(function () {
        const $dd = $(this);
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
        initMenuAria($dd);
        $dd.dropdown({
            context: $box.length ? $box : window,
            action: function (text, value) { rowMenuChoice($dd, value); },
            // The dialog gives the focus back to the ⋯ that opened it; opening
            // on focus would reopen the menu then, and an open menu holds off
            // every redraw of its table or heading. Enter, Space and the
            // arrow keys still open it.
            showOnFocus: false,
            // An arrow moves the highlight and picks nothing (selects.js).
            selectOnKeydown: false,
            // Opened from the keyboard, Enter acts on the first item at once:
            // always the first, not the one the last opening ended on, which
            // could be Remove.
            onShow: function () {
                $dd.find(".menu .item.selected").removeClass("selected");
                $dd.find(".menu .item:not(.disabled)").first().addClass("selected");
                menuAriaOpen($dd);
            },
            onHide: function () { menuAriaClosed($dd); },
        });
    });
}

function rowMenuChoice($dd, value) {
    const onTemplate = !!currentRoute && currentRoute.kind === "template";
    const pick = rowMenuPick(value);
    const kind = $dd.attr("data-kind"), id = $dd.attr("data-value"), name = $dd.attr("data-name");
    // The menu closes whatever was picked: a question is asked in the dialog.
    $dd.dropdown("hide");
    const table = onTemplate ? "template" : "rule";
    const rule = currentRule;
    // Remove: the multi-row removal with one row, previewed. Detach: its
    // preview, under the same question.
    if (pick.dialog === "remove") { openRemove(table, [sourceSelKey(kind, id)]); return; }
    if (pick.dialog === "detach") {
        const tpl = onTemplate ? editedTemplate() : null;
        if (onTemplate && !tpl) return;
        const params = tpl ? templateRowRequest("template", id, tpl, stateTemplates()).params : { rule_id: rule, id: id };
        previewDanger("detach", params, "./api/template/detach", detachDialog(name, ownerOf(table, tableOwner(table))));
        return;
    }
    if (!pick.run) return;
    if (pick.run === "add_to_template" || pick.run === "move_to_template") {
        openToTemplate(pick.run === "move_to_template" ? "move" : "add", table, [sourceSelKey(kind, id)]);
        return;
    }
    if (pick.run === "absorb") { openAbsorb(table, id); return; }
    if (pick.run === "open") {
        navigateTo({ kind: "template", id: id });
        return;
    }
    if (pick.run === "edit_note") { startNoteEdit(kind, id); return; }
    if (pick.run === "ipv6_network_on" || pick.run === "ipv6_network_off") {
        const owner = tableOwner(table);
        if (!owner) return;
        const dlg = ipv6NetworkDialog(name, pick.run, ownerOf(table, owner), rid => ruleNameOf(rid) || rid);
        previewDanger("ipv6_network", $.extend({}, owner.param, { value: id, on: dlg.on }), "./api/source/ipv6-network", dlg);
        return;
    }
    if (pick.run === "rename") { startRename(id); return; }
    if (pick.run === "delete") { deleteTemplate(); return; }
    if (pick.run === "unpack_all") { unpackEverywhere(id); return; }
    // The exports (io.js): a file, downloaded through the parent document.
    if (pick.run === "export") { exportDownload(exportURL("templates", { template_id: id })); return; }
    if (pick.run === "export_rule") {
        const req = exportRuleRequest(rule, cfgRule(rule));
        if (req.error) { notify(req.error, false); return; }
        exportDownload(req.url);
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
    }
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
    // Its place among the controls of its kind, for a row that goes away.
    const kindOf = el => el.getAttribute("data-focus").split(":")[0];
    const alike = kind => $el.find("[data-focus]").filter(function () { return kindOf(this) === kind; });
    const kind = focusKey ? kindOf(active) : "";
    const place = focusKey ? alike(kind).index(active) : -1;
    drawIfChanged($el, html);
    if (focusKey) {
        const $same = $el.find("[data-focus]").filter(function () { return this.getAttribute("data-focus") === focusKey; }).first();
        const $left = alike(kind);
        if ($same.length) $same.trigger("focus");
        else if ($left.length) $left.eq(Math.min(place, $left.length - 1)).trigger("focus");
        else $("#pageHeading").trigger("focus");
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
    populateAttachDropdown(attachChoices(refs, stateTemplates(), stateProviders(), tpl ? tpl.id : null), onTemplate ? "template" : "rule");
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
        // The route names a template the state has not confirmed yet: its
        // id, and a loading line where the reaches go, never what an earlier
        // page drew there.
        drawIfChanged($("#pageHeading"), renderPageHeading("Template", currentTemplate || "", ""));
        drawIfChanged($("#templateReaches"), renderReachesLoading());
        return;
    }
    if (renamingTemplate !== null && renamingTemplate !== tpl.id) renamingTemplate = null;
    const $h = $("#pageHeading");
    const busy = templateHeadingBusy({ menuOpen: $h.find(".rowMenu.active").length > 0, renamingId: renamingTemplate, tplId: tpl.id });
    if (force || !busy) {
        const summary = templateSummary(tpl.id, stateTemplates(), cfgRules(), stateResults(), stateProviders());
        const messages = templateSyncMessages(tpl, cfgRules(), stateTemplates(), stateResults());
        if (drawKeepingFocus($h, renderTemplateHeading(tpl, summary, { renaming: renamingTemplate === tpl.id, messages: messages }))) initRowMenus($h);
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

let renameSaving = false;

function saveRename() {
    const tpl = editedTemplate();
    const name = String($("#pageHeading .tplRenameInput").val() || "").trim();
    if (!tpl || !name) { notify("Enter a template name", false); return; }
    if (renameSaving) return;
    renameSaving = true;
    // Rules reference a template by id: a rename moves no address.
    apiPost("./api/template/rename", { id: tpl.id, name: name }, () => {
        renameSaving = false;
        notify("Template renamed", true);
        renamingTemplate = null;
        // The field is gone once the state brings the new name: the focus
        // goes back to the pencil that opened it.
        loadState().done(() => $("#pageHeading .tplRenameBtn").trigger("focus"));
    }, "Rename failed", () => { renameSaving = false; });
}

// Delete is previewed like any template change. A template still in use is
// refused by the preview itself; the refusal, with who uses the template
// linked to their pages, is shown in the dialog. Once it is gone the next
// state answer moves the route to the fallback page. A preview that never
// reached the plugin is not a refusal: its toast says so, and no dialog
// explains a cause it did not have (deleteFailOpensDialog). Nor does a toast
// repeat the dialog: it speaks only when the dialog does not open, also
// because another one was opened meanwhile (previewChange).
function deleteTemplate() {
    const tpl = editedTemplate();
    if (!tpl) return;
    const seq = dialogSeq;
    previewChange("template_delete", { id: tpl.id }, "./api/template/delete", "Delete template " + tpl.name, null, function (err, status) {
        if (!deleteFailOpensDialog(status, err)) return;
        // The way out of a refusal: its sources move into every user, then
        // it is deleted. The button opens that preview.
        openDialog("Cannot delete " + tpl.name,
            renderDeleteRefusal(err, templateReferrerItems(tpl.id, cfgRules(), stateTemplates(), rulesCache)),
            "Unpack everywhere and delete", () => unpackEverywhere(tpl.id), "Close");
    }, (err, status) => deleteFailOpensDialog(status, err) && seq === dialogSeq ? null
        : deleteRefusalToast(err, templateReferrerItems(tpl.id, cfgRules(), stateTemplates(), rulesCache)));
}

// Unpack the template with that id into every rule and template that uses it,
// then delete it (not "the one shown": Back changes the page under a dialog):
// previewed, like any template change. Once it is gone the next
// state answer moves the route to the fallback page.
function unpackEverywhere(id) {
    const tpl = stateTemplates().find(t => t.id === id);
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
    // A rule Zoraxy no longer lists shows its sources only (entries.js
    // entriesRuleGone): its whitelist tab is disabled.
    const gone = entriesRuleGone(currentRule, rulesLoaded && !rulesUnavailable, rulesCache);
    const tab = gone ? "sources" : currentRoute && currentRoute.kind === "rule" ? currentRoute.tab : null;
    const toReview = !gone && entriesShownFor === currentRule ? entriesToReviewCount(entriesViewCache) : null;
    const summary = ruleHeaderSummary(cfgRule(currentRule), resultFor(currentRule), toReview, stateTemplates());
    // Its counts are Zoraxy's list: nothing to count while that cannot be read.
    const listed = (resultFor(currentRule) || {}).ListFailed ? null : info;
    drawKeepingFocus($("#pageHeading"), stateCache
        ? renderRuleHeading(name, currentRule, summary, ruleSyncMessages(resultFor(currentRule)), listed)
        : renderPageHeading("Access rule", name, ""));
    drawKeepingFocus($("#ruleTabs"), renderRuleTabs(currentRule, tab, stateCache ? summary.sources : null, toReview, { gone: gone, entries: listed && listed.entries }));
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
// The entries selected for the bar's Adopt are selOf("entries", rule): each
// answer prunes them to the entries still offered (entriesSelKeys), and a
// rule switch empties them.
// The rules with an adopt-as-static preview in flight: on such a rule Adopt
// and the bar's Adopt are drawn disabled until it answers (drawEntries asks
// adoptPreviewBusy), so neither a double click nor a redraw by the poll can
// start a second one. Another rule's buttons are not held back.
const adoptPreviewsInFlight = new Set();
// The message of the last refresh of the entries, when it failed while a view
// of the rule was on screen: the view stays, and says so (entriesKeepOnFailure).
let entriesRefreshError = null;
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
        entriesRefreshError = null;
        entriesFilterChoice = "all";
        selOf("entries", rule); // another owner: the selection starts empty
        drawIfChanged($("#entriesBody"), renderEntriesLoading());
    }
    // Zoraxy no longer lists the rule: nothing to fetch (it would answer 502
    // on every poll) and nowhere to say it, its whitelist tab being disabled:
    // the page's banner does (rulepage.js ruleMissingHTML).
    if (entriesRuleGone(rule, rulesLoaded && !rulesUnavailable, rulesCache)) {
        entriesViewCache = null;
        drawIfChanged($("#entriesBody"), "");
        return;
    }
    const seq = ++entriesSeq;
    const applies = () => entriesAnswerApplies(rule, seq, entriesRuleFor(currentRoute), entriesDrawnSeq);
    apiGet("./api/entries?rule_id=" + encodeURIComponent(rule), function (view) {
        if (!applies()) return;
        entriesDrawnSeq = seq;
        entriesViewCache = view;
        entriesRefreshError = null;
        selPrune(selOf("entries", rule), entriesSelKeys(view));
        // Newer than the rule list: its counts and countries follow, in the
        // heading and the sidebar too.
        const info = ruleInfo(rule);
        if (info) {
            info.entries = (view.entries || []).length;
            info.manual = (view.entries || []).filter(e => !e.managed).length;
            info.countries = (view.countries || []).map(c => c.cc);
        }
        drawEntries();
        renderRulePage();
        renderNav();
    }, function (err) {
        if (!err || !applies()) return;
        entriesDrawnSeq = seq;
        // A view of this rule on screen stays, saying the refresh failed: a
        // transient failure of one poll must not blank the table.
        if (entriesKeepOnFailure(entriesViewCache)) {
            entriesRefreshError = err;
            drawEntries();
            return;
        }
        entriesViewCache = null;
        drawIfChanged($("#entriesBody"), renderEntriesError(err));
        renderRulePage();
    });
}

// The entries view, drawn only when its HTML changes, so an unchanged poll
// leaves the focus, the chosen filter and the selected boxes alone; after a
// redraw the focused control (a filter, a box, Adopt, Release) is found again
// by its data-focus key.
function drawEntries() {
    drawKeepingFocus($("#entriesBody"), renderEntries(entriesViewCache, {
        filter: entriesFilterChoice, selected: selOf("entries", entriesShownFor).keys,
        busy: adoptPreviewBusy(adoptPreviewsInFlight, entriesShownFor), refreshError: entriesRefreshError,
        allowLocal: !!(ruleInfo(entriesShownFor) || {}).allow_local,
    }));
    markIndeterminate($("#entriesBody"));
}

function loadRules() {
    return apiGet("./api/rules", function (rules) {
        rulesCache = Array.isArray(rules) ? rules : [];
        rulesLoaded = true;
        if (stateCache) rulesRun = stateCache.last_run || "";
        syncRoute();
        renderCurrent();
    }, setRulesUnavailable);
}

function loadState() {
    return apiGet("./api/state", function (state) {
        stateCache = state;
        syncSettingsFromState(state);
        // The rule list is read again after every cycle: its counts, countries
        // and local network switch can change in Zoraxy at any time.
        if (rulesRun !== null && (rulesRun !== (state.last_run || "") || rulesUnavailable)) loadRules();
        else rulesRun = state.last_run || "";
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

// pageKind words the empty menu (attachEmptyLabel), so it is part of what is
// compared: two pages with nothing to offer still differ.
function populateAttachDropdown(choices, pageKind) {
    const values = [String(pageKind)].concat(choices.map(c => c.value + "\u0000" + c.name));
    if (attachDropdownReady && values.length === attachDropdownValues.length &&
        values.every((v, i) => v === attachDropdownValues[i])) {
        return; // nothing to offer has changed since the last draw
    }
    attachDropdownValues = values;

    $("#attachMenu").html(choices.length > 0
        ? renderAttachMenu(choices)
        : '<div class="disabled item">' + esc(attachEmptyLabel(pageKind)) + "</div>");

    if (!attachDropdownReady) {
        // A button that opens a menu: picking an item attaches it at once, and
        // the button keeps its own label (a custom action replaces Semantic's,
        // which would write the item's text into the button).
        // The dialog an attach opens gives the focus back to the picker on
        // Cancel or Confirm; opening on focus reopened the menu then.
        // Off, as on the row menus and the selects;
        // Enter and Space open it from the keyboard, ArrowDown still does.
        $("#attachSelect").on("keydown", function (ev) {
            if ((ev.key === "Enter" || ev.key === " ") && !$(this).hasClass("visible")) {
                ev.preventDefault();
                ev.stopImmediatePropagation();
                $(this).dropdown("show");
            }
        });
        initMenuAria($("#attachSelect"));
        $("#attachSelect").dropdown({
            // No item is current until an arrow or the pointer reaches one,
            // whatever the last opening ended on.
            onShow: function () {
                $("#attachSelect").find(".menu .item.selected").removeClass("selected");
                menuAriaOpen($("#attachSelect"));
            },
            onHide: function () { menuAriaClosed($("#attachSelect")); },
            action: function (text, value) {
                $("#attachSelect").dropdown("hide");
                attachChoice(value);
            },
            showOnFocus: false,
            // An arrow moves the highlight, Enter picks: Semantic would write
            // each item it passes on the button, as if it were attached.
            selectOnKeydown: false,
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
// the rule or template shown, previewed first: a provider can authorise
// thousands of ranges at once.
function attachChoice(value) {
    if (!value || value.indexOf(":") < 0) return;
    if (!currentTemplate && !currentRule) return;
    const sep = value.indexOf(":");
    const kind = value.slice(0, sep), id = value.slice(sep + 1);
    const target = editedTemplate() ? editedTemplate().name : (ruleInfo(currentRule) || { name: currentRule }).name;
    if (kind === "provider") {
        const provider = stateProviders().find(p => p.id === id);
        previewChange("source_add", $.extend(editTarget(), { kind: "provider", value: id }), "./api/source/add",
            "Add " + ((provider && provider.name) || id) + " to " + (currentTemplate ? "the template " : "") + target);
        return;
    }
    previewChange("attach", $.extend(editTarget(), { id: id }), "./api/template/attach",
        attachTitle(templateName(id, stateTemplates()), { name: target, kind: currentTemplate ? "template" : "rule" }));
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
        }, "Save failed", function (err) { cb(err || "Save failed"); }, () => null);
    }, function (results) {
        settingsSaving = false;
        results.forEach(r => { settingsResults[r.field] = r; });
        renderSettings();
        focusRefusedSetting(results);
        if (results.every(r => r.status === "saved")) notify(results.length === 1 ? "Setting saved" : "Settings saved", true);
        loadState();
        // A route change made during the save waited for it: follow it now,
        // through the guard again (a refused field still asks).
        const held = settingsLeaveAfterSave;
        settingsLeaveAfterSave = null;
        if (held !== null) followHeldRoute(held.target, held.move);
    });
}

// The refusal is said under its field only (no toast): the focus goes there,
// which brings it on screen, unless the operator has gone elsewhere: to
// another page, a dialog or another control. The focus is still theirs to
// give while it is on Save, or nowhere (Save is disabled during the save).
function focusRefusedSetting(results) {
    const bad = results.find(r => r.status === "failed");
    const f = bad ? SETTINGS_FIELDS.find(x => x.key === bad.field) : null;
    const at = document.activeElement;
    const free = !at || at === document.body || at.id === "saveSettingsBtn";
    if (f && free && !dialogState.isOpen() && currentRoute && currentRoute.kind === "settings") $("#" + f.input).trigger("focus");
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
// link in a page, Back or Forward). move is where it went in the history
// (settings.js historyMove). Leaving the settings page with unsaved changes
// asks first: the browser is put back on the settings entry, by undoing the
// move, so no entry is rewritten and Back keeps leading where it did. The
// dialog offers Stay or Discard; Discard goes on to where the operator was
// going. Nothing is asked when the whole page unloads: the sandbox has no
// modals.
// While a save is in flight the change waits for it (leaveSettingsDecision):
// the browser goes back to the settings page and runSettingsSave follows the
// change once the save has ended.
let settingsLeaveAfterSave = null; // {target, move} of the change that waits
function routeChangeAllowed(move) {
    const next = parseRoute(location.hash);
    const n = settingsDirtyCount();
    const decision = leaveSettingsDecision(currentRoute, next, n, settingsSaving);
    if (decision === "go") return true;
    const target = location.hash;
    if (move.delta !== 0) {
        historyUndo = { then: null };
        history.go(-move.delta);
    } else {
        history.replaceState(history.state, "", routeHref(currentRoute));
    }
    if (decision === "wait") {
        settingsLeaveAfterSave = { target: target, move: move };
        notify("Saving the settings — the page changes once the save ends", true);
        return false;
    }
    openDialog("Leave the settings page?",
        "<p>" + esc(unsavedLabel(n)) + " will be lost. Save them first, or discard them.</p>",
        "Discard", function () {
            discardSettings();
            closeDialog();
            followHeldRoute(target, move);
        }, "Stay");
    return false;
}

// Makes a held change again, as it was made: Back or Forward moves in the
// history, a link makes its entry. Only once the undo has landed (router.js
// undoLanded): before, the hash is still the target's.
function followHeldRoute(target, move) {
    if (historyUndo) {
        historyUndo.then = function () { followHeldRoute(target, move); };
        return;
    }
    if (move.known && move.delta !== 0) {
        history.go(move.delta);
    } else if (target !== location.hash) {
        location.hash = target;
    }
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

// danger: the confirmation takes something away (Remove, Detach), and its
// button is red; every other is green.
function openDialog(title, bodyHTML, confirmLabel, onConfirm, cancelLabel, danger) {
    dialogSeq++;
    $("#dialogTitle").text(title);
    $("#dialogBody").html(bodyHTML);
    dialogConfirm = onConfirm || null;
    $("#dialogConfirmBtn").text(confirmLabel || "Confirm").toggle(!!onConfirm).prop("disabled", false)
        .toggleClass("red", !!danger).toggleClass("green", !danger);
    $("#dialogCancelBtn").text(cancelLabel || (onConfirm ? "Cancel" : "Close"));
    showDialog(closeDialog);
}

function closeDialog() {
    dialogSeq++;
    dialogConfirm = null;
    if (copyFlow) clearTimeout(copyFlow.timer);
    copyFlow = null;
    toTplFlow = null;
    absorbFlow = null;
    hideDialog();
    $("#dialogBody").empty();
}

// Every template-target change, attach, detach and template delete goes
// through here: preview first, then confirm with the preview's revision, so
// what is saved is what the operator read. An FQDN or a static added to a rule
// keeps the direct flow.
// onFail, when given, is called with a refused preview's error (a template
// delete in use shows it in the dialog). An answer that comes after another
// dialog was opened or closed opens nothing.
function previewChange(op, params, endpoint, title, done, onFail, toastFor) {
    const seq = dialogSeq;
    apiPost("./api/preview", $.extend({ op: op }, params), function (preview) {
        if (seq === dialogSeq) openPreview(op, params, endpoint, title, preview, done);
    }, "Preview failed", function (err, status) { if (onFail && seq === dialogSeq) onFail(err, status); }, toastFor);
}

function ruleNameOf(id) { const r = ruleInfo(id); return r ? r.name : null; }

// How a preview names rules, templates and providers; op words a copy
// report for the operation it previews.
function previewNames(op, params) {
    const p = params || {};
    const tpl = op === "unpack" && p.id ? stateTemplates().find(t => t.id === p.id) : null;
    return {
        op: op,
        // What an empty result may truthfully say (preview.js copyNoneText).
        withManual: !!p.with_manual,
        templateEmpty: !!tpl && !(tpl.fqdns || []).length && !(tpl.providers || []).length &&
            !(tpl.static || []).length && !(tpl.templates || []).length,
        // Where the change acts, for a preview that lists no rule
        // (preview.js sameClause). Save as template makes a new template
        // the rule does not use.
        ownerRuleName: p.rule_id && op !== "template_from_rule" ? (ruleNameOf(p.rule_id) || p.rule_id) : null,
        ownerTemplate: !!p.template_id,
        ruleName: ruleNameOf,
        templateName: id => templateName(id, stateTemplates()),
        providerName: id => providerName(id, stateProviders()),
    };
}

// An attach to a rule can adopt the manual entries equal to the template's
// statics in the same confirmation: api/adopt saves the attach under the
// preview's revision first, then queues the adoption, bound to the spellings
// kept and the duplicate spellings the dialog lists for the adoptions ticked
// (preview.js attachAdoptParams). Any other change, or an attach with nothing
// ticked, is saved as itself.
//
// An attach whose template already brings some of the owner's own sources
// offers to remove them here in the same change (absorb, copy.js
// absorbHTML): ticked by default, the statics with another note apart and
// unticked. The whitelist is the same either way, so the preview stands for
// both; Confirm sends what is ticked. A 409 offers Review again, which
// previews anew and keeps the operator's ticks (keep, dialogTicks) on the
// boxes still there; a refused re-preview says why in the dialog.
function openPreview(op, params, endpoint, title, preview, done, keep) {
    const adoption = op === "attach" && params.rule_id ? { templateName: templateName(params.id, stateTemplates()) } : null;
    // Unpack here names where the sources go: the rule, or the parent template.
    const target = params.rule_id ? (ruleNameOf(params.rule_id) || params.rule_id)
        : params.template_id ? templateName(params.template_id, stateTemplates()) : "";
    const intro = op === "unpack" || op === "unpack_all" ? unpackIntro(op, target) : "";
    const dups = op === "attach" ? (preview.duplicates || []) : [];
    const noteDiffers = op === "attach" ? (preview.note_differs || []) : [];
    const absorb = absorbHTML(dups, noteDiffers, {
        ownerName: target, templateName: templateName(params.id, stateTemplates()),
        providerName: id => providerName(id, stateProviders()), listed: !!preview.no_whitelist_change,
    });
    const rerun = function () {
        const ticks = dialogTicks();
        const seq = dialogSeq;
        apiPost("./api/preview", $.extend({ op: op }, params), function (fresh) {
            if (seq === dialogSeq) openPreview(op, params, endpoint, title, fresh, done, ticks);
        }, "Preview failed", function (err) { if (seq === dialogSeq) reviewFailed(err); });
    };
    openDialog(title, renderPreview(preview, $.extend(previewNames(op, params), { adoption: adoption, ownerKind: params.template_id ? "template" : "rule", intro: intro })) + absorb,
        previewConfirmLabel(op), function () {
            const refs = absorb ? absorbRefs(dups, noteDiffers, $("#dialogBody .absorbAll").prop("checked") === true, tickedAbsorbNotes()) : null;
            const extra = refs && !refsEmpty(refs) ? { absorb: JSON.stringify(refs) } : {};
            const cidrs = adoption
                ? $("#dialogBody .adoptCidr:checked").map(function () { return $(this).attr("data-cidr"); }).get()
                : [];
            if (cidrs.length === 0) {
                confirmOrReview(endpoint, $.extend({}, params, extra), preview.revision, done, rerun);
                return;
            }
            // The spellings kept and the duplicates the dialog lists for the
            // ticked adoptions: the job removes no other.
            const bound = attachAdoptParams(attachAdoptable(preview, params.rule_id), cidrs);
            const seq = dialogSeq;
            apiPost("./api/adopt", $.extend({ rule_id: params.rule_id, cidrs: cidrs.join(","), attach_template: params.id, revision: preview.revision,
                keep: bound.keep, remove: bound.remove }, extra),
                function (resp) {
                    if (done) done();
                    loadState();
                    followJobFrom(seq, resp.job, "Attached and adopting on " + (ruleNameOf(params.rule_id) || params.rule_id),
                        { ruleName: ruleNameOf, asked: cidrs });
                }, "Save failed", function (err, status) {
                    if (seq !== dialogSeq) return; // dismissed meanwhile
                    if (status === 409) { offerReviewAgain(rerun); return; }
                    closeDialog();
                });
        });
    attachDialogAdoptable = adoption ? attachAdoptable(preview, params.rule_id) : [];
    applyTicks(keep);
    drawAttachDupes();
}

// The adoptions the attach dialog on screen offers (preview.js
// attachAdoptable), for drawAttachDupes; [] for any other dialog.
let attachDialogAdoptable = [];

// The duplicate spellings the ticked adoptions remove, under their boxes:
// drawn when the dialog opens (after the ticks a Review again keeps) and on
// every tick.
function drawAttachDupes() {
    const ticked = $("#dialogBody .adoptCidr:checked").map(function () { return this.getAttribute("data-cidr"); }).get();
    $("#dialogBody .attachDupes").html(attachDupesHTML(attachDialogAdoptable, ticked));
}

// What names a dialog's box: the kind and value of a source with another note
// (copy.js noteKey), or the address of an adoption.
function boxKey(el) {
    return el.getAttribute("data-key") || el.getAttribute("data-cidr");
}

// The boxes the operator can tick in the dialog, as they are now: the absorb
// box (null when there is none), and for the note and adopt boxes which are
// shown and which ticked, by key.
function dialogTicks() {
    const read = sel => ({
        seen: $("#dialogBody " + sel).map(function () { return boxKey(this); }).get(),
        on: $("#dialogBody " + sel + ":checked").map(function () { return boxKey(this); }).get(),
    });
    const all = $("#dialogBody .absorbAll");
    return { absorbAll: all.length ? all.prop("checked") === true : null, notes: read(".absorbNote"), adopt: read(".adoptCidr") };
}

// Puts ticks read by dialogTicks back on the boxes that are still there; a
// box the earlier dialog did not show keeps its default.
function applyTicks(keep) {
    if (!keep) return;
    if (keep.absorbAll !== null) $("#dialogBody .absorbAll").prop("checked", keep.absorbAll);
    const put = (sel, k) => $("#dialogBody " + sel).each(function () {
        const c = boxKey(this);
        if (k.seen.indexOf(c) >= 0) this.checked = k.on.indexOf(c) >= 0;
    });
    put(".absorbNote", keep.notes);
    put(".adoptCidr", keep.adopt);
}

// A re-preview the server refused: the dialog keeps what it showed, says why
// under the stale note, and Review again stays usable.
function reviewFailed(err) {
    $("#dialogBody .staleNote").remove();
    $("#dialogBody").prepend(staleReviewHTML() + '<div class="ui warning message staleNote">' + esc(err) + "</div>");
    $("#dialogConfirmBtn").prop("disabled", false);
}

// The sources with another note whose own absorb box is ticked, by noteKey.
function tickedAbsorbNotes() {
    return $("#dialogBody .absorbNote:checked").map(function () { return $(this).attr("data-key"); }).get();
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

// The job of a confirmation sent while the dialog was at seq. When it was
// dismissed meanwhile, or another one is open, nothing is opened over what the
// operator is doing now: a toast says that the job is queued.
function followJobFrom(seq, id, title, opts) {
    if (seq === dialogSeq) { followJob(id, title, opts); return; }
    notify(title + ": queued, it runs before the next sync cycle", true);
}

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

// The confirmation of a previewed change in the dialog: sent with the
// preview's revision. A 409 (the configuration changed since) keeps the
// dialog and offers Review again (rerun previews anew); any other refusal is
// toasted and leaves Confirm usable. done receives the answer: Save as
// template opens the template it made. A done that loads the state itself
// returns that load, and the state is then not loaded a second time.
// onFail, when given, is told of any refusal first (with its status) and
// sets the button itself on a refusal other than a 409.
function confirmOrReview(endpoint, params, revision, done, rerun, onFail) {
    const seq = dialogSeq;
    apiPost(endpoint, $.extend({}, params, { revision: revision }), function (resp) {
        if (seq === dialogSeq) closeDialog();
        notify("Saved", true);
        const loading = done ? done(resp) : null;
        if (!loading || typeof loading.then !== "function") loadState();
    }, "Save failed", function (err, status) {
        if (seq !== dialogSeq) return;
        if (onFail) onFail(status);
        if (status === 409 && rerun) { offerReviewAgain(rerun); return; }
        if (!onFail) $("#dialogConfirmBtn").prop("disabled", false);
    });
}

// The preview is stale: the dialog says so above what it showed, and its
// button reviews the change again instead of confirming it.
function offerReviewAgain(rerun) {
    $("#dialogBody .staleNote").remove();
    $("#dialogBody").prepend(staleReviewHTML());
    dialogConfirm = rerun;
    $("#dialogConfirmBtn").text("Review again").removeClass("red").addClass("green").prop("disabled", false).trigger("focus");
}

// A change that takes something away (Remove, Detach), previewed under its
// question: the title, the line saying what happens, then the preview; a red
// button with the verb, and Cancel.
// rerunning: this is Review again, whose refusal stays in the dialog.
function previewDanger(op, params, endpoint, dlg, done, rerunning) {
    const seq = dialogSeq;
    apiPost("./api/preview", $.extend({ op: op }, params), function (preview) {
        if (seq !== dialogSeq) return; // answered late: another dialog was opened or closed
        openDialog(dlg.title, renderPreview(preview, $.extend(previewNames(op, params), { intro: typeof dlg.body === "function" ? dlg.body(preview) : dlg.body, count: dlg.count })), dlg.verb, function () {
            confirmOrReview(endpoint, params, preview.revision, done, function () { previewDanger(op, params, endpoint, dlg, done, true); });
        }, null, true);
    }, "Preview failed", function (err) { if (rerunning && seq === dialogSeq) reviewFailed(err); });
}

// --- the owner's own sources: to a template, removed, absorbed (copy.js) ---------
//
// Each runs in the dialog: drawn once on opening, never by the poll, so a pick,
// a typed name or a ticked box stays; one change, previewed and confirmed with
// the preview's revision. A row's ⋯ runs the same flow as a selection of one.

// Whose sources a table lists: the rule shown, or the template shown.
function tableOwner(table) {
    if (table === "template") {
        const tpl = editedTemplate();
        return tpl ? { param: { template_id: tpl.id }, id: tpl.id, name: tpl.name, cfg: tpl, selfId: tpl.id, rule: null } : null;
    }
    return { param: { rule_id: currentRule }, id: currentRule, name: ruleNameOf(currentRule) || currentRule, cfg: cfgRule(currentRule) || {}, selfId: null, rule: currentRule };
}

// Where a dialog on the table's sources acts, as its title names it
// (copy.js ownerPhrase): the rule, or the template.
function ownerOf(table, owner) {
    return { name: owner ? owner.name : "", kind: table === "template" ? "template" : "rule" };
}

// Whether the owner reaches a template its sources could move into.
function canMoveFrom(table) {
    const o = tableOwner(table);
    return !!o && templatesReachedBy(o.cfg, stateTemplates(), o.selfId).length > 0;
}

// After a change on some sources: they leave the table's selection, if it is
// still that owner's.
function clearOwnerSelection(table, ownerId, keys) {
    const t = tableSel[table];
    if (!t || t.owner !== ownerId) return;
    keys.forEach(k => t.s.keys.delete(k));
    if (t.s.anchor !== null && keys.indexOf(t.s.anchor) >= 0) t.s.anchor = null;
}

let toTplFlow = null; // {mode, table, owner, keys, sources, dialog, seq, params, preview}

// Add or Move: the sources, a template picker (Move: only the templates the
// owner reaches) with New template…, Next to preview, Confirm to save.
function openToTemplate(mode, table, keys) {
    const owner = tableOwner(table);
    if (!owner) return;
    const sources = selectedSources(new Set(keys), owner.cfg, stateProviders());
    if (sources.length === 0) return;
    const options = templatePickerChoices(mode, owner.cfg, owner.selfId, stateTemplates());
    openDialog(toTemplateTitle(mode, sources, ownerOf(table, owner)), toTemplateDialogHTML(mode, { ownerName: owner.name, sources: sources, options: options }), "Next", toTplStep);
    toTplFlow = { mode: mode, table: table, owner: owner, keys: keys, sources: sources, dialog: dialogSeq, seq: 0, params: null, preview: null };
    initSelects($("#dialogBody"));
    $("#dialogBody").find('[data-focus="totpl:pick"]').first().trigger("focus");
}

// The button's one handler: Next until a preview is shown, then Confirm.
function toTplStep() {
    if (toTplFlow && toTplFlow.preview) toTplConfirm(); else toTplNext();
}

// A changed pick or name is a different change: the preview goes, the button
// is Next again. Picking New template… shows the name field and focuses it.
function toTplChanged(ev) {
    const flow = toTplFlow;
    if (!flow || flow.dialog !== dialogSeq) return;
    flow.seq++;
    flow.preview = null;
    flow.params = null;
    const isNew = String($("#dialogBody .toTplPick").val() || "") === NEW_TEMPLATE_VALUE;
    $("#dialogBody .toTplNew").prop("hidden", !isNew);
    $("#dialogBody .toTplResult").empty();
    $("#dialogBody .newTemplateError").empty();
    $("#dialogBody .staleNote").remove();
    dialogConfirm = toTplStep;
    $("#dialogConfirmBtn").text("Next").removeClass("red").addClass("green").prop("disabled", false);
    if (isNew && ev && $(ev.target).hasClass("toTplPick")) $("#newTemplateName").trigger("focus");
}

// A refusal about the new template's name goes under the name field, as the
// New template dialog shows it; any other under the picker.
function toTplNameRefusal(err) { return /^(template name|a template named)/.test(String(err)); }

function toTplNext() {
    const flow = toTplFlow;
    if (!flow || flow.dialog !== dialogSeq) return;
    const picked = { to: String($("#dialogBody .toTplPick").val() || ""), name: String($("#dialogBody .newTemplateName").val() || "") };
    const req = toTemplateParams(flow.mode, flow.owner.param, flow.sources, picked);
    if (!req || req.error) {
        if (req) {
            $("#dialogBody .newTemplateError").html(newTemplateErrorHTML(req.error));
            $("#newTemplateName").trigger("focus");
        } else {
            notify("Choose a template", false);
        }
        $("#dialogConfirmBtn").prop("disabled", false);
        return;
    }
    const seq = ++flow.seq;
    $("#dialogBody .newTemplateError").empty();
    $("#dialogBody .toTplResult").html('<div class="muted">Previewing…</div>');
    apiPost("./api/preview", $.extend({ op: "sources_to_template" }, req.params), function (preview) {
        // An answer to an older pick, or to a dialog since closed, is dropped.
        if (flow !== toTplFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
        flow.params = req.params;
        flow.preview = preview;
        $("#dialogBody .toTplResult").html(renderToTemplateReport(preview,
            $.extend(previewNames("sources_to_template"), { mode: flow.mode, ownerRule: flow.owner.rule })));
        $("#dialogConfirmBtn").text("Confirm").prop("disabled", !toTemplateConfirmable(flow.mode, preview));
    }, "Preview failed", function (err) {
        if (flow !== toTplFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
        $("#dialogBody .toTplResult").empty();
        if (req.params.new_name !== undefined && toTplNameRefusal(err)) {
            $("#dialogBody .newTemplateError").html(newTemplateErrorHTML(err));
        } else {
            $("#dialogBody .toTplResult").html('<div class="ui warning message">' + esc(err) + "</div>");
        }
        $("#dialogConfirmBtn").prop("disabled", false);
    });
}

function toTplConfirm() {
    const flow = toTplFlow;
    if (!flow || !flow.preview || flow.dialog !== dialogSeq) return;
    confirmOrReview("./api/sources/to-template", flow.params, flow.preview.revision, function () {
        // A Move's rows leave the own list and come back under the template
        // with the next state: no special case.
        clearOwnerSelection(flow.table, flow.owner.id, flow.keys);
    }, function () {
        flow.preview = null;
        flow.params = null;
        dialogConfirm = toTplStep;
        $("#dialogBody .staleNote").remove();
        toTplNext();
    });
}

// Remove: one confirmation listing every source, previewed; a row's Remove
// is the same with one.
function openRemove(table, keys) {
    const owner = tableOwner(table);
    if (!owner) return;
    const sources = selectedSources(new Set(keys), owner.cfg, stateProviders());
    if (sources.length === 0) return;
    const params = $.extend({}, owner.param, refsParams(sourceRefs(sources)));
    previewDanger("sources_remove", params, "./api/sources/remove", removeDialog(sources, ownerOf(table, owner)), function () {
        clearOwnerSelection(table, owner.id, keys);
    });
}

let absorbFlow = null; // {table, owner, id, dups, noteDiffers, dialog, seq, params, preview}

// Remove duplicates of an attached template's sources: the server's list
// (api/template/duplicates), with the attach dialog's boxes and defaults;
// Next previews, Remove confirms.
function openAbsorb(table, id) {
    const owner = tableOwner(table);
    if (!owner) return;
    const tplName = templateName(id, stateTemplates());
    // A slow answer opens nothing over a dialog opened meanwhile.
    const seq = dialogSeq;
    apiGet("./api/template/duplicates?" + $.param($.extend({}, owner.param, { id: id })), function (d) {
        if (seq !== dialogSeq || dialogState.isOpen()) return;
        const dups = (d && d.duplicates) || [], noteDiffers = (d && d.note_differs) || [];
        const body = absorbHTML(dups, noteDiffers, { ownerName: owner.name, templateName: tplName, providerName: p => providerName(p, stateProviders()) });
        if (!body) { notify(tplName + " brings none of " + owner.name + "'s own sources", true); return; }
        openDialog(absorbTitle(tplName, owner.name), body + '<div class="absorbResult" aria-live="polite"></div>', "Next", absorbStep);
        absorbFlow = { table: table, owner: owner, id: id, dups: dups, noteDiffers: noteDiffers, dialog: dialogSeq, seq: 0, params: null, preview: null };
        $("#dialogBody").find("[data-focus]").first().trigger("focus");
    }, function (err) {
        // apiGet calls this with null on every success.
        if (err) notify(err, false);
    });
}

function absorbStep() {
    if (absorbFlow && absorbFlow.preview) absorbConfirm(); else absorbNext();
}

// A box changed: the preview goes, the button is Next again.
function absorbChanged() {
    const flow = absorbFlow;
    if (!flow || flow.dialog !== dialogSeq) return;
    flow.seq++;
    flow.preview = null;
    flow.params = null;
    $("#dialogBody .absorbResult").empty();
    $("#dialogBody .staleNote").remove();
    dialogConfirm = absorbStep;
    $("#dialogConfirmBtn").text("Next").removeClass("red").addClass("green").prop("disabled", false);
}

function absorbNext() {
    const flow = absorbFlow;
    if (!flow || flow.dialog !== dialogSeq) return;
    const refs = absorbRefs(flow.dups, flow.noteDiffers, $("#dialogBody .absorbAll").prop("checked") === true, tickedAbsorbNotes());
    if (refsEmpty(refs)) {
        notify("Tick a source to remove", false);
        $("#dialogConfirmBtn").prop("disabled", false);
        return;
    }
    const params = $.extend({}, flow.owner.param, { id: flow.id }, refsParams(refs));
    const seq = ++flow.seq;
    $("#dialogBody .absorbResult").html('<div class="muted">Previewing…</div>');
    apiPost("./api/preview", $.extend({ op: "absorb" }, params), function (preview) {
        if (flow !== absorbFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
        flow.params = params;
        flow.preview = preview;
        // The notes a removal changes are named before Confirm (the boxes
        // above show both notes; a report's conflicts, when it has any, too).
        $("#dialogBody .absorbResult").html(renderPreview(preview, previewNames("absorb")) +
            noteConflictsHTML(preview.copy && preview.copy.note_conflicts));
        $("#dialogConfirmBtn").text("Remove").removeClass("green").addClass("red").prop("disabled", false);
    }, "Preview failed", function (err) {
        if (flow !== absorbFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
        $("#dialogBody .absorbResult").html('<div class="ui warning message">' + esc(err) + "</div>");
        $("#dialogConfirmBtn").prop("disabled", false);
    });
}

function absorbConfirm() {
    const flow = absorbFlow;
    if (!flow || !flow.preview || flow.dialog !== dialogSeq) return;
    confirmOrReview("./api/template/absorb", flow.params, flow.preview.revision, null, function () {
        flow.preview = null;
        flow.params = null;
        dialogConfirm = absorbStep;
        $("#dialogBody .staleNote").remove();
        absorbNext();
    });
}

// --- forgetting a rule deleted in Zoraxy ------------------------------------------
//
// The missing rule's banner offers it (rulepage.js ruleMissingHTML). Previewed
// like any change: the server refuses while Zoraxy still lists the rule, and
// the refusal is toasted; a refused Review again stays in the dialog, under
// the stale note (reviewFailed), as previewDanger's does. Confirmed, the
// panel moves to the first rule, or to the empty Rules page.
function forgetRule(rule, rerunning) {
    const params = { rule_id: rule };
    const seq = dialogSeq;
    apiPost("./api/preview", $.extend({ op: "rule_forget" }, params), function (preview) {
        if (seq !== dialogSeq) return; // answered late: another dialog was opened or closed
        const names = previewNames("rule_forget", params);
        openDialog(forgetTitle(ruleNameOf(rule) || rule), renderForget(preview, names), "Forget", function () {
            confirmOrReview("./api/rule/forget", params, preview.revision, function () {
                const first = rulesCache.find(r => r.id !== rule);
                navigateTo({ kind: "rule", id: first ? first.id : null });
            }, function () { forgetRule(rule, true); });
        }, null, true);
    }, "Preview failed", function (err) { if (rerunning && seq === dialogSeq) reviewFailed(err); });
}

// --- New template ------------------------------------------------------------------
//
// The sidebar's New template opens the dialog: a name, Create (or Enter) and
// Cancel. A refusal (empty, taken, too long) stays in the dialog under the
// name, which keeps what was typed; once created, the panel opens its page.

function openNewTemplateDialog() {
    openDialog("New template", newTemplateFieldHTML("", ""), "Create", createTemplateFromDialog);
    $("#newTemplateName").trigger("focus");
}

function createTemplateFromDialog() {
    const seq = dialogSeq;
    const name = String($("#dialogBody .newTemplateName").val() || "");
    // Creating an empty template changes no whitelist: no preview.
    apiPost("./api/template/create", { name: name }, function (resp) {
        if (seq === dialogSeq) closeDialog();
        notify("Template created", true);
        // After the state that knows it, or the route would not resolve.
        loadState().done(() => { if (resp && resp.id) navigateTo({ kind: "template", id: resp.id }); });
    }, "Create failed", function (err) {
        if (seq !== dialogSeq) return;
        $("#dialogBody .newTemplateError").html(newTemplateErrorHTML(err));
        $("#dialogConfirmBtn").prop("disabled", false);
        $("#newTemplateName").trigger("focus");
    });
}

// Adopt on a static candidate, and Adopt selected: the stored entries ips of
// rule become statics of the rule and the plugin's, in one confirmed step.
// Preview first; Adopt confirms with the preview's revision and the
// fingerprint of the entries it read, then the panel follows the adopt job.
// A refusal is toasted with the server's words. A 409 (the configuration or
// the rule's entries changed since the preview) closes the dialog; any other
// keeps it open, with the notes typed in it, and Adopt usable again. While the
// preview is in flight the rule's Adopt and Adopt selected are drawn disabled
// (adoptPreviewsInFlight); a refusal, e.g. an entry no longer a candidate, is
// toasted with its reason. The dialog names the duplicate spellings the job
// will remove and keys each note by the stored form picked, both read from the
// view the operator chose from, captured here: the poll may have replaced it,
// or the operator moved to another rule, by the time the preview answers.
// Adopt sends those spellings as remove: the job removes no other.
function adoptManual(rule, ips) {
    if (adoptPreviewsInFlight.has(rule)) return;
    const view = entriesViewCache;
    const duplicates = adoptDuplicateSpellings(view, ips);
    const stored = adoptStoredForms(view, ips);
    adoptPreviewsInFlight.add(rule);
    drawEntries();
    const asked = dialogSeq;
    const settled = function () {
        adoptPreviewsInFlight.delete(rule);
        drawEntries();
    };
    apiPost("./api/preview", { op: "adopt_manual", rule_id: rule, cidrs: ips.join(",") }, function (preview) {
        settled();
        if (asked !== dialogSeq) return; // answered late: another dialog was opened or closed
        const ruleName = ruleNameOf(rule) || rule;
        const added = (preview.copy && preview.copy.added && preview.copy.added.static) || [];
        // Each note input is keyed by the stored form the operator picked.
        const opts = Object.assign({}, previewNames("adopt_manual"), { duplicates, stored });
        openDialog(adoptManualTitle(ips.length, ruleName), renderAdoptManual(preview, opts), "Adopt", function () {
            const seq = dialogSeq;
            apiPost("./api/adopt-manual", { rule_id: rule, cidrs: ips.join(","), revision: preview.revision, entries: preview.entries, notes: adoptNotesJSON(),
                remove: adoptRemoveParam(duplicates) },
                function (resp) {
                    // Only the selection still on this rule: asking selOf for
                    // a rule no longer shown would empty the shown one's.
                    if (tableSel.entries.owner === rule) ips.forEach(ip => tableSel.entries.s.keys.delete(ip));
                    loadState();
                    followJobFrom(seq, resp.job, adoptManualTitle(ips.length, ruleName),
                        { ruleName: ruleNameOf, asked: added.map(st => st.cidr) });
                }, "Adopt failed", function (err, status) {
                    // Stale preview: close, the operator starts again. Any
                    // other refusal (a note refused, say) keeps the dialog and
                    // what was typed in it, with Adopt usable again.
                    if (seq !== dialogSeq) return; // dismissed meanwhile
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
//
// The two copies list what would come over (copy.js pickItems), every item
// ticked: a changed tick previews the pick after PICK_DEBOUNCE_MS, and
// Confirm waits for that preview and sends the pick it was taken with. A 409
// offers Review again, which previews the whole copy anew and keeps the
// ticks.
let copyFlow = null; // {op, rule, dialog, seq, params, preview, base, pick, timer}

const PICK_DEBOUNCE_MS = 300;

function copyPicks(op) { return op === "copy_sources" || op === "copy_manual"; }

// opts.noManual: Save as template for a rule Zoraxy no longer has, whose
// manual entries cannot be read.
function openCopyDialog(op, opts) {
    const rule = currentRule;
    const choices = copyPickerChoices(rulesCache, currentRule);
    openDialog(copyTitle(op, ruleNameOf(rule) || rule), copyDialogHTML(op, choices, opts), COPY_OPS[op].confirm, copyConfirm);
    $("#dialogConfirmBtn").prop("disabled", true);
    copyFlow = { op: op, rule: rule, dialog: dialogSeq, seq: 0, params: null, preview: null, base: null, pick: null, timer: null };
    initSelects($("#dialogBody"));
    // The picker's box, not its hidden input (selects.js).
    $("#dialogBody").find('[data-focus="copy:from"], .copyName').first().trigger("focus");
}

function copyPicked() {
    return {
        from: String($("#dialogBody .copyFrom").val() || ""),
        name: String($("#dialogBody .copyName").val() || ""),
        withManual: $("#dialogBody .copyWithManual").prop("checked") === true,
    };
}

// Confirm says what it would add: the pick's count, or the op's own label
// without a list; it waits for a preview of what it sends that adds
// something, and with nothing ticked says why it is disabled.
function updateCopyConfirm() {
    const flow = copyFlow;
    if (!flow || flow.dialog !== dialogSeq) return;
    const $b = $("#dialogConfirmBtn");
    const ready = !!flow.preview && copyConfirmable(flow.preview);
    if (flow.pick && flow.pick.items.some(pickable)) {
        const c = pickConfirm(flow.op, flow.pick.items, flow.pick.sel);
        $b.text(c.label).attr("title", c.enabled ? null : c.reason).prop("disabled", !c.enabled || !ready);
        return;
    }
    $b.text(COPY_OPS[flow.op].confirm).attr("title", null).prop("disabled", !ready);
}

// A changed choice is a different change: the old preview, and the list
// drawn from it, no longer say what Confirm would save.
function copyPickerChanged() {
    if (!copyFlow || copyFlow.dialog !== dialogSeq || copyFlow.saving) return;
    copyFlow.seq++;
    clearTimeout(copyFlow.timer);
    copyFlow.preview = null;
    copyFlow.params = null;
    copyFlow.base = null;
    copyFlow.pick = null;
    dialogConfirm = copyConfirm;
    $("#dialogBody .staleNote").remove();
    $("#dialogBody .copyPick").empty().removeData("drawn");
    $("#dialogBody .copyResult").empty();
    updateCopyConfirm();
}

function copyRunPreview() { copyPreviewWhole(null); }

// The preview of the whole copy. For the two copies it draws the list; keep
// ({items, sel}, the list a Review again replaces) keeps the operator's
// ticks, and a pick that is not the whole copy is previewed at once.
function copyPreviewWhole(keep) {
    if (!copyFlow || copyFlow.dialog !== dialogSeq || copyFlow.saving) return;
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
        flow.base = params;
        flow.preview = preview;
        if (copyPicks(flow.op) && preview.copy) {
            // A manual copy lists the entries by stored form: two spellings
            // of one address are picked apart.
            const items = flow.op === "copy_manual" ? manualPickItems(preview) : pickItems(preview.copy, previewNames(flow.op));
            flow.pick = { items: items, sel: pickDefault(items, keep && keep.items, keep && keep.sel) };
            drawCopyPick();
        }
        $("#dialogBody .copyResult").html(renderPreview(preview, previewNames(flow.op, params)));
        updateCopyConfirm();
        if (flow.pick && flow.pick.items.some(i => pickable(i) && !flow.pick.sel.keys.has(i.key))) copyPickChanged();
    }, "Preview failed", function (err) {
        if (flow !== copyFlow || seq !== copyFlow.seq || flow.dialog !== dialogSeq) return;
        $("#dialogBody .copyResult").html('<div class="ui warning message">' + esc(err) + "</div>");
        // A Review again that failed: the button tries it again.
        if (keep) {
            dialogConfirm = function () { copyPreviewWhole(keep); };
            $("#dialogConfirmBtn").text("Preview again").attr("title", null).prop("disabled", false);
        }
    });
}

function drawCopyPick() {
    const flow = copyFlow;
    if (!flow || !flow.pick) return;
    const $slot = $("#dialogBody .copyPick");
    // Frozen while the confirmation is in flight: what is sent is what the
    // boxes show.
    drawKeepingFocus($slot, pickListHTML("pick", flow.pick.items, flow.pick.sel, !!flow.saving));
    markIndeterminate($slot);
}

// A tick changed: the list is redrawn at once, and the pick previewed once
// the ticks settle. Until its answer Confirm waits; an answer to an earlier
// pick is dropped. With nothing ticked nothing is previewed.
function copyPickChanged() {
    const flow = copyFlow;
    if (!flow || !flow.pick || flow.dialog !== dialogSeq) return;
    drawCopyPick();
    const seq = ++flow.seq;
    clearTimeout(flow.timer);
    flow.preview = null;
    dialogConfirm = copyConfirm;
    $("#dialogBody .staleNote").remove();
    updateCopyConfirm();
    if (!pickConfirm(flow.op, flow.pick.items, flow.pick.sel).enabled) {
        $("#dialogBody .copyResult").empty();
        return;
    }
    $("#dialogBody .copyResult").html('<div class="muted">Previewing the selection…</div>');
    flow.timer = setTimeout(function () {
        if (flow !== copyFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
        const params = $.extend({}, flow.base, pickParams(flow.op, flow.pick.items, flow.pick.sel));
        apiPost("./api/preview", $.extend({ op: flow.op }, params), function (preview) {
            if (flow !== copyFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
            flow.params = params;
            flow.preview = preview;
            $("#dialogBody .copyResult").html(renderPreview(preview, previewNames(flow.op, params)));
            updateCopyConfirm();
        }, "Preview failed", function (err) {
            if (flow !== copyFlow || seq !== flow.seq || flow.dialog !== dialogSeq) return;
            $("#dialogBody .copyResult").html('<div class="ui warning message">' + esc(err) + "</div>");
            // Never a dead button: it previews the pick again.
            dialogConfirm = copyPickChanged;
            $("#dialogConfirmBtn").text("Preview again").attr("title", null).prop("disabled", false);
        });
    }, PICK_DEBOUNCE_MS);
}

// The picker, Preview and the name while a confirmation is in flight: the
// change sent is the one previewed, so none of them can start another
// preview until it is settled (copyPreviewWhole and copyPickerChanged wait
// on flow.saving too). A refusal thaws them; a success closes the dialog.
function freezeCopyPicker(frozen) {
    const $p = $("#dialogBody .copyPicker");
    $p.find(".copyPreviewBtn, .copyName, .copyWithManual").prop("disabled", frozen);
    $p.find(".fqdnSelect").toggleClass("disabled", frozen).attr("tabindex", frozen ? "-1" : "0")
        .attr("aria-disabled", frozen ? "true" : null);
}

function copyConfirm() {
    const flow = copyFlow;
    if (!flow || flow.dialog !== dialogSeq || !flow.preview || !copyConfirmable(flow.preview)) return;
    if (flow.pick && flow.pick.items.some(pickable) && !pickConfirm(flow.op, flow.pick.items, flow.pick.sel).enabled) return;
    const preview = flow.preview;
    const done = flow.op === "template_from_rule"
        // After the state that knows it, or the route would not resolve.
        ? function (resp) { if (resp && resp.id) return loadState().done(() => navigateTo({ kind: "template", id: resp.id })); }
        : null;
    flow.saving = true;
    freezeCopyPicker(true);
    drawCopyPick();
    confirmOrReview(COPY_OPS[flow.op].endpoint, copyConfirmParams(flow.params, preview), preview.revision, done, function () {
        // Review again: the whole copy anew, the ticks kept.
        if (flow !== copyFlow || flow.dialog !== dialogSeq) return;
        copyPreviewWhole(flow.pick);
    }, function (status) {
        // Refused: the boxes thaw, and on any refusal but a 409 (which
        // offers Review again) Confirm says what the pick now allows.
        if (flow !== copyFlow || flow.dialog !== dialogSeq) return;
        flow.saving = false;
        freezeCopyPicker(false);
        drawCopyPick();
        if (status !== 409) updateCopyConfirm();
    });
}

// --- the Import / export page (io.js) ------------------------------------

// Every export the panel offers: checked first through apiGet, downloaded
// through the parent document only when given (io.js exportChecked); a
// refusal is toasted with the server's words and nothing downloads.
function exportDownload(url) {
    exportChecked(url, apiGet, ioDownload, err => notify("Export failed: " + err, false));
}

// The poll only refreshes the export's rule picker, and only when its
// choices change and it is not in use (open, or focused: selectBusy). The
// import's steps live in ioImport and are drawn into #importBody on the
// operator's actions alone, so a poll never resets a step or a pick.
function renderIOPage() {
    const $slot = $("#exportRuleSlot");
    if (selectBusy($slot)) return;
    const html = exportRuleSelectHTML(exportRuleChoices(cfgRules(), rulesCache), String($("#exportRuleSelect").val() || ""));
    drawIfChanged($slot, html);
    initSelects($("#exportRuleSlot"));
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
    initSelects($("#importBody"));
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
            params.scope === "rule" ? fileRuleTemplates(ioImport.text, params.from_rule) : [], importPickOf(params, preview, null));
        ioImport.base = params;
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

// The review's list of the rule's sources, from the preview of the whole
// rule; its templates are listed as coming with it, named as the report
// names them (a copy's new name is not in the state yet). keep: the list a
// Review again replaces, whose ticks are kept.
function importPickOf(params, preview, keep) {
    if (params.scope !== "rule" || !preview.import || !preview.import.rule) return null;
    const names = previewNames("import");
    const named = importedTemplateNames(preview.import.templates, names.templateName);
    const items = pickItems(preview.import.rule, $.extend({}, names, {
        fixed: ["template"], templateName: id => named[id] || names.templateName(id) || id,
    }));
    return { items: items, sel: pickDefault(items, keep && keep.items, keep && keep.sel) };
}

// Review again after a 409: the same file, still in memory, and the same
// choices, previewed anew; the ticks are kept, and a pick that is not the
// whole rule is previewed at once.
function importReviewAgain() {
    if (!ioImport.stale || ioImport.busy || !ioImport.base) return;
    const base = ioImport.base, keep = ioImport.pick;
    const seq = ++ioImport.seq;
    ioImport.busy = true;
    drawImport();
    apiPost("./api/import/preview", importFormData(base, ioImport.text), function (preview) {
        if (seq !== ioImport.seq) return;
        ioImport = importPreviewAnswer(ioImport, seq, base, preview,
            base.scope === "rule" ? fileRuleTemplates(ioImport.text, base.from_rule) : [], importPickOf(base, preview, keep));
        ioImport.base = base;
        ioImport.error = "";
        const pick = ioImport.pick;
        if (pick && pick.items.some(i => pickable(i) && !pick.sel.keys.has(i.key))) importPickToggled();
        else drawImport();
        $("#importBody .importConfirmBtn, #importBody .importBackBtn").filter(":enabled").first().trigger("focus");
    }, "Preview failed", function (err) {
        if (seq !== ioImport.seq) return;
        ioImport.busy = false;
        ioImport.error = err || "Preview failed";
        drawImport();
    });
}

// A tick changed in the review: drawn at once, previewed once the ticks
// settle (importPickChanged makes Import wait; importPickAnswer drops an
// answer to an earlier pick). With nothing ticked nothing is previewed.
let importPickTimer = null;

function importPickToggled() {
    if (!ioImport.pick || ioImport.step !== 3 || ioImport.busy) return;
    ioImport = importPickChanged(ioImport);
    clearTimeout(importPickTimer);
    const pick = ioImport.pick;
    const enabled = pickConfirm("import", pick.items, pick.sel).enabled;
    if (!enabled) ioImport.pickPending = false;
    drawImport();
    if (!enabled) return;
    const seq = ioImport.seq;
    importPickTimer = setTimeout(function () {
        if (seq !== ioImport.seq) return;
        const params = $.extend({}, ioImport.base, pickParams("import", pick.items, pick.sel));
        apiPost("./api/import/preview", importFormData(params, ioImport.text), function (preview) {
            if (seq !== ioImport.seq) return;
            ioImport = importPickAnswer(ioImport, seq, params, preview);
            drawImport();
        }, "Preview failed", function (err) {
            if (seq !== ioImport.seq) return;
            ioImport = importPickFailed(ioImport, err);
            drawImport();
            $("#importBody .importPickRetryBtn").trigger("focus");
        });
    }, PICK_DEBOUNCE_MS);
}

// Step 3: Import, bound to the preview's revision and to the hash of the file
// it analysed. A 409 (the configuration or the file changed since the
// preview) goes back to step 1 with its words; any other refusal stays on
// the review, and Import can be pressed again.
function importConfirm() {
    const preview = ioImport.preview;
    if (!preview || !importChanges(preview) || ioImport.busy || ioImport.pickPending) return;
    if (ioImport.pick && ioImport.pick.items.some(pickable) && !pickConfirm("import", ioImport.pick.items, ioImport.pick.sel).enabled) return;
    if (ioImport.pickFailed) return;
    clearTimeout(importPickTimer);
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
        // The file itself changed: back to step 1. The configuration moved:
        // Review again, with the same file and the same ticks.
        if (status === 409 && importConflict(err) === "restart") { importRestart(err); return; }
        if (status === 409) {
            ioImport = importStale(ioImport, err);
            drawImport();
            $("#importBody .importReviewAgainBtn").trigger("focus");
            return;
        }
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
    ioImport.pick = null;
    ioImport.pickPending = false;
    ioImport.stale = false;
    ioImport.busy = false;
    ioImport.error = "";
    drawImport();
}

let sourceAdding = false; // an Add to a rule is in flight

$(function () {
    // One field for FQDNs and static addresses. classifySource picks the
    // route; the server validates, so anything it refuses comes back with its
    // own message. A template target is previewed first, as before.
    $("#addSourceBtn").on("click", function () {
        const value = $("#sourceInput").val().trim(), note = $("#sourceNoteInput").val();
        const req = addRequest(value, note, editTarget());
        if (!req) { notify("Enter a hostname, an address or a CIDR", false); $("#sourceInput").trigger("focus"); return; }
        const clear = () => { $("#sourceInput, #sourceNoteInput").val(""); };
        if (req.preview) {
            previewChange(req.op, req.params, req.endpoint, "Add " + value + " to the template " + (editedTemplate() || { name: currentTemplate }).name, clear);
            return;
        }
        if (sourceAdding) return; // Enter twice: the second would be refused as a duplicate
        sourceAdding = true;
        apiPost(req.endpoint, req.params, resp => {
            sourceAdding = false;
            // Not what was typed since; but the note just saved is not the next source's.
            if ($("#sourceInput").val().trim() === value) clear();
            else if ($("#sourceNoteInput").val() === note) $("#sourceNoteInput").val("");
            // The server stores a static address in canonical form; say so
            // when it is not what was typed, or the row would look like a
            // different entry.
            notify(req.params.cidr
                ? (resp && resp.cidr && resp.cidr !== value ? "saved as " + resp.cidr : "Static address added")
                : "FQDN added", true);
            loadState();
        }, "Add failed", () => { sourceAdding = false; });
    });

    $("#sourceInput, #sourceNoteInput").on("keydown", function (ev) {
        if (keyComposing(ev)) return;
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
                "<p>" + esc(CLEARING_UNROUTABLE_TEXT) + "</p>", "Clear the list",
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
    $("#newTemplateToggle").on("click", function (ev) {
        ev.preventDefault();
        openNewTemplateDialog();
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
        if (keyComposing(ev)) return;
        if (ev.key === "Enter") { ev.preventDefault(); saveRename(); }
        if (ev.key === "Escape") { ev.preventDefault(); endRename(); }
    });

    // A link in the dialog (a refused delete names who uses the template)
    // goes to that page, and the dialog is done.
    $("#dialogBody").on("click", "a[href^='#']", closeDialog);

    // The copy dialogs' picker (copy.js copyDialogHTML).
    // The name on input alone, as below: its change event, fired by the click
    // on Confirm that takes the focus, would take away the preview Enter drew
    // and the click with it.
    $("#dialogBody").on("change", ".copyFrom, .copyWithManual", copyPickerChanged);
    $("#dialogBody").on("input", ".copyName", copyPickerChanged);
    $("#dialogBody").on("click", ".copyPreviewBtn", copyRunPreview);
    $("#dialogBody").on("keydown", ".copyName", function (ev) {
        if (keyComposing(ev)) return;
        if (ev.key === "Enter") { ev.preventDefault(); copyRunPreview(); }
    });

    // The sources dialogs (copy.js): a changed pick, name or box takes the
    // preview back; Enter in a template name is the dialog's button (Create,
    // Next or Confirm).
    // The name on input alone: its change event fires again when the field
    // loses the focus, and would take away the preview Next just drew.
    $("#dialogBody").on("change", ".toTplPick", toTplChanged);
    $("#dialogBody").on("input", ".newTemplateName", toTplChanged);
    $("#dialogBody").on("change", ".absorbAll, .absorbNote", absorbChanged);
    $("#dialogBody").on("keydown", ".newTemplateName", function (ev) {
        if (keyComposing(ev) || ev.key !== "Enter") return;
        ev.preventDefault();
        if (!$("#dialogConfirmBtn").prop("disabled")) $("#dialogConfirmBtn").trigger("click");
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

    // The missing rule's banner: save its sources (no manual entries: there
    // is no whitelist to read them from), or forget it.
    $("#syncStatusMsg").on("click", ".ruleMissingSave", function () { openCopyDialog("template_from_rule", { noManual: true }); });
    $("#syncStatusMsg").on("click", ".ruleMissingForget", function () { forgetRule(currentRule); });

    // An attach dialog's adoption ticked or unticked: its duplicates follow.
    $("#dialogBody").on("change", ".adoptCidr", drawAttachDupes);

    // Adopt and Release in the rule view: each queues a job on the sync loop.
    // Adopt names the stored spelling clicked (keep), so the job keeps it;
    // when the job will also delete other spellings of the address, Adopt
    // asks first (plainAdoptDialog), else it is one click. It sends the
    // spellings the dialog named (remove, none on one click): the job
    // deletes no other, so one listed since the view loaded survives.
    $("#entriesBody").on("click", ".adoptBtn, .releaseBtn", function () {
        const adopt = $(this).hasClass("adoptBtn");
        const cidr = $(this).attr("data-cidr");
        const ip = $(this).attr("data-ip") || cidr;
        const rule = entriesShownFor;
        const title = (adopt ? "Adopt " : "Release ") + cidr + " on " + (ruleNameOf(rule) || rule);
        const $btn = $(this);
        // Disabled only while the request is in flight.
        const dupes = adopt ? adoptDuplicateSpellings(entriesViewCache, [ip]) : [];
        const send = function () {
            $btn.prop("disabled", true);
            const seq = dialogSeq;
            apiPost(adopt ? "./api/adopt" : "./api/release", adopt ? plainAdoptParams(rule, cidr, ip, dupes) : { rule_id: rule, cidrs: cidr },
                resp => {
                    // A job that changes nothing redraws nothing.
                    $btn.prop("disabled", false);
                    followJobFrom(seq, resp.job, title, { ruleName: ruleNameOf, asked: [cidr] });
                },
                adopt ? "Adopt failed" : "Release failed",
                () => { $btn.prop("disabled", false); if (ask && seq === dialogSeq) closeDialog(); });
        };
        const ask = adopt ? plainAdoptDialog(cidr, dupes) : null;
        if (ask) openDialog(title, ask, "Adopt", send); else send();
    });

    // Adopt on a static candidate (adoptManual); it and the bar's Adopt are
    // drawn disabled until the preview answers: a double click previews
    // once, and a dialog cancelled leaves them usable.
    $("#entriesBody").on("click", ".adoptNewBtn", function () {
        adoptManual(entriesShownFor, [$(this).attr("data-ip")]);
    });

    // The selection, on every table: one handler for every box. The click is
    // cancelled whatever it landed on: on the label, its activation would
    // click the input a second time; on the input, the native toggle would
    // race the model. The model decides (Shift extends from the anchor), and
    // the redraw paints it.
    $(document).on("click", ".selHit", function (ev) {
        ev.preventDefault();
        const $hit = $(this);
        if ($hit.find("input").prop("disabled")) return;
        const table = $hit.attr("data-sel");
        const ctx = selContext(table);
        if (!ctx) return;
        if ($hit.attr("data-all") === "true") {
            selAllVisible(ctx.sel, ctx.rows, selHeaderState(ctx.sel, ctx.rows) !== "all");
        } else {
            selToggle(ctx.sel, $hit.attr("data-key"), ctx.rows, ev.shiftKey);
        }
        if (ctx.after) ctx.after(ctx.sel);
        // A click on the cell around the box, not on the box itself, focuses
        // nothing (the label's activation is cancelled above), and the redraw
        // replaces the row anyway: the clicked box takes the focus, so Esc,
        // which clears the table holding the focus, works after a click.
        const focusKey = $hit.find("input").attr("data-focus");
        redrawSelection(table);
        focusSelBox(focusKey);
        // Chrome counts that scripted focus as :focus-visible; a pointer's
        // click shows no keyboard outline (index.html), until the next key.
        if (ev.detail > 0) $(document.activeElement).filter("input.selBox").addClass("selPointer");
    });
    $(document).on("keydown", "input.selPointer", function () { $(this).removeClass("selPointer"); });
    $(document).on("click", ".selClear", function (ev) {
        ev.preventDefault();
        clearSelection($(this).attr("data-sel"), true);
    });
    $(document).on("click", ".selAct", function () {
        selAction($(this).attr("data-sel"), $(this).attr("data-act"));
    });
    $(document).on("keydown", escClearsSelection);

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

    // A source's note, edited in its row: Save or Enter posts it, Cancel or
    // Escape puts the stored note back.
    $("#fqdnTable, #templateTable").on("click", ".noteSave", function () { saveNoteEdit($(this).closest(".noteEditor")); });
    $("#fqdnTable, #templateTable").on("click", ".noteCancel", () => endNoteEdit(noteEditingKey()));
    $("#fqdnTable, #templateTable").on("keydown", ".noteInput", function (ev) {
        const act = noteEditorKey(ev.key, keyComposing(ev));
        if (act === "save") { ev.preventDefault(); saveNoteEdit($(this).closest(".noteEditor")); }
        if (act === "cancel") { ev.preventDefault(); endNoteEdit(noteEditingKey()); }
    });

    $("#refreshBtn").on("click", function () {
        // /api/refresh has no application error path of its own — it always
        // answers 200. What it can still hit is an unreachable plugin or an
        // expired session, and apiPost is what notices those.
        apiPost("./api/refresh", {},
            () => { notify("Refresh triggered", true); loadRules(); setTimeout(loadState, 600); }, "Refresh failed");
    });

    // The Import / export page (io.js).
    $("#exportAllBtn").on("click", function () { exportDownload(exportURL("all")); });
    $("#exportTemplatesBtn").on("click", function () { exportDownload(exportURL("templates")); });
    $("#exportRuleToggle").on("click", function () {
        const open = !$("#exportRuleForm").is(":visible");
        $("#exportRuleForm").toggle(open);
        $(this).attr("aria-expanded", open ? "true" : "false");
        if (open) { renderIOPage(); $('[data-focus="io:export-rule-pick"]').trigger("focus"); }
    });
    $("#exportRuleBtn").on("click", function () {
        const id = String($("#exportRuleSelect").val() || "");
        if (!id) { notify("Choose a rule", false); return; }
        exportDownload(exportURL("rule", { rule_id: id }));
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
    $("#importBody").on("click", ".importReviewAgainBtn", importReviewAgain);
    $("#importBody").on("click", ".importPickRetryBtn", importPickToggled);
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
        const marks = new MutationObserver(queue);
        // The dialog's body is outside the pages: the copy's list is there.
        [main, document.getElementById("dialogBody")].forEach(function (el) {
            if (el) marks.observe(el, { childList: true, subtree: true, attributes: true, attributeFilter: ["style"] });
        });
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
