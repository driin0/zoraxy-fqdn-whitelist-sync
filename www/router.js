// FQDN Whitelist Sync — hash routing and the navigation sidebar's DOM.
//
// The route grammar, the sidebar model and its HTML are pure functions in
// nav.js; this file connects them to the page: it reads location.hash, sets
// the selection app.js renders (currentRule, currentTemplate), shows one page
// at a time and draws the sidebar. It runs in the browser only — it needs
// jQuery and the globals of app.js, which it reads at call time, never at load.

// The index of the history entry on screen (settings.js historyMove).
let historyIndex = 0;
// The undo of a held route change that has not landed yet (history.go is
// asynchronous), or null: {then}, what to do once it has.
let historyUndo = null;
// The route on screen, or null before the first one is known.
let currentRoute = null;
// Whether "Rules without sources" is open. Kept here, not in the DOM, because
// the sidebar is redrawn from the state on every poll.
let navIdleOpen = false;
// Which list the compact sidebar of a narrow frame has open: "rules",
// "templates" or null. A route change closes it.
let navOpen = null;
// The id last shown per kind in this panel session ({rule, template}), kept
// in memory only: the compact switcher reopens the section it names there.
const lastVisited = {};
// The route a switcher tap is heading for, and the list to keep open once it
// lands ({href, which}); consumed by the hashchange that follows, so a tap the
// leave-settings guard holds back does not leave it behind.
let navKeepOpen = null;
// The footer text last drawn: the countdown ticks every second, and an
// unchanged text leaves the DOM alone.
let navFooterDrawn = null;

function navModel() {
    return sidebarModel(stateCache, rulesCache, Date.now());
}

// Reads location.hash and makes it the selection. Until /api/state has
// answered there is nothing to check a route against, so a parsed one is taken
// as it is and a missing one waits. Afterwards an unknown or missing route is
// replaced, without a history entry, by the fallback. Returns whether the page
// shown changed.
// The settings page is held while leaving it would ask or wait
// (leaveSettingsDecision): a poll answer landing between a link click and its
// hashchange must not switch page behind the guard. The hash is left as the
// link set it, so the hashchange that follows runs routeChangeAllowed.
function syncRoute() {
    let route = parseRoute(location.hash);
    if (leaveSettingsDecision(currentRoute, route, settingsDirtyCount(), settingsSaving) !== "go") return false;
    if (stateCache) route = resolveRoute(route, navModel());
    // A rule without a tab in the hash opens on the tab last used for it; an
    // explicit tab is remembered (nav.js ruleRouteWithTab).
    route = ruleRouteWithTab(route, panelStorage());
    if (stateCache) {
        const href = routeHref(route);
        if (href !== location.hash && window.history && history.replaceState) {
            history.replaceState(history.state, "", href);
        }
    }
    if (!route) return false;
    const changed = !currentRoute || routeHref(route) !== routeHref(currentRoute);
    // A picker open on the page being left must not stay in the top layer
    // over the next one (selects.js).
    if (changed) { closeOpenSelects(); closeOpenMenus(); }
    // A note with no source beside it was meant for the page being left: it
    // must not go with the first source added to another rule or template.
    if (currentRoute && (route.kind !== currentRoute.kind || route.id !== currentRoute.id) &&
        !($("#sourceInput").val() || "").trim()) $("#sourceNoteInput").val("");
    currentRoute = route;
    if ((route.kind === "rule" || route.kind === "template") && route.id !== null) lastVisited[route.kind] = route.id;
    renamingTemplate = renamingAfterRoute(renamingTemplate, route);
    // A note being edited ends with its page (app.js noteEditing).
    noteEditing = noteEditingAfterRoute(noteEditing, route);
    if (route.kind === "rule") {
        currentRule = route.id;
        currentTemplate = null;
    } else if (route.kind === "template") {
        currentTemplate = route.id;
    } else {
        currentTemplate = null;
    }
    // One page at a time: the settings page, Import / export, or the main page with the parts
    // of a rule's page or of a template's (the add box is common to both).
    const empty = (route.kind === "rule" || route.kind === "template") && route.id === null;
    $("#pageMain").toggle(!empty && (route.kind === "rule" || route.kind === "template"));
    // Before the first state answer an empty section is not known to be
    // empty: the page says it is loading (nav.js emptyPageText).
    $("#pageEmpty").toggle(empty).text(emptyPageText(route, !!stateCache));
    $("#pageSettings").toggle(route.kind === "settings");
    $("#pageIO").toggle(route.kind === "io");
    $(".ruleOnly").toggle(route.kind === "rule" && !empty);
    $(".templateOnly").toggle(route.kind === "template" && !empty);
    return changed;
}

// The browser's storage, or null where reaching it throws (a sandboxed
// frame without same-origin access): the remembered tabs then fall back to
// Sources.
function panelStorage() {
    try {
        return window.localStorage;
    } catch (e) {
        return null;
    }
}

function navigateTo(route) {
    location.hash = routeHref(route);
}

// The compact sidebar (below 760 px of frame width, index.html): the
// switcher's state. Wide frames ignore the classes.
function applyNavOpen() {
    $(".fqdnSidebar").toggleClass("navOpenRules", navOpen === "rules").toggleClass("navOpenTemplates", navOpen === "templates");
    $("#navSwitchRules").attr("aria-expanded", navOpen === "rules" ? "true" : "false");
    $("#navSwitchTemplates").attr("aria-expanded", navOpen === "templates" ? "true" : "false");
    const kind = currentRoute ? currentRoute.kind : null;
    $("#navSwitchRules").toggleClass("active", kind === "rule");
    $("#navSwitchTemplates").toggleClass("active", kind === "template");
    $("#navSwitchSettings").toggleClass("active", kind === "settings");
    $("#navSwitchIO").toggleClass("active", kind === "io");
}

// Each part is redrawn only when it changes, and the control that had the
// keyboard focus in it — "Rules without sources", or a link — is found again
// by its data-focus key (app.js drawKeepingFocus), so a toggle pressed from
// the keyboard does not drop the focus.
function renderNav() {
    const model = navModel();
    // Once the rules are known, a rule that is gone forgets its tab. An empty
    // list is no reason to: Zoraxy always has its default rule, so that is a
    // list that could not be read.
    if (stateCache && rulesLoaded && !rulesUnavailable && rulesCache.length) pruneRuleTabs(panelStorage(), model.rules.concat(model.idle).map(r => r.id));
    drawKeepingFocus($("#navRules"), renderRuleItems(model, currentRoute, navIdleOpen));
    drawKeepingFocus($("#navTemplates"), renderTemplateItems(model, currentRoute));
    applyNavOpen();
    const onSettings = !!currentRoute && currentRoute.kind === "settings";
    $("#navSettings").toggleClass("active", onSettings);
    if (onSettings) { $("#navSettings").attr("aria-current", "page"); } else { $("#navSettings").removeAttr("aria-current"); }
    const onIO = !!currentRoute && currentRoute.kind === "io";
    $("#navIO").toggleClass("active", onIO);
    if (onIO) { $("#navIO").attr("aria-current", "page"); } else { $("#navIO").removeAttr("aria-current"); }
    renderNavFooter();
}

// The countdown moves every second, between the five-second polls; the rest
// of the sidebar only with an answer.
function renderNavFooter() {
    const text = footerText(syncTiming(stateCache, Date.now()));
    if (navFooterDrawn === text) return;
    navFooterDrawn = text;
    $("#lastRun").text(text);
}

// The hash change that ends an undo. It is never judged again: two links in a
// burst leave an entry without an index, its Back is then undone the wrong
// way, and undoing the undo would go round for ever. Landed on another page,
// that one entry becomes the page shown.
function undoLanded(move) {
    const then = historyUndo.then;
    historyUndo = null;
    historyIndex = move.index;
    const here = parseRoute(location.hash);
    if (!here || here.kind !== currentRoute.kind) history.replaceState(history.state, "", routeHref(currentRoute));
    if (then) then();
}

function startRouter() {
    // A reload keeps the entry's index; a first load starts at 0.
    const at = historyMove(historyIndex, history.state);
    if (at.known) historyIndex = at.index; else history.replaceState({ fqdnIndex: historyIndex }, "");
    // A change the page refuses to follow yet (the settings page asking about
    // unsaved changes, app.js routeChangeAllowed) is left to it.
    window.addEventListener("hashchange", function () {
        const move = historyMove(historyIndex, history.state);
        if (!move.known) history.replaceState({ fqdnIndex: move.index }, "");
        if (historyUndo) { undoLanded(move); return; }
        // Refused (the settings page asking, or waiting for a save): the tap
        // that set navKeepOpen goes nowhere, and must not open a list on a
        // later navigation to the same target.
        if (!routeChangeAllowed(move)) { navKeepOpen = null; return; }
        historyIndex = move.index;
        navOpen = null;
        if (navKeepOpen && navKeepOpen.href === location.hash) navOpen = navKeepOpen.which;
        navKeepOpen = null;
        syncRoute();
        renderCurrent();
    });

    // "#" would be a route change to nothing, which resolves to the fallback:
    // both toggles are links for the keyboard, not for navigation.
    $("#navRules").on("click", ".navLegendBtn", function () {
        openDialog("What the dots mean", renderDotLegend(), null, null);
    });
    $("#navRules").on("click", ".navIdleToggle", function (ev) {
        ev.preventDefault();
        navIdleOpen = $(this).attr("aria-expanded") !== "true";
        renderNav();
    });
    $("#navSwitchRules, #navSwitchTemplates").on("click", function (ev) {
        ev.preventDefault();
        const which = this.id === "navSwitchRules" ? "rules" : "templates";
        const target = switcherTarget(which, lastVisited, { model: navModel(), route: currentRoute });
        if (!target.listOnly) {
            // The hashchange opens the page (behind the leave-settings guard)
            // and keeps this list expanded above it.
            navKeepOpen = { href: routeHref(target), which: which };
            navigateTo(target);
            return;
        }
        navOpen = navOpen === which ? null : which;
        applyNavOpen();
    });
    // The link to the page already shown goes nowhere: it would only add a
    // history entry (a rule's link names no tab, the address does). It closes
    // the compact list, as a route change does (hashchange, above). A click
    // meant for a new tab is the browser's.
    $("#navRules, #navTemplates").on("click", "a.navRule, a.navTemplate", function (ev) {
        const to = parseRoute(this.getAttribute("href"));
        if (ev.ctrlKey || ev.metaKey || ev.shiftKey || !to || !currentRoute || to.kind !== currentRoute.kind || to.id !== currentRoute.id) return;
        ev.preventDefault();
        if (navOpen === null) return;
        navOpen = null;
        applyNavOpen();
    });
    syncRoute();
    setInterval(function () { if (stateCache) renderNavFooter(); }, 1000);
}
