// FQDN Whitelist Sync — hash routing and the navigation sidebar's DOM.
//
// The route grammar, the sidebar model and its HTML are pure functions in
// nav.js; this file connects them to the page: it reads location.hash, sets
// the selection app.js renders (currentRule, currentTemplate), shows one page
// at a time and draws the sidebar. It runs in the browser only — it needs
// jQuery and the globals of app.js, which it reads at call time, never at load.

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
    if (stateCache) {
        route = resolveRoute(route, navModel());
        const href = routeHref(route);
        if (href !== location.hash && window.history && history.replaceState) {
            history.replaceState(null, "", href);
        }
    }
    if (!route) return false;
    const changed = !currentRoute || routeHref(route) !== routeHref(currentRoute);
    currentRoute = route;
    if ((route.kind === "rule" || route.kind === "template") && route.id !== null) lastVisited[route.kind] = route.id;
    renamingTemplate = renamingAfterRoute(renamingTemplate, route);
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
    $("#pageEmpty").toggle(empty).text(route.kind === "template" ? "No templates yet" : "No rules yet");
    $("#pageSettings").toggle(route.kind === "settings");
    $("#pageIO").toggle(route.kind === "io");
    $(".ruleOnly").toggle(route.kind === "rule" && !empty);
    $(".templateOnly").toggle(route.kind === "template" && !empty);
    return changed;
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
    drawKeepingFocus($("#navRules"), renderRuleItems(model, currentRoute, navIdleOpen));
    drawKeepingFocus($("#navTemplates"), renderTemplateItems(model, currentRoute));
    drawKeepingFocus($("#navCurrent"), renderNavCurrent(model, currentRoute));
    applyNavOpen();
    const onSettings = !!currentRoute && currentRoute.kind === "settings";
    $("#navSettings").toggleClass("active", onSettings);
    if (onSettings) { $("#navSettings").attr("aria-current", "page"); } else { $("#navSettings").removeAttr("aria-current"); }
    const onIO = !!currentRoute && currentRoute.kind === "io";
    $("#navIO").toggleClass("active", onIO);
    if (onIO) { $("#navIO").attr("aria-current", "page"); } else { $("#navIO").removeAttr("aria-current"); }
    renderNavFooter(model);
}

// The countdown moves every second, between the five-second polls.
function renderNavFooter(model) {
    const text = footerText(model || navModel());
    if (navFooterDrawn === text) return;
    navFooterDrawn = text;
    $("#lastRun").text(text);
}

function showNewTemplateForm(show) {
    $("#newTemplateForm").toggle(show);
    $("#newTemplateToggle").attr("aria-expanded", show ? "true" : "false");
    if (show) $("#newTemplateInput").trigger("focus");
}

function startRouter() {
    // A change the page refuses to follow yet (the settings page asking about
    // unsaved changes, app.js routeChangeAllowed) is left to it.
    window.addEventListener("hashchange", function () {
        // Refused (the settings page asking, or waiting for a save): the tap
        // that set navKeepOpen goes nowhere, and must not open a list on a
        // later navigation to the same target.
        if (!routeChangeAllowed()) { navKeepOpen = null; return; }
        navOpen = null;
        if (navKeepOpen && navKeepOpen.href === location.hash) navOpen = navKeepOpen.which;
        navKeepOpen = null;
        syncRoute();
        renderCurrent();
    });

    // "#" would be a route change to nothing, which resolves to the fallback:
    // both toggles are links for the keyboard, not for navigation.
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
    // A route change closes the compact list (hashchange, above); the link to
    // the page already shown changes no route, and left the list open over it.
    $("#navRules, #navTemplates").on("click", "a.navRule, a.navTemplate", function () {
        if (this.getAttribute("href") !== location.hash || navOpen === null) return;
        navOpen = null;
        applyNavOpen();
    });
    $("#newTemplateToggle").on("click", function (ev) {
        ev.preventDefault();
        showNewTemplateForm(!$("#newTemplateForm").is(":visible"));
    });
    $("#newTemplateInput").on("keydown", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); $("#newTemplateBtn").trigger("click"); }
        if (ev.key === "Escape") { showNewTemplateForm(false); $("#newTemplateToggle").trigger("focus"); }
    });

    syncRoute();
    setInterval(function () { if (stateCache) renderNavFooter(); }, 1000);
}
