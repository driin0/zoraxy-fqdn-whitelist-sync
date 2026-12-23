// FQDN Whitelist Sync — the panel's picks: one Semantic selection dropdown,
// the widget Zoraxy draws its own selects with, in place of a native select
// element.
//
// selectHTML draws it; initSelect wires it once it is in the page. The box
// is painted by Zoraxy's own sheet (darktheme.css paints .ui.selection.dropdown
// on the dark theme) except for its border: Zoraxy makes it transparent on
// the dark theme and Semantic's light edge measures about 1.3, so every
// picker of the panel wears the measured --fqdn-edge instead, with a
// --fqdn-press ring when focused (index.html, "Every picker"; measured on
// both themes by TestPanelColoursPassContrast). Its text is Zoraxy's,
// measured on v3.3.5 and annotated: --text_color on --theme_bg, #fafafa on
// #121214 (18.1:1) dark, Semantic's rgba(0,0,0,.87) on white light.
//
// Where the menu opens (Dev Standards, "Semantic UI — select e dropdown nei
// plugin Zoraxy"). Semantic draws the menu inside the box, position:absolute,
// so every ancestor that scrolls clips it: the dialog scrolls inside its box,
// and a menu longer than the dialog was cut there. Here the menu enters the
// top layer as a popover, which no ancestor clips, and stays the box's child
// in the DOM, so Semantic's own clicks and every .ui.dropdown .menu style
// still reach it. It is placed by hand, inside the band of the frame the
// operator can see (dialog.js's visibleBand): Zoraxy's frame is taller than
// the window, so "room below" measured against the frame is partly off
// screen. Without popover support (an old browser) Semantic places it,
// measured against the box that clips it.
//
// In the browser html.js and dialog.js are globals; under node html.js is
// required and the DOM half is never reached.

const seNode = typeof module !== "undefined" && module.exports;
const seEsc = s => (seNode ? require("./html.js").esc : esc)(s);

// Room left between an open menu and the edge of the visible band.
const SELECT_MENU_MARGIN = 8;

// selectHTML({id, cls, focus, label, withLabel, options: [{value, text, icon,
// divider}], value, placeholder, disabled}): the dropdown's HTML. An option's
// icon (Semantic icon classes, without "icon") is drawn aria-hidden before
// its text, in the menu and in the closed box when it is the value; divider
// draws a menu divider before it, outside the items, so the keyboard and the
// item ids skip it. The hidden input
// carries id and class, so a reader's $("#id").val() / $(".cls").val() keeps
// working and its change event bubbles to delegated handlers. The focusable
// box carries data-focus (drawKeepingFocus finds it again after a redraw).
// With withLabel the visible <label> (id + "Label") is drawn first and names
// the box (aria-labelledby; a click on it focuses the box, initSelects'
// boot); without, label is the box's aria-label. The box controls its menu
// (id + "Menu"), whose items are id + "Opt" + index, for
// aria-activedescendant. A value no option has is no value: the placeholder
// shows, and the input is empty.
function selectHTML(o) {
    const opts = o.options || [];
    const value = o.value == null ? "" : String(o.value);
    const cur = value === "" ? null : opts.find(x => String(x.value) === value) || null;
    const off = !!o.disabled;
    const id = String(o.id);
    const name = o.withLabel ? ' aria-labelledby="' + seEsc(id + "Label") + '"' : ' aria-label="' + seEsc(o.label) + '"';
    return (o.withLabel ? '<label id="' + seEsc(id + "Label") + '" class="fqdnSelectLabel" data-picker="' + seEsc(o.focus) + '">' +
            seEsc(o.label) + "</label>" : "") +
        '<div class="ui selection dropdown fqdnSelect' + (off ? " disabled" : "") + '"' +
        ' role="combobox" aria-haspopup="listbox" aria-expanded="false"' + name + ' aria-controls="' + seEsc(id + "Menu") + '"' +
        ' tabindex="' + (off ? "-1" : "0") + '"' + (off ? ' aria-disabled="true"' : "") +
        ' data-focus="' + seEsc(o.focus) + '">' +
        '<input type="hidden" id="' + seEsc(id) + '" class="' + seEsc(o.cls) + '" value="' + seEsc(cur ? value : "") + '"' +
        (off ? " disabled" : "") + ">" +
        '<i class="dropdown icon"></i>' +
        (cur ? '<div class="text">' + selectOptionHTML(cur) + "</div>"
            : '<div class="default text">' + seEsc(o.placeholder || "") + "</div>") +
        '<div class="menu" role="listbox" id="' + seEsc(id + "Menu") + '">' + opts.map((x, i) =>
            (x.divider ? '<div class="divider" aria-hidden="true"></div>' : "") +
            '<div class="item' + (x === cur ? " active selected" : "") + '" id="' + seEsc(id + "Opt" + i) + '"' +
            ' data-value="' + seEsc(x.value) + '" role="option">' + selectOptionHTML(x) + "</div>").join("") + "</div></div>";
}

// An option's content: its icon, if any, then its text, escaped.
function selectOptionHTML(x) {
    return (x.icon ? '<i class="' + seEsc(x.icon) + ' icon" aria-hidden="true"></i>' : "") + seEsc(x.text);
}

// The raw value of a pick. Semantic writes the input escaped (a " becomes
// &quot;, and nothing else changes) before it fires change: given the
// options' raw values, the one the input names. An exact match wins, so a
// raw value that really holds "&quot;" is kept.
function selectRawValue(inputValue, rawValues) {
    const v = String(inputValue == null ? "" : inputValue);
    const raws = rawValues || [];
    if (raws.indexOf(v) >= 0) return v;
    const hit = raws.find(r => String(r).replace(/"/g, "&quot;") === v);
    return hit === undefined ? v : String(hit);
}

// Where an open menu goes, in the frame's viewport coordinates. trigger is
// the box ({top, bottom}), menuHeight the menu's own height, band the visible
// part of the frame ({top, bottom}). Below when it fits there, above when
// only that side has room; otherwise on the roomier side, its height cut to
// the room, so the list scrolls rather than leaving the band.
//   -> {up, top, maxHeight}
function selectMenuPlacement(trigger, menuHeight, band) {
    const below = band.bottom - SELECT_MENU_MARGIN - trigger.bottom;
    const above = trigger.top - (band.top + SELECT_MENU_MARGIN);
    let up;
    if (menuHeight <= below) up = false;
    else if (menuHeight <= above) up = true;
    else up = above > below;
    const room = Math.max(0, up ? above : below);
    const h = Math.min(menuHeight, room);
    return { up: up, top: Math.round(up ? trigger.top - h : trigger.bottom), maxHeight: Math.round(h) };
}

// --- the DOM half -----------------------------------------------------------

const SELECT_ON_TOP = !seNode && typeof HTMLElement !== "undefined" && "showPopover" in HTMLElement.prototype;

// The nearest ancestor that clips: what Semantic measures against when it
// places the menu itself (no popover).
function selectClipBox($dd) {
    let el = $dd[0].parentElement;
    for (; el && el !== document.body; el = el.parentElement) {
        if (/(auto|scroll|hidden)/.test(getComputedStyle(el).overflowY)) return $(el);
    }
    return $(window);
}

// Into the top layer, then placed.
function openSelectMenu($dd, menu) {
    menu.setAttribute("popover", "manual");
    menu.classList.add("fqdnSelectMenu");
    try { menu.showPopover(); } catch (e) { /* already open */ }
    placeSelectMenu($dd, menu);
}

// In the visible band, as wide as the box. Measured at its own height: the
// cut of an earlier placement is taken off first.
function placeSelectMenu($dd, menu) {
    const r = $dd[0].getBoundingClientRect();
    menu.style.maxHeight = "";
    menu.style.left = Math.round(r.left) + "px";
    menu.style.width = menu.style.minWidth = Math.round(r.width) + "px";
    const g = frameGeometry(window);
    const band = visibleBand(g); // document coordinates
    const p = selectMenuPlacement({ top: r.top, bottom: r.bottom }, menu.offsetHeight,
        { top: band.top - g.scrollY, bottom: band.bottom - g.scrollY });
    menu.style.top = p.top + "px";
    menu.style.maxHeight = p.maxHeight + "px";
    // Semantic's own upward look: the box's flat side faces the menu.
    $dd.toggleClass("upward", p.up);
}

function closeSelectMenu($dd, menu) {
    try { menu.hidePopover(); } catch (e) { /* not open */ }
    menu.removeAttribute("popover");
    menu.classList.remove("fqdnSelectMenu");
    ["left", "top", "width", "minWidth", "maxHeight"].forEach(k => { menu.style[k] = ""; });
    $dd.removeClass("upward");
}

// initSelect($dd, onChange): wires one dropdown drawn by selectHTML, once.
// onChange(value), if given, runs on a pick with the raw value; the hidden
// input's change event fires either way, the input already holding it.
function initSelect($dd, onChange) {
    if (!$dd.length || $dd.data("fqdnSelectReady")) return;
    $dd.data("fqdnSelectReady", true);
    const menu = $dd.children(".menu")[0];
    const $input = $dd.children('input[type="hidden"]');
    const isOpen = () => $dd.hasClass("visible") || $dd.hasClass("active");
    // Semantic writes the value escaped, then fires change: a handler on the
    // input itself runs before every delegated reader and puts the raw
    // value back (selectRawValue).
    const rawBack = function () {
        const el = $input[0];
        if (!el) return;
        const raws = $(menu).children(".item").map(function () { return this.getAttribute("data-value"); }).get();
        const raw = selectRawValue(el.value, raws);
        if (raw !== el.value) el.value = raw;
    };
    $input.on("change", rawBack);
    // The highlighted item, for assistive technology: Semantic moves the
    // .selected class; the box names that item while the menu is open.
    const syncActive = function () {
        const it = $(menu).children(".item.selected")[0];
        if ($dd.attr("aria-expanded") === "true" && it && it.id) $dd.attr("aria-activedescendant", it.id);
        else $dd.removeAttr("aria-activedescendant");
    };
    if (menu && window.MutationObserver) {
        new MutationObserver(syncActive).observe(menu, { subtree: true, attributes: true, attributeFilter: ["class"] });
    }
    // Bound before Semantic's own handler on the same element, so it sees
    // the menu still open. Esc closes the menu (Semantic does, right after)
    // and goes no further: dialog.js's Esc on the document would close the
    // dialog, and app.js's would clear a table's selection. Enter and Space
    // open a closed menu, as a native select does (Semantic opens on
    // ArrowDown only), and are stopped so they do not also pick an item.
    // Space on an open menu picks the highlighted item, as Enter does (and
    // as a native select's open list does); with none highlighted the menu
    // stays open. Either way the key is not the page's: it would scroll.
    $dd.on("keydown", function (ev) {
        if (ev.key === "Escape" && isOpen()) {
            ev.preventDefault();
            ev.stopPropagation();
            return;
        }
        if (ev.key === " " && isOpen()) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            const $it = $(menu).children(".item.selected").first();
            if ($it.length) $it.trigger("click");
            return;
        }
        if ((ev.key === "Enter" || ev.key === " ") && !isOpen() && !$dd.hasClass("disabled")) {
            ev.preventDefault();
            ev.stopImmediatePropagation();
            $dd.dropdown("show");
        }
    });
    $dd.dropdown({
        // An arrow moves the highlight, Enter picks: a pick redraws the
        // import step, which must not happen under the operator's arrow keys.
        selectOnKeydown: false,
        // drawKeepingFocus gives the focus back after a redraw; opening on
        // focus would pop the menu open then.
        showOnFocus: false,
        // In the top layer the side is ours (openSelectMenu); otherwise
        // Semantic's, measured against the box that clips.
        direction: SELECT_ON_TOP ? "downward" : "auto",
        context: SELECT_ON_TOP ? window : selectClipBox($dd),
        transition: SELECT_ON_TOP ? "none" : "auto",
        // Semantic hands its raw value here.
        onChange: function (value) { if (onChange) onChange(String(value == null ? "" : value)); },
        onShow: function () {
            $dd.attr("aria-expanded", "true");
            if (SELECT_ON_TOP && menu) openSelectMenu($dd, menu);
            syncActive();
        },
        onHide: function () {
            $dd.attr("aria-expanded", "false");
            if (SELECT_ON_TOP && menu) closeSelectMenu($dd, menu);
            syncActive();
        },
    });
    // Initialising, Semantic writes a drawn value back escaped, and fires
    // no change for it.
    rawBack();
}

// Every dropdown selectHTML drew under $root that is not wired yet.
function initSelects($root) {
    $root.find(".fqdnSelect").each(function () { initSelect($(this)); });
}

// Whether a pick under $root is in use: open, or holding the focus. A
// redraw then would close the menu under the operator, or move the value.
function selectBusy($root) {
    return $root.find(".fqdnSelect").filter(function () {
        return this === document.activeElement || $(this).hasClass("visible") || $(this).hasClass("active");
    }).length > 0;
}

// Closes every open picker: on a route change (router.js syncRoute) and when
// the dialog closes (dialog.js hideDialog), so no menu stays in the top layer
// over a page or a dialog that is gone; and when the dialog or the frame
// scrolls under an open menu (a capture listener; the list's own scroll is
// not one). The parent page scrolling needs nothing: the frame moves as a
// whole, and the menu, fixed in the frame, moves with its box.
function closeOpenSelects(ev) {
    if (ev && ev.target && ev.target.nodeType === 1 && $(ev.target).closest(".fqdnSelectMenu").length) return;
    $(".fqdnSelect.active, .fqdnSelect.visible").dropdown("hide");
    // Whatever Semantic no longer counts as open, nothing stays on top.
    $(".fqdnSelectMenu").each(function () { closeSelectMenu($(this).parent(), this); });
}

// A resize -- most often the frame's own height following the panel (app.js
// floors it) -- places an open menu again; only a box that is no longer
// drawn closes its menu.
function placeOpenSelects() {
    $(".fqdnSelectMenu").each(function () {
        const $dd = $(this).parent();
        const r = $dd[0].getBoundingClientRect();
        if (!$dd[0].isConnected || (r.width === 0 && r.height === 0)) { $dd.dropdown("hide"); closeSelectMenu($dd, this); return; }
        placeSelectMenu($dd, this);
    });
}

// The ⋯ menus and the attach picker of the page being left: an open one holds
// off every redraw of its table or heading (tableBusy), and the next page
// would keep showing the last one's rows under its own title. Semantic drops
// the class only once its closing animation starts, so it goes here.
function closeOpenMenus() {
    $(".rowMenu.active, .rowMenu.visible, #attachSelect.active, #attachSelect.visible").each(function () {
        $(this).dropdown("hide").removeClass("active");
    });
}

// A Semantic dropdown used as a menu button (the ⋯ menus, the attach picker),
// told to assistive technology: the roles, whether it is open, and the item
// the arrows are on, which Semantic marks with a class alone. menuAriaOpen
// goes in its onShow, menuAriaClosed in its onHide.
let menuItemIds = 0;

function initMenuAria($dd) {
    const menu = $dd.children(".menu")[0];
    if (!menu) return;
    $dd.attr({ role: "button", "aria-haspopup": "menu", "aria-expanded": "false" });
    if (!window.MutationObserver) return;
    new MutationObserver(() => menuAriaActive($dd)).observe(menu, { subtree: true, attributes: true, attributeFilter: ["class"] });
}

function menuAriaActive($dd) {
    const it = $dd.children(".menu").children(".item.selected")[0];
    if ($dd.attr("aria-expanded") === "true" && it && it.id) $dd.attr("aria-activedescendant", it.id);
    else $dd.removeAttr("aria-activedescendant");
}

// The roles go on at each opening: the attach picker's items change with the
// configuration.
function menuAriaOpen($dd) {
    const $menu = $dd.children(".menu").attr("role", "menu");
    $menu.children(".item").attr("role", "menuitem").each(function () { if (!this.id) this.id = "menuItem" + (++menuItemIds); });
    $menu.children(".divider").attr("role", "separator");
    $dd.attr("aria-expanded", "true");
    menuAriaActive($dd);
}

function menuAriaClosed($dd) {
    $dd.attr("aria-expanded", "false");
    menuAriaActive($dd);
}

if (seNode) {
    module.exports = { selectHTML, selectRawValue, selectMenuPlacement, SELECT_MENU_MARGIN };
} else {
    $(function () {
        // A div is not labelable: a click on a picker's own label focuses it.
        $(document).on("click", "label[data-picker]", function (ev) {
            const key = this.getAttribute("data-picker");
            const box = $(".fqdnSelect").filter(function () { return this.getAttribute("data-focus") === key; })[0];
            if (!box || $(box).hasClass("disabled")) return;
            ev.preventDefault();
            box.focus();
        });
        if (!SELECT_ON_TOP) return;
        document.addEventListener("scroll", closeOpenSelects, true);
        window.addEventListener("resize", placeOpenSelects);
    });
}
