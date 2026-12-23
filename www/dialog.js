// FQDN Whitelist Sync — the one dialog, placed where the operator is looking.
//
// Zoraxy loads the panel in an iframe that app.js floors to the panel's own
// height, so the frame is often thousands of pixels tall and it is the PARENT
// page that scrolls. Inside the frame, position:fixed is relative to the
// frame, not to the window: a dialog centred that way sits in the middle of a
// 3000px box, possibly two screens away from the button that opened it. That
// is why the old confirmation was drawn in the page instead.
//
// Here the dialog is placed from the visible band: the part of the frame that
// is inside the parent's viewport, read through window.frameElement (the
// sandbox is "allow-scripts allow-same-origin", so it is readable). The same
// measure another plugin of the same author uses. When the parent cannot be read
// -- a stricter sandbox, or the panel opened on its own -- the frame's own
// viewport is what the operator sees, and the dialog is centred in it.
//
// The overlay is a Semantic page dimmer: position:fixed covers the frame's
// whole viewport, which is all of the frame. The box is position:absolute in
// document coordinates, outside .standardContainer, so the frame floor never
// measures it; dialogTop keeps it inside the document, so it never gives the
// frame a scroll area of its own either.
//
// The decisions are pure and run under node from ui_test.go: the placement
// arithmetic and dialogController (focus bookkeeping, what dismisses). The
// DOM half below only wires them; its boot runs in the browser alone.

// Room between the dialog and the edges of the band, so a tall dialog does not
// start flush under the parent's window edge (or Zoraxy's header).
const DIALOG_MARGIN = 16;
// The dialog is no taller than the band, so its title and its buttons are both
// on screen and the body scrolls between them (index.html .fqdnDialog); but
// never squeezed below this, where nothing of the body would be left.
const DIALOG_MIN_HEIGHT = 240;
// Scrolled almost past the frame, the band is a sliver. A dialog needs room:
// give back a usable band inside the frame rather than nine pixels.
const DIALOG_MIN_BAND = 200;

// Where this frame sits, in the terms the parent can answer. Every number is
// in this document's coordinates or the parent's viewport; win is window,
// passed in so the tests can hand in a stub.
//
//   frameTop      the frame's top edge in the parent's viewport (negative
//                 once the parent has scrolled past it)
//   parentTop     where the parent's viewport is free: the bottom of Zoraxy's
//                 fixed menu bar, drawn over the frame once the page scrolls
//   parentHeight  the parent window's inner height
//   viewHeight    this document's viewport: the frame's own box
//   scrollY       this document's scroll offset (0 while the floor holds)
function frameGeometry(win) {
    const own = { fromParent: false, viewHeight: win.innerHeight, scrollY: win.scrollY || 0 };
    try {
        const frame = win.frameElement; // null when not embedded; throws cross-origin
        if (!frame) return own;
        return {
            fromParent: true,
            frameTop: frame.getBoundingClientRect().top,
            parentTop: parentBarBottom(win.parent),
            parentHeight: win.parent.innerHeight,
            viewHeight: win.innerHeight,
            scrollY: win.scrollY || 0,
        };
    } catch (e) {
        return own;
    }
}

// The bottom edge of the parent's fixed menu bar (.menubar, 53px on Zoraxy
// v3.3.5 and v3.3.6-rc1), 0 for a parent without one or whose bar scrolls away.
function parentBarBottom(parent) {
    const bar = parent.document && parent.document.querySelector(".menubar");
    if (!bar || parent.getComputedStyle(bar).position !== "fixed") return 0;
    return Math.max(0, bar.getBoundingClientRect().bottom);
}

function clampTo(v, lo, hi) { return Math.max(lo, Math.min(v, hi)); }

// The part of this document the operator can see, in document coordinates.
// Two clips: the parent's viewport decides what is on screen, and the frame's
// own box what can be painted at all.
function visibleBand(g) {
    let top, bottom;
    if (g.fromParent) {
        top = clampTo((g.parentTop || 0) - g.frameTop, 0, g.viewHeight);
        bottom = clampTo(g.parentHeight - g.frameTop, top, g.viewHeight);
        if (bottom - top < DIALOG_MIN_BAND) {
            top = Math.max(0, bottom - DIALOG_MIN_BAND);
            bottom = Math.min(g.viewHeight, Math.max(bottom, top + DIALOG_MIN_BAND));
        }
    } else {
        top = 0;
        bottom = g.viewHeight;
    }
    top += g.scrollY;
    bottom += g.scrollY;
    return { top: top, bottom: bottom, height: bottom - top };
}

// The dialog's top, in document coordinates: centred in the band; a dialog
// taller than the band starts at the band's top, so its title and the start
// of the preview are what is seen; and never past the end of the document.
function dialogTop(band, dialogHeight, docHeight) {
    let top = dialogHeight + 2 * DIALOG_MARGIN > band.height
        ? band.top + DIALOG_MARGIN
        : band.top + (band.height - dialogHeight) / 2;
    top = Math.min(top, docHeight - dialogHeight - DIALOG_MARGIN);
    return Math.max(0, Math.round(top));
}

// The height the dialog is clamped to: what the frame floor sizes the frame
// to (.standardContainer's bottom), or the frame's own viewport if that is
// taller. Never documentElement.scrollHeight: that counts the absolutely
// positioned dialog itself, and a dialog clamped to a document it inflates
// overhangs the real end and gives the frame a scroll area of its own.
function contentHeight(containerBottom, viewHeight) {
    return Math.max(Math.ceil(containerBottom), viewHeight);
}

// Never taller than the band (DIALOG_MIN_HEIGHT at least) nor than that
// document, margins included: the rest scrolls inside the box.
function dialogMaxHeight(docHeight, bandHeight) {
    return Math.max(0, Math.min(docHeight - 2 * DIALOG_MARGIN, Math.max(bandHeight - 2 * DIALOG_MARGIN, DIALOG_MIN_HEIGHT)));
}

// Where Tab / Shift+Tab sends focus inside the open dialog. count is how many
// focusable elements the box holds, current the index of the focused one (-1
// when focus is on the box itself or outside it). Forward from the last goes
// to the first, backward from the first to the last, and from -1 the first or
// the last. -1 back when there is nothing to move to.
function nextFocusIndex(count, current, shift) {
    if (count <= 0) return -1;
    if (current < 0 || current >= count) return shift ? count - 1 : 0;
    return (current + (shift ? count - 1 : 1)) % count;
}

// Focus bookkeeping and dismissal, without the DOM.
//   show(ctx)        ctx = { active, body, inBox(el) }: the opener is the
//                    focused element when the dialog was closed; opened over
//                    itself (a preview turning into a job's progress) it
//                    stays the button the operator first pressed.
//   hide(inDocument) closes; returns the opener to give focus back to, or
//                    null if there is none or a repaint removed it.
//   dismisses(ev)    { type: "keydown", key, composing } or { type: "click",
//                    onOverlay }: Escape and a click on the overlay itself
//                    are Cancel; a click inside the box is not, nor an
//                    Escape that ends an IME composition (composing: it
//                    drops the composed text). Nothing while closed.
function dialogController() {
    let open = false;
    let opener = null;
    return {
        isOpen: function () { return open; },
        show: function (ctx) {
            if (!open) {
                const a = ctx.active;
                opener = a && a !== ctx.body && !ctx.inBox(a) ? a : null;
            }
            open = true;
        },
        hide: function (inDocument) {
            if (!open) return null;
            open = false;
            const o = opener;
            opener = null;
            return o && inDocument(o) ? o : null;
        },
        dismisses: function (ev) {
            if (!open) return false;
            if (ev.type === "keydown") return ev.key === "Escape" && !ev.composing;
            if (ev.type === "click") return ev.onOverlay === true;
            return false;
        },
    };
}

// --- the DOM half -----------------------------------------------------------
//
// showDialog(onDismiss) shows the overlay and the box, places it and moves
// focus into it; onDismiss is what Escape and a click on the overlay do
// (app.js passes closeDialog, the same as Cancel). hideDialog() hides it and
// gives focus back to whatever opened it. The box's content -- title, body,
// buttons -- is app.js's to fill, as before. Defined at top level, like every
// other panel script, and called only once the page is up.
const dialogState = dialogController();
let dialogDismiss = null;
let dialogPlaceQueued = false;
let dialogOpenerKey = null; // the opener's data-focus key

function placeDialog() {
    const box = document.getElementById("dialogBox");
    const content = document.querySelector(".standardContainer");
    if (!box || box.hidden || !content) return;
    const doc = contentHeight(content.getBoundingClientRect().bottom + window.scrollY, window.innerHeight);
    const band = visibleBand(frameGeometry(window));
    box.style.maxHeight = dialogMaxHeight(doc, band.height) + "px";
    box.style.top = dialogTop(band, box.offsetHeight, doc) + "px";
}

// Coalesced to a frame: resize fires far faster than anything is drawn.
function queuePlaceDialog() {
    if (dialogPlaceQueued) return;
    dialogPlaceQueued = true;
    requestAnimationFrame(function () { dialogPlaceQueued = false; placeDialog(); });
}

function showDialog(onDismiss) {
    const box = document.getElementById("dialogBox");
    if (!box) return;
    dialogDismiss = onDismiss || null;
    if (!dialogState.isOpen()) dialogOpenerKey = document.activeElement && document.activeElement.getAttribute("data-focus");
    dialogState.show({ active: document.activeElement, body: document.body, inBox: el => box.contains(el) });
    $("#dialogOverlay").addClass("active");
    box.hidden = false;
    placeDialog();
    box.focus({ preventScroll: true });
}

function hideDialog() {
    const box = document.getElementById("dialogBox");
    if (!box || box.hidden) return;
    // An open picker's menu is in the top layer, not in the box: it would
    // outlive the dialog (selects.js).
    closeOpenSelects();
    box.hidden = true;
    // Reset, so nothing of this opening is left to the next one.
    box.style.top = "";
    $("#dialogOverlay").removeClass("active");
    dialogDismiss = null;
    // A redraw under the dialog replaced the opener: the same control, found by
    // its key; its row gone too, the page's heading, so the keyboard does not
    // start again from the top of the panel.
    const again = () => Array.from(document.querySelectorAll("[data-focus]"))
        .find(el => el.getAttribute("data-focus") === dialogOpenerKey && el.offsetParent);
    const opener = dialogState.hide(el => document.contains(el)) ||
        (dialogOpenerKey && again()) || (dialogOpenerKey && document.getElementById("pageHeading"));
    dialogOpenerKey = null;
    if (opener && opener.focus) opener.focus({ preventScroll: true });
}

// Every branch leaves out tabindex="-1": reachable by script, not by Tab.
const DIALOG_FOCUSABLE = [
    'a[href]', 'button:not([disabled])', 'input:not([disabled]):not([type="hidden"])',
    'select:not([disabled])', 'textarea:not([disabled])', 'summary',
    '[contenteditable]:not([contenteditable="false"])', '[tabindex]',
].map(b => b + ':not([tabindex="-1"])').join(", ");

// Whether a candidate counts for Tab: laid out (offsetParent is null for a
// hidden element), or already holding focus.
function focusableVisible(el, active) {
    return el.offsetParent !== null || el === active;
}

// Scrolls the dialog's body, and nothing else, to a control Tab moved to: the
// browser's own scrolling would move Zoraxy's page too.
function revealInBody(el) {
    const body = document.getElementById("dialogBody");
    if (!body || !body.contains(el)) return;
    const r = el.getBoundingClientRect(), b = body.getBoundingClientRect();
    if (r.top < b.top) body.scrollTop -= b.top - r.top + DIALOG_MARGIN;
    else if (r.bottom > b.bottom) body.scrollTop += r.bottom - b.bottom + DIALOG_MARGIN;
}

// Keeps Tab inside the box while it is open.
function trapDialogTab(ev) {
    const box = document.getElementById("dialogBox");
    if (!box || box.hidden) return;
    const items = Array.prototype.filter.call(box.querySelectorAll(DIALOG_FOCUSABLE), function (el) {
        return focusableVisible(el, document.activeElement);
    });
    const next = nextFocusIndex(items.length, items.indexOf(document.activeElement), ev.shiftKey);
    ev.preventDefault();
    if (next >= 0) { items[next].focus({ preventScroll: true }); revealInBody(items[next]); }
    else box.focus({ preventScroll: true });
}

function dismissDialog() {
    if (dialogDismiss) dialogDismiss(); else hideDialog();
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        DIALOG_MARGIN, DIALOG_MIN_BAND, DIALOG_MIN_HEIGHT, parentBarBottom, frameGeometry, visibleBand, dialogTop,
        contentHeight, dialogMaxHeight, dialogController, nextFocusIndex, DIALOG_FOCUSABLE, focusableVisible,
    };
} else {
    $(function () {
        const box = document.getElementById("dialogBox");
        $("#dialogOverlay").on("click", function (ev) {
            if (dialogState.dismisses({ type: "click", onOverlay: ev.target === ev.currentTarget })) dismissDialog();
        });
        $(document).on("keydown", function (ev) {
            if (ev.key === "Tab" && dialogState.isOpen()) { trapDialogTab(ev); return; }
            if (dialogState.dismisses({ type: "keydown", key: ev.key, composing: keyComposing(ev) })) {
                ev.preventDefault();
                dismissDialog();
            }
        });
        // Content that grows (a job's outcomes arriving) is re-centred.
        if (box && window.ResizeObserver) new ResizeObserver(queuePlaceDialog).observe(box);
        window.addEventListener("resize", queuePlaceDialog);
        // The parent page scrolls under the frame, so the band moves with it:
        // the open dialog follows the viewport.
        try {
            window.parent.addEventListener("resize", queuePlaceDialog);
            window.parent.addEventListener("scroll", queuePlaceDialog);
            // They live on Zoraxy's window, which outlasts this frame: a
            // reloaded plugin frame must leave no closure there.
            window.addEventListener("pagehide", function () {
                try {
                    window.parent.removeEventListener("resize", queuePlaceDialog);
                    window.parent.removeEventListener("scroll", queuePlaceDialog);
                } catch (e) { /* not same-origin */ }
            });
        } catch (e) { /* not same-origin */ }
    });
}
