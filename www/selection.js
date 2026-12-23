// FQDN Whitelist Sync — the selection model every table of the panel shares.
//
// Pure functions: no DOM, no jQuery. A selection is {keys: Set, anchor}; rows
// are {key, selectable} in display order, keys are strings. Rows that cannot
// be selected are skipped by range and by all-visible. The renderers at the
// end return HTML strings, every value through esc().

function selNew() {
    return { keys: new Set(), anchor: null };
}

function selSelectable(rows) {
    return rows.filter(r => r.selectable);
}

// Without shift the key flips and becomes the anchor. With shift and an anchor
// still visible, every selectable row between the anchor and the key
// (inclusive) takes the clicked row's new state. An anchor filtered away makes
// it a plain toggle.
// A key whose row is absent or unselectable changes nothing, anchor included.
function selToggle(s, key, rows, shift) {
    const idx = rows.findIndex(r => r.key === key);
    if (idx < 0 || !rows[idx].selectable) return s;
    const on = !s.keys.has(key);
    const from = shift && s.anchor !== null ? rows.findIndex(r => r.key === s.anchor) : -1;
    if (from >= 0) {
        const lo = Math.min(from, idx), hi = Math.max(from, idx);
        for (let i = lo; i <= hi; i++) {
            if (!rows[i].selectable) continue;
            if (on) s.keys.add(rows[i].key); else s.keys.delete(rows[i].key);
        }
    } else if (on) {
        s.keys.add(key);
    } else {
        s.keys.delete(key);
    }
    s.anchor = key;
    return s;
}

function selAllVisible(s, rows, on) {
    for (const r of selSelectable(rows)) {
        if (on) s.keys.add(r.key); else s.keys.delete(r.key);
    }
    return s;
}

function selHeaderState(s, rows) {
    const sel = selSelectable(rows);
    const n = sel.filter(r => s.keys.has(r.key)).length;
    if (n === 0) return "none";
    return n === sel.length ? "all" : "some";
}

// existing: every selectable key of the full, unfiltered list.
function selPrune(s, existing) {
    const keep = new Set(existing);
    let dropped = 0;
    for (const k of [...s.keys]) {
        if (!keep.has(k)) { s.keys.delete(k); dropped++; }
    }
    if (s.anchor !== null && !keep.has(s.anchor)) s.anchor = null;
    return dropped;
}

function selHidden(s, visibleRows) {
    const vis = new Set(visibleRows.map(r => r.key));
    let n = 0;
    for (const k of s.keys) if (!vis.has(k)) n++;
    return n;
}

function selClear(s) {
    s.keys.clear();
    s.anchor = null;
    return s;
}

// --- the column, the header box and the bar ----------------------------------------
//
// esc comes from html.js: a global in the browser, required under node. It is
// looked up at call time, so the load order of the two files does not matter.
const selEsc = s => ((typeof module !== "undefined" && module.exports) ? require("./html.js").esc : esc)(s);

// The box: Fomantic's fitted checkbox drawn by its .box span (a <label> would
// nest in the hit label). It needs no Semantic JS: app.js's one click handler
// on .selHit decides, and the redraw paints the state.
function selBoxHTML(table, focusKey, ariaLabel, attrs) {
    return '<span class="ui fitted checkbox"><input type="checkbox" data-focus="sel:' + selEsc(table) + ":" + selEsc(focusKey) +
        '" aria-label="' + selEsc(ariaLabel) + '"' + attrs + '><span class="box"></span></span>';
}

// The first cell of a row: a label filling the cell around the box, the hit
// target, on a selectable row; the same cell empty on any other, so every row
// keeps the column. name is what the row shows (an address, "Cloudflare
// (provider)"), which the box is read as; the key stays internal, and names
// the box only when no name is given. An unselectable row with a reason (one
// that could be selected but for another row picked) draws its box disabled,
// saying why in its title and to assistive technology.
function selCellHTML(table, key, selectable, checked, name, reason) {
    const label = name === undefined || name === null || name === "" ? key : name;
    if (!selectable && reason) {
        return '<td class="selCell"><span class="selOff" title="' + selEsc(reason) + '">' +
            selBoxHTML(table, key, "Select " + label, " disabled") + '<span class="selReason">' + selEsc(reason) + "</span></span></td>";
    }
    if (!selectable) return '<td class="selCell"></td>';
    return '<td class="selCell"><label class="selHit" data-sel="' + selEsc(table) + '" data-key="' + selEsc(key) + '">' +
        selBoxHTML(table, key, "Select " + label, checked ? " checked" : "") + "</label></td>";
}

// The header's box, for every visible row: the hit target the cells use, to
// be put in the <th class="selCell">. state is selHeaderState's; "some" is
// marked data-indeterminate, which app.js turns into the property after the
// redraw (HTML has no attribute for it). disabled: no row can be selected.
function selHeaderHTML(table, state, disabled) {
    const attrs = (state === "all" ? " checked" : "") + (state === "some" ? ' data-indeterminate="true"' : "") + (disabled ? " disabled" : "");
    return '<label class="selHit selAll" data-sel="' + selEsc(table) + '" data-all="true">' +
        selBoxHTML(table, "*", "Select every visible row", attrs) + "</label>";
}

// The bar above a table: always drawn, so the first selection never moves
// the table under the pointer. With nothing selected it holds a hint at the
// same height (index.html gives .selBar a fixed min-height), or nothing when
// no row can be selected (noRows); then how many are selected and how many of
// those the filter hides, one button per action ({id, label, enabled, reason,
// short, icon}) and Clear. An action with a short form carries its icon, its
// label and its short label, and is named by its label: index.html shows the
// icon and the short label on a narrow frame, so the bar keeps one line.
// Clear, after the actions, turns into an icon button there. A disabled
// action says why in its title, and to assistive technology in a visually
// hidden .selReason.
function selBarHTML(table, count, hidden, actions, noRows) {
    const t = selEsc(table);
    if (!count) {
        return '<div class="selBar selBarEmpty" data-sel="' + t + '">' +
            (noRows ? "" : '<span class="selHint muted">Select rows to act on them</span>') + "</div>";
    }
    const text = count + " selected" + (hidden > 0 ? ", " + hidden + " hidden by the filter" : "");
    const buttons = (actions || []).map(a => {
        const off = !a.enabled;
        return '<span class="selAction"' + (off ? ' title="' + selEsc(a.reason) + '"' : "") + ">" +
            '<button type="button" class="ui mini basic button selAct" data-sel="' + t + '" data-act="' + selEsc(a.id) +
            '" data-focus="selact:' + t + ":" + selEsc(a.id) + '"' + (a.short ? ' aria-label="' + selEsc(a.label) + '"' : "") + (off ? " disabled" : "") + ">" +
            (a.short
                ? '<i class="' + selEsc(a.icon || "") + ' icon selIcon" aria-hidden="true"></i><span class="selLong">' + selEsc(a.label) +
                  '</span><span class="selShort" aria-hidden="true">' + selEsc(a.short) + "</span>"
                : selEsc(a.label)) + "</button>" +
            (off ? '<span class="selReason">' + selEsc(a.reason) + "</span>" : "") + "</span>";
    }).join("");
    return '<div class="selBar" data-sel="' + t + '"><span class="selCount" aria-live="polite" title="' + selEsc(text) + '">' + selEsc(text) + "</span>" +
        '<span class="selActions">' + buttons + "</span>" +
        '<a href="#" role="button" class="selClear" data-sel="' + t + '" data-focus="selclear:' + t + '" aria-label="Clear selection" title="Clear selection">' +
        '<span class="selLong">Clear</span><i class="close icon selShort" aria-hidden="true"></i></a></div>';
}

if (typeof module !== "undefined" && module.exports) {
    module.exports = {
        selNew, selToggle, selAllVisible, selHeaderState, selPrune, selHidden, selClear,
        selCellHTML, selHeaderHTML, selBarHTML,
    };
}
