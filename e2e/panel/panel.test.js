"use strict";

/* The panel in a browser: the wiring ui_test.go can only read as text. The
 * real www/ runs in a frame like Zoraxy's against a stub of the plugin's API
 * (stub.js); no Zoraxy, no plugin and no network are needed.
 *
 *     ZORAXY_WEB=<zoraxy>/src/web npx -y -p playwright node --test e2e/panel/panel.test.js
 *
 * Every test has a stub and a page of its own, so any one can run alone.
 */

const { describe, it, after } = require("node:test");
const assert = require("node:assert");
const { startStub, skipReason, findPlaywright } = require("./stub.js");

const reason = skipReason();
// The timeout is for the whole suite, not for a case: a case ends on its own
// waits, a few seconds each.
const opts = reason ? { skip: reason } : { concurrency: 4, timeout: 240000 };
const OFFICE = "r-office", BRANCH = "r-branch", TPL = "t_officeaaaa";
// Launched by the first test that runs, whichever it is.
let browser = null;
const launched = () => browser = browser || findPlaywright().chromium.launch();

after(async () => { if (browser) await (await browser).close(); });

// Opens the panel on a route. f is its frame; focus() the data-focus key (or
// id) of the element with the keyboard focus; poll() one tick of the panel's
// own poll, waited for. A script error, or a request nothing answers, fails
// the test when it closes.
// done collects what to close, so a panel that never comes up leaves nothing
// listening.
async function open(route, o, done) {
    const stub = await startStub();
    done.push(() => stub.stop());
    const ctx = await (await launched()).newContext({ viewport: { width: o.width || 1200, height: o.height || 900 } });
    done.push(() => ctx.close());
    await ctx.addInitScript(dark => localStorage.setItem("theme", dark ? "dark" : "light"), !!o.dark);
    const page = await ctx.newPage();
    page.setDefaultTimeout(8000);
    const faults = [];
    page.on("pageerror", e => faults.push(e.message));
    await page.goto(stub.url + route);
    const f = page.frames().find(x => x !== page.mainFrame()) || await page.waitForEvent("frameattached");
    await f.waitForFunction(() => typeof stateCache !== "undefined" && stateCache && rulesLoaded);
    await f.waitForFunction(() => document.querySelector("#navRules .navRule"));
    const p = {
        stub, page, f,
        $: sel => f.locator(sel),
        focus: () => f.evaluate(() => document.activeElement.getAttribute("data-focus") || document.activeElement.id),
        poll: async () => {
            await f.evaluate(() => Promise.all([loadState(), loadEntries()].filter(Boolean).map(x => new Promise(r => x.always(r)))));
        },
        hash: () => f.evaluate(() => location.hash),
        toasts: () => page.evaluate(() => window.toasts.map(t => t.html)),
        dialogOpen: () => f.evaluate(() => !document.getElementById("dialogBox").hidden),
        menu: async (key, item) => {
            await f.locator(`[data-focus="menu:${key}"]`).click();
            await f.locator(`[data-focus="menu:${key}"] > .menu.visible:not(.animating)`).waitFor();
            await f.locator(`[data-focus="menu:${key}"] .item[data-value="${item}"]`).click();
        },
        pick: async (focus, value) => {
            const box = f.locator(`.fqdnSelect[data-focus="${focus}"]`);
            await box.click();
            await box.locator(".menu.visible:not(.animating)").waitFor();
            await box.locator(`.item[data-value="${value}"]`).click();
        },
        check: () => {
            assert.deepStrictEqual(faults, [], "script errors");
            assert.deepStrictEqual(stub.unknown, [], "requests nothing answers");
        },
    };
    return p;
}

// Runs body on an open panel, then closes everything whatever happened.
async function on(route, o, body) {
    const done = [];
    try {
        const p = await open(route, o, done);
        await body(p);
        p.check();
    } finally {
        for (const close of done.reverse()) await close().catch(() => {});
    }
}

const eventually = async (what, fn) => {
    const end = Date.now() + 5000;
    for (;;) {
        if (await fn()) return;
        if (Date.now() > end) assert.fail(what);
        await new Promise(r => setTimeout(r, 50));
    }
};

describe("the panel's wiring, in a browser", opts, () => {

    // --- layout, on every width and theme ---------------------------------

    for (const width of [400, 700, 1200]) {
        for (const dark of [false, true]) {
            it(`${width}px ${dark ? "dark" : "light"}: every page fits, and the boxes line up`, () => on(`#rule/${OFFICE}/sources`, { width, dark }, async p => {
                assert.strictEqual(await p.f.evaluate(() => document.body.classList.contains("darkTheme")), dark);
                assert.strictEqual(await p.$(".navCompact").isVisible(), width < 760);
                for (const [route, ready] of [
                    [`#rule/${OFFICE}/sources`, "#fqdnTable .srcRow"], [`#rule/${OFFICE}/whitelist`, "#entriesBody .adoptNewBtn"],
                    [`#template/${TPL}`, "#templateTable .srcRow"], ["#settings", "#saveSettingsBtn"], ["#io", "#exportAllBtn"]]) {
                    await p.f.evaluate(h => { location.hash = h; }, route);
                    await p.$(ready).first().waitFor({ state: "visible" });
                    const over = await p.f.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
                    assert.strictEqual(over, 0, `${route} is ${over}px wider than its frame`);
                    const boxes = await p.f.evaluate(() => [...document.querySelectorAll("table .selBox")].filter(b => b.offsetParent).map(b => {
                        const r = b.getBoundingClientRect(), h = b.closest(".selHit").getBoundingClientRect();
                        return { x: r.left + r.width / 2, hit: Math.min(h.width, h.height), inside: h.left <= r.left && h.right >= r.right };
                    }));
                    if (/rule|template/.test(route)) assert.ok(boxes.length >= 2, `${route}: ${boxes.length} boxes`);
                    boxes.forEach(b => {
                        assert.ok(Math.abs(b.x - boxes[0].x) <= 1, `${route}: a box is ${b.x - boxes[0].x}px off the column`);
                        assert.ok(b.hit >= 24 && b.inside, `${route}: a hit area of ${b.hit}px`);
                    });
                }
            }));
        }
    }

    for (const width of [400, 1200]) {
        it(`${width}px: radios and boxes sit on the middle of their text`, () => on("#io", { width }, async p => {
            // How far the middle of each control is from its text's first line,
            // and the gap between the two.
            const off = (label, control) => p.f.evaluate(([l, c]) => [...document.querySelectorAll(l)].filter(x => x.offsetParent && x.querySelector(c)).map(x => {
                const box = x.querySelector(c).getBoundingClientRect(), text = document.createRange();
                const w = document.createTreeWalker(x.closest("tr") || x, NodeFilter.SHOW_TEXT, n => n.data.trim() ? NodeFilter.FILTER_ACCEPT : NodeFilter.FILTER_SKIP);
                text.selectNodeContents(w.nextNode());
                const t = text.getClientRects()[0];
                return { dy: Math.round(Math.abs((box.top + box.bottom - t.top - t.bottom) / 2) * 10) / 10, gap: Math.round(t.left - box.right) };
            }), [label, control]);
            const good = (what, list, n) => {
                assert.ok(list.length >= n, `${what}: ${list.length}`);
                list.forEach(x => assert.ok(x.dy <= 1.5 && x.gap >= 4, `${what}: ${JSON.stringify(list)}`));
            };
            await importFile(p);
            await p.$('.importScope[value="rule"]').click();
            good("choices", await off("label.importChoice", "input"), 3);
            const extra = await p.f.evaluate(() => {
                const d = document.createElement("div");
                d.className = "fqdnDialog"; d.style.display = "block"; d.id = "probe";
                d.innerHTML = absorbHTML([{ kind: "static", value: "10.1.0.0/24" }], [], { ownerName: "R", templateName: "T" }) +
                    renderPreview({ rules: [{ rule_id: "r", added: [], removed: [], adoptable: [{ cidr: "10.1.0.1/32", stored: "10.1.0.1" }] }], no_whitelist_change: true }, { op: "attach", adoption: { templateName: "T" } }) +
                    pickListHTML("importpick", [{ kind: "fqdn", value: "a.panel.test", key: "fqdn:a.panel.test", text: "a.panel.test" }], { keys: new Set() });
                document.getElementById("pageIO").appendChild(d);
                return d.querySelectorAll("input").length;
            });
            assert.strictEqual(extra, 4);
            good("dialog choices", await off("#probe label.absorbChoice, #probe label.adoptChoice", "input"), 2);
            good("pick list", await off("#probe .pickTable tbody .selHit", "input"), 1);
        }));
    }

    // Read from the computed style: the marks' rules were there, and lost to
    // the box's own background shorthand.
    for (const dark of [false, true]) {
        it(`${dark ? "dark" : "light"}: a ticked box draws its tick, a partly ticked one its dash`, () => on(`#rule/${OFFICE}/sources`, { dark }, async p => {
            const mark = sel => p.f.evaluate(s => getComputedStyle(document.querySelector(s)).backgroundImage, sel);
            const row = "#fqdnTable .srcRow .selBox:not(:disabled)", head = "table:has(#fqdnTable) thead .selBox";
            await p.$(row).first().waitFor();
            assert.strictEqual(await mark(row), "none");
            await p.$(row).first().click();
            await eventually("the header is not partly ticked", () => p.f.evaluate(s => document.querySelector(s).indeterminate, head));
            const ink = dark ? "%23121214" : "%23ffffff";
            for (const sel of [row, head]) {
                const image = await mark(sel);
                assert.ok(image.includes("svg") && image.includes(ink), `${sel}: ${image.slice(0, 80)}`);
            }
        }));
    }

    it("400px: a row's menu opens whole", () => on(`#rule/${OFFICE}/sources`, { width: 400 }, async p => {
        const key = "menu:static:10.96.0.0/24";
        await p.$(`[data-focus="${key}"]`).click();
        await p.$(`[data-focus="${key}"] .item[data-value="remove"]`).waitFor({ state: "visible" });
        await new Promise(r => setTimeout(r, 300));
        const hidden = await p.f.evaluate(k => {
            const items = [...document.querySelector(`[data-focus="${k}"] .menu`).children];
            return items.filter(i => { const r = i.getBoundingClientRect(); const at = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return !i.contains(at); }).map(i => i.textContent);
        }, key);
        assert.deepStrictEqual(hidden, []);
    }));

    // --- row menus, dialogs and the focus -----------------------------------

    it("an open row menu survives a poll, and its dialog gives the focus back", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        const key = "menu:fqdn:vpn.panel.test";
        await p.$(`[data-focus="${key}"]`).click();
        await p.$(`[data-focus="${key}"].visible`).waitFor();
        p.stub.state.rules.find(r => r.rule_id === OFFICE).fqdns.push({ name: "late.panel.test" });
        await p.poll();
        assert.ok(await p.$(`[data-focus="${key}"].visible`).isVisible(), "the poll closed the menu");
        assert.strictEqual(await p.$("text=late.panel.test").count(), 0, "the poll redrew the table under the menu");
        await p.$(`[data-focus="${key}"] .item[data-value="remove"]`).click();
        await eventually("no dialog", p.dialogOpen);
        assert.match(await p.$("#dialogTitle").textContent(), /^Remove vpn\.panel\.test from Head office\?$/);
        await p.page.keyboard.press("Escape");
        await eventually("the focus did not go back to the row", async () => await p.focus() === key);
        assert.strictEqual(await p.dialogOpen(), false);
        await eventually("the menu opened again with the focus", async () => await p.$(".rowMenu.visible").count() === 0);
        await p.poll();
        assert.ok(await p.$("text=late.panel.test").first().isVisible(), "the table is still held after the menu closed");
        assert.strictEqual(await p.focus(), key, "the redraw dropped the focus");
    }));

    it("Remove sends what the dialog previewed; a stale one is reviewed again", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.menu("fqdn:vpn.panel.test", "remove");
        await eventually("no dialog", p.dialogOpen);
        p.stub.answer("/api/sources/remove", () => ({ status: 409, body: { error: "the configuration changed" } }));
        await p.$("#dialogConfirmBtn").click();
        await p.$("#dialogConfirmBtn:has-text('Review again')").waitFor();
        await p.$("#dialogConfirmBtn").click();
        await p.$("#dialogConfirmBtn:has-text('Remove')").waitFor();
        p.stub.answer("/api/sources/remove", () => ({ ok: true }));
        await p.$("#dialogConfirmBtn").click();
        await eventually("the dialog stayed", async () => !await p.dialogOpen());
        const sent = p.stub.sent("/api/sources/remove");
        assert.strictEqual(sent.length, 2);
        assert.deepStrictEqual(sent[1], { rule_id: OFFICE, fqdns: '["vpn.panel.test"]', providers: "[]", statics: "[]", revision: p.stub.fx.previews.sources_remove.revision });
    }));

    for (const [name, route, key] of [["attach picker", `#rule/${OFFICE}/sources`, "attachSelect"], ["row menu", `#rule/${OFFICE}/sources`, "menu:fqdn:vpn.panel.test"], ["rule menu", `#rule/${OFFICE}/sources`, "menu:rulePage"], ["dialog picker", `#rule/${BRANCH}/sources`, "copy:from"]]) {
        it(`${name}: the arrows walk the items, Escape leaves nothing picked, Enter picks`, () => on(route, {}, async p => {
            if (key === "copy:from") {
                await p.menu("rulePage", "copy_sources");
                await eventually("no dialog", p.dialogOpen);
            }
            const box = p.$(`#${key.replace(/\W/g, "")}, [data-focus="${key}"]`).first();
            const look = () => box.evaluate(d => ({
                text: (d.querySelector(":scope > .text") || {}).textContent, value: (d.querySelector("input[type=hidden]") || {}).value,
                active: d.querySelectorAll(".item.active").length,
            }));
            const at = () => box.evaluate(d => [...d.querySelectorAll(".item")].findIndex(x => x.classList.contains("selected")));
            const rest = await look();
            await box.focus();
            await p.page.keyboard.press("Enter");
            await eventually("Enter did not open the menu", () => box.evaluate(d => d.classList.contains("visible")));
            await p.page.keyboard.press("ArrowDown");
            const first = await at();
            await p.page.keyboard.press("ArrowDown");
            assert.strictEqual(await at(), first + 1, "the arrow did not move to the next item");
            assert.deepStrictEqual(await look(), rest, "an arrow picked its item");
            await p.page.keyboard.press("ArrowUp");
            assert.strictEqual(await at(), first);
            assert.deepStrictEqual(await look(), rest, "an arrow picked its item");
            await p.page.keyboard.press("Escape");
            await eventually("Escape did not close the menu", () => box.evaluate(d => !d.classList.contains("visible")));
            assert.deepStrictEqual(await look(), rest, "Escape left an item picked");
            if (key !== "attachSelect") return;
            await p.page.keyboard.press("Enter");
            await eventually("not open again", () => box.evaluate(d => d.classList.contains("visible")));
            await p.page.keyboard.press("ArrowUp");
            await p.page.keyboard.press("Enter");
            await eventually("Enter did not ask for the attach", async () => p.stub.sent("/api/preview").length === 1);
            assert.strictEqual(p.stub.sent("/api/preview")[0].id, "t_spareaaaaa");
        }));
    }

    it("Tab stays inside the dialog", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.menu("fqdn:vpn.panel.test", "remove");
        await eventually("no dialog", p.dialogOpen);
        const inside = () => p.f.evaluate(() => document.getElementById("dialogBox").contains(document.activeElement));
        const seen = new Set();
        for (const key of ["Tab", "Tab", "Tab", "Shift+Tab", "Shift+Tab", "Shift+Tab"]) {
            await p.page.keyboard.press(key);
            assert.ok(await inside(), `${key} left the dialog`);
            seen.add(await p.focus());
        }
        assert.ok(seen.has("dialogConfirmBtn") && seen.has("dialogCancelBtn"), [...seen].join());
    }));

    for (const width of [400, 700, 1200]) {
        it(`${width}px: a redraw leaves the focus on the same control`, () => on(`#rule/${OFFICE}/whitelist`, { width }, async p => {
            await p.$('[data-focus="adoptnew:10.40.0.8"]').focus();
            const list = p.stub.entries[OFFICE].entries;
            list.unshift({ ...list.find(e => e.ip === "10.40.0.7"), ip: "10.40.0.6", canonical: "10.40.0.6/32", comment: "New one" });
            await p.poll();
            await p.$('[data-focus="adoptnew:10.40.0.6"]').waitFor();
            assert.strictEqual(await p.focus(), "adoptnew:10.40.0.8");
            // The same in the sidebar, a list the compact frame opens.
            if (width < 760) await p.$("#navSwitchRules").click();
            const link = `nav:#rule/${BRANCH}`;
            await p.$(`[data-focus="${link}"]`).focus();
            p.stub.rules.push({ id: "r-new", name: "Annexe", whitelist_enabled: true });
            p.stub.state.rules.push({ rule_id: "r-new", fqdns: [{ name: "plain.panel.test" }] });
            await p.f.evaluate(() => new Promise(r => loadRules().always(r)));
            await p.poll();
            await p.$("#navRules >> text=Annexe").waitFor({ state: "attached" });
            assert.strictEqual(await p.focus(), link);
        }));
    }

    // --- the compact switcher -------------------------------------------------

    it("700px: a switcher tap opens the section with its list, once", () => on(`#rule/${OFFICE}/sources`, { width: 700 }, async p => {
        await p.$("#navSwitchTemplates").click();
        await eventually("no template page", async () => (await p.hash()).startsWith("#template/"));
        assert.strictEqual(await p.$("#navSwitchTemplates").getAttribute("aria-expanded"), "true");
        await p.$('#navTemplates [data-focus="nav:#template/t_spareaaaaa"]').click();
        await eventually("the list stayed open", async () => await p.$("#navSwitchTemplates").getAttribute("aria-expanded") === "false");
        // A tap the settings page holds back opens no list later on.
        await p.$("#navSwitchSettings").click();
        await p.$("#graceInput").fill("60");
        await p.$("#navSwitchTemplates").click();
        await eventually("not asked", p.dialogOpen);
        await p.$("#dialogCancelBtn").click();
        await p.f.evaluate(() => { discardSettings(); location.hash = "#template/t_spareaaaaa"; }); // the tap's own target
        await eventually("no template page", async () => await p.$("#pageMain").isVisible());
        assert.strictEqual(await p.$("#navSwitchTemplates").getAttribute("aria-expanded"), "false", "the held tap opened its list");
    }));

    // --- the note editor --------------------------------------------------------

    it("a note is typed through polls and saved once", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.menu("fqdn:vpn.panel.test", "edit_note");
        const input = p.$(".noteInput");
        await input.waitFor();
        assert.strictEqual(await input.inputValue(), "Milan VPN");
        assert.strictEqual(await p.focus(), "note:input:fqdn:vpn.panel.test");
        await input.fill("Rome\u2028VPN");
        p.stub.state.rules.find(r => r.rule_id === OFFICE).fqdns[0].note = "changed elsewhere";
        await p.poll();
        assert.strictEqual(await input.inputValue(), "Rome\u2028VPN", "the poll wrote over the note");
        let release;
        p.stub.answer("/api/source/note", () => new Promise(r => { release = () => r({ ok: true }); }));
        await input.press("Enter");
        await eventually("not sent", async () => !!release);
        await p.$(".noteSave").click();
        await new Promise(r => setTimeout(r, 150));
        release();
        await input.waitFor({ state: "detached" });
        assert.deepStrictEqual(p.stub.sent("/api/source/note"), [{ rule_id: OFFICE, kind: "fqdn", value: "vpn.panel.test", note: "Rome VPN" }]);
        await eventually("the focus did not go back to the row", async () => await p.focus() === "menu:fqdn:vpn.panel.test");
    }));

    it("a refused note keeps what was typed; Escape and another page end it", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        p.stub.answer("/api/source/note", () => ({ status: 400, body: { error: "note too long" } }));
        await p.menu("static:10.96.0.0/24", "edit_note");
        await p.$(".noteInput").fill("x");
        await p.$(".noteInput").press("Enter");
        await eventually("no toast", async () => (await p.toasts()).includes("note too long"));
        assert.strictEqual(await p.$(".noteInput").inputValue(), "x");
        await p.$(".noteInput").press("Escape");
        assert.strictEqual(await p.$(".noteInput").count(), 0);
        await p.menu("static:10.96.0.0/24", "edit_note");
        await p.f.evaluate(id => { location.hash = "#rule/" + id; }, BRANCH);
        await p.f.evaluate(id => { location.hash = "#rule/" + id; }, OFFICE);
        await p.$('[data-focus="menu:static:10.96.0.0/24"]').waitFor();
        assert.strictEqual(await p.$(".noteInput").count(), 0, "the editor came back with the page");
    }));

    // --- adoption ------------------------------------------------------------------

    it("Adopt sends the preview's revision, the entries' fingerprint and the note", () => on(`#rule/${OFFICE}/whitelist`, {}, async p => {
        await p.$('[data-focus="adoptnew:10.40.0.7"]').click();
        await eventually("no dialog", p.dialogOpen);
        const note = p.$("#dialogBody .adoptNote");
        assert.strictEqual(await note.inputValue(), "Printer");
        await note.fill("Printer, floor 2");
        await p.poll();
        assert.strictEqual(await note.inputValue(), "Printer, floor 2", "the poll touched the dialog");
        p.stub.answer("/api/adopt-manual", () => ({ status: 400, body: { error: "note refused" } }));
        await p.$("#dialogConfirmBtn").click();
        await eventually("no toast", async () => (await p.toasts()).includes("note refused"));
        assert.strictEqual(await note.inputValue(), "Printer, floor 2", "a refusal lost the note");
        p.stub.answer("/api/adopt-manual", () => ({ ok: true, job: "j1" }));
        await p.$("#dialogConfirmBtn").click();
        await eventually("not sent", async () => p.stub.sent("/api/adopt-manual").length === 2);
        const sent = p.stub.sent("/api/adopt-manual")[1], fx = p.stub.fx.previews.adopt_manual;
        assert.strictEqual(sent.rule_id, OFFICE);
        assert.strictEqual(sent.cidrs, "10.40.0.7");
        assert.strictEqual(sent.revision, fx.revision);
        assert.strictEqual(sent.entries, fx.entries);
        assert.deepStrictEqual(JSON.parse(sent.notes), { "10.40.0.7": "Printer, floor 2" });
    }));

    // --- selection, copies and templates ---------------------------------------------

    it("a selection survives a poll and moves to a template", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.$('#fqdnTable .selHit[data-key="fqdn:vpn.panel.test"]').click();
        await p.poll();
        assert.ok(await p.$('#fqdnTable .selHit[data-key="fqdn:vpn.panel.test"] input').isChecked());
        await p.$("#fqdnSelBar button:has-text('Move to template')").click();
        await eventually("no dialog", p.dialogOpen);
        await p.pick("totpl:pick", TPL);
        await p.$("#dialogConfirmBtn:has-text('Next')").click();
        await p.$("#dialogConfirmBtn:has-text('Confirm')").waitFor();
        await p.$("#dialogConfirmBtn").click();
        await eventually("the dialog stayed", async () => !await p.dialogOpen());
        const [sent] = p.stub.sent("/api/sources/to-template");
        assert.strictEqual(sent.mode, "move");
        assert.strictEqual(sent.to, TPL);
        assert.strictEqual(sent.fqdns, '["vpn.panel.test"]');
        await eventually("the moved row is still selected", async () => await p.$("#fqdnTable .selBox:checked").count() === 0);
    }));

    it("a copy waits for its preview and sends the ticked sources", () => on(`#rule/${BRANCH}/sources`, {}, async p => {
        await p.menu("rulePage", "copy_sources");
        await eventually("no dialog", p.dialogOpen);
        assert.ok(await p.$("#dialogConfirmBtn").isDisabled());
        await p.pick("copy:from", OFFICE);
        await p.$(".copyPreviewBtn").click();
        await p.$("#dialogBody .copyPick .selBox").first().waitFor();
        await p.$("#dialogBody .selHit[data-key='fqdn:vpn.panel.test']").click();
        await eventually("the pick was not previewed", async () => p.stub.sent("/api/preview").length === 2 && await p.$("#dialogConfirmBtn").isEnabled());
        await p.$("#dialogConfirmBtn").click();
        await eventually("not sent", async () => p.stub.sent("/api/copy/sources").length === 1);
        const [sent] = p.stub.sent("/api/copy/sources");
        assert.strictEqual(sent.from_rule, OFFICE);
        assert.ok(!JSON.stringify(sent).includes("vpn.panel.test") && JSON.stringify(sent).includes("plain.panel.test"), JSON.stringify(sent));
    }));

    it("Save as template opens the template it made", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.menu("rulePage", "template_from_rule");
        await p.$(".copyName").pressSequentially("Copy");
        await p.$(".copyName").press("Enter");
        await eventually("no preview", async () => await p.$("#dialogConfirmBtn").isEnabled());
        p.stub.answer("/api/template/from-rule", (q, s) => {
            s.state.templates.push({ id: "t_copyaaaaaa", name: q.name });
            return { ok: true, id: "t_copyaaaaaa" };
        });
        await p.$("#dialogConfirmBtn").click();
        await eventually("the new template's page did not open", async () => await p.hash() === "#template/t_copyaaaaaa");
        await p.$(".pageTitle:has-text('Copy')").waitFor();
    }));

    it("Unpack here and Detach act on the rule, under the preview's revision", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        for (const [item, path] of [["unpack", "/api/template/unpack"], ["detach", "/api/template/detach"]]) {
            await p.menu("template:" + TPL, item);
            await eventually("no dialog", p.dialogOpen);
            await p.$("#dialogConfirmBtn").click();
            await eventually("the dialog stayed", async () => !await p.dialogOpen());
            assert.deepStrictEqual(p.stub.sent(path), [{ rule_id: OFFICE, id: TPL, revision: p.stub.fx.previews[item].revision }]);
        }
    }));

    // --- the settings page -------------------------------------------------------------

    it("a refused setting is said under its field, once, and stops the save", () => on("#settings", {}, async p => {
        p.stub.answer("/api/dns-servers", () => ({ status: 400, body: { error: "not a server" } }));
        await p.$("#intervalInput").fill("60");
        await p.$("#dnsServersInput").fill("nonsense");
        await p.$("#graceInput").fill("120");
        await p.$("#saveSettingsBtn").click();
        await p.$('[data-field="dns_servers"] .settingResult:has-text("not a server")').waitFor();
        assert.deepStrictEqual(await p.toasts(), []);
        assert.strictEqual(await p.focus(), "settings:dns");
        assert.match(await p.$('[data-field="interval"] .settingResult').textContent(), /Saved/);
        assert.deepStrictEqual(p.stub.calls.map(c => c.path), ["/api/interval", "/api/dns-servers"]);
        await p.poll();
        assert.strictEqual(await p.$("#dnsServersInput").inputValue(), "nonsense", "the poll wrote over the refused value");
        await p.$("#discardSettingsBtn").click();
        assert.strictEqual(await p.$("#dnsServersInput").inputValue(), "10.0.0.53");
    }));

    it("leaving unsaved settings asks, by link and by Back, and Back keeps its history", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.$("#navSettings").click();
        await p.$("#graceInput").fill("60");
        await p.f.evaluate(() => history.back());
        await eventually("Back was not held", p.dialogOpen);
        await eventually("Back moved", async () => await p.hash() === "#settings");
        await p.$("#dialogCancelBtn").click();
        assert.strictEqual(await p.$("#graceInput").inputValue(), "60");
        // A poll answering between a click and its hashchange does not switch
        // page behind the guard either.
        assert.ok(await p.f.evaluate(id => { location.hash = "#rule/" + id; syncRoute(); return document.getElementById("pageSettings").offsetParent !== null; }, BRANCH));
        await eventually("that click was not held", p.dialogOpen);
        await p.$("#dialogCancelBtn").click();
        await eventually("not back on the settings", async () => await p.hash() === "#settings");
        await p.f.evaluate(() => history.back());
        await eventually("Back was not held again", p.dialogOpen);
        await p.$("#dialogConfirmBtn").click();
        await eventually("Discard did not go back to the rule", async () => await p.hash() === `#rule/${OFFICE}/sources`);
        // Forward is still the settings page: no entry was rewritten or added.
        await p.f.evaluate(() => history.forward());
        await eventually("Forward is lost", async () => await p.hash() === "#settings");
        await p.$("#graceInput").fill("90");
        await p.$(`[data-focus="nav:#rule/${BRANCH}"]`).click();
        await eventually("a link was not held", p.dialogOpen);
        await p.$("#dialogConfirmBtn").click();
        await eventually("Discard did not follow the link", async () => (await p.hash()).startsWith(`#rule/${BRANCH}`));
        assert.deepStrictEqual(p.stub.calls, []);
    }));

    it("leaving during a save waits for it", () => on("#settings", {}, async p => {
        const held = [];
        p.stub.answer("/api/interval", () => new Promise(r => held.push(r)));
        await p.$("#intervalInput").fill("60");
        await p.$("#graceInput").fill("120");
        await p.$("#saveSettingsBtn").click();
        await eventually("not sent", async () => held.length === 1);
        await p.$(`[data-focus="nav:#rule/${BRANCH}"]`).click();
        await eventually("not told", async () => (await p.toasts()).some(x => x.startsWith("Saving the settings")));
        await eventually("the page changed", async () => await p.hash() === "#settings");
        assert.strictEqual(await p.dialogOpen(), false);
        held[0]({ ok: true });
        await eventually("the change was dropped", async () => (await p.hash()).startsWith(`#rule/${BRANCH}`));
        assert.deepStrictEqual(p.stub.calls.map(c => c.path), ["/api/interval", "/api/grace"], "the save was cut short");
    }));

    it("two links in a burst, then Back from unsaved settings: asked once, and the page rests", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        // Both land before the first hashchange is handled.
        await p.f.evaluate(id => { location.hash = "#rule/" + id; location.hash = "#settings"; }, BRANCH);
        await p.$("#graceInput").fill("60");
        await p.f.evaluate(() => { window.moves = 0; window.addEventListener("hashchange", () => window.moves++); history.back(); });
        await eventually("Back was not held", p.dialogOpen);
        await new Promise(r => setTimeout(r, 500));
        const moves = await p.f.evaluate(() => window.moves);
        assert.ok(moves <= 3, `${moves} hash changes in half a second`);
        assert.strictEqual(await p.hash(), "#settings");
        assert.strictEqual(await p.$("#graceInput").inputValue(), "60");
        await p.$("#dialogConfirmBtn").click();
        await eventually("Discard did not leave", async () => (await p.hash()).startsWith(`#rule/${BRANCH}`));
    }));

    it("a save that ends before the held page is back still lets go of it", () => on("#settings", {}, async p => {
        await p.f.evaluate(id => {
            settingsSaving = true;
            location.hash = "#rule/" + id;
            // Right after the router has held the change, before its undo lands.
            window.addEventListener("hashchange", () => {
                settingsSaving = false;
                const held = settingsLeaveAfterSave;
                settingsLeaveAfterSave = null;
                followHeldRoute(held.target, held.move);
            }, { once: true });
        }, BRANCH);
        await new Promise(r => setTimeout(r, 400));
        assert.strictEqual(await p.hash(), `#rule/${BRANCH}/sources`);
    }));

    it("a refused setting leaves the focus to who is typing, and to an open dialog", () => on("#settings", {}, async p => {
        let refuse;
        p.stub.answer("/api/dns-servers", () => new Promise(r => { refuse = () => r({ status: 400, body: { error: "not a server" } }); }));
        const save = async () => {
            refuse = null;
            await p.$("#saveSettingsBtn").click();
            await eventually("not sent", async () => !!refuse);
        };
        await p.$("#dnsServersInput").fill("nonsense");
        await save();
        await p.$("#graceInput").focus();
        refuse();
        await p.$('[data-field="dns_servers"] .settingResult:has-text("not a server")').waitFor();
        assert.strictEqual(await p.f.evaluate(() => document.activeElement.id), "graceInput");
        await save();
        await p.f.evaluate(() => openDialog("Help", "<p>text</p>", null, null));
        refuse();
        await eventually("still saving", async () => await p.$("#saveSettingsBtn").isEnabled());
        assert.ok(await p.f.evaluate(() => document.getElementById("dialogBox").contains(document.activeElement)), "the focus went behind the dialog");
    }));

    // --- import and export ----------------------------------------------------------------

    const importFile = p => p.$("#importFileInput").setInputFiles({ name: "export.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(p.stub.fx.file)) });

    it("an import is reviewed, then confirmed under its hashes; Back changes nothing", () => on("#io", {}, async p => {
        await importFile(p);
        await p.$(".importPreviewBtn").click();
        await p.$(".importConfirmBtn").waitFor();
        await p.poll();
        assert.strictEqual(await p.focus(), "io:import");
        await p.$(".importBackBtn").click();
        assert.strictEqual(p.stub.sent("/api/import").length, 0);
        await p.$(".importPreviewBtn").click();
        await p.$(".importConfirmBtn").click();
        await eventually("no toast", async () => (await p.toasts()).includes("Imported"));
        const [sent] = p.stub.sent("/api/import"), pre = p.stub.fx.importPreview;
        assert.deepStrictEqual([sent.revision, sent.file_hash, sent.params_hash], [pre.revision, pre.file_hash, pre.params_hash]);
        assert.deepStrictEqual(JSON.parse(sent.file), p.stub.fx.file);
        await p.$(".importChooseBtn").waitFor();
    }));

    it("an import whose configuration moved is reviewed again with the same file", () => on("#io", {}, async p => {
        p.stub.answer("/api/import", () => ({ status: 409, body: { error: "the configuration changed since the preview" } }));
        await importFile(p);
        await p.$(".importPreviewBtn").click();
        await p.$(".importConfirmBtn").click();
        await p.$(".importReviewAgainBtn").click();
        await p.$(".importConfirmBtn").waitFor();
        assert.strictEqual(p.stub.sent("/api/import/preview").length, 2);
    }));

    it("a refused export says why and downloads nothing", () => on("#io", {}, async p => {
        p.stub.answer("/api/export", () => ({ status: 400, body: { error: "schema too new" } }));
        let downloads = 0;
        p.page.on("download", () => downloads++);
        await p.$("#exportAllBtn").click();
        await eventually("no toast", async () => (await p.toasts()).some(x => x.includes("schema too new")));
        assert.strictEqual(downloads, 0);
    }));

    // --- the dialog and the page around it ----------------------------------------------

    it("400px high: the dialog stays between Zoraxy's bar and the window's end, scrolled or not", () => on(`#rule/${OFFICE}/sources`, { height: 400 }, async p => {
        await p.$("#howtoBtn").click();
        await eventually("no dialog", p.dialogOpen);
        for (const y of [0, 150, 300, 0]) {
            await p.page.evaluate(to => window.scrollTo(0, to), y);
            let at;
            await eventually(`scrolled ${y}px: ${JSON.stringify(at)}`, async () => {
                const frame = await p.page.evaluate(() => document.getElementById("pluginContextLoader").getBoundingClientRect().top);
                const box = await p.f.evaluate(() => { const r = document.getElementById("dialogBox").getBoundingClientRect(); return [r.top, r.bottom]; });
                at = box.map(v => Math.round(v + frame));
                return at[0] >= 53 && at[1] <= 400;
            }).catch(() => assert.fail(`scrolled ${y}px the dialog is at ${at}`));
            const button = await p.f.evaluate(() => { const r = document.getElementById("dialogCancelBtn").getBoundingClientRect(), b = document.getElementById("dialogBox").getBoundingClientRect(); return [b.bottom - r.bottom, document.getElementById("dialogBody").scrollHeight - document.getElementById("dialogBody").clientHeight]; });
            assert.ok(button[1] > 0, "the text fits: the test needs a lower window");
            assert.ok(button[0] >= 0, `the Close button is ${-button[0]}px under the dialog's edge`);
        }
    }));

    it("Tab brings a control out of sight into a low dialog", () => on(`#rule/${OFFICE}/sources`, { height: 400 }, async p => {
        await p.f.evaluate(() => openDialog("Long", '<input id="first">' + "<p>line</p>".repeat(30) + '<input id="last">', "Go", () => {}));
        await p.$("#first").focus();
        await p.page.keyboard.press("Tab");
        assert.strictEqual(await p.focus(), "last");
        const inside = () => p.f.evaluate(() => { const r = document.activeElement.getBoundingClientRect(), b = document.getElementById("dialogBody").getBoundingClientRect(); return r.top >= b.top && r.bottom <= b.bottom; });
        assert.ok(await inside(), "the last field is out of sight");
        await p.page.keyboard.press("Shift+Tab");
        assert.ok(await inside(), "the first field is out of sight");
    }));

    for (const [item, key] of [["remove", "fqdn:vpn.panel.test"], ["unpack", "template:" + TPL]]) it(`${item}: a preview that answers late opens nothing over another dialog`, () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        let answer;
        p.stub.answer("/api/preview", q => new Promise(r => { answer = () => r(p.stub.fx.previews[q.op]); }));
        await p.menu(key, item);
        await eventually("not asked", async () => !!answer);
        await p.$("#howtoBtn").click();
        const title = await p.$("#dialogTitle").textContent();
        answer();
        await new Promise(r => setTimeout(r, 400));
        assert.strictEqual(await p.$("#dialogTitle").textContent(), title);
    }));

    it("an Adopt refused after its dialog was dismissed does not take away the next one", () => on(`#rule/${OFFICE}/whitelist`, {}, async p => {
        let refuse;
        p.stub.answer("/api/adopt-manual", () => new Promise(r => { refuse = () => r({ status: 409, body: { error: "changed" } }); }));
        await p.$('[data-focus="adoptnew:10.40.0.7"]').click();
        await eventually("no dialog", p.dialogOpen);
        await p.$("#dialogConfirmBtn").click();
        await eventually("not sent", async () => !!refuse);
        await p.page.keyboard.press("Escape");
        await p.$("#howtoBtn").click();
        refuse();
        await eventually("no toast", async () => (await p.toasts()).length > 0);
        assert.ok(await p.dialogOpen(), "the refusal closed another dialog");
    }));

    it("the legend's marks are the ones the page draws", () => {
        const look = el => { const c = getComputedStyle(el); return [c.width, c.height, c.backgroundColor, c.borderTopWidth, c.borderTopStyle, c.borderTopColor, c.borderRadius].join(" "); };
        return Promise.all([false, true].map(dark => on(`#rule/${OFFICE}/whitelist`, { dark }, async p => {
            await p.$(".ownerDot.ownerManaged").first().waitFor();
            const used = {};
            for (const sel of [".ownerManaged", ".ownerAdoptable"]) used[sel] = await p.$("#entriesBody " + sel).first().evaluate(look);
            used[".green.navDot"] = await p.$("#navRules .green.navDot").first().evaluate(look);
            await p.$(".navLegendBtn").click();
            await eventually("no dialog", p.dialogOpen);
            for (const sel of Object.keys(used)) assert.strictEqual(await p.$("#dialogBody " + sel).first().evaluate(look), used[sel], `${sel}, dark ${dark}`);
        })));
    });

    it("the selected sidebar item reads at 4.5 along its whole gradient, hovered too", () => Promise.all([false, true].map(dark => on(`#rule/${OFFICE}/sources`, { dark }, async p => {
        const row = p.$("#navRules .active.item").first();
        const worst = () => row.evaluate(el => {
            const c = getComputedStyle(el), nums = s => s.match(/[\d.]+/g).map(Number);
            const lum = rgb => rgb.map(v => v / 255).map(v => v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((sum, v, i) => sum + v * [0.2126, 0.7152, 0.0722][i], 0);
            const stops = c.backgroundImage.match(/rgba?\([^)]*\)/g).map(nums);
            const shade = stops.filter(s => s.length === 4)[0] || [0, 0, 0, 0], solid = stops.filter(s => s.length === 3);
            const ink = lum(nums(c.color).slice(0, 3));
            return solid.length < 2 ? 0 : Math.min(...solid.map(s => (ink + 0.05) / (lum(s.map((v, i) => v * (1 - shade[3]) + shade[i] * shade[3])) + 0.05)));
        });
        await eventually(`dark ${dark}: too faint`, async () => await worst() >= 4.5);
        await row.hover();
        await p.page.waitForTimeout(300);
        assert.ok(await worst() >= 4.5, `dark ${dark}, hovered: ${await worst()}`);
    }))));

    // A border, an inset shadow and a separator drawn outside are each an edge:
    // hovering must recolour the one a control has, never add another.
    for (const route of [`#rule/${OFFICE}/sources`, `#rule/${OFFICE}/whitelist`, `#template/${TPL}`, "#settings", "#io"]) it(`${route}: hovering never doubles a control's edge`, () => Promise.all([false, true].map(dark => on(route, { dark }, async p => {
        const edges = el => {
            const c = getComputedStyle(el), clear = x => x.includes(", 0)");
            const shadows = c.boxShadow === "none" ? [] : c.boxShadow.split(", rgb").filter(x => !clear(x) && !x.includes("0px 0px 0px 0px"));
            return (parseFloat(c.borderTopWidth) > 0 && !clear(c.borderTopColor) ? 1 : 0) + shadows.length;
        };
        const seen = new Set();
        for (const h of await p.f.$$("button, a[href], .ui.dropdown, input")) {
            if (!await h.isVisible() || !await h.isEnabled()) continue;
            const kind = await h.evaluate(el => el.tagName + "." + el.className + " in " + el.parentElement.className);
            if (seen.has(kind)) continue;
            seen.add(kind);
            await p.page.mouse.move(1, 1);
            const rest = await h.evaluate(edges);
            await h.hover({ force: true });
            await p.page.waitForTimeout(150);
            const over = await h.evaluate(edges);
            assert.ok(over <= Math.max(1, rest), `${kind}, dark ${dark}: ${rest} edges, hovered ${over}`);
        }
        assert.ok(seen.size > 5, "no controls");
    }))));

    it("the keyboard's focus is drawn on every kind of control", () => Promise.all([false, true].map(dark => on(`#rule/${OFFICE}/sources`, { dark }, async p => {
        const look = () => p.f.evaluate(() => { const c = getComputedStyle(document.activeElement); return [c.outlineStyle === "none" ? "" : c.outline, c.boxShadow, c.borderTopColor].join("|"); });
        // A key first: focus moved by script is drawn as the keyboard's only after one.
        await p.page.keyboard.press("Tab");
        for (const sel of ["#attachSelect", "#howtoBtn", '[data-focus="menu:rulePage"]', '[data-focus="menu:fqdn:vpn.panel.test"]', "#fqdnTable .selCell .selBox", "#sourceInput", `[data-focus="nav:#rule/${BRANCH}"]`]) {
            await p.f.evaluate(() => document.activeElement.blur());
            const rest = await p.$(sel).first().evaluate(el => { const c = getComputedStyle(el); return [c.outlineStyle === "none" ? "" : c.outline, c.boxShadow, c.borderTopColor].join("|"); });
            await p.$(sel).first().focus();
            await eventually(`${sel}, dark ${dark}: focus changes nothing (${rest})`, async () => await look() !== rest);
        }
    }))));

    // --- navigation -----------------------------------------------------------------------

    it("Sources has one address, and the rule on screen adds no history", () => on(`#rule/${OFFICE}`, {}, async p => {
        assert.strictEqual(await p.hash(), `#rule/${OFFICE}/sources`);
        const length = () => p.f.evaluate(() => history.length);
        const before = await length();
        await p.$("#ruleTabs >> text=Sources").click();
        await p.$(`[data-focus="nav:#rule/${OFFICE}"]`).click();
        await new Promise(r => setTimeout(r, 200));
        assert.strictEqual(await length(), before);
        assert.strictEqual(await p.hash(), `#rule/${OFFICE}/sources`);
        await p.$("#ruleTabs >> text=Effective whitelist").click();
        await p.$(`[data-focus="nav:#rule/${BRANCH}"]`).click();
        await eventually("not on the other rule", async () => await p.hash() === `#rule/${BRANCH}/sources`);
        assert.strictEqual(await length(), before + 2);
        await p.f.evaluate(() => history.back());
        await eventually("Back does not return to the tab", async () => await p.hash() === `#rule/${OFFICE}/whitelist`);
    }));

    it("700px: the page is named once", () => on(`#rule/${OFFICE}/sources`, { width: 700 }, async p => {
        for (const [route, name] of [[`#rule/${OFFICE}/sources`, "Head office"], [`#template/${TPL}`, "Office"], ["#settings", "Settings"]]) {
            await p.f.evaluate(h => { location.hash = h; }, route);
            await eventually(`${route}: "${name}" is not a heading once`, async () => (await p.f.evaluate(n =>
                [...document.querySelectorAll(".navCompact *, .pageHeading *, #pageSettings h2, #pageSettings h3, #pageSettings .header")].filter(e => e.offsetParent && !e.closest(".navSwitch") &&
                    [...e.childNodes].some(c => c.nodeType === 3 && c.data.trim() === n)).length, name)) === 1);
        }
    }));

    it("a rule list that answers empty forgets no remembered tab", () => on(`#rule/${OFFICE}/whitelist`, {}, async p => {
        const tabs = () => p.f.evaluate(() => localStorage.getItem("fqdnSync.ruleTab"));
        const kept = await tabs();
        assert.match(kept, /whitelist/);
        p.stub.rules = [];
        p.stub.state.rules = [];
        await p.f.evaluate(() => new Promise(r => loadRules().always(r)));
        await p.poll();
        assert.strictEqual(await tabs(), kept);
    }));

    // --- the add box and the note ------------------------------------------------------------

    it("800px: a wrapped \"or\" starts where the row above does", () => on(`#rule/${OFFICE}/sources`, { width: 800 }, async p => {
        const [group, or] = await p.f.evaluate(() => [".addGroup", ".addOr"].map(s => { const r = document.querySelector(s).getBoundingClientRect(); return { x: r.left, y: r.top }; }));
        assert.ok(or.y > group.y + 20, "it did not wrap: the test needs another width");
        assert.strictEqual(or.x, group.x);
    }));

    for (const width of [400, 1200]) {
        it(`${width}px: the note's field uses the room of its cell`, () => on(`#rule/${OFFICE}/sources`, { width }, async p => {
            await p.menu("fqdn:vpn.panel.test", "edit_note");
            const [input, cell, over] = await p.f.evaluate(() => {
                const i = document.querySelector(".noteInput"), b = i.closest(".tableScroll");
                return [i.getBoundingClientRect().width, i.closest("td").getBoundingClientRect().width, b ? b.scrollWidth - b.clientWidth : 0];
            });
            assert.ok(input >= Math.min(260, cell - 40), `a field of ${input}px in a cell of ${cell}px (table over by ${over}px)`);
        }));
    }

    // --- a page left with a menu open, late answers, double keys ------------------

    for (const [name, from, key, to, there, gone] of [
        ["a row's menu", `#rule/${BRANCH}/sources`, "menu:fqdn:both.panel.test", `#rule/${OFFICE}/sources`, "#fqdnTable >> text=vpn.panel.test", ""],
        ["the template's menu", `#template/${TPL}`, "menu:templatePage:" + TPL, "#template/t_spareaaaaa", "#pageHeading >> text=Spare", "#templateTable >> text=office.panel.test"],
    ]) it(`${name} left open does not keep its page's rows on the next one`, () => on(from, {}, async p => {
        await p.$(`[data-focus="${key}"]`).click();
        await p.$(`[data-focus="${key}"].visible`).waitFor();
        await p.f.evaluate(h => { location.hash = h; }, to);
        await p.$(there).first().waitFor({ state: "visible" });
        if (gone) assert.strictEqual(await p.$(gone).count(), 0, "the last page's rows are still there");
        assert.strictEqual(await p.$(".rowMenu.active").count(), 0);
    }));

    it("a menu opened again starts afresh, not from the item it was left on", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        const at = box => p.f.evaluate(s => { const i = document.querySelector(s + " > .menu > .item.selected"); return i && i.dataset.value; }, box);
        for (const [box, moves] of [['[data-focus="menu:static:10.96.0.0/24"]', 1], ["#attachSelect", 2]]) {
            const opened = () => p.$(`${box} > .menu.visible:not(.animating)`).waitFor();
            const closed = () => p.$(`${box}:not(.visible):not(.active) > .menu:not(.visible):not(.animating)`).waitFor({ state: "attached" });
            await p.$(box).focus();
            await p.page.keyboard.press("Enter");
            await opened();
            const first = await at(box);
            for (let i = 0; i < moves; i++) await p.page.keyboard.press("ArrowDown");
            assert.notStrictEqual(await at(box), first, `${box}: the arrows did not move`);
            await p.page.keyboard.press("Escape");
            await closed();
            await p.page.keyboard.press("Enter");
            await opened();
            assert.strictEqual(await at(box), first, `${box}: it starts from the item it was left on`);
            await p.page.keyboard.press("Escape");
            await closed();
        }
    }));

    it("the menus say to assistive technology what they are, open or closed, and where the arrows are", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        for (const sel of ['[data-focus="menu:fqdn:vpn.panel.test"]', "#attachSelect"]) {
            const box = p.$(sel);
            const look = () => box.evaluate(d => {
                const at = document.getElementById(d.getAttribute("aria-activedescendant"));
                return { expanded: d.getAttribute("aria-expanded"), menu: d.querySelector(".menu").getAttribute("role"), at: at && at.getAttribute("role"), same: !!at && at === d.querySelector(".item.selected") };
            });
            assert.strictEqual((await look()).expanded, "false");
            await box.focus();
            await p.page.keyboard.press("Enter");
            await box.locator(".menu.visible:not(.animating)").waitFor();
            await p.page.keyboard.press("ArrowDown");
            await eventually(`${sel}: the item is not named`, async () => {
                const l = await look();
                return l.expanded === "true" && l.menu === "menu" && l.at === "menuitem" && l.same;
            });
            await p.page.keyboard.press("Escape");
            await eventually(`${sel}: still said open`, async () => { const l = await look(); return l.expanded === "false" && l.at === null; });
        }
    }));

    it("a removed row passes the focus to the next one", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.menu("fqdn:vpn.panel.test", "remove");
        await eventually("no dialog", p.dialogOpen);
        p.stub.answer("/api/sources/remove", () => {
            const r = p.stub.state.rules.find(x => x.rule_id === OFFICE);
            r.fqdns = r.fqdns.filter(x => x.name !== "vpn.panel.test");
            return { ok: true };
        });
        await p.$("#dialogConfirmBtn").click();
        await eventually("the row stayed", async () => await p.$('[data-focus="menu:fqdn:vpn.panel.test"]').count() === 0);
        await eventually("the focus was lost", async () => /^menu:/.test(await p.focus() || ""));
    }));

    it("a provider on a rule is previewed, then confirmed under its revision", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        await p.$("#attachSelect").click();
        await p.$("#attachMenu.visible:not(.animating)").waitFor();
        await p.$('#attachMenu .item[data-value="provider:cloudflare"]').click();
        await eventually("no dialog", p.dialogOpen);
        assert.strictEqual(await p.$("#dialogTitle").textContent(), "Add Cloudflare to Head office");
        assert.strictEqual(p.stub.sent("/api/source/add").length, 0, "added before the operator confirmed");
        await p.$("#dialogConfirmBtn").click();
        await eventually("not sent", async () => p.stub.sent("/api/source/add").length === 1);
        assert.deepStrictEqual(p.stub.sent("/api/source/add")[0],
            { rule_id: OFFICE, kind: "provider", value: "cloudflare", revision: p.stub.fx.previews.source_add.revision });
    }));

    it("a refused delete is said once, in its dialog", () => on(`#template/${TPL}`, {}, async p => {
        p.stub.answer("/api/preview", () => ({ status: 400, body: { error: "template is still used by rule r-office" } }));
        await p.menu(`templatePage:${TPL}`, "delete");
        await eventually("no dialog", p.dialogOpen);
        assert.strictEqual(await p.$("#dialogTitle").textContent(), "Cannot delete Office");
        assert.deepStrictEqual(await p.toasts(), []);
    }));

    it("Enter twice adds once, and what is typed meanwhile stays", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        let release;
        const held = () => new Promise(r => { release = () => r({ ok: true }); });
        p.stub.answer("/api/fqdn/add", held);
        await p.$("#sourceInput").fill("new.panel.test");
        await p.$("#sourceInput").press("Enter");
        await p.$("#sourceInput").press("Enter");
        await eventually("not sent", async () => !!release);
        await p.$("#sourceInput").fill("next.panel.test");
        release();
        await eventually("no toast", async () => (await p.toasts()).includes("FQDN added"));
        assert.strictEqual(p.stub.calls.filter(c => c.path === "/api/fqdn/add").length, 1);
        assert.strictEqual(await p.$("#sourceInput").inputValue(), "next.panel.test");
    }));

    it("the note is a field like the other: typed first or last, it goes with the source", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        const edge = sel => p.$(sel).evaluate(el => { const c = getComputedStyle(el); return [c.borderTopColor, c.opacity, el.disabled].join(" "); });
        assert.strictEqual(await edge("#sourceNoteInput"), await edge("#sourceInput"));
        await p.$("#sourceNoteInput").fill("Front desk");
        await p.$("#sourceNoteInput").press("Enter");
        assert.strictEqual(p.stub.calls.length, 0, "a note alone was sent");
        assert.strictEqual(await p.focus(), "sourceInput");
        await p.$("#sourceInput").fill("desk.panel.test");
        await p.$("#sourceInput").fill("");
        assert.strictEqual(await p.$("#sourceNoteInput").inputValue(), "Front desk");
        await p.$("#sourceInput").fill("desk.panel.test");
        await p.$("#sourceInput").press("Enter");
        await eventually("not sent", async () => p.stub.sent("/api/fqdn/add").length === 1);
        const sent = p.stub.sent("/api/fqdn/add")[0];
        assert.deepStrictEqual([sent.fqdn, sent.note], ["desk.panel.test", "Front desk"]);
        await eventually("the fields keep what was added", async () => await p.$("#sourceInput").inputValue() + await p.$("#sourceNoteInput").inputValue() === "");
    }));

    it("a note belongs to the page it was typed on and to the source it was sent with", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        const fields = async () => [await p.$("#sourceInput").inputValue(), await p.$("#sourceNoteInput").inputValue()];
        const go = async (href, name) => {
            await p.f.evaluate(h => { location.hash = h; }, href);
            await eventually(`not on ${name}`, async () => (await p.$("#pageHeading").textContent()).includes(name));
        };
        await p.$("#sourceNoteInput").fill("Front desk");
        await p.f.evaluate(h => { location.hash = h; }, `#rule/${OFFICE}/whitelist`);
        await p.$("#tabWhitelist").waitFor({ state: "visible" });
        assert.deepStrictEqual(await fields(), ["", "Front desk"], "another tab of the same rule");
        await go(`#rule/${BRANCH}/sources`, "Branch");
        assert.deepStrictEqual(await fields(), ["", ""], "another rule");
        await p.$("#sourceInput").fill("desk.panel.test");
        await p.$("#sourceNoteInput").fill("Front desk");
        await go(`#rule/${OFFICE}/sources`, "Head office");
        assert.deepStrictEqual(await fields(), ["desk.panel.test", "Front desk"], "a source with its note");
        // The next source typed while the first is being saved.
        let release;
        p.stub.answer("/api/fqdn/add", () => new Promise(r => { release = () => r({ ok: true }); }));
        await p.$("#sourceInput").press("Enter");
        await eventually("not sent", async () => !!release);
        await p.$("#sourceInput").fill("next.panel.test");
        release();
        await eventually("the saved note waits for the next source", async () => (await fields()).join() === "next.panel.test,");
    }));

    it("Enter twice renames once", () => on(`#template/${TPL}`, {}, async p => {
        let release;
        p.stub.answer("/api/template/rename", () => new Promise(r => { release = () => r({ ok: true }); }));
        await p.$("#pageHeading .tplRenameBtn").click();
        const input = p.$("#pageHeading .tplRenameInput");
        await input.fill("Office two");
        await input.press("Enter");
        await input.press("Enter");
        await eventually("not sent", async () => !!release);
        release();
        await eventually("no toast", async () => (await p.toasts()).includes("Template renamed"));
        assert.strictEqual(p.stub.sent("/api/template/rename").length, 1);
    }));

    it("an adoption previewed or queued late opens nothing over another dialog", () => on(`#rule/${OFFICE}/whitelist`, {}, async p => {
        let release;
        p.stub.answer("/api/preview", () => new Promise(r => { release = () => r(p.stub.fx.previews.adopt_manual); }));
        await p.$('[data-focus="adoptnew:10.40.0.7"]').click();
        await eventually("not asked", async () => !!release);
        await p.f.evaluate(() => openDialog("Another", "<p>one</p>", null, null));
        release();
        await p.$('[data-focus="adoptnew:10.40.0.7"]:not([disabled])').waitFor();
        assert.strictEqual(await p.$("#dialogTitle").textContent(), "Another");
        await p.$("#dialogCancelBtn").click();

        p.stub.answer("/api/preview", () => p.stub.fx.previews.adopt_manual);
        let queued;
        p.stub.answer("/api/adopt-manual", () => new Promise(r => { queued = () => r({ ok: true, job: "j1" }); }));
        await p.$('[data-focus="adoptnew:10.40.0.7"]').click();
        await eventually("no dialog", p.dialogOpen);
        await p.$("#dialogConfirmBtn").click();
        await eventually("not sent", async () => !!queued);
        await p.page.keyboard.press("Escape");
        queued();
        await eventually("nothing says the job is queued", async () => (await p.toasts()).some(t => /queued/.test(t)));
        assert.strictEqual(await p.dialogOpen(), false, "the job opened its dialog");
    }));

    it("an import that empties the never-authorise list says so first", () => on("#io", {}, async p => {
        const report = p.stub.fx.importPreview;
        report.import.settings = [{ name: "unroutable_cidrs", current: "192.0.2.0/24", file: "", skipped: "" }];
        const first = await p.f.evaluate(r => { const d = document.createElement("div"); d.innerHTML = renderImportReport(r, {}); return d.querySelector(".fqdnOutcome").textContent; }, report);
        assert.match(first, /This clears the never-authorise list/);
        report.import.settings[0].file = "192.0.2.0/24";
        const same = await p.f.evaluate(r => renderImportReport(r, {}), report);
        assert.doesNotMatch(same, /clears the never-authorise/);
    }));

    it("Release can be pressed again after a job that changed nothing", () => on(`#rule/${OFFICE}/whitelist`, {}, async p => {
        const btn = p.$("#entriesBody .releaseBtn").first();
        await btn.click();
        await eventually("no dialog", p.dialogOpen);
        await eventually("the job was not read", async () => /./.test(await p.$("#dialogBody").textContent()));
        await p.$("#dialogCancelBtn").click();
        await p.poll();
        assert.strictEqual(await btn.isEnabled(), true);
    }));

    it("a delete Zoraxy refuses is a toast, not the plugin's refusal", () => on(`#template/${TPL}`, {}, async p => {
        p.stub.answer("/api/preview", () => ({ status: 403, body: "Forbidden - CSRF token invalid" }));
        await p.menu(`templatePage:${TPL}`, "delete");
        await eventually("no toast", async () => (await p.toasts()).length === 1);
        assert.strictEqual(await p.dialogOpen(), false);
    }));

    it("the refusal's button acts on the template it names, whatever page is behind", () => on("#template/t_spareaaaaa", {}, async p => {
        await p.f.evaluate(h => { location.hash = h; }, `#template/${TPL}`);
        await p.$("#pageHeading >> text=Office").waitFor();
        p.stub.answer("/api/preview", params => params.op === "template_delete"
            ? { status: 400, body: { error: "template is still used by rule r-office" } } : p.stub.fx.previews.unpack);
        await p.menu(`templatePage:${TPL}`, "delete");
        await eventually("no dialog", p.dialogOpen);
        await p.f.evaluate(() => history.back());
        await p.$("#pageHeading >> text=Spare").waitFor();
        await p.$("#dialogConfirmBtn").click();
        await eventually("not asked", async () => p.stub.sent("/api/preview").length === 2);
        const { op, id } = p.stub.sent("/api/preview")[1];
        assert.deepStrictEqual({ op, id }, { op: "unpack_all", id: TPL });
    }));

    // An import of a rule, reviewed: its pick list is on screen.
    const reviewRule = async (p, added) => {
        const fx = p.stub.fx.importPreview;
        fx.import.rule = { added, already_present: {}, note_conflicts: [], skipped: [], shortened_notes: [] };
        fx.rules = [{ rule_id: OFFICE, added: ["198.51.100.77/32"], removed: [], entries_after: 9 }];
        fx.no_whitelist_change = false;
        await importFile(p);
        await p.$(".importScope[value=rule]").check();
        await p.pick("io:from-rule", OFFICE);
        await p.pick("io:target", OFFICE);
        await p.$(".importPreviewBtn").click();
        await p.$(".importReport").waitFor();
    };
    const LONG = { templates: [], fqdns: [{ name: "a-rather-long-host-name.with-a-subdomain.panel.test", note: "" }], providers: [],
        static: [{ cidr: "2001:db8:1234:5678:9abc:def0:1234:5678/128", note: "" }] };

    it("with nothing ticked the import promises no effect", () => on("#io", {}, async p => {
        await reviewRule(p, LONG);
        assert.match(await p.$(".importEffect").textContent(), /198\.51\.100\.77/);
        assert.match(await p.$(".importFooter span").textContent(), /\+1 address/);
        await p.$("#importBody .selAll").click();
        await eventually("still an effect", async () => await p.$(".importEffect").textContent() === "");
        assert.strictEqual(await p.$(".importFooter span").first().textContent(), "");
        assert.strictEqual(await p.$(".importConfirmBtn").isEnabled(), false);
        await p.$("#importBody .selAll").click();
        await eventually("no effect", async () => /198/.test(await p.$(".importEffect").textContent()));
    }));

    for (const dark of [false, true]) {
        it(`400px ${dark ? "dark" : "light"}: a long source scrolls in the import's list, the page does not`, () => on("#io", { width: 400, dark }, async p => {
            await reviewRule(p, LONG);
            await eventually("the list does not scroll", () => p.f.evaluate(() => {
                const box = document.querySelector(".importPick .tableScroll");
                return box.classList.contains("overflowing") && box.scrollWidth > box.clientWidth;
            }));
            assert.strictEqual(await p.f.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0);
            if (process.env.SHOTS) await p.page.screenshot({ path: `${process.env.SHOTS}/pick-${dark}.png`, fullPage: true });
        }));
    }

    for (const [width, dark] of [[1200, false], [1200, true], [1000, true], [800, false], [400, false], [400, true]]) {
        it(`${width}px ${dark ? "dark" : "light"}: who else gets in, in the tab and in the rule list`, () => on(`#rule/${OFFICE}/whitelist`, { width, dark }, async p => {
            await p.$(".countriesRow .localItem").waitFor();
            assert.strictEqual(await p.$(".countriesRow .countryItem").count(), 4);
            if (width < 760) await p.$("#navSwitchRules").click();
            const row = p.$(`[data-focus="nav:#rule/${OFFICE}"]:visible`);
            await row.waitFor();
            const got = await row.evaluate(el => {
                const box = x => x.getBoundingClientRect(), marks = el.querySelector(".navAllowed");
                return { flags: marks.querySelectorAll(".flag").length, title: marks.title, cut: el.querySelector(".navName").scrollWidth > el.querySelector(".navName").clientWidth,
                    clear: box(marks).top >= box(el.querySelector(".navName")).bottom - 3 ? box(marks).right <= box(el).right :
                        box(marks).right <= box(el.querySelector(".navMeta")).left + 1 && box(el.querySelector(".navName")).right <= box(marks).left + 1 };
            });
            assert.deepStrictEqual(got, { flags: 3, title: "Also allowed: Czechia, France, Italy, local network and loopback", cut: false, clear: true });
            // Zoraxy blinks an icon in the selected item: this one is still.
            await eventually("the network icon stays faint", () => row.evaluate(el => {
                const look = getComputedStyle(el.querySelector(".navLocal"));
                return look.animationName === "none" && look.opacity === "1" && /^rgb\(25\d, 25\d, 25\d\)$/.test(look.color);
            }));
            assert.strictEqual(await p.f.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth), 0);
            if (process.env.SHOTS) await p.page.screenshot({ path: `${process.env.SHOTS}/allowed-${width}-${dark}.png` });
        }));
    }

    it("one count of entries in the rule list, the heading and the tab, read again after a cycle", () => on(`#rule/${OFFICE}/sources`, {}, async p => {
        const rule = p.stub.rules.find(r => r.id === OFFICE), view = p.stub.entries[OFFICE];
        const seen = async () => [await p.$(`#navRules [data-focus="nav:#rule/${OFFICE}"] .navMeta`).textContent(),
            (await p.$("#pageHeading .pageSummary").textContent()).match(/\d+ address\w*(, \d+ manual)?/)[0],
            await p.$('[data-focus="tab:whitelist"] .label').first().textContent()];
        const shows = (n, text) => eventually(`not ${n} everywhere`, async () => JSON.stringify(await seen()) === JSON.stringify([String(n), text, String(n)]));
        assert.ok(view.entries.length === 8 && rule.entries === 8 && rule.manual === 2, "the fixture");
        await shows(8, "8 addresses, 2 manual");
        assert.strictEqual(await p.$("#pageHeading .navAllowed .flag").count(), 3);
        assert.deepStrictEqual(await p.$("#pageHeading .navMark").allTextContents(), ["CZ", "FR", "IT", "LAN"]);
        const off = await p.$("#pageHeading .navAllowed").evaluate(el => {
            const mid = x => { const b = x.getBoundingClientRect(); return b.top + b.height / 2; };
            return Math.abs(mid(el.querySelector(".flag")) - mid(el.querySelector(".navLocal")));
        });
        assert.ok(off <= 1, `the network icon is ${off}px off the flags`);
        // One cycle, then no other until the test says so.
        let run = new Date().toISOString();
        p.stub.answer("/api/state", () => ({ ...p.stub.state, last_run: run }));
        await p.poll();
        await p.f.waitForFunction(r => rulesRun === r, run);
        // A manual entry removed in Zoraxy: the open rule follows its own view.
        view.entries.splice(view.entries.findIndex(e => !e.managed), 1);
        view.countries = view.countries.filter(c => c.cc !== "fr");
        await p.poll();
        await shows(7, "7 addresses, 1 manual");
        assert.deepStrictEqual(await p.$("#pageHeading .navMark").allTextContents(), ["CZ", "IT", "LAN"]);
        rule.countries = view.countries.map(c => c.cc);
        // The other rules, and the marks, follow the next cycle.
        const other = p.stub.rules.find(r => r.id === BRANCH);
        Object.assign(other, { entries: 5, whitelist_enabled: true, countries: ["fr"] });
        await p.poll();
        assert.notStrictEqual(await p.$(`#navRules [data-focus="nav:#rule/${BRANCH}"] .navMeta`).textContent(), "5");
        rule.entries = 7;
        rule.manual = 1;
        run = new Date(Date.now() + 1000).toISOString();
        await p.poll();
        const row = p.$(`#navRules [data-focus="nav:#rule/${BRANCH}"]`);
        await eventually("the rule list was not read again", async () => await row.locator(".navMeta").textContent() === "5" && await row.locator(".fr.flag").count() === 1);
    }));

    // --- the IPv6 network of an FQDN -----------------------------------------

    for (const width of [400, 1200]) {
        for (const dark of [false, true]) {
            it(`${width}px ${dark ? "dark" : "light"}: an FQDN's IPv6 network is asked for, previewed and shown`, () => on(`#rule/${OFFICE}/sources`, { width, dark }, async p => {
                const name = "vpn.panel.test", addr = "2a00:1:2:3::1", net = "2a00:1:2:3::/64";
                const rule = p.stub.state.rules.find(r => r.rule_id === OFFICE), res = p.stub.state.results.find(r => r.RuleID === OFFICE);
                res.Resolved[name].push(addr);
                p.stub.answer("/api/preview", q => ({ revision: "rev-1", no_whitelist_change: false, rules: [{ ...p.stub.fx.previews.sources_remove.rules[0],
                    added: [q.on === "1" ? net : addr + "/128"], removed: [q.on === "1" ? addr + "/128" : net], entries_after: 8 }] }));
                p.stub.answer("/api/source/ipv6-network", q => {
                    rule.fqdns[0].ipv6_network = q.on === "1";
                    res.Networks = q.on === "1" ? { [name]: { [addr]: net } } : {};
                    return { ok: true };
                });
                const row = p.$("#fqdnTable .srcRow").filter({ hasText: name });
                const says = (what, shown) => eventually("the row does not say " + what, async () => {
                    const t = await row.textContent();
                    return t.includes(what) && t.includes(shown);
                });
                await p.poll();
                await says("Milan VPN · IPv6: this address only", addr);

                await p.menu("fqdn:" + name, "ipv6_network_on");
                await eventually("no dialog", p.dialogOpen);
                assert.match(await p.$("#dialogTitle").textContent(), /^Allow the whole IPv6 network of vpn\.panel\.test on Head office\?$/);
                const body = await p.$("#dialogBody").textContent();
                assert.ok(body.includes("Every device on the same /64 network") && body.includes(net) && body.includes(addr + "/128"), body);
                if (process.env.SHOTS) await p.page.screenshot({ path: `${process.env.SHOTS}/net-dialog-${width}-${dark ? "dark" : "light"}.png` });
                await p.$("#dialogConfirmBtn").click();
                await says("Milan VPN · whole IPv6 network (/64)", net);
                assert.deepStrictEqual(p.stub.sent("/api/source/ipv6-network"), [{ rule_id: OFFICE, value: name, on: "1", revision: "rev-1" }]);
                const over = await p.f.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
                assert.strictEqual(over, 0, `${over}px wider than its frame`);
                if (process.env.SHOTS) await p.page.screenshot({ path: `${process.env.SHOTS}/net-row-${width}-${dark ? "dark" : "light"}.png` });

                await p.menu("fqdn:" + name, "ipv6_network_off");
                await eventually("no dialog", p.dialogOpen);
                await p.$("#dialogConfirmBtn").click();
                await says("IPv6: this address only", addr);
            }));
        }
    }
});
