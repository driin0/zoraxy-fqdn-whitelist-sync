"use strict";

/* Copy manual entries, save as template and unpack, with the plugin
 * installed in a real Zoraxy. The writes go through the panel's routes in the
 * order the panel sends them: preview first, then the change under the
 * revision (and, for the two that read manual entries, the entries
 * fingerprint) the preview answered.
 *
 * The tests share one instance but not its contents: each makes the access
 * rules it needs (fresh() below) and builds the entries it reads, so any one
 * can run alone and in any order. What a test leaves behind (statics, a
 * template) is on its own rules or is named, never read by another.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { FOLDER, STATIC_MARKER, buildPlugin, find, kit } = require("./pluginkit.js");

const RULE = "default";
const SHARED_FQDN = "shared.copy.test";

const opts = skipOpts();
const answers = { [SHARED_FQDN]: "10.52.0.1" };
let dns = null;
let zx = null;
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("copy");
    dns = await startFakeDNS(answers);
    const config = {
        schema: 3,
        interval_seconds: 15,
        dns_servers: [`127.0.0.1:${dns.port}`],
        rules: [{ rule_id: RULE, fqdns: [] }],
    };
    zx = await start({
        plugin: { name: FOLDER, binary, files: { "config.json": JSON.stringify(config, null, 2) } },
    });
    await k.ensureEnabled();
    await k.firstCycle();
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

// fresh makes an access rule of its own for one test: a name no other test uses.
let freshCount = 0;
const fresh = label => zx.createAccessRule(`e2e-copy-${label}-${++freshCount}`);

const ENTRIES_CHANGED = "the source rule's entries changed since the preview — review it again";

// refusedWith checks a refusal whole: the status and the exact error the route
// answered, not a pattern that any other refusal of the same family would match.
const refusedWith = (status, message) => err => {
    const m = /HTTP (\d+): (.*)$/s.exec(err.message);
    assert.ok(m, "not an HTTP refusal: " + err.message);
    assert.strictEqual(Number(m[1]), status, err.message);
    assert.deepStrictEqual(JSON.parse(m[2]), { error: message });
    return true;
};

const comments = async (ruleID, ip) => find(await zx.whitelist(ruleID), ip).map(e => e.Comment);
const sorted = list => [...list].sort((a, b) => (a.IP + a.Comment).localeCompare(b.IP + b.Comment));
const ruleState = async ruleID => (await k.state()).rules.find(r => r.rule_id === ruleID);

test("copying a rule's manual entries makes them plugin-owned statics on the target", opts, async () => {
    const [A, B] = [await fresh("src"), await fresh("dst")];
    await zx.addIP("10.40.0.1/32", "Mario & Co", A);
    await zx.addIP("192.168.1.*", "", A);
    const before = sorted(await zx.whitelist(A));

    const params = { from_rule: A, rule_id: B };
    const p = await k.preview({ op: "copy_manual", ...params });
    assert.ok(p.entries, "the preview carries no entries fingerprint: " + JSON.stringify(p));
    assert.deepStrictEqual(p.copy.added.static.map(s => [s.cidr, s.note]), [["10.40.0.1/32", "Mario & Co"]],
        "the preview does not announce the static with its unescaped note: " + JSON.stringify(p.copy));
    assert.deepStrictEqual(p.copy.skipped, [{ entry: "192.168.1.*", reason: "not an address or CIDR" }]);
    assert.deepStrictEqual(p.rules.find(r => r.rule_id === B).added, ["10.40.0.1/32"]);

    const res = await k.post("/api/copy/manual", { ...params, revision: p.revision, entries: p.entries });
    assert.deepStrictEqual(res, { ok: true });
    await k.cycle();

    // The entry carries the marker alone: the note lives in the plugin's
    // config, where the copy put it unescaped.
    assert.deepStrictEqual(await comments(B, "10.40.0.1/32"), [STATIC_MARKER]);
    assert.deepStrictEqual(await comments(B, "192.168.1.*"), [], "the skipped wildcard reached the target");
    assert.deepStrictEqual((await ruleState(B)).static, [{ cidr: "10.40.0.1/32", note: "Mario & Co" }]);
    const view = (await k.view(B)).entries.find(e => e.ip === "10.40.0.1/32");
    assert.strictEqual(view.managed, true);
    assert.strictEqual(view.wanted_by, "static");

    // The source rule is read, never written.
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), before, "the source rule's entries changed");
    assert.ok(!(await ruleState(A)) || !((await ruleState(A)).static || []).length, "the source rule gained statics");
});

test("a manual entry added to the source between preview and confirmation answers 409", opts, async () => {
    const [A, C] = [await fresh("src"), await fresh("dst")];
    await zx.addIP("10.40.0.3/32", "early", A);
    const params = { from_rule: A, rule_id: C };
    const p = await k.preview({ op: "copy_manual", ...params });
    await zx.addIP("10.40.0.2/32", "late", A);

    await assert.rejects(
        k.post("/api/copy/manual", { ...params, revision: p.revision, entries: p.entries }),
        refusedWith(409, ENTRIES_CHANGED));
    // The revision was still current: the refusal is the fingerprint's.
    assert.strictEqual((await k.state()).revision, p.revision, "something was saved");
    await k.cycle();
    assert.deepStrictEqual(await zx.whitelist(C), [], "the refused copy reached the target");

    // Without the fingerprint the confirmation is refused the same way.
    await assert.rejects(
        k.post("/api/copy/manual", { ...params, revision: p.revision }),
        refusedWith(409, ENTRIES_CHANGED));
    assert.strictEqual((await k.state()).revision, p.revision, "the confirmation without a fingerprint saved");
});

test("unpacking a template everywhere leaves both rules' whitelists as they were", opts, async () => {
    const [C, D] = [await fresh("one"), await fresh("two")];
    const shared = (await k.post("/api/template/create", { name: "Shared" })).id;
    await k.previewAndApply("/api/source/add", "source_add",
        { template_id: shared, kind: "static", value: "10.50.0.0/24", note: "Lab & bench" });
    await k.previewAndApply("/api/source/add", "source_add", { template_id: shared, kind: "fqdn", value: SHARED_FQDN, note: "Lab gateway" });
    for (const r of [C, D]) await k.previewAndApply("/api/template/attach", "attach", { rule_id: r, id: shared });
    await k.cycle();

    const listings = {};
    for (const r of [C, D]) {
        listings[r] = sorted(await zx.whitelist(r));
        assert.deepStrictEqual(await comments(r, "10.50.0.0/24"), [STATIC_MARKER], `static missing on ${r}`);
        assert.deepStrictEqual(await comments(r, "10.52.0.1/32"), [`fqdn-sync:${SHARED_FQDN}`], `fqdn missing on ${r}`);
    }

    const { preview, res } = await k.previewAndApply("/api/template/unpack-all", "unpack_all", { id: shared });
    assert.strictEqual(preview.no_whitelist_change, true, "the unpack preview announces a change: " + JSON.stringify(preview));
    assert.deepStrictEqual(res, { ok: true });

    const st = await k.state();
    assert.ok(!st.templates.some(t => t.id === shared), "the unpacked template still exists");
    for (const r of [C, D]) {
        const rs = st.rules.find(x => x.rule_id === r);
        assert.deepStrictEqual(rs.templates || [], [], `${r} still refers to the template`);
        assert.deepStrictEqual(rs.fqdns, [{ name: SHARED_FQDN, note: "Lab gateway" }], `${r} did not receive the FQDN with its note`);
        assert.ok((rs.static || []).some(s => s.cidr === "10.50.0.0/24" && s.note === "Lab & bench"),
            `${r} did not receive the static with its note`);
    }

    const after = await k.cycle();
    for (const r of [C, D]) {
        const result = after.results.find(x => x.RuleID === r);
        assert.deepStrictEqual(result.Added || [], [], `the cycle after the unpack added to ${r}`);
        assert.deepStrictEqual(result.Removed || [], [], `the cycle after the unpack removed from ${r}`);
        assert.deepStrictEqual(sorted(await zx.whitelist(r)), listings[r], `${r}'s whitelist changed across the unpack`);
    }
});

test("copying a rule's sources carries an FQDN's note, and the target keeps its own", opts, async () => {
    const [A, B] = [await fresh("src"), await fresh("dst")];
    const both = "both.copy.test";
    for (const [rule_id, value, note] of [[A, SHARED_FQDN, "Lab gateway"], [A, both, "theirs"], [B, both, "ours"]]) {
        await k.post("/api/fqdn/add", { rule_id, fqdn: value, note });
    }
    const { preview } = await k.previewAndApply("/api/copy/sources", "copy_sources", { from_rule: A, rule_id: B });
    assert.deepStrictEqual(preview.copy.added.fqdns, [{ name: SHARED_FQDN, note: "Lab gateway" }]);
    assert.deepStrictEqual(preview.copy.note_conflicts, [{ kind: "fqdn", value: both, kept: "ours", discarded: "theirs" }]);
    assert.deepStrictEqual((await ruleState(B)).fqdns, [{ name: both, note: "ours" }, { name: SHARED_FQDN, note: "Lab gateway" }]);
    await k.cycle();
    assert.deepStrictEqual(await comments(B, "10.52.0.1/32"), [`fqdn-sync:${SHARED_FQDN}`], "the note reached Zoraxy's comment");
});

test("save as template takes the rule's sources and manual entries, and attaching it brings them to another rule", opts, async () => {
    const [A, B] = [await fresh("src"), await fresh("other")];
    await zx.addIP("10.40.0.1/32", "Mario & Co", A);
    await zx.addIP("10.40.0.2/32", "late", A);
    await k.post("/api/source/add", { rule_id: A, kind: "static", value: "10.41.0.0/28", note: "own" });
    await k.cycle();
    const ruleBefore = await ruleState(A);
    const listingBefore = sorted(await zx.whitelist(A));

    const params = { rule_id: A, name: "From A", with_manual: "1" };
    const p = await k.preview({ op: "template_from_rule", ...params });
    assert.ok(p.entries, "the preview carries no entries fingerprint");
    assert.strictEqual(p.no_whitelist_change, true, "saving a template moved a whitelist: " + JSON.stringify(p));
    const res = await k.post("/api/template/from-rule", { ...params, revision: p.revision, entries: p.entries });
    assert.strictEqual(res.ok, true);
    assert.ok(res.id, "the answer names no template id");

    const tpl = (await k.state()).templates.find(t => t.id === res.id);
    assert.strictEqual(tpl.name, "From A");
    assert.deepStrictEqual(tpl.static.map(s => s.cidr).sort(), ["10.40.0.1/32", "10.40.0.2/32", "10.41.0.0/28"]);
    // The rule is unchanged and gains no reference.
    assert.deepStrictEqual(await ruleState(A), ruleBefore);

    await k.previewAndApply("/api/template/attach", "attach", { rule_id: RULE, id: res.id });
    await k.cycle();
    for (const ip of ["10.41.0.0/28", "10.40.0.1/32", "10.40.0.2/32"]) {
        assert.deepStrictEqual(await comments(RULE, ip), [STATIC_MARKER], `${ip} did not reach the third rule`);
    }
    assert.deepStrictEqual(tpl.static.map(s => s.note).sort(), ["Mario & Co", "late", "own"]);
    // B, made empty above and never attached to the template, gains nothing.
    assert.deepStrictEqual(await comments(B, "10.40.0.2/32"), []);
    // The source rule's own whitelist did not move.
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), listingBefore);
});
