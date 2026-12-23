"use strict";

/* A rule's own sources added or moved to a template, removed many at once,
 * picked for a copy or an import, and absorbed by a template attached over
 * them, with the plugin installed in a real Zoraxy. Every write goes through
 * the panel's routes in the order the panel sends them: preview first, then
 * the change under the revision the preview answered.
 *
 * What a move or an absorb promises is that the owner's Zoraxy entries do not
 * move: the same keys with the same comments, before and after, which only a
 * real Zoraxy can show. Each test makes the access rules and templates it
 * needs, so any one can run alone and in any order.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { PLUGIN_ID, FOLDER, STATIC_MARKER, buildPlugin, find, kit } = require("./pluginkit.js");

// Every FQDN a test uses resolves through the fake server, one address each.
const answers = {};
let nextHost = 1;
function fqdn(label) {
    const name = `${label}.totpl.test`;
    answers[name] = `10.80.${Math.floor(nextHost / 250)}.${(nextHost % 250) + 1}`;
    nextHost++;
    return name;
}
const ipOf = name => `${answers[name]}/32`;
const FQDN_COMMENT = name => `fqdn-sync:${name}`;

const opts = skipOpts();
let dns = null;
let zx = null;
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("to-template");
    dns = await startFakeDNS(answers);
    const config = {
        schema: 3,
        interval_seconds: 15,
        dns_servers: [`127.0.0.1:${dns.port}`],
        rules: [{ rule_id: "default", fqdns: [] }],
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

let freshCount = 0;
const fresh = label => zx.createAccessRule(`e2e-totpl-${label}-${++freshCount}`);
const createTemplate = async name => (await k.post("/api/template/create", { name })).id;

const addSource = (target, kind, value, note) =>
    k.previewAndApply("/api/source/add", "source_add", { ...target, kind, value, ...(note ? { note } : {}) });
const attach = (target, id, extra = {}) => k.previewAndApply("/api/template/attach", "attach", { ...target, id, ...extra });

const sorted = list => [...list].sort((a, b) => (a.IP + a.Comment).localeCompare(b.IP + b.Comment));
const comments = async (ruleID, ip) => find(await zx.whitelist(ruleID), ip).map(e => e.Comment);
const ruleState = async ruleID => (await k.state()).rules.find(r => r.rule_id === ruleID) || {};
const tplState = async id => (await k.state()).templates.find(t => t.id === id);

// names lists the FQDNs of a source list by name.
const names = list => (list || []).map(f => f.name);

// refs builds the fqdns/providers/statics params, each a JSON array.
const refs = ({ fqdns = [], providers = [], statics = [] }) => ({
    fqdns: JSON.stringify(fqdns), providers: JSON.stringify(providers), statics: JSON.stringify(statics),
});

// unchangedAcross runs `change`, then a cycle, and checks that the rule's
// Zoraxy entries are exactly what they were: same keys, same comments, and
// the cycle added and removed nothing on it.
async function unchangedAcross(ruleID, change) {
    await k.cycle();
    const listing = sorted(await zx.whitelist(ruleID));
    assert.ok(listing.length > 0, "nothing on the rule to compare");
    const out = await change();
    const st = await k.cycle();
    const result = st.results.find(r => r.RuleID === ruleID);
    assert.deepStrictEqual(result.Added || [], [], `the cycle after the change added to ${ruleID}`);
    assert.deepStrictEqual(result.Removed || [], [], `the cycle after the change removed from ${ruleID}`);
    assert.deepStrictEqual(sorted(await zx.whitelist(ruleID)), listing, `${ruleID}'s Zoraxy entries changed`);
    return out;
}

test("adding two sources of rule A to template T, which rule B uses: B gains them and A is unchanged", opts, async () => {
    const [A, B] = [await fresh("A"), await fresh("B")];
    const f1 = fqdn("add-one");
    const f3 = fqdn("add-three");
    await addSource({ rule_id: A }, "fqdn", f1);
    await addSource({ rule_id: A }, "static", "10.81.0.0/28", "Desk & co");
    await addSource({ rule_id: A }, "fqdn", f3);
    const T = await createTemplate("Shared add");
    await attach({ rule_id: B }, T);
    const ownBefore = await ruleState(A);

    const params = { rule_id: A, ...refs({ fqdns: [f1], statics: ["10.81.0.0/28"] }), to: T, mode: "add" };
    const { preview, res } = await unchangedAcross(A, () =>
        k.previewAndApply("/api/sources/to-template", "sources_to_template", params));
    assert.deepStrictEqual(res, { ok: true });
    const diff = preview.rules.find(r => r.rule_id === B);
    assert.ok(diff, "the preview says nothing about B: " + JSON.stringify(preview));
    assert.deepStrictEqual([...diff.added].sort(), [ipOf(f1), "10.81.0.0/28"].sort());
    assert.ok(!preview.rules.some(r => r.rule_id === A && ((r.added || []).length || (r.removed || []).length)),
        "the preview announces a change on A: " + JSON.stringify(preview.rules));

    assert.deepStrictEqual(await comments(B, ipOf(f1)), [FQDN_COMMENT(f1)]);
    assert.deepStrictEqual(await comments(B, "10.81.0.0/28"), [STATIC_MARKER]);
    assert.deepStrictEqual(await comments(B, ipOf(f3)), [], "the source left unselected reached B");
    // A keeps its own sources: Add copies.
    assert.deepStrictEqual(await ruleState(A), ownBefore);
    const tpl = await tplState(T);
    assert.deepStrictEqual(names(tpl.fqdns), [f1]);
    assert.deepStrictEqual(tpl.static, [{ cidr: "10.81.0.0/28", note: "Desk & co" }]);
});

test("moving a source of A into template T, which A uses, leaves A's Zoraxy entries as they were", opts, async () => {
    const A = await fresh("A");
    const kept = fqdn("move-tpl-kept");
    const moved = fqdn("move-tpl-moved");
    const T = await createTemplate("Move target");
    await addSource({ template_id: T }, "fqdn", kept);
    await attach({ rule_id: A }, T);
    await addSource({ rule_id: A }, "fqdn", moved);
    await addSource({ rule_id: A }, "static", "10.82.0.0/28", "Bench");

    const params = { rule_id: A, ...refs({ fqdns: [moved], statics: ["10.82.0.0/28"] }), to: T, mode: "move" };
    const { preview, res } = await unchangedAcross(A, () =>
        k.previewAndApply("/api/sources/to-template", "sources_to_template", params));
    assert.deepStrictEqual(res, { ok: true });
    assert.ok(!preview.rules.some(r => r.rule_id === A), "a move's owner appears in the preview: " + JSON.stringify(preview.rules));

    for (const [ip, c] of [[ipOf(kept), FQDN_COMMENT(kept)], [ipOf(moved), FQDN_COMMENT(moved)], ["10.82.0.0/28", STATIC_MARKER]]) {
        assert.deepStrictEqual(await comments(A, ip), [c], `${ip} on A after the move`);
    }
    const rs = await ruleState(A);
    assert.deepStrictEqual(rs.fqdns || [], [], "the moved FQDN is still A's own");
    assert.deepStrictEqual(rs.static || [], [], "the moved static is still A's own");
    assert.deepStrictEqual(rs.templates, [T]);
    const tpl = await tplState(T);
    assert.deepStrictEqual(names(tpl.fqdns).sort(), [kept, moved].sort());
    assert.deepStrictEqual(tpl.static, [{ cidr: "10.82.0.0/28", note: "Bench" }]);
});

test("moving sources of A to a new template leaves A's Zoraxy entries as they were", opts, async () => {
    const A = await fresh("A");
    const moved = fqdn("move-new");
    const stays = fqdn("move-new-stays");
    await addSource({ rule_id: A }, "fqdn", moved);
    await addSource({ rule_id: A }, "fqdn", stays);
    await addSource({ rule_id: A }, "static", "10.83.0.0/28", "Lab");

    const params = { rule_id: A, ...refs({ fqdns: [moved], statics: ["10.83.0.0/28"] }), new_name: "  Moved here  ", mode: "move" };
    const { res } = await unchangedAcross(A, () =>
        k.previewAndApply("/api/sources/to-template", "sources_to_template", params));
    assert.strictEqual(res.ok, true);
    assert.ok(res.id, "the answer names no template id: " + JSON.stringify(res));

    const tpl = await tplState(res.id);
    assert.strictEqual(tpl.name, "Moved here");
    assert.deepStrictEqual(names(tpl.fqdns), [moved]);
    assert.deepStrictEqual(tpl.static, [{ cidr: "10.83.0.0/28", note: "Lab" }]);
    const rs = await ruleState(A);
    assert.deepStrictEqual(rs.templates, [res.id], "the new template is not attached to A");
    assert.deepStrictEqual(names(rs.fqdns), [stays]);
    assert.deepStrictEqual(rs.static || [], []);
});

test("removing two sources at once revokes both entries on the next cycle", opts, async () => {
    const A = await fresh("A");
    const gone = fqdn("remove-gone");
    const stays = fqdn("remove-stays");
    await addSource({ rule_id: A }, "fqdn", gone);
    await addSource({ rule_id: A }, "fqdn", stays);
    await addSource({ rule_id: A }, "static", "10.84.0.0/28", "Old desk");
    await k.cycle();
    assert.deepStrictEqual(await comments(A, ipOf(gone)), [FQDN_COMMENT(gone)]);
    assert.deepStrictEqual(await comments(A, "10.84.0.0/28"), [STATIC_MARKER]);

    const { preview, res } = await k.previewAndApply("/api/sources/remove", "sources_remove",
        { rule_id: A, ...refs({ fqdns: [gone], statics: ["10.84.0.0/28"] }) });
    assert.deepStrictEqual(res, { ok: true });
    assert.deepStrictEqual([...preview.rules.find(r => r.rule_id === A).removed].sort(), [ipOf(gone), "10.84.0.0/28"].sort());

    await k.cycle();
    assert.deepStrictEqual(await comments(A, ipOf(gone)), [], "the removed FQDN's entry is still there");
    assert.deepStrictEqual(await comments(A, "10.84.0.0/28"), [], "the removed static's entry is still there");
    assert.deepStrictEqual(await comments(A, ipOf(stays)), [FQDN_COMMENT(stays)], "the source not removed lost its entry");
    const rs = await ruleState(A);
    assert.deepStrictEqual(names(rs.fqdns), [stays]);
    assert.deepStrictEqual(rs.static || [], []);
});

test("copying two of three sources from another rule brings only the two picked", opts, async () => {
    const [A, B] = [await fresh("src"), await fresh("dst")];
    const f1 = fqdn("copy-one");
    const f2 = fqdn("copy-two");
    await addSource({ rule_id: A }, "fqdn", f1);
    await addSource({ rule_id: A }, "fqdn", f2);
    await addSource({ rule_id: A }, "static", "10.85.0.0/28", "Picked");

    const params = { from_rule: A, rule_id: B, templates: "[]", ...refs({ fqdns: [f1], statics: ["10.85.0.0/28"] }) };
    const { res } = await k.previewAndApply("/api/copy/sources", "copy_sources", params);
    assert.deepStrictEqual(res, { ok: true });
    await k.cycle();

    const rs = await ruleState(B);
    assert.deepStrictEqual(names(rs.fqdns), [f1]);
    assert.deepStrictEqual(rs.static, [{ cidr: "10.85.0.0/28", note: "Picked" }]);
    assert.deepStrictEqual(await comments(B, ipOf(f1)), [FQDN_COMMENT(f1)]);
    assert.deepStrictEqual(await comments(B, "10.85.0.0/28"), [STATIC_MARKER]);
    assert.deepStrictEqual(await comments(B, ipOf(f2)), [], "the unpicked FQDN reached B");
});

test("importing a rule from a file with one source unticked brings only the ticked ones", opts, async () => {
    const [A, C] = [await fresh("src"), await fresh("dst")];
    const f1 = fqdn("import-one");
    const f2 = fqdn("import-two");
    await addSource({ rule_id: A }, "fqdn", f1);
    await addSource({ rule_id: A }, "fqdn", f2);
    await addSource({ rule_id: A }, "static", "10.86.0.0/28", "Ticked");

    const resp = await zx.pluginGet(PLUGIN_ID, `/api/export?scope=rule&rule_id=${encodeURIComponent(A)}`, { raw: true });
    assert.strictEqual(resp.status, 200);
    const file = await resp.text();

    // f2 is unticked: the pick names f1 and the static only.
    const params = { file, scope: "rule", from_rule: A, rule_id: C, ...refs({ fqdns: [f1], statics: ["10.86.0.0/28"] }) };
    const p = await k.post("/api/import/preview", params);
    assert.deepStrictEqual(names(p.import.rule.added.fqdns), [f1], JSON.stringify(p.import.rule));
    const res = await k.post("/api/import", { ...params, revision: p.revision, file_hash: p.file_hash, params_hash: p.params_hash });
    assert.deepStrictEqual(res, { ok: true });
    await k.cycle();

    const rs = await ruleState(C);
    assert.deepStrictEqual(names(rs.fqdns), [f1]);
    assert.deepStrictEqual(rs.static, [{ cidr: "10.86.0.0/28", note: "Ticked" }]);
    assert.deepStrictEqual(await comments(C, ipOf(f1)), [FQDN_COMMENT(f1)]);
    assert.deepStrictEqual(await comments(C, "10.86.0.0/28"), [STATIC_MARKER]);
    assert.deepStrictEqual(await comments(C, ipOf(f2)), [], "the unticked FQDN reached the rule");
});

test("attaching a template with absorb removes the duplicates from the rule's own list and its Zoraxy entries stay", opts, async () => {
    const R = await fresh("R");
    const dup = fqdn("absorb-dup");
    const own = fqdn("absorb-own");
    const T = await createTemplate("Absorbs");
    await addSource({ template_id: T }, "fqdn", dup);
    await addSource({ template_id: T }, "static", "10.87.0.0/28", "Same");
    await addSource({ rule_id: R }, "fqdn", dup);
    await addSource({ rule_id: R }, "fqdn", own);
    await addSource({ rule_id: R }, "static", "10.87.0.0/28", "Same");

    const absorb = JSON.stringify({ fqdns: [dup], providers: [], statics: ["10.87.0.0/28"] });
    const { preview, res } = await unchangedAcross(R, async () => {
        const p = await k.preview({ op: "attach", rule_id: R, id: T });
        assert.deepStrictEqual(p.duplicates, [{ kind: "fqdn", value: dup }, { kind: "static", value: "10.87.0.0/28" }],
            "the attach preview does not list the duplicates: " + JSON.stringify(p));
        return attach({ rule_id: R }, T, { absorb });
    });
    assert.deepStrictEqual(res, { ok: true });
    assert.ok(preview.no_whitelist_change || !preview.rules.some(r => (r.added || []).length || (r.removed || []).length),
        "the attach with absorb announces a whitelist change: " + JSON.stringify(preview));

    for (const [ip, c] of [[ipOf(dup), FQDN_COMMENT(dup)], [ipOf(own), FQDN_COMMENT(own)], ["10.87.0.0/28", STATIC_MARKER]]) {
        assert.deepStrictEqual(await comments(R, ip), [c], `${ip} on R after the absorb`);
    }
    const rs = await ruleState(R);
    assert.deepStrictEqual(names(rs.fqdns), [own], "the absorbed FQDN is still the rule's own");
    assert.deepStrictEqual(rs.static || [], [], "the absorbed static is still the rule's own");
    assert.deepStrictEqual(rs.templates, [T]);
});
