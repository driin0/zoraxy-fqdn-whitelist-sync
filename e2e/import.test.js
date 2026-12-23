"use strict";

/* Export and import, with the plugin installed in a real Zoraxy. The file is
 * fetched from api/export as the panel's download fetches it, and sent back
 * through the panel's two import routes: preview first, then the confirmation
 * under the revision and the two hashes (file, choices) the preview answered.
 *
 * The tests share one instance, and each starts from what before() built:
 * the file is downloaded by the test that needs it (exportFile), not handed on
 * by the one before, and what a test changes it puts back or leaves where no
 * other reads it (test 2 leaves an "Office (imported)" copy that nothing else
 * looks at, and the settings as they were). Any one can run alone, and in any order.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { PLUGIN_ID, FOLDER, STATIC_MARKER, buildPlugin, find, kit } = require("./pluginkit.js");

const OFFICE_FQDN = "office.io.test";
const CORE_FQDN = "core.io.test";
const OWN_FQDN = "own.io.test";
// Ids in the shape the plugin mints: an import keeps a new template's id only
// when it has that shape, and these tests follow one template across a
// delete and its import back.
const OFFICE = "t_officeaaaa";
const CORE = "t_coreaaaaaa";

const opts = skipOpts();
const answers = { [OFFICE_FQDN]: "10.61.1.1", [CORE_FQDN]: "10.61.2.2", [OWN_FQDN]: "10.62.1.1" };
let dns = null;
let zx = null;
let A = null; // the access rule the tests work on
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("import");
    dns = await startFakeDNS(answers);
    const config = {
        schema: 3,
        interval_seconds: 15,
        dns_servers: [`127.0.0.1:${dns.port}`],
        templates: [
            { id: OFFICE, name: "Office", templates: [CORE], fqdns: [OFFICE_FQDN],
              static: [{ cidr: "10.61.0.0/24", note: "Lab & bench" }] },
            { id: CORE, name: "Office core", fqdns: [CORE_FQDN] },
        ],
        rules: [{ rule_id: "default", fqdns: [] }],
    };
    zx = await start({
        plugin: { name: FOLDER, binary, files: { "config.json": JSON.stringify(config, null, 2) } },
    });
    await k.ensureEnabled();
    await k.firstCycle();
    A = await zx.createAccessRule("e2e-io-A");
    await k.previewAndApply("/api/template/attach", "attach", { rule_id: A, id: OFFICE });
    await k.previewAndApply("/api/source/add", "source_add", { rule_id: A, kind: "fqdn", value: OWN_FQDN, note: "Notebook" });
    await k.previewAndApply("/api/source/add", "source_add", { rule_id: A, kind: "static", value: "10.62.0.1/32", note: "Desk" });
    await k.cycle();
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

const sorted = list => [...list].sort((a, b) => (a.IP + a.Comment).localeCompare(b.IP + b.Comment));
const ruleState = async ruleID => (await k.state()).rules.find(r => r.rule_id === ruleID);

// exportFile downloads the scope-all export as the panel's download does, and
// checks the headers the panel relies on.
async function exportFile() {
    const resp = await zx.pluginGet(PLUGIN_ID, "/api/export?scope=all", { raw: true });
    assert.strictEqual(resp.status, 200);
    assert.match(resp.headers.get("content-disposition") || "",
        /^attachment; filename="fqdn-sync-all-config-\d{4}-\d{2}-\d{2}-\d{4}\.json"$/);
    return resp.text();
}

const importPreview = params => k.post("/api/import/preview", params);
async function importApply(params) {
    const p = await importPreview(params);
    const res = await k.post("/api/import", { ...params, revision: p.revision, file_hash: p.file_hash, params_hash: p.params_hash });
    return { preview: p, res };
}

test("export, delete a template and the rule's sources, import the rule back: the whitelist is as before", opts, async () => {
    const original = sorted(await zx.whitelist(A));
    for (const [ip, comment] of [
        ["10.61.0.0/24", STATIC_MARKER], ["10.61.1.1/32", `fqdn-sync:${OFFICE_FQDN}`],
        ["10.61.2.2/32", `fqdn-sync:${CORE_FQDN}`], ["10.62.1.1/32", `fqdn-sync:${OWN_FQDN}`],
        ["10.62.0.1/32", STATIC_MARKER]]) {
        assert.deepStrictEqual(find(original, ip).map(e => e.Comment), [comment], `${ip} not on the rule before the export`);
    }

    const fileText = await exportFile();
    const file = JSON.parse(fileText);
    assert.strictEqual(file.format, "fqdn-whitelist-sync-export");
    assert.strictEqual(file.version, 1);
    assert.strictEqual(file.scope, "all");
    assert.ok(file.settings, "a scope-all file carries no settings");
    const fileRule = file.rules.find(r => r.rule_id === A);
    assert.strictEqual(fileRule.name, "e2e-io-A", "the file does not label the rule with its Zoraxy name");
    // Exactly these two, once the "(imported)" copy test 2 leaves is set
    // aside: it is in the file when that test ran first.
    const fileIDs = file.templates.filter(t => !/ \(imported\)$/.test(t.name)).map(t => t.id).sort();
    assert.deepStrictEqual(fileIDs, [CORE, OFFICE].sort(), "the file's templates are not the two set up");

    // Delete in the plugin: the template (detached first, or the delete is
    // refused) and the rule's own sources.
    await k.previewAndApply("/api/template/detach", "detach", { rule_id: A, id: OFFICE });
    await k.previewAndApply("/api/template/delete", "template_delete", { id: OFFICE });
    await k.previewAndApply("/api/source/remove", "source_remove", { rule_id: A, kind: "fqdn", value: OWN_FQDN });
    await k.previewAndApply("/api/source/remove", "source_remove", { rule_id: A, kind: "static", value: "10.62.0.1/32" });
    await k.cycle();
    const st = await k.state();
    assert.ok(!st.templates.some(t => t.id === OFFICE), "the template was not deleted");
    assert.deepStrictEqual(await zx.whitelist(A), [], "the rule kept entries after its sources went");

    const params = { file: fileText, scope: "rule", from_rule: A, rule_id: A };
    const { preview, res } = await importApply(params);
    const outcomes = Object.fromEntries(preview.import.templates.map(t => [t.file_id, t.outcome]));
    assert.deepStrictEqual(outcomes, { [OFFICE]: "added", [CORE]: "identical" }, JSON.stringify(preview.import.templates));
    assert.deepStrictEqual(preview.import.rule.added.templates, [OFFICE]);
    assert.deepStrictEqual(preview.import.rule.added.fqdns, [{ name: OWN_FQDN, note: "Notebook" }]);
    assert.deepStrictEqual(preview.import.rule.added.static, [{ cidr: "10.62.0.1/32", note: "Desk" }]);
    assert.deepStrictEqual(preview.import.skipped || [], []);
    assert.deepStrictEqual(res, { ok: true });

    await k.cycle();
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), original, "one export-delete-import cycle changed the whitelist");
    const rs = await ruleState(A);
    assert.deepStrictEqual(rs.templates, [OFFICE]);
    assert.deepStrictEqual(rs.fqdns, [{ name: OWN_FQDN, note: "Notebook" }]);
    assert.deepStrictEqual(rs.static, [{ cidr: "10.62.0.1/32", note: "Desk" }]);
});

test("importing the same file twice is identical everywhere, and a conflicting template comes in as a copy", opts, async () => {
    const fileText = await exportFile();
    const listing = sorted(await zx.whitelist(A));
    // The file says 15; move the config off it, so an import that applied
    // the file's settings would show.
    assert.strictEqual(JSON.parse(fileText).settings.interval_seconds, 15);
    assert.deepStrictEqual(await k.post("/api/interval", { seconds: "20" }), { ok: true });
    assert.strictEqual((await k.state()).interval_seconds, 20);

    for (const scope of ["rule", "templates"]) {
        const params = scope === "rule"
            ? { file: fileText, scope, from_rule: A, rule_id: A }
            : { file: fileText, scope };
        const { preview, res } = await importApply(params);
        assert.ok(preview.import.templates.every(t => t.outcome === "identical"),
            `${scope}: a second import is not identical everywhere: ` + JSON.stringify(preview.import.templates));
        if (scope === "rule") {
            const added = preview.import.rule.added;
            for (const kind of ["templates", "fqdns", "providers", "static"]) {
                assert.deepStrictEqual(added[kind] || [], [], `${scope}: a second import adds ${kind}`);
            }
        }
        assert.strictEqual(preview.no_whitelist_change, true, `${scope}: the preview announces a whitelist change`);
        assert.deepStrictEqual(res, { ok: true });
    }
    // Settings come only when ticked: the file's are not applied here.
    assert.strictEqual((await k.state()).interval_seconds, 20, "an unticked import applied the file's settings");
    // Ticked, they are: previewed as current → file, then saved.
    const ticked = await importApply({ file: fileText, scope: "templates", with_settings: "1" });
    const iv = ticked.preview.import.settings.find(x => x.name === "interval_seconds");
    assert.deepStrictEqual([iv.current, iv.file, iv.skipped], ["20", "15", ""], JSON.stringify(ticked.preview.import.settings));
    assert.deepStrictEqual(ticked.res, { ok: true });
    assert.strictEqual((await k.state()).interval_seconds, 15, "a ticked import did not apply the file's interval");
    const after = await k.cycle();
    const result = after.results.find(x => x.RuleID === A);
    assert.deepStrictEqual(result.Added || [], []);
    assert.deepStrictEqual(result.Removed || [], []);
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), listing, "importing the same file again moved the whitelist");

    // The same id with other content: the file's template becomes a copy,
    // and the one in the config stays as it is.
    const changed = JSON.parse(fileText);
    changed.templates.find(t => t.id === OFFICE).static.push({ cidr: "10.63.0.0/24", note: "Annex" });
    const before = (await k.state()).templates.find(t => t.id === OFFICE);
    const { preview, res } = await importApply({ file: JSON.stringify(changed), scope: "templates" });
    const office = preview.import.templates.find(t => t.file_id === OFFICE);
    assert.strictEqual(office.outcome, "copied", JSON.stringify(preview.import.templates));
    assert.strictEqual(office.new_name, "Office (imported)");
    assert.notStrictEqual(office.id, OFFICE);
    assert.deepStrictEqual(res, { ok: true });

    const st = await k.state();
    assert.deepStrictEqual(st.templates.find(t => t.id === OFFICE), before, "the existing template was changed");
    // The confirmation saves the copy under the id the preview announced.
    const copy = st.templates.find(t => t.id === office.id);
    assert.ok(copy, `no template with the previewed id ${office.id}`);
    assert.strictEqual(copy.name, "Office (imported)");
    assert.ok(copy.static.some(s => s.cidr === "10.63.0.0/24"), "the copy lacks the file's content");
    assert.deepStrictEqual(copy.templates, [CORE], "the copy does not reach the identical nested template");

    // The conflicting file again: the earlier copy is reused, nothing piles up.
    const again = await importPreview({ file: JSON.stringify(changed), scope: "templates" });
    const officeAgain = again.import.templates.find(t => t.file_id === OFFICE);
    assert.deepStrictEqual([officeAgain.outcome, officeAgain.id], ["identical", copy.id]);
});

test("a file changed between preview and confirmation answers 409", opts, async () => {
    const fileText = await exportFile();
    const params = { file: fileText, scope: "rule", from_rule: A, rule_id: A };
    const listing = sorted(await zx.whitelist(A));
    const p = await importPreview(params);
    const other = JSON.parse(fileText);
    other.rules.find(r => r.rule_id === A).fqdns.push("late.io.test");

    await assert.rejects(
        k.post("/api/import", { ...params, file: JSON.stringify(other), revision: p.revision, file_hash: p.file_hash, params_hash: p.params_hash }),
        /HTTP 409: .*the file changed since the preview — review it again/);
    // The revision was still current: the refusal is the hash's.
    const st = await k.state();
    assert.strictEqual(st.revision, p.revision, "something was saved");
    assert.ok(!(await ruleState(A)).fqdns.some(f => f.name === "late.io.test"), "the changed file reached the rule");
    await k.cycle();
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), listing, "a refused import moved the whitelist");
});

test("choices changed between preview and confirmation answer 409", opts, async () => {
    const fileText = await exportFile();
    const params = { file: fileText, scope: "rule", from_rule: A, rule_id: A };
    const listing = sorted(await zx.whitelist(A));
    const p = await importPreview(params);
    const hashes = { revision: p.revision, file_hash: p.file_hash, params_hash: p.params_hash };
    // The same file and revision, other choices: the settings ticked, the
    // whole-templates scope, another rule as the target.
    for (const other of [{ ...params, with_settings: "1" }, { file: fileText, scope: "templates" }, { ...params, rule_id: "default" }]) {
        await assert.rejects(k.post("/api/import", { ...other, ...hashes }),
            /HTTP 409: .*the choices changed since the preview — review it again/, JSON.stringify(Object.keys(other)));
    }
    const st = await k.state();
    assert.strictEqual(st.revision, p.revision, "something was saved");
    await k.cycle();
    assert.deepStrictEqual(sorted(await zx.whitelist(A)), listing, "a refused import moved the whitelist");
});

test("an older file, whose FQDNs are bare strings, still imports", opts, async () => {
    const target = await zx.createAccessRule("e2e-io-old");
    const file = JSON.stringify({ format: "fqdn-whitelist-sync-export", version: 1, schema: 3, scope: "rule", templates: [],
        rules: [{ rule_id: "x", name: "Old", fqdns: [OWN_FQDN] }] });
    const { preview } = await importApply({ file, scope: "rule", from_rule: "x", rule_id: target });
    assert.deepStrictEqual(preview.import.rule.added.fqdns, [{ name: OWN_FQDN }]);
    await k.cycle();
    assert.deepStrictEqual((await ruleState(target)).fqdns, [{ name: OWN_FQDN }]);
    assert.deepStrictEqual(find(await zx.whitelist(target), "10.62.1.1/32").map(e => e.Comment), [`fqdn-sync:${OWN_FQDN}`]);
});
