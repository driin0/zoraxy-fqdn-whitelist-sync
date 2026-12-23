"use strict";

/* The plugin installed in a real Zoraxy, its writes travelling Zoraxy's plugin
 * API with the key Zoraxy issued it, as in production. The fake Zoraxy client
 * of the Go tests cannot tell us whether that key is authorised, whether the
 * marker survives Zoraxy's sanitising, or whether the plugin reads the config
 * Zoraxy's working directory points it at; this can.
 *
 * The tests share one instance and run in order: each starts from the
 * whitelist the previous one left.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { execFileSync } = require("node:child_process");
const { mkdirSync, readFileSync, writeFileSync } = require("node:fs");
const { join, resolve } = require("node:path");
const { start, skipOpts, sleep } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");

const PLUGIN_ID = "io.github.driin0.zoraxy.fqdn_whitelist_sync";
// Zoraxy runs plugins/<folder>/<folder>, so the folder names the binary.
const FOLDER = "fqdn_whitelist_sync";
const BINARY = join(__dirname, ".bin", FOLDER);
const RULE = "default";
const FQDN = "e2e.example.test";
const DUP_FQDN = "dup.example.test";

// Built here, never assumed to be lying around: a stale binary passes against
// code that is no longer in the tree.
function buildPlugin() {
    mkdirSync(join(__dirname, ".bin"), { recursive: true });
    execFileSync("go", ["build", "-o", BINARY, "."], {
        cwd: resolve(__dirname, ".."), stdio: "inherit",
    });
}

function config(port, extra = {}) {
    return JSON.stringify({
        schema: 1,
        interval_seconds: 15,
        dns_servers: [`127.0.0.1:${port}`],
        rules: [{ rule_id: RULE, fqdns: [FQDN, DUP_FQDN] }],
        ...extra,
    }, null, 2);
}

const opts = skipOpts();
// Read live by the fake server: assigning here changes what a name resolves to.
const answers = { [FQDN]: "10.9.8.7" };
let dns = null;
let zx = null;

before(async () => {
    if (opts.skip) return;
    buildPlugin();
    dns = await startFakeDNS(answers);
    zx = await start({
        plugin: { name: FOLDER, binary: BINARY, files: { "config.json": config(dns.port) } },
    });
    await ensureEnabled();
    await firstCycle();
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

const state = () => zx.pluginGet(PLUGIN_ID, "/api/state");
const view = () => zx.pluginGet(PLUGIN_ID, `/api/entries?rule_id=${RULE}`);

async function pluginEnabled() {
    const list = await zx.get("/api/plugins/list");
    const me = list.find(p => p.Spec && p.Spec.id === PLUGIN_ID);
    assert.ok(me, "Zoraxy did not load the plugin from its folder");
    return me.Enabled;
}

// Zoraxy starts a plugin it has no stored state for as soon as it loads it, so
// on a fresh instance the plugin is already running. Enabling a running plugin
// is not a no-op: it starts a SECOND process, with its own key and its own
// reconcile loop, and both write. So enable is only sent when it is needed.
async function ensureEnabled() {
    if (await pluginEnabled()) return;
    await zx.post("/api/plugins/enable", { plugin_id: PLUGIN_ID });
}

// Waits for a freshly started plugin process to answer and finish its first
// cycle (which it runs at once, without a trigger).
// `ready` narrows it to the process wanted, when an older one may still answer.
async function firstCycle(ready = () => true, timeoutMs = 30000) {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        try {
            const st = await state();
            if (st.last_run && ready(st)) return st;
        } catch { /* not listening yet */ }
        await sleep(100);
    }
    throw new Error(`the plugin never completed a cycle within ${timeoutMs}ms\n${zx.log.slice(-3000)}`);
}

// One triggered cycle: POST refresh, then poll until last_run moves. last_run
// has one-second resolution, so the trigger waits until a new second has begun
// since the previous run, or a cycle finishing in the same second would be
// invisible.
async function triggerAndWait(timeoutMs = 30000) {
    const prev = (await state()).last_run;
    if (prev) {
        const wait = Date.parse(prev) + 1000 - Date.now();
        if (wait > 0) await sleep(wait + 20);
    }
    await zx.pluginPost(PLUGIN_ID, "/api/refresh");
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const st = await state();
        if (st.last_run !== prev) return st;
        await sleep(100);
    }
    throw new Error(`no cycle completed within ${timeoutMs}ms of a refresh`);
}

// cycle returns once a cycle that STARTED after the call has completed. One
// round is not enough: the 15s ticker may finish a cycle that began before the
// test's last write just after the refresh, and its last_run moves too. The
// second completion follows the first, and cycles never overlap, so it began
// after the first ended — after the write.
async function cycle() {
    await triggerAndWait();
    return triggerAndWait();
}

function find(entries, ip) {
    return entries.filter(e => e.IP === ip);
}

test("adds a resolved FQDN and leaves manual entries alone", opts, async () => {
    await zx.addIP("10.5.5.5/32", "Mario & Co");
    const [manual] = find(await zx.whitelist(RULE), "10.5.5.5/32");
    assert.ok(manual, "the manual entry was not added");

    await cycle();

    const list = await zx.whitelist(RULE);
    const managed = find(list, "10.9.8.7/32");
    assert.deepStrictEqual(managed.map(e => e.Comment), [`fqdn-sync:${FQDN}`],
        "the resolved address is not on the whitelist with the plugin's marker: " + JSON.stringify(list));
    assert.deepStrictEqual(find(list, "10.5.5.5/32"), [manual],
        "the manual entry changed");
});

test("the rule view reports origins and a manual duplicate", opts, async () => {
    // Added by hand, bare, BEFORE the FQDN resolves to it: the plugin must
    // recognise it as the same authorisation and add nothing of its own.
    await zx.addIP("10.9.8.8", "");
    answers[DUP_FQDN] = "10.9.8.8";

    const st = await cycle();
    const res = st.results.find(r => r.RuleID === RULE);
    assert.strictEqual(res.Desired["10.9.8.8/32"], DUP_FQDN, "the duplicate FQDN did not resolve");

    const list = await zx.whitelist(RULE);
    assert.deepStrictEqual(list.filter(e => e.IP.startsWith("10.9.8.8")),
        [{ EntryType: 1, CC: "", IP: "10.9.8.8", Comment: "" }],
        "the plugin added an entry beside the manual one");

    const v = await view();
    assert.strictEqual(v.analysed, true);
    const dup = v.entries.find(e => e.ip === "10.9.8.8");
    assert.ok(dup, "the manual entry is missing from the view");
    assert.strictEqual(dup.managed, false);
    assert.strictEqual(dup.canonical, "10.9.8.8/32");
    assert.deepStrictEqual(dup.findings, [{ code: "manual_duplicate", detail: DUP_FQDN }]);

    const mine = v.entries.find(e => e.ip === "10.9.8.7/32");
    assert.strictEqual(mine.managed, true);
    assert.strictEqual(mine.owner, FQDN);
    assert.strictEqual(mine.owner_kind, "fqdn");

    const mario = v.entries.find(e => e.ip === "10.5.5.5/32");
    assert.strictEqual(mario.managed, false);
    assert.strictEqual(mario.comment, "Mario & Co", "the view did not decode the stored comment");
    assert.deepStrictEqual(mario.findings, []);
});

test("an entry deleted in Zoraxy is restored and reported", opts, async () => {
    await zx.removeIP("10.9.8.7/32", RULE);
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.9.8.7/32"), [], "the delete did not land");

    await cycle();

    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.9.8.7/32").map(e => e.Comment),
        [`fqdn-sync:${FQDN}`], "the deleted entry was not put back");
    const v = await view();
    const back = v.entries.find(e => e.ip === "10.9.8.7/32");
    assert.deepStrictEqual(back.findings.map(f => f.code), ["restored"]);
    assert.ok(!Number.isNaN(Date.parse(back.findings[0].detail)), "restored carries no time: " + back.findings[0].detail);
});

// ---- statics ------------------------------------------------------------------
//
// Added and removed through the panel's API, as the panel does; each test
// leaves the rule without statics, so the schema tests below start from the
// whitelist the FQDN tests left.

const STATIC_MARKER = "fqdn-sync:static";

const addStatic = (cidr, note = "") =>
    zx.pluginPost(PLUGIN_ID, "/api/static/add", { rule_id: RULE, cidr, note });
const removeStatic = cidr =>
    zx.pluginPost(PLUGIN_ID, "/api/static/remove", { rule_id: RULE, cidr });

test("a static is added with the static marker and removed when the static is", opts, async () => {
    const res = await addStatic("10.20.0.7", "office printer");
    assert.deepStrictEqual(res, { ok: true, cidr: "10.20.0.7/32" });
    await cycle();

    const list = await zx.whitelist(RULE);
    assert.deepStrictEqual(find(list, "10.20.0.7/32").map(e => e.Comment), [STATIC_MARKER],
        "the static is not on the whitelist with the static marker: " + JSON.stringify(list));
    const v = await view();
    const mine = v.entries.find(e => e.ip === "10.20.0.7/32");
    assert.strictEqual(mine.managed, true);
    assert.strictEqual(mine.owner_kind, "static");
    assert.ok(!JSON.stringify(list).includes("office printer"), "the note leaked into Zoraxy");

    assert.deepStrictEqual(await removeStatic("10.20.0.7/32"), { ok: true });
    await cycle();
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.20.0.7/32"), [],
        "the entry survived the removal of its static");
});

test("a static typed with host bits is saved canonical", opts, async () => {
    const res = await addStatic("10.30.0.5/24");
    assert.strictEqual(res.cidr, "10.30.0.0/24");
    await cycle();

    const list = await zx.whitelist(RULE);
    assert.deepStrictEqual(find(list, "10.30.0.0/24").map(e => e.Comment), [STATIC_MARKER]);
    assert.deepStrictEqual(find(list, "10.30.0.5/24"), [], "the typed spelling reached Zoraxy");

    assert.deepStrictEqual(await removeStatic("10.30.0.0/24"), { ok: true });
    await cycle();
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.30.0.0/24"), []);
});

test("a static equal to a manual entry adds nothing and is flagged", opts, async () => {
    await zx.addIP("10.40.0.1/32", "front desk");
    const [manual] = find(await zx.whitelist(RULE), "10.40.0.1/32");
    assert.ok(manual, "the manual entry was not added");

    assert.deepStrictEqual(await addStatic("10.40.0.1"), { ok: true, cidr: "10.40.0.1/32" });
    await cycle();
    // The proof first: the cycle saw the static and matched it to the manual
    // entry. Without it "nothing was added" would also pass for a static the
    // cycle never read.
    const dup = (await view()).entries.find(e => e.ip === "10.40.0.1/32");
    assert.strictEqual(dup.managed, false);
    assert.deepStrictEqual(dup.findings, [{ code: "manual_duplicate", detail: "static" }]);
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.40.0.1/32"), [manual],
        "the plugin added an entry beside the manual one");

    assert.deepStrictEqual(await removeStatic("10.40.0.1/32"), { ok: true });
    await cycle();
    // Likewise: the cycle has seen the static go before the entry is checked.
    const after = (await view()).entries.find(e => e.ip === "10.40.0.1/32");
    assert.deepStrictEqual(after.findings, [], "the manual_duplicate finding outlived the static");
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.40.0.1/32"), [manual],
        "removing the static touched the manual entry");
});

test("a static deleted in Zoraxy is restored and reported", opts, async () => {
    assert.deepStrictEqual(await addStatic("10.50.0.9"), { ok: true, cidr: "10.50.0.9/32" });
    await cycle();
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.50.0.9/32").map(e => e.Comment), [STATIC_MARKER]);

    await zx.removeIP("10.50.0.9/32", RULE);
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.50.0.9/32"), [], "the delete did not land");
    await cycle();

    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.50.0.9/32").map(e => e.Comment),
        [STATIC_MARKER], "the deleted static was not put back");
    const back = (await view()).entries.find(e => e.ip === "10.50.0.9/32");
    assert.deepStrictEqual(back.findings.map(f => f.code), ["restored"]);
    assert.ok(!Number.isNaN(Date.parse(back.findings[0].detail)), "restored carries no time: " + back.findings[0].detail);

    assert.deepStrictEqual(await removeStatic("10.50.0.9/32"), { ok: true });
    await cycle();
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.50.0.9/32"), []);
});

// Zoraxy forwards /term to whoever opens the panel, and the SDK exits on it.
// restartWith below is the other half: Zoraxy's own stop still ends it cleanly.
test("a link to /term opened in the browser does not stop the plugin", opts, async () => {
    const before = await state();
    const resp = await zx.pluginGet(PLUGIN_ID, "/term", { raw: true });
    assert.strictEqual(resp.status, 403);
    await sleep(500);
    assert.strictEqual((await state()).last_run >= before.last_run, true);
    assert.doesNotMatch(zx.log, /Whitelist Sync terminating/);
});

// The instance started from a schema 1 config; the static writes above saved
// it, and a save stamps the schema this binary writes.
test("the saved config carries schema 4", opts, async () => {
    const saved = JSON.parse(readFileSync(join(zx.dir, "plugins", FOLDER, "config.json"), "utf8"));
    assert.strictEqual(saved.schema, 4);
    const rule = saved.rules.find(r => r.rule_id === RULE);
    assert.deepStrictEqual(rule.static || [], [], "a removed static is still in the saved config");
});

// restartWith stops the plugin, writes its config.json, and starts it again:
// the disable/enable an operator would do, and the enable path with a freshly
// issued key. Enable is sent only once Zoraxy reports the plugin disabled — on
// a running plugin it would start a second process.
//
// It returns once the NEW process has completed its first cycle. Disable drops
// Zoraxy's proxy to the old process at once, but "a last_run" alone could still
// come from it; schema_too_new is what the new config changes, so the wait is
// for that value as the new config sets it.
async function restartWith(cfg) {
    await zx.post("/api/plugins/disable", { plugin_id: PLUGIN_ID });
    assert.strictEqual(await pluginEnabled(), false, "the plugin is still enabled after disable");
    assert.match(zx.log, /Whitelist Sync terminating/, "Zoraxy's stop did not reach the plugin's handler");
    writeFileSync(join(zx.dir, "plugins", FOLDER, "config.json"), JSON.stringify(cfg, null, 2));
    await zx.post("/api/plugins/enable", { plugin_id: PLUGIN_ID });
    return firstCycle(st => st.schema_too_new === (cfg.schema > 4));
}

function ruleResult(st) {
    const res = (st.results || []).find(r => r.RuleID === RULE);
    assert.ok(res, `rule ${RULE} was not reconciled: ` + JSON.stringify(st.results));
    return res;
}

// The FQDN is gone from both configs below; only the schema differs (5 is one
// past what this binary reads, 4 is what it reads and writes; neither carries
// a static or a template). Run in this order, the second is the control for
// the first: the same cycle that keeps 10.9.8.7/32 under a config too new to
// read removes it once the config is readable, so the survival is the freeze
// and not a cycle that did nothing.
const WITHOUT_FQDN = schema => ({
    schema,
    interval_seconds: 15,
    dns_servers: [`127.0.0.1:${dns.port}`],
    rules: [{ rule_id: RULE, fqdns: [DUP_FQDN] }],
});

test("a config too new freezes removals", opts, async () => {
    const first = await restartWith(WITHOUT_FQDN(5));
    assert.strictEqual(first.schema_too_new, true);
    const st = await cycle();
    assert.strictEqual(st.schema_too_new, true);

    // The rule was reconciled, and its desired set no longer holds the address:
    // without the freeze this cycle would remove it.
    const res = ruleResult(st);
    assert.ok(!("10.9.8.7/32" in res.Desired), "the frozen cycle still wants 10.9.8.7/32: " + JSON.stringify(res.Desired));
    assert.strictEqual(res.Desired["10.9.8.8/32"], DUP_FQDN);

    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.9.8.7/32").map(e => e.Comment),
        [`fqdn-sync:${FQDN}`], "an entry the config no longer wants was removed under a config too new to read");
    const v = await view();
    assert.strictEqual(v.incomplete, true);
    assert.strictEqual(v.incomplete_reason, "schema_too_new");
    assert.deepStrictEqual(v.entries.find(e => e.ip === "10.9.8.7/32").findings.map(f => f.code), ["pending_removal"]);
});

test("the same config, readable, removes the entry", opts, async () => {
    await restartWith(WITHOUT_FQDN(4));
    const st = await cycle();
    assert.strictEqual(st.schema_too_new, false);
    const res = ruleResult(st);
    assert.ok(!("10.9.8.7/32" in res.Desired));
    assert.strictEqual(res.Desired["10.9.8.8/32"], DUP_FQDN);

    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.9.8.7/32"), [],
        "the entry the config no longer wants survived a readable config");
    // The manual duplicate it never owned is still there, untouched.
    assert.deepStrictEqual(find(await zx.whitelist(RULE), "10.9.8.8"),
        [{ EntryType: 1, CC: "", IP: "10.9.8.8", Comment: "" }]);
    const v = await view();
    assert.strictEqual(v.incomplete, false);
    assert.strictEqual(v.incomplete_reason, "");
});
