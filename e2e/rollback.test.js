"use strict";

/* Rolling back to v1.2.1, the last release before statics and templates,
 * with the real v1.2.1 binary built from its tag.
 *
 * v1.2.1 knows only a rule's own FQDNs and providers. Every other entry that
 * carries the plugin's marker — a static, a template's static or FQDN, an
 * adopted entry — is to it an entry nobody wants, and it revokes it. Prepare
 * rollback hands exactly those back to the administrator before the swap.
 *
 * Two instances, the same setup on each: the first swaps WITHOUT preparing,
 * and is the control — it shows v1.2.1 does revoke them, so the second test,
 * where nothing changes, is the preparation working and not a v1.2.1 that
 * removes nothing.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { mkdtempSync, rmSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { FOLDER, STATIC_MARKER, buildPlugin, buildTag, find, kit } = require("./pluginkit.js");

const RULE = "default";
const TPL_FQDN = "tpl.rollback.test";
const OWN_FQDN = "own.rollback.test";
const SHARED_FQDN = "shared.rollback.test";
const ROLLBACK_TAG = "v1.2.1";

const opts = skipOpts();
const answers = {};
let dns = null;
let current = null; // this tree's binary
let old = null;     // v1.2.1's
let scratch = null;
let zx = null;
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    current = buildPlugin("rollback");
    scratch = mkdtempSync(join(tmpdir(), "fqdn-rollback-"));
    old = buildTag(ROLLBACK_TAG, scratch);
    dns = await startFakeDNS(answers);
});

// stopZoraxy stops the instance in zx, if any, and forgets it. It clears zx
// first: a stop that throws must not be tried twice, nor leave a stale handle.
async function stopZoraxy() {
    const z = zx;
    zx = null;
    if (z) await z.stop();
}

after(async () => {
    await stopZoraxy();
    if (dns) await dns.stop();
    if (scratch) rmSync(scratch, { recursive: true, force: true });
});

const comments = async (ruleID, ip) => find(await zx.whitelist(ruleID), ip).map(e => e.Comment);

// setup starts a fresh Zoraxy with this tree's plugin and builds every kind of
// entry v1.2.1 does not know, plus one it does:
//   - template "Office" (static 10.70.0.0/24, FQDN tpl.rollback.test), on both rules
//   - the default rule's own static 10.73.0.5
//   - an adopted manual entry 10.72.0.1/32 "Mario & Co" on the default rule
//   - the default rule's own FQDN own.rollback.test, which v1.2.1 reads too
//   - a shared address: the default rule's own FQDN shared.rollback.test
//     resolved to 10.74.0.1 first, the static 10.74.0.1 came after (so the
//     entry carries the FQDN's marker), then the FQDN moved to 10.74.0.2 and
//     the cycle relabelled the entry for the static that still wants it.
//     v1.2.1 decides by address, not by owner: it revokes 10.74.0.1.
// It returns the second rule's id.
async function setup() {
    try {
        return await buildSetup();
    } catch (err) {
        // A throw here fails the test, and the next test would start another
        // Zoraxy over this one: stop it now, so none outlives the suite.
        await stopZoraxy();
        throw err;
    }
}

async function buildSetup() {
    Object.assign(answers, { [TPL_FQDN]: "10.71.0.1", [OWN_FQDN]: "10.71.0.2", [SHARED_FQDN]: "10.74.0.1" });
    const config = {
        schema: 3,
        interval_seconds: 15,
        dns_servers: [`127.0.0.1:${dns.port}`],
        rules: [{ rule_id: RULE, fqdns: [OWN_FQDN, SHARED_FQDN] }],
    };
    zx = await start({
        plugin: { name: FOLDER, binary: current, files: { "config.json": JSON.stringify(config, null, 2) } },
    });
    await k.ensureEnabled();
    await k.firstCycle();
    const rule2 = await zx.createAccessRule("e2e-rollback-second");

    const office = (await k.post("/api/template/create", { name: "Office" })).id;
    for (const [kind, value] of [["static", "10.70.0.0/24"], ["fqdn", TPL_FQDN]]) {
        await k.previewAndApply("/api/source/add", "source_add", { template_id: office, kind, value });
    }
    for (const r of [RULE, rule2]) {
        await k.previewAndApply("/api/template/attach", "attach", { rule_id: r, id: office });
    }
    await k.post("/api/source/add", { rule_id: RULE, kind: "static", value: "10.73.0.5" });
    // The add above starts a cycle on its config, without the static below.
    // Let it finish first: one that resolved the shared FQDN after the answer
    // moved would find 10.74.0.1 wanted by nobody and revoke it, and the
    // static would bring it back under its own marker.
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.74.0.1/32"), [`fqdn-sync:${SHARED_FQDN}`]);
    await k.post("/api/source/add", { rule_id: RULE, kind: "static", value: "10.74.0.1" });
    answers[SHARED_FQDN] = "10.74.0.2";

    await zx.addIP("10.72.0.1/32", "Mario & Co", RULE);
    await k.post("/api/source/add", { rule_id: RULE, kind: "static", value: "10.72.0.1" });
    const adopted = await k.post("/api/adopt", { rule_id: RULE, cidrs: "10.72.0.1/32" });
    const job = await k.waitJob(adopted.job);
    assert.deepStrictEqual(job.outcomes.map(o => o.result), ["done"], JSON.stringify(job));
    await k.cycle();

    // Every kind is on the whitelist, marked, before the rollback starts.
    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(await comments(r, "10.70.0.0/24"), [STATIC_MARKER], `template static missing on ${r}`);
        assert.deepStrictEqual(await comments(r, "10.71.0.1/32"), [`fqdn-sync:${TPL_FQDN}`], `template fqdn missing on ${r}`);
    }
    assert.deepStrictEqual(await comments(RULE, "10.73.0.5/32"), [STATIC_MARKER]);
    assert.deepStrictEqual(await comments(RULE, "10.72.0.1/32"), [`${STATIC_MARKER} Mario &amp; Co`]);
    assert.deepStrictEqual(await comments(RULE, "10.71.0.2/32"), [`fqdn-sync:${OWN_FQDN}`]);
    // The FQDN no longer wants the address and the static does: the marker
    // was rewritten in place to name the static.
    assert.deepStrictEqual(await comments(RULE, "10.74.0.1/32"), [STATIC_MARKER], "the shared address was not relabelled for the static");
    assert.deepStrictEqual(await comments(RULE, "10.74.0.2/32"), [`fqdn-sync:${SHARED_FQDN}`], "the shared FQDN did not move");
    return rule2;
}

const sorted = list => [...list].sort((a, b) => (a.IP + a.Comment).localeCompare(b.IP + b.Comment));

async function snapshot(rules) {
    const out = {};
    for (const r of rules) out[r] = sorted(await zx.whitelist(r));
    return out;
}

// swapToRollback stops Zoraxy, puts the v1.2.1 binary in the plugin's folder,
// starts Zoraxy again in the same directory, and lets v1.2.1 run its first
// cycle and two triggered ones (k.cycle waits for two, so that the last one
// started after the call): three cycles in all. It returns the last state v1.2.1 answered.
async function swapToRollback() {
    const dir = zx.dir;
    await stopZoraxy();
    zx = await start({ dir, plugin: { name: FOLDER, binary: old } });
    // v1.2.1's state has no revision; this tree's always does. Asserting the
    // absence proves the process answering is the old binary.
    const first = await k.firstCycle();
    assert.ok(!("revision" in first), "the plugin answering is not v1.2.1");
    return k.cycle();
}

test("without prepare rollback, v1.2.1 revokes statics, template entries and adopted entries (control)", opts, async () => {
    const rule2 = await setup();
    try {
        const st = await swapToRollback();
        assert.deepStrictEqual(st.results.map(r => r.RuleID).sort(), [RULE, rule2].sort(),
            "v1.2.1 did not reconcile both rules");

        for (const r of [RULE, rule2]) {
            assert.deepStrictEqual(await comments(r, "10.70.0.0/24"), [], `v1.2.1 kept the template static on ${r}`);
            assert.deepStrictEqual(await comments(r, "10.71.0.1/32"), [], `v1.2.1 kept the template fqdn on ${r}`);
        }
        assert.deepStrictEqual(await comments(RULE, "10.73.0.5/32"), []);
        // The administrator's own entry, adopted, is lost with the rest: the harm
        // prepare rollback exists to prevent.
        assert.deepStrictEqual(await comments(RULE, "10.72.0.1/32"), []);
        // The shared address goes too: v1.2.1 decides by address, and the FQDN
        // that first wrote it no longer answers it.
        assert.deepStrictEqual(await comments(RULE, "10.74.0.1/32"), [], "v1.2.1 kept the shared address");
        // What v1.2.1 knows it keeps.
        assert.deepStrictEqual(await comments(RULE, "10.71.0.2/32"), [`fqdn-sync:${OWN_FQDN}`]);
        assert.deepStrictEqual(await comments(RULE, "10.74.0.2/32"), [`fqdn-sync:${SHARED_FQDN}`]);
    } finally {
        await stopZoraxy();
    }
});

test("after prepare rollback, v1.2.1 leaves every rule's whitelist unchanged", opts, async () => {
    const rule2 = await setup();
    try {
        const queued = await k.post("/api/prepare-rollback", {});
        const job = await k.waitJob(queued.job);
        assert.deepStrictEqual(job.outcomes.filter(o => o.result === "failed"), [], JSON.stringify(job));
        // Released: the entries v1.2.1 would revoke, the adopted one with its
        // original comment back, the shared address. Kept
        // marked: the rule's own FQDNs' current addresses.
        for (const r of [RULE, rule2]) {
            assert.deepStrictEqual(await comments(r, "10.70.0.0/24"), ["released from fqdn-sync"]);
            assert.deepStrictEqual(await comments(r, "10.71.0.1/32"), ["released from fqdn-sync"]);
        }
        assert.deepStrictEqual(await comments(RULE, "10.73.0.5/32"), ["released from fqdn-sync"]);
        assert.deepStrictEqual(await comments(RULE, "10.72.0.1/32"), ["Mario &amp; Co"]);
        assert.deepStrictEqual(await comments(RULE, "10.71.0.2/32"), [`fqdn-sync:${OWN_FQDN}`]);
        assert.deepStrictEqual(await comments(RULE, "10.74.0.1/32"), ["released from fqdn-sync"]);
        assert.deepStrictEqual(await comments(RULE, "10.74.0.2/32"), [`fqdn-sync:${SHARED_FQDN}`]);

        const before = await snapshot([RULE, rule2]);
        const st = await swapToRollback();
        assert.deepStrictEqual(st.results.map(r => r.RuleID).sort(), [RULE, rule2].sort(),
            "v1.2.1 did not reconcile both rules");
        for (const res of st.results) {
            assert.deepStrictEqual(res.Removed || [], [], `v1.2.1 removed entries from ${res.RuleID}`);
        }
        assert.deepStrictEqual(await snapshot([RULE, rule2]), before,
            "a whitelist changed across the rollback to v1.2.1");
    } finally {
        await stopZoraxy();
    }
});
