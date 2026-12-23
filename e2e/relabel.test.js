"use strict";

/* The marker names a source that wants the entry. When the source it names
 * stops wanting the address while another source of the same rule still
 * does, the loop rewrites the marker in place: Zoraxy keys entries by
 * address, so re-adding the key overwrites its comment. One write; the entry
 * never leaves the whitelist.
 *
 * The tests share one instance and run in order.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts, sleep } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { FOLDER, buildPlugin, find, kit } = require("./pluginkit.js");

const A = "a.relabel.test";
const B = "b.relabel.test";
const ADDRESS = "10.41.0.5/32";

const opts = skipOpts();
const answers = { [A]: "10.41.0.5", [B]: "10.41.0.5" };
let dns = null;
let zx = null;
let rule = null;
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("relabel");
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
    rule = await zx.createAccessRule("e2e-relabel");
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

const comments = async () => find(await zx.whitelist(rule), ADDRESS).map(e => e.Comment);
const resultOf = st => (st.results || []).find(r => r.RuleID === rule) || {};

test("the marker names the source that added the address, and stays while that source wants it", opts, async () => {
    await k.post("/api/source/add", { rule_id: rule, kind: "fqdn", value: A });
    await k.cycle();
    assert.deepStrictEqual(await comments(), [`fqdn-sync:${A}`]);

    // B wants the same address: A still does, so nothing is rewritten.
    await k.post("/api/source/add", { rule_id: rule, kind: "fqdn", value: B });
    const st = await k.cycle();
    assert.deepStrictEqual(await comments(), [`fqdn-sync:${A}`], "the marker moved while its source still wants the address");
    assert.deepStrictEqual(resultOf(st).Relabelled || [], []);
    const v = (await k.view(rule)).entries.find(e => e.ip === ADDRESS);
    assert.strictEqual(v.relabel_to, "", "the view announces a relabel nobody will do: " + JSON.stringify(v));
});

test("when the named source is removed and another wants the address, one cycle relabels it in place", opts, async () => {
    // Watch Zoraxy's listing for the whole change: the entry must never be missing.
    // This is a sample, every 20 ms, so it can miss a gap shorter than that: it
    // is the second line of defence. The first is deterministic and does not
    // sample: the cycle that relabels reports Relabelled for the address and
    // Added and Removed both empty (asserted below), and the Go test of the
    // reconciler pins that a relabel is one write with no removal.
    let watching = true;
    const seen = [];
    const watcher = (async () => {
        while (watching) {
            seen.push(await comments());
            await sleep(20);
        }
    })();

    // The save triggers a cycle of its own; the one that relabels is read as
    // it was published, before any other cycle replaces its result. last_run
    // has one-second resolution and may not move, but the previous result
    // relabelled nothing, so a Relabelled list is this cycle's.
    await k.post("/api/source/remove", { rule_id: rule, kind: "fqdn", value: A });
    let st = null;
    const deadline = Date.now() + 30000;
    while (Date.now() < deadline) {
        st = await k.state();
        if (resultOf(st).Relabelled) break;
        await sleep(50);
    }
    watching = false;
    await watcher;

    const res = resultOf(st);
    assert.deepStrictEqual(res.Relabelled, [ADDRESS], "the cycle did not relabel the entry: " + JSON.stringify(res));
    assert.deepStrictEqual(res.Removed || [], [], "the relabelling cycle removed something");
    assert.deepStrictEqual(res.Added || [], [], "the relabelling cycle added something");
    assert.deepStrictEqual(await comments(), [`fqdn-sync:${B}`]);

    assert.ok(seen.length > 0);
    const missing = seen.filter(c => c.length !== 1);
    assert.deepStrictEqual(missing, [], "the entry left the whitelist, or was doubled, during the relabel");
    for (const c of seen) {
        assert.ok(c[0] === `fqdn-sync:${A}` || c[0] === `fqdn-sync:${B}`, "an unexpected comment was listed: " + c[0]);
    }

    // The next cycle writes nothing.
    const next = await k.cycle();
    const r2 = resultOf(next);
    assert.deepStrictEqual([r2.Added || [], r2.Removed || [], r2.Relabelled || []], [[], [], []],
        "the cycle after the relabel wrote: " + JSON.stringify(r2));
    assert.deepStrictEqual(await comments(), [`fqdn-sync:${B}`]);
});

test("a relabel keeps the text after the marker as Zoraxy stored it, and Release gives it back", opts, async () => {
    const KEPT = "10.41.0.6/32";
    const of = async () => find(await zx.whitelist(rule), KEPT).map(e => e.Comment);
    await k.post("/api/source/add", { rule_id: rule, kind: "static", value: KEPT });
    await k.cycle();
    assert.deepStrictEqual(await of(), ["fqdn-sync:static"]);
    // An adopted entry whose marker names a source no longer in the rule:
    // the same key, rewritten, so the entry never leaves.
    await zx.addIP(KEPT, "fqdn-sync:gone.relabel.test Mario & Co", rule);
    // The periodic cycle may already have relabelled it; either way the text
    // must be stored escaped exactly once.
    const stored = await of();
    assert.ok(["fqdn-sync:gone.relabel.test Mario &amp; Co", "fqdn-sync:static Mario &amp; Co"].includes(stored[0]) && stored.length === 1,
        "Zoraxy no longer stores the comment escaped: the expectations below are wrong (" + JSON.stringify(stored) + ")");

    // The periodic cycle may relabel it before the one asked for here runs,
    // so the comment is the evidence, not this cycle's Relabelled.
    await k.cycle();
    assert.deepStrictEqual(await of(), ["fqdn-sync:static Mario &amp; Co"], "not relabelled, or the text after the marker changed");
    const r2 = resultOf(await k.cycle());
    assert.deepStrictEqual(r2.Relabelled || [], [], "the cycle after the relabel wrote again");
    assert.deepStrictEqual(await of(), ["fqdn-sync:static Mario &amp; Co"]);

    const released = await k.post("/api/release", { rule_id: rule, cidrs: KEPT });
    const job = await k.waitJob(released.job);
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]), [[KEPT, "done"]], JSON.stringify(job));
    assert.deepStrictEqual(await of(), ["Mario &amp; Co"], "the original comment did not come back");
});

test("an adopted text on a legacy spelling only moves to the canonical key, byte for byte", opts, async () => {
    const LEGACY = "10.41.0.7";
    const CANONICAL = "10.41.0.7/32";
    const listed = async () => (await zx.whitelist(rule)).filter(e => e.IP === LEGACY || e.IP === CANONICAL)
        .map(e => [e.IP, e.Comment]);
    // Right after a cycle, so no periodic one runs between the two writes:
    // a marked legacy spelling with an adopted entry's text, then the static
    // that wants the address.
    await k.cycle();
    await zx.addIP(LEGACY, "fqdn-sync:static  Lab & bench", rule);
    await k.post("/api/source/add", { rule_id: rule, kind: "static", value: CANONICAL });
    await k.cycle();
    assert.deepStrictEqual(await listed(), [[CANONICAL, "fqdn-sync:static  Lab &amp; bench"]],
        "the canonical key does not carry the legacy spelling's text, or the legacy spelling stayed");
    const r2 = resultOf(await k.cycle());
    assert.deepStrictEqual([r2.Added || [], r2.Removed || [], r2.Relabelled || []], [[], [], []],
        "the cycle after the carry-over wrote: " + JSON.stringify(r2));

    const released = await k.post("/api/release", { rule_id: rule, cidrs: CANONICAL });
    const job = await k.waitJob(released.job);
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]), [[CANONICAL, "done"]], JSON.stringify(job));
    assert.deepStrictEqual(await listed(), [[CANONICAL, "Lab &amp; bench"]], "Release did not give the text back");
});
