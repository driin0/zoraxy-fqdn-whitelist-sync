"use strict";

/* Adopting plain manual entries as statics, with the plugin installed in a
 * real Zoraxy. The writes go through the panel's routes in the order the panel
 * sends them: preview adopt_manual first, then api/adopt-manual under the
 * revision and the entries fingerprint the preview answered, then the adopt
 * job it queued.
 *
 * The tests share one instance and run in order: each starts from the
 * whitelists and the config the previous one left.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { FOLDER, STATIC_MARKER, buildPlugin, find, kit } = require("./pluginkit.js");

const RULE = "default";
const OWNED_FQDN = "owned.adopt.test";

const opts = skipOpts();
const answers = { [OWNED_FQDN]: "10.40.0.8" };
let dns = null;
let zx = null;
let rule = null; // the access rule under test, created in Zoraxy
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("adopt");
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
    rule = await zx.createAccessRule("e2e-adopt");
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

const comments = async (ruleID, ip) => find(await zx.whitelist(ruleID), ip).map(e => e.Comment);
const ruleState = async ruleID => (await k.state()).rules.find(r => r.rule_id === ruleID);
const viewEntry = async (ruleID, ip) => (await k.view(ruleID)).entries.find(e => e.ip === ip);

// adoptManual previews and confirms, as the dialog does, and waits for the
// adopt job the confirmation queued.
async function adoptManual(ruleID, cidrs, notes = null) {
    const params = { rule_id: ruleID, cidrs: cidrs.join(",") };
    if (notes) params.notes = JSON.stringify(notes);
    const p = await k.preview({ op: "adopt_manual", ...params });
    assert.ok(p.entries, "the preview carries no entries fingerprint: " + JSON.stringify(p));
    const res = await k.post("/api/adopt-manual", { ...params, revision: p.revision, entries: p.entries });
    assert.strictEqual(res.ok, true, JSON.stringify(res));
    assert.ok(res.job, "the confirmation queued no job: " + JSON.stringify(res));
    return { preview: p, job: await k.waitJob(res.job) };
}

test("plain manual entries are adopted as statics of the rule; the wildcard is not offered and stays", opts, async () => {
    await zx.addIP("10.40.0.9/32", "Mario & Co", rule);
    await zx.addIP("10.40.0.0/24", "lan", rule);
    await zx.addIP("192.168.1.*", "", rule);
    assert.deepStrictEqual(await comments(rule, "10.40.0.9/32"), ["Mario &amp; Co"],
        "Zoraxy no longer stores the comment escaped: the expectations below are wrong");

    for (const ip of ["10.40.0.9/32", "10.40.0.0/24"]) {
        const e = await viewEntry(rule, ip);
        assert.strictEqual(e.static_candidate, true, `${ip} is not offered: ` + JSON.stringify(e));
        assert.strictEqual(e.not_candidate, "");
    }
    const wild = await viewEntry(rule, "192.168.1.*");
    assert.strictEqual(wild.static_candidate, false);
    assert.strictEqual(wild.not_candidate, "not an address or CIDR");

    const { preview, job } = await adoptManual(rule, ["10.40.0.9/32", "10.40.0.0/24"]);
    assert.deepStrictEqual(preview.copy.added.static.map(s => [s.cidr, s.note]),
        [["10.40.0.0/24", "lan"], ["10.40.0.9/32", "Mario & Co"]],
        "the preview does not announce the statics with their unescaped notes: " + JSON.stringify(preview.copy));
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]).sort(),
        [["10.40.0.0/24", "done"], ["10.40.0.9/32", "done"]], JSON.stringify(job));

    // The stored comment is kept behind the marker, escaped as Zoraxy keeps it.
    assert.deepStrictEqual(await comments(rule, "10.40.0.9/32"), [`${STATIC_MARKER} Mario &amp; Co`]);
    assert.deepStrictEqual(await comments(rule, "10.40.0.0/24"), [`${STATIC_MARKER} lan`]);
    assert.deepStrictEqual(await comments(rule, "192.168.1.*"), [""], "the wildcard was touched");
    // The statics are the rule's own, their notes unescaped.
    assert.deepStrictEqual((await ruleState(rule)).static,
        [{ cidr: "10.40.0.0/24", note: "lan" }, { cidr: "10.40.0.9/32", note: "Mario & Co" }]);
    const v = await viewEntry(rule, "10.40.0.9/32");
    assert.strictEqual(v.managed, true);
    assert.strictEqual(v.wanted_by, "static");
    assert.strictEqual(v.static_candidate, false, "an adopted entry is still offered");

    // No churn: the cycle after the adoption leaves both as they are.
    await k.cycle();
    assert.deepStrictEqual(await comments(rule, "10.40.0.9/32"), [`${STATIC_MARKER} Mario &amp; Co`]);
    assert.deepStrictEqual(await comments(rule, "10.40.0.0/24"), [`${STATIC_MARKER} lan`]);
});

test("releasing an adopted entry gives its comment back and it stays authorised", opts, async () => {
    const released = await k.post("/api/release", { rule_id: rule, cidrs: "10.40.0.9/32" });
    const job = await k.waitJob(released.job);
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]), [["10.40.0.9/32", "done"]], JSON.stringify(job));
    assert.deepStrictEqual(await comments(rule, "10.40.0.9/32"), ["Mario &amp; Co"]);

    // Still a static of the rule, now as a manual duplicate: nothing added,
    // nothing removed.
    await k.cycle();
    assert.deepStrictEqual(await comments(rule, "10.40.0.9/32"), ["Mario &amp; Co"],
        "the released entry was revoked or rewritten");
    const v = await viewEntry(rule, "10.40.0.9/32");
    assert.strictEqual(v.managed, false);
    assert.strictEqual(v.adoptable, true, "the released static is not offered for plain Adopt: " + JSON.stringify(v));
    assert.strictEqual(v.static_candidate, false, "a released static is offered as a new static");
});

test("an entry edited between preview and confirmation answers 409 and nothing is saved", opts, async () => {
    await zx.addIP("10.40.0.12/32", "before", rule);
    const params = { rule_id: rule, cidrs: "10.40.0.12/32" };
    const p = await k.preview({ op: "adopt_manual", ...params });

    // The operator edits the entry's comment in Zoraxy meanwhile.
    await zx.removeIP("10.40.0.12/32", rule);
    await zx.addIP("10.40.0.12/32", "after", rule);

    await assert.rejects(
        k.post("/api/adopt-manual", { ...params, revision: p.revision, entries: p.entries }),
        /HTTP 409: .*the rule's entries changed since the preview — review it again/);
    // The revision was still current: the refusal is the fingerprint's.
    assert.strictEqual((await k.state()).revision, p.revision, "something was saved");
    assert.ok(!(await ruleState(rule)).static.some(s => s.cidr === "10.40.0.12/32"), "the refused static was saved");
    await k.cycle();
    assert.deepStrictEqual(await comments(rule, "10.40.0.12/32"), ["after"], "the refused adoption touched the entry");
});

test("two spellings of one address: adopting leaves one plugin entry and reports the duplicate removed", opts, async () => {
    await zx.addIP("10.40.0.7", "front", rule);
    await zx.addIP("10.40.0.7/32", "back", rule);
    for (const ip of ["10.40.0.7", "10.40.0.7/32"]) {
        assert.strictEqual((await viewEntry(rule, ip)).static_candidate, true, `${ip} is not offered`);
    }

    const { job } = await adoptManual(rule, ["10.40.0.7"]);
    assert.strictEqual(job.outcomes.length, 1, JSON.stringify(job));
    const [o] = job.outcomes;
    assert.strictEqual(o.cidr, "10.40.0.7/32");
    assert.strictEqual(o.result, "done", JSON.stringify(o));
    assert.match(o.detail, /removed duplicate spelling 10\.40\.0\.7(;|$)/, "the outcome does not report the removal: " + o.detail);

    const listing = await zx.whitelist(rule);
    const forAddress = listing.filter(e => e.IP === "10.40.0.7" || e.IP === "10.40.0.7/32");
    assert.deepStrictEqual(forAddress.map(e => e.IP), ["10.40.0.7/32"],
        "not exactly one entry left for the address: " + JSON.stringify(forAddress));
    assert.ok(forAddress[0].Comment.startsWith(STATIC_MARKER), "the remaining entry is not plugin-owned: " + forAddress[0].Comment);
    // The kept canonical entry keeps its own comment behind the marker.
    assert.strictEqual(forAddress[0].Comment, "fqdn-sync:static back");
    // The note is the chosen entry's comment: the removed spelling's comment
    // survives as the static's note.
    assert.deepStrictEqual((await ruleState(rule)).static.find(s => s.cidr === "10.40.0.7/32"),
        { cidr: "10.40.0.7/32", note: "front" });

    await k.cycle();
    assert.deepStrictEqual(find(await zx.whitelist(rule), "10.40.0.7"), [], "the duplicate spelling came back");
    assert.strictEqual(find(await zx.whitelist(rule), "10.40.0.7/32").length, 1);
});

test("an entry whose key another source owns is not offered, and adopting it is refused", opts, async () => {
    await k.post("/api/source/add", { rule_id: rule, kind: "fqdn", value: OWNED_FQDN });
    await k.cycle();
    assert.deepStrictEqual(await comments(rule, "10.40.0.8/32"), [`fqdn-sync:${OWNED_FQDN}`],
        "the FQDN did not take its address: the case under test did not arise");

    await zx.addIP("10.40.0.8", "mine", rule);
    const e = await viewEntry(rule, "10.40.0.8");
    assert.strictEqual(e.managed, false);
    assert.strictEqual(e.static_candidate, false, "an address another source owns is offered: " + JSON.stringify(e));
    assert.strictEqual(e.not_candidate, `already authorised by ${OWNED_FQDN}`);

    await assert.rejects(
        k.preview({ op: "adopt_manual", rule_id: rule, cidrs: "10.40.0.8" }),
        new RegExp(`HTTP 400: .*10\\.40\\.0\\.8: already authorised by ${OWNED_FQDN.replace(/\./g, "\\.")}`));
    assert.deepStrictEqual(await comments(rule, "10.40.0.8"), ["mine"]);
});

// Plain Adopt on an address already a static of the rule: the job also
// removes the other manual spellings of the address, and says so. The panel
// asks first in that case; the API part is what is tested here.
test("plain Adopt of a static's manual entry removes a duplicate spelling and reports it", opts, async () => {
    await zx.addIP("10.40.0.20", "front", rule);
    await zx.addIP("10.40.0.20/32", "back", rule);
    await k.post("/api/source/add", { rule_id: rule, kind: "static", value: "10.40.0.20/32", note: "desk" });
    await k.cycle();
    for (const ip of ["10.40.0.20", "10.40.0.20/32"]) {
        const e = await viewEntry(rule, ip);
        assert.strictEqual(e.adoptable, true, `${ip} is not offered for plain Adopt: ` + JSON.stringify(e));
    }

    const res = await k.post("/api/adopt", { rule_id: rule, cidrs: "10.40.0.20/32", keep: "10.40.0.20" });
    const job = await k.waitJob(res.job);
    assert.strictEqual(job.outcomes.length, 1, JSON.stringify(job));
    const [o] = job.outcomes;
    assert.strictEqual(o.cidr, "10.40.0.20/32");
    assert.strictEqual(o.result, "done", JSON.stringify(o));
    assert.match(o.detail, /removed duplicate spelling 10\.40\.0\.20(;|$)/, "the outcome does not report the removal: " + o.detail);

    // The canonical key is kept, whichever spelling was clicked.
    const forAddress = (await zx.whitelist(rule)).filter(e => e.IP === "10.40.0.20" || e.IP === "10.40.0.20/32");
    assert.deepStrictEqual(forAddress.map(e => [e.IP, e.Comment]), [["10.40.0.20/32", "fqdn-sync:static back"]],
        "not exactly the plugin's canonical entry left: " + JSON.stringify(forAddress));
    await k.cycle();
    assert.deepStrictEqual(find(await zx.whitelist(rule), "10.40.0.20"), [], "the duplicate spelling came back");
});

// Without the canonical key, the job keeps the spelling clicked (keep), not
// whichever Zoraxy happens to list first.
test("plain Adopt without the canonical key keeps the spelling clicked", opts, async () => {
    await zx.addIP("FD00:40::21/128", "upper", rule);
    await zx.addIP("fd00:40:0::21/128", "long", rule);
    const stored = (await zx.whitelist(rule)).map(e => e.IP);
    assert.ok(stored.includes("FD00:40::21/128") && stored.includes("fd00:40:0::21/128"),
        "Zoraxy did not keep the spellings as typed: the case under test did not arise: " + JSON.stringify(stored));
    await k.post("/api/source/add", { rule_id: rule, kind: "static", value: "fd00:40::21/128", note: "lab" });
    await k.cycle();
    for (const ip of ["FD00:40::21/128", "fd00:40:0::21/128"]) {
        assert.strictEqual((await viewEntry(rule, ip)).adoptable, true, `${ip} is not offered for plain Adopt`);
    }

    const res = await k.post("/api/adopt", { rule_id: rule, cidrs: "fd00:40::21/128", keep: "fd00:40:0::21/128" });
    const [o] = (await k.waitJob(res.job)).outcomes;
    assert.strictEqual(o.result, "done", JSON.stringify(o));
    assert.match(o.detail, /replacing fd00:40:0::21\/128/, o.detail);
    assert.match(o.detail, /removed duplicate spelling FD00:40::21\/128/, o.detail);
    const left = (await zx.whitelist(rule)).filter(e => ["FD00:40::21/128", "fd00:40:0::21/128", "fd00:40::21/128"].includes(e.IP));
    assert.deepStrictEqual(left.map(e => [e.IP, e.Comment]), [["fd00:40::21/128", "fqdn-sync:static long"]],
        "the job did not keep the spelling clicked: " + JSON.stringify(left));
});

// Manual entries often carry no description: the dialog lets the operator
// write one per entry, and the Sources table edits it afterwards. A note
// lives in the plugin's config only; Zoraxy's comment is never touched by it.
test("a note written while adopting and edited afterwards stays in the plugin; Zoraxy's comments are unchanged", opts, async () => {
    await zx.addIP("10.40.0.30/32", "front desk", rule);
    await zx.addIP("10.40.0.31/32", "", rule);

    // The override names the stored form; the entry without one keeps its comment as note.
    const { preview, job } = await adoptManual(rule, ["10.40.0.30/32", "10.40.0.31/32"], { "10.40.0.31/32": "printer" });
    assert.deepStrictEqual(preview.copy.added.static.map(s => [s.cidr, s.note]),
        [["10.40.0.30/32", "front desk"], ["10.40.0.31/32", "printer"]],
        "the preview does not announce the operator's note: " + JSON.stringify(preview.copy));
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]).sort(),
        [["10.40.0.30/32", "done"], ["10.40.0.31/32", "done"]], JSON.stringify(job));

    const notes = async () => Object.fromEntries((await ruleState(rule)).static
        .filter(s => s.cidr === "10.40.0.30/32" || s.cidr === "10.40.0.31/32").map(s => [s.cidr, s.note || ""]));
    assert.deepStrictEqual(await notes(), { "10.40.0.30/32": "front desk", "10.40.0.31/32": "printer" });
    // The marker keeps the stored comment, not the note: an empty one stays empty.
    const zoraxyComments = async () => [await comments(rule, "10.40.0.30/32"), await comments(rule, "10.40.0.31/32")];
    const adopted = [[`${STATIC_MARKER} front desk`], [STATIC_MARKER]];
    assert.deepStrictEqual(await zoraxyComments(), adopted);

    // Edited from the Sources table: no preview, no revision.
    const res = await k.post("/api/static/note", { rule_id: rule, cidr: "10.40.0.30/32", note: "  reception, ground floor " });
    assert.strictEqual(res.ok, true, JSON.stringify(res));
    assert.deepStrictEqual(await notes(), { "10.40.0.30/32": "reception, ground floor", "10.40.0.31/32": "printer" });

    // A refused note answers 400 and saves nothing.
    const before = (await k.state()).revision;
    await assert.rejects(k.post("/api/static/note", { rule_id: rule, cidr: "10.40.0.31/32", note: "a\u0007b" }), /HTTP 400: /);
    assert.strictEqual((await k.state()).revision, before, "a refused note was saved");

    // Cleared: an empty note is allowed.
    await k.post("/api/static/note", { rule_id: rule, cidr: "10.40.0.31/32", note: "" });
    assert.deepStrictEqual(await notes(), { "10.40.0.30/32": "reception, ground floor", "10.40.0.31/32": "" });

    // Nothing reached Zoraxy, now or on the next cycle.
    assert.deepStrictEqual(await zoraxyComments(), adopted, "editing a note wrote to Zoraxy");
    await k.cycle();
    assert.deepStrictEqual(await zoraxyComments(), adopted, "the cycle after a note edit wrote to Zoraxy");
});
