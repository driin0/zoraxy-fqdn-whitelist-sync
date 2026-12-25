"use strict";

/* Templates, previews, adoption, release and the grace fix, with the plugin
 * installed in a real Zoraxy. The writes go through the panel's routes in the
 * order the panel sends them: preview first, then the change under the
 * revision the preview answered.
 *
 * The tests share one instance and run in order: each starts from the
 * whitelists and the config the previous one left.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS, SILENT } = require("./fakedns.js");
const { FOLDER, STATIC_MARKER, buildPlugin, find, kit } = require("./pluginkit.js");

const RULE = "default";
const TPL_FQDN = "tpl.example.test";
const OFFICE_FQDN = "office.example.test";

const opts = skipOpts();
const answers = { [TPL_FQDN]: "10.61.0.1" };
let dns = null;
let zx = null;
let rule2 = null; // a second access rule, created in Zoraxy
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    const binary = buildPlugin("templates");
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
    rule2 = await zx.createAccessRule("e2e-second");
});

after(async () => {
    if (zx) await zx.stop();
    if (dns) await dns.stop();
});

const ids = {}; // template name -> id

async function createTemplate(name) {
    const res = await k.post("/api/template/create", { name });
    assert.strictEqual(res.ok, true);
    ids[name] = res.id;
    return res.id;
}

const templateSource = (op, id, kind, value) =>
    k.previewAndApply(op === "add" ? "/api/source/add" : "/api/source/remove",
        op === "add" ? "source_add" : "source_remove", { template_id: id, kind, value });

const attach = (target, id) => k.previewAndApply("/api/template/attach", "attach", { ...target, id });
const detach = (target, id) => k.previewAndApply("/api/template/detach", "detach", { ...target, id });

const comments = async (ruleID, ip) => find(await zx.whitelist(ruleID), ip).map(e => e.Comment);

function diffFor(p, ruleID) {
    const d = p.rules.find(r => r.rule_id === ruleID);
    assert.ok(d, `the preview says nothing about rule ${ruleID}: ` + JSON.stringify(p));
    return d;
}

test("a template attached to two rules adds its static and FQDN entries to both", opts, async () => {
    const office = await createTemplate("Office");
    await templateSource("add", office, "static", "10.60.0.0/24");
    await templateSource("add", office, "fqdn", TPL_FQDN);

    const first = await attach({ rule_id: RULE }, office);
    assert.deepStrictEqual(first.res, { ok: true });
    assert.ok(diffFor(first.preview, RULE).added.includes("10.60.0.0/24"),
        "the attach preview does not announce the static: " + JSON.stringify(first.preview));
    await attach({ rule_id: rule2 }, office);
    await k.cycle();

    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(await comments(r, "10.60.0.0/24"), [STATIC_MARKER], `static missing on ${r}`);
        assert.deepStrictEqual(await comments(r, "10.61.0.1/32"), [`fqdn-sync:${TPL_FQDN}`], `fqdn missing on ${r}`);
    }
    const st = await k.state();
    assert.deepStrictEqual(st.rules.find(r => r.rule_id === rule2).templates, [office]);
});

test("editing the template updates both rules", opts, async () => {
    const office = ids.Office;
    const added = await templateSource("add", office, "static", "10.60.1.5");
    assert.deepStrictEqual(added.res, { ok: true, value: "10.60.1.5/32" });
    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(diffFor(added.preview, r).added, ["10.60.1.5/32"],
            `the preview of the edit does not name rule ${r}`);
    }
    const removed = await templateSource("remove", office, "static", "10.60.0.0/24");
    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(diffFor(removed.preview, r).removed, ["10.60.0.0/24"]);
    }
    await k.cycle();

    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(await comments(r, "10.60.1.5/32"), [STATIC_MARKER], `new static missing on ${r}`);
        assert.deepStrictEqual(await comments(r, "10.60.0.0/24"), [], `removed static still on ${r}`);
        assert.deepStrictEqual(await comments(r, "10.61.0.1/32"), [`fqdn-sync:${TPL_FQDN}`]);
    }
});

test("a nested template's static reaches the rule and the view shows the path", opts, async () => {
    const inner = await createTemplate("Inner");
    await templateSource("add", inner, "static", "10.62.0.7");
    const nest = await attach({ template_id: ids.Office }, inner);
    assert.deepStrictEqual(diffFor(nest.preview, RULE).added, ["10.62.0.7/32"]);
    await k.cycle();

    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(await comments(r, "10.62.0.7/32"), [STATIC_MARKER], `nested static missing on ${r}`);
    }
    const entry = (await k.view(RULE)).entries.find(e => e.ip === "10.62.0.7/32");
    assert.strictEqual(entry.managed, true);
    assert.strictEqual(entry.wanted_by, "static");
    assert.deepStrictEqual(entry.via, ["Office → Inner"]);
});

test("a stale revision answers 409 and nothing changes", opts, async () => {
    const office = ids.Office;
    const p = await k.preview({ op: "source_add", template_id: office, kind: "static", value: "10.63.0.1" });
    // Any save moves the revision; a rename is one that touches no address.
    await k.post("/api/template/rename", { id: ids.Inner, name: "Inner renamed" });
    await assert.rejects(
        k.post("/api/source/add", { template_id: office, kind: "static", value: "10.63.0.1", revision: p.revision }),
        /HTTP 409: .*the configuration changed since the preview — review it again/);

    const tpl = (await k.state()).templates.find(t => t.id === office);
    assert.ok(!(tpl.static || []).some(s => s.cidr === "10.63.0.1/32"), "the stale change was saved: " + JSON.stringify(tpl));
    await k.cycle();
    for (const r of [RULE, rule2]) {
        assert.deepStrictEqual(await comments(r, "10.63.0.1/32"), [], `the stale change reached ${r}`);
    }
    // The rename itself did land, and moved nothing on the whitelist.
    const entry = (await k.view(RULE)).entries.find(e => e.ip === "10.62.0.7/32");
    assert.deepStrictEqual(entry.via, ["Office → Inner renamed"]);
});

// ---- adoption and release -----------------------------------------------------

test("attaching a template adopts a manual entry, and detaching it revokes the entry", opts, async () => {
    await zx.addIP("10.40.0.1/32", "Mario & Co", RULE);
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), ["Mario &amp; Co"],
        "Zoraxy no longer stores the comment escaped: the expectations below are wrong");

    const desk = await createTemplate("Front desk");
    await templateSource("add", desk, "static", "10.40.0.1");
    const p = await k.preview({ op: "attach", rule_id: RULE, id: desk });
    assert.deepStrictEqual(diffFor(p, RULE).adoptable.map(a => a.cidr), ["10.40.0.1/32"],
        "the preview does not offer the manual entry for adoption: " + JSON.stringify(p));

    const res = await k.post("/api/adopt", {
        rule_id: RULE, cidrs: "10.40.0.1/32", attach_template: desk, revision: p.revision,
    });
    const job = await k.waitJob(res.job);
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]), [["10.40.0.1/32", "done"]], JSON.stringify(job));
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), [`${STATIC_MARKER} Mario &amp; Co`]);
    assert.deepStrictEqual((await k.state()).rules.find(r => r.rule_id === RULE).templates, [ids.Office, desk]);

    // No churn: the cycle after the adoption leaves the adopted entry as is.
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), [`${STATIC_MARKER} Mario &amp; Co`]);

    const off = await detach({ rule_id: RULE }, desk);
    assert.deepStrictEqual(diffFor(off.preview, RULE).removed, ["10.40.0.1/32"],
        "the detach preview does not announce the revocation");
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), [],
        "an adopted entry survived the detach of the template that wanted it");
});

test("release restores the original comment and the entry stays", opts, async () => {
    await zx.addIP("10.40.0.1/32", "Mario & Co", RULE);
    const desk = ids["Front desk"];
    const p = await k.preview({ op: "attach", rule_id: RULE, id: desk });
    const adopted = await k.post("/api/adopt", {
        rule_id: RULE, cidrs: "10.40.0.1/32", attach_template: desk, revision: p.revision,
    });
    await k.waitJob(adopted.job);
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), [`${STATIC_MARKER} Mario &amp; Co`]);

    const released = await k.post("/api/release", { rule_id: RULE, cidrs: "10.40.0.1/32" });
    const job = await k.waitJob(released.job);
    assert.deepStrictEqual(job.outcomes.map(o => [o.cidr, o.result]), [["10.40.0.1/32", "done"]], JSON.stringify(job));
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), ["Mario &amp; Co"]);

    // The template still wants it, now as a manual duplicate: nothing added,
    // nothing removed. Detaching the template no longer touches it either.
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), ["Mario &amp; Co"]);
    const dup = (await k.view(RULE)).entries.find(e => e.ip === "10.40.0.1/32");
    assert.strictEqual(dup.managed, false);
    assert.deepStrictEqual(dup.findings.map(f => f.code), ["manual_duplicate"]);

    await detach({ rule_id: RULE }, desk);
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.40.0.1/32"), ["Mario &amp; Co"],
        "a released entry was revoked with the template");
});

// The attach dialog lists the duplicate spellings its adoptions remove (the
// preview's adoptable duplicates) and sends them back with the spelling kept:
// one listed after the preview survives with its comment, and so does a
// listed one whose comment changed since. On a rule of its own.
test("attaching with adoption removes only the duplicate spellings the dialog listed", opts, async () => {
    const rule = await zx.createAccessRule("e2e-attach-dupes");
    const CANONICAL = "fd00:40::50/128", NAMED = "FD00:40::50/128", EDITED = "fd00:40:0::50/128", LATE = "fd00:40:0:0::50/128";
    await zx.addIP(CANONICAL, "canonical", rule);
    await zx.addIP(NAMED, "named", rule);
    await zx.addIP(EDITED, "as shown", rule);
    const tpl = await createTemplate("Attach dupes");
    await templateSource("add", tpl, "static", CANONICAL);
    const p = await k.preview({ op: "attach", rule_id: rule, id: tpl });
    const [a] = diffFor(p, rule).adoptable;
    assert.deepStrictEqual([a.cidr, a.stored, a.duplicates.map(d => [d.ip, d.comment]).sort()],
        [CANONICAL, CANONICAL, [[NAMED, "named"], [EDITED, "as shown"]].sort()], JSON.stringify(a));
    // After the dialog was drawn: a new spelling, and another comment.
    await zx.addIP(LATE, "late", rule);
    await zx.addIP(EDITED, "edited since", rule);

    const res = await k.post("/api/adopt", { rule_id: rule, cidrs: CANONICAL, attach_template: tpl, revision: p.revision,
        keep: a.stored, remove: JSON.stringify(a.duplicates) });
    const [o] = (await k.waitJob(res.job)).outcomes;
    assert.strictEqual(o.result, "done", JSON.stringify(o));
    assert.match(o.detail, /removed duplicate spelling FD00:40::50\/128/, o.detail);
    assert.match(o.detail, /the duplicate spelling fd00:40:0::50\/128 is still listed: its comment changed since the dialog/, o.detail);
    assert.match(o.detail, /the duplicate spelling fd00:40:0:0::50\/128 is still listed: the adoption did not name it/, o.detail);
    const left = (await zx.whitelist(rule)).filter(e => [CANONICAL, NAMED, EDITED, LATE].includes(e.IP)).map(e => [e.IP, e.Comment]).sort();
    assert.deepStrictEqual(left, [[CANONICAL, `${STATIC_MARKER} canonical`], [EDITED, "edited since"], [LATE, "late"]].sort(), JSON.stringify(left));
});

// ---- the grace fix ------------------------------------------------------------

// The office IP was a static first, so its entry carries the static marker;
// then the FQDN took it over too. The static goes while the FQDN's DNS is
// timing out: at the start of that cycle the marker still names the static,
// so the FQDN's grace must hold an entry whose marker names someone else.
// What this proves is that grace keeps the entry by address, whatever its
// marker; which plugin marker the entry ends with is not what it checks.
test("an office IP moved from a static to an FQDN survives a DNS timeout within grace", opts, async () => {
    await k.post("/api/source/add", { rule_id: RULE, kind: "static", value: "10.64.0.9" });
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.64.0.9/32"), [STATIC_MARKER]);

    answers[OFFICE_FQDN] = "10.64.0.9";
    await k.post("/api/source/add", { rule_id: RULE, kind: "fqdn", value: OFFICE_FQDN });
    let st = await k.cycle();
    // The static still wants it, so its marker stays.
    assert.deepStrictEqual(await comments(RULE, "10.64.0.9/32"), [STATIC_MARKER],
        "the entry is no longer the static's: the case under test did not arise");
    assert.strictEqual(st.results.find(r => r.RuleID === RULE).Desired["10.64.0.9/32"], OFFICE_FQDN);

    answers[OFFICE_FQDN] = SILENT;
    await k.post("/api/source/remove", { rule_id: RULE, kind: "static", value: "10.64.0.9/32" });
    st = await k.cycle();
    const res = st.results.find(r => r.RuleID === RULE);
    assert.ok(res.Grace && res.Grace[OFFICE_FQDN], "the FQDN is not in grace: " + JSON.stringify(res));
    const held = await comments(RULE, "10.64.0.9/32");
    assert.strictEqual(held.length, 1, "the office IP was revoked during the DNS outage, inside the grace window");
    assert.ok(held[0].startsWith("fqdn-sync:"), "the office IP is no longer the plugin's: " + held[0]);

    // The control: the same outage with no grace window revokes it, so the
    // survival above is the grace and not a cycle that removes nothing.
    await k.post("/api/grace", { seconds: "0" });
    await k.cycle();
    assert.deepStrictEqual(await comments(RULE, "10.64.0.9/32"), [],
        "the entry survived the outage with grace off");
});

// The router of a site: its name points to its own IPv6 address, and with the
// option on the rule lets in the whole /64 around it, wherever it moves.
test("an FQDN can authorise its whole IPv6 network, and the network follows it", opts, async () => {
    const ROUTER = "router.example.test";
    const id = await createTemplate("Sites");
    answers[ROUTER] = ["10.65.0.1", "2a00:1:2:3:0:0:0:1"];
    await templateSource("add", id, "fqdn", ROUTER);
    await attach({ rule_id: rule2 }, id);
    await k.cycle();
    const mine = async () => (await zx.whitelist(rule2)).filter(e => e.Comment === "fqdn-sync:" + ROUTER).map(e => e.IP).sort();
    assert.deepStrictEqual(await mine(), ["10.65.0.1/32", "2a00:1:2:3::1/128"]);

    const set = on => k.previewAndApply("/api/source/ipv6-network", "ipv6_network", { template_id: id, value: ROUTER, on });
    const d = diffFor((await set("1")).preview, rule2);
    assert.deepStrictEqual([d.added, d.removed], [["2a00:1:2:3::/64"], ["2a00:1:2:3::1/128"]]);
    await k.cycle();
    assert.deepStrictEqual(await mine(), ["10.65.0.1/32", "2a00:1:2:3::/64"]);

    answers[ROUTER] = ["10.65.0.1", "2a00:9:9:9:0:0:0:1"];
    await k.cycle();
    assert.deepStrictEqual(await mine(), ["10.65.0.1/32", "2a00:9:9:9::/64"]);

    await set("0");
    await k.cycle();
    assert.deepStrictEqual(await mine(), ["10.65.0.1/32", "2a00:9:9:9::1/128"]);
});
