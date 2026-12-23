"use strict";

/* Upgrading from v1.2.1, the last public release, and going back to it, with
 * the real v1.2.1 binary built from its tag. The upgrade must leave the
 * whitelist as it is; the first saved change turns the configuration into the
 * current format after backing the old file up; and that backup, with the old
 * binary, brings v1.2.1 back.
 *
 * One test, one Zoraxy directory: each step starts from what the one before
 * left on disk.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { mkdtempSync, rmSync, readFileSync, writeFileSync, existsSync, statSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { start, skipOpts } = require("./harness.js");
const { startFakeDNS } = require("./fakedns.js");
const { FOLDER, STATIC_MARKER, buildPlugin, buildTag, find, kit } = require("./pluginkit.js");

const RULE = "default";
const FQDN = "own.upgrade.test";
const SECOND = "second.upgrade.test";
const OLD_TAG = "v1.2.1";

const opts = skipOpts();
const answers = { [FQDN]: "10.90.0.1", [SECOND]: "10.90.0.2" };
let dns = null;
let current = null;
let old = null;
let scratch = null;
let zx = null;
const k = kit(() => zx);

before(async () => {
    if (opts.skip) return;
    current = buildPlugin("upgrade");
    scratch = mkdtempSync(join(tmpdir(), "fqdn-upgrade-"));
    old = buildTag(OLD_TAG, scratch);
    dns = await startFakeDNS(answers);
});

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

// The rule's whitelist, sorted: Zoraxy keeps it in a map and lists it in any
// order.
const listed = async () => (await zx.whitelist(RULE)).sort((a, b) => a.IP.localeCompare(b.IP));

// swap stops Zoraxy, runs change (on the stopped plugin's folder) and starts
// Zoraxy again in the same directory with binary in the plugin's folder.
async function swap(binary, change = () => {}) {
    const dir = zx.dir;
    await stopZoraxy();
    change();
    zx = await start({ dir, plugin: { name: FOLDER, binary } });
    return k.firstCycle();
}

test("v1.2.1 upgrades without touching the whitelist, a note backs its file up, and the backup brings it back", opts, async () => {
    zx = await start({
        plugin: { name: FOLDER, binary: old, files: { "config.json": JSON.stringify({
            interval_seconds: 15,
            dns_servers: [`127.0.0.1:${dns.port}`],
            rules: [{ rule_id: RULE, fqdns: [FQDN] }],
        }, null, 2) } },
    });
    await k.ensureEnabled();
    // v1.2.1's state has no revision; this tree's always does.
    assert.ok(!("revision" in await k.firstCycle()), "the plugin answering is not v1.2.1");
    // A change made in v1.2.1's own panel, so the file is one it wrote.
    await k.post("/api/fqdn/add", { rule_id: RULE, fqdn: SECOND });
    await zx.addIP("10.90.1.1/32", "Mario & Co", RULE);
    await k.cycle();
    const listing = await listed();
    for (const [ip, comment] of [["10.90.0.1/32", `fqdn-sync:${FQDN}`], ["10.90.0.2/32", `fqdn-sync:${SECOND}`]]) {
        assert.deepStrictEqual(find(listing, ip).map(e => e.Comment), [comment], `v1.2.1 did not sync ${ip}`);
    }
    const folder = join(zx.dir, "plugins", FOLDER);
    const config = join(folder, "config.json");
    const backup = `${config}.schema-1.bak`;
    const v121File = readFileSync(config);
    assert.ok(!("schema" in JSON.parse(v121File)), "the fixture is not a schema 1 file");

    // The upgrade: three cycles, and neither the whitelist nor the file moves.
    assert.ok("revision" in await swap(current), "the plugin answering is not this build");
    await k.cycle();
    assert.deepStrictEqual(await listed(), listing, "the upgrade changed the whitelist");
    assert.deepStrictEqual(readFileSync(config), v121File, "the upgrade rewrote the file before any change");
    assert.ok(!existsSync(backup), "a backup before any change");

    // The first saved change: a note.
    await k.post("/api/source/note", { rule_id: RULE, kind: "fqdn", value: FQDN, note: " notebook " });
    const saved = JSON.parse(readFileSync(config, "utf8"));
    assert.strictEqual(saved.schema, 4);
    assert.deepStrictEqual(saved.rules.find(r => r.rule_id === RULE).fqdns, [{ name: FQDN, note: "notebook" }, { name: SECOND }]);
    assert.deepStrictEqual(readFileSync(backup), v121File, "the backup is not the file v1.2.1 wrote");
    assert.strictEqual(statSync(backup).mode & 0o777, 0o600);
    await k.cycle();
    assert.deepStrictEqual(await listed(), listing, "a note changed the whitelist");

    // Going back: what v1.2.1 knows stays, a source it never had is revoked.
    await k.post("/api/source/add", { rule_id: RULE, kind: "static", value: "10.90.2.0/24" });
    await k.cycle();
    assert.deepStrictEqual(find(await listed(), "10.90.2.0/24").map(e => e.Comment), [STATIC_MARKER]);
    const back = await swap(old, () => writeFileSync(config, readFileSync(backup)));
    assert.ok(!("revision" in back), "the plugin answering is not v1.2.1");
    await k.cycle();
    assert.deepStrictEqual(await listed(), listing, "v1.2.1 did not come back to its own whitelist");
});
