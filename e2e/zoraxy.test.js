"use strict";

/* Zoraxy's own behaviour that the plugin's design rests on, measured through
 * the admin API of a real binary rather than read from its source. If one of
 * these turns red on a new Zoraxy release, the design premise moved — fix the
 * design, not the test.
 */

const { test, before, after } = require("node:test");
const assert = require("node:assert");
const { start, skipOpts } = require("./harness.js");

const opts = skipOpts();
let zx = null;

before(async () => {
    if (opts.skip) return;
    zx = await start();
});

after(async () => { if (zx) await zx.stop(); });

async function entry(ip) {
    const all = await zx.whitelist();
    return all.filter(e => e.IP === ip);
}

test("re-adding an existing IP overwrites its comment", opts, async () => {
    await zx.addIP("10.1.0.1/32", "first");
    await zx.addIP("10.1.0.1/32", "second");
    const found = await entry("10.1.0.1/32");
    assert.strictEqual(found.length, 1, "the second add made a second entry: " + JSON.stringify(found));
    assert.strictEqual(found[0].Comment, "second");
});

test("comment round-trips as typed", opts, async () => {
    const typed = 'Mario & Co "nuovo"';
    await zx.addIP("10.1.0.2/32", typed);
    const [stored] = await entry("10.1.0.2/32");
    // Stored HTML-escaped: the plugin decodes it for display, and must send it
    // back as stored, never as decoded.
    assert.strictEqual(stored.Comment, "Mario &amp; Co &#34;nuovo&#34;");

    await zx.addIP("10.1.0.2/32", stored.Comment);
    const [again] = await entry("10.1.0.2/32");
    assert.strictEqual(again.Comment, stored.Comment, "re-sending the stored comment changed its bytes");
});

test("a marker with trailing text survives sanitising", opts, async () => {
    const comment = "fqdn-sync:static router casa Mario";
    await zx.addIP("10.1.0.3/32", comment);
    const [stored] = await entry("10.1.0.3/32");
    assert.strictEqual(stored.Comment, comment);
});

test("country entries list with CC and comment", opts, async () => {
    await zx.post("/api/whitelist/country/add", { cc: "IT", comment: "Italia", id: "default" });
    const countries = await zx.whitelist("default", "country");
    // Stored lower case whatever was typed (AddCountryCodeToWhitelist lowers
    // it), so the rule view shows "it" unless it upper-cases for display.
    assert.deepStrictEqual(countries, [{ EntryType: 0, CC: "it", IP: "", Comment: "Italia" }]);
});
