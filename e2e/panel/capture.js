"use strict";

/* Writes fixtures.json: what the plugin really answers, in a real Zoraxy, to
 * the requests the panel suite's stub serves. Run by hand when an answer's
 * shape changes, never by the suite:
 *
 *     ZORAXY_BIN=/path/to/zoraxy node e2e/panel/capture.js
 *
 * Ids Zoraxy and the plugin mint are replaced by fixed ones, so a new capture
 * differs from the last only where the answers do.
 */

const { writeFileSync } = require("node:fs");
const { join } = require("node:path");
const { start, skipReason } = require("../harness.js");
const { startFakeDNS } = require("../fakedns.js");
const { PLUGIN_ID, FOLDER, buildPlugin, kit } = require("../pluginkit.js");

const ANSWERS = {
    "vpn.panel.test": "10.95.0.2", "both.panel.test": "10.95.0.4",
    "plain.panel.test": "10.95.0.5", "office.panel.test": "10.95.0.3",
};

async function main() {
    const why = skipReason();
    if (why) throw new Error(why);
    const dns = await startFakeDNS(ANSWERS);
    const zx = await start({ plugin: { name: FOLDER, binary: buildPlugin("panel"), files: {
        "config.json": JSON.stringify({ schema: 4, interval_seconds: 30, dns_servers: [`127.0.0.1:${dns.port}`], rules: [] }),
    } } });
    try {
        const k = kit(() => zx);
        await k.ensureEnabled();
        await k.firstCycle();
        const A = await zx.createAccessRule("Head office");
        const B = await zx.createAccessRule("Branch");
        const T = (await k.post("/api/template/create", { name: "Office" })).id;
        const N = (await k.post("/api/template/create", { name: "Spare" })).id;
        const add = p => k.previewAndApply("/api/source/add", "source_add", p);
        await add({ template_id: T, kind: "fqdn", value: "office.panel.test", note: "Gateway" });
        await add({ template_id: T, kind: "static", value: "10.97.0.0/24" });
        await add({ rule_id: A, kind: "fqdn", value: "vpn.panel.test", note: "Milan VPN" });
        await add({ rule_id: A, kind: "fqdn", value: "both.panel.test" });
        await add({ rule_id: A, kind: "fqdn", value: "plain.panel.test" });
        await add({ rule_id: A, kind: "static", value: "10.96.0.0/24", note: "Guests" });
        await add({ rule_id: B, kind: "fqdn", value: "both.panel.test" });
        await k.previewAndApply("/api/template/attach", "attach", { rule_id: A, id: T });
        for (const [ip, comment] of [["10.40.0.7", "Printer"], ["10.40.0.8", "Scanner"]]) {
            await zx.post("/api/whitelist/ip/add", { id: A, ip, comment });
        }
        await zx.post("/api/whitelist/country/add", { id: A, cc: "it", comment: "Home" });
        for (const cc of ["cz", "fr"]) await zx.post("/api/whitelist/country/add", { id: A, cc, comment: "" });
        await zx.post("/api/whitelist/allowLocal", { id: A, enable: "true" });
        await zx.post("/api/whitelist/enable", { id: A, enable: "true" });
        await k.cycle();

        const refs = { fqdns: '["vpn.panel.test"]', providers: "[]", statics: "[]" };
        const previews = {
            sources_remove: await k.preview({ op: "sources_remove", rule_id: A, ...refs }),
            adopt_manual: await k.preview({ op: "adopt_manual", rule_id: A, cidrs: "10.40.0.7" }),
            attach: await k.preview({ op: "attach", rule_id: A, id: N }),
            detach: await k.preview({ op: "detach", rule_id: A, id: T }),
            source_add: await k.preview({ op: "source_add", template_id: T, kind: "fqdn", value: "plain.panel.test", note: "" }),
            copy_sources: await k.preview({ op: "copy_sources", rule_id: B, from_rule: A }),
            template_from_rule: await k.preview({ op: "template_from_rule", rule_id: A, name: "Copy" }),
            unpack: await k.preview({ op: "unpack", rule_id: A, id: T }),
            sources_to_template: await k.preview({ op: "sources_to_template", rule_id: A, mode: "move", to: T, ...refs }),
        };
        const file = await zx.pluginGet(PLUGIN_ID, "/api/export?scope=all");
        // One template the configuration does not have, for the import to add.
        file.templates.push({ id: "t_neweraaaaa", name: "Newer", fqdns: [{ name: "newer.panel.test" }] });
        const importPreview = await k.post("/api/import/preview", { scope: "templates", file: JSON.stringify(file) });
        const out = {
            state: await k.state(), rules: await zx.pluginGet(PLUGIN_ID, "/api/rules"),
            entries: { [A]: await k.view(A), [B]: await k.view(B), default: await k.view("default") },
            previews, importPreview, file,
        };
        let text = JSON.stringify(out, null, 1);
        [[A, "r-office"], [B, "r-branch"], [T, "t_officeaaaa"], [N, "t_spareaaaaa"], [`127.0.0.1:${dns.port}`, "10.0.0.53"]]
            .forEach(([from, to]) => { text = text.split(from).join(to); });
        writeFileSync(join(__dirname, "fixtures.json"), text + "\n");
    } finally {
        await zx.stop();
        await dns.stop();
    }
}

main().catch(err => { console.error(err); process.exitCode = 1; });
