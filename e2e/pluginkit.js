"use strict";

/* What the suites that run the plugin inside Zoraxy share: building it, and
 * driving its cycles through the panel's own routes. plugin.test.js predates
 * this module and keeps its own copies.
 *
 * Every helper takes the instance through a getter, because a suite that
 * stops Zoraxy and starts it again holds a new Instance afterwards.
 */

const assert = require("node:assert");
const { execFileSync, execSync } = require("node:child_process");
const { mkdirSync } = require("node:fs");
const { join, resolve } = require("node:path");
const { sleep } = require("./harness.js");

const PLUGIN_ID = "io.github.driin0.zoraxy.fqdn_whitelist_sync";
// Zoraxy runs plugins/<folder>/<folder>, so the folder names the binary.
const FOLDER = "fqdn_whitelist_sync";
const REPO = resolve(__dirname, "..");
const STATIC_MARKER = "fqdn-sync:static";

// buildPlugin builds the working tree into .bin/<name>/. Each suite builds
// its own: node --test runs the files in parallel, and two builds writing one
// output path would race.
function buildPlugin(name) {
    const out = join(__dirname, ".bin", name, FOLDER);
    mkdirSync(join(__dirname, ".bin", name), { recursive: true });
    execFileSync("go", ["build", "-o", out, "."], { cwd: REPO, stdio: "inherit" });
    return out;
}

// buildTag builds the plugin as released at `tag`: the tree is exported with
// git archive into `scratch` (no worktree is registered in the repository)
// and built there.
function buildTag(tag, scratch) {
    const src = join(scratch, `src-${tag}`);
    mkdirSync(src, { recursive: true });
    execSync(`git archive --format=tar ${tag} | tar -x -C "${src}"`, { cwd: REPO, stdio: "inherit" });
    const out = join(__dirname, ".bin", tag, FOLDER);
    mkdirSync(join(__dirname, ".bin", tag), { recursive: true });
    execFileSync("go", ["build", "-o", out, "."], { cwd: src, stdio: "inherit" });
    return out;
}

function find(entries, ip) {
    return entries.filter(e => e.IP === ip);
}

function kit(zx) {
    const state = () => zx().pluginGet(PLUGIN_ID, "/api/state");
    const view = ruleID => zx().pluginGet(PLUGIN_ID, `/api/entries?rule_id=${encodeURIComponent(ruleID)}`);
    const post = (path, params) => zx().pluginPost(PLUGIN_ID, path, params);

    async function pluginEnabled() {
        const list = await zx().get("/api/plugins/list");
        const me = list.find(p => p.Spec && p.Spec.id === PLUGIN_ID);
        assert.ok(me, "Zoraxy did not load the plugin from its folder");
        return me.Enabled;
    }

    // Zoraxy starts a plugin it has no stored state for as soon as it loads
    // it. Enabling a running plugin starts a SECOND process, so enable is only
    // sent when it is needed.
    async function ensureEnabled() {
        if (await pluginEnabled()) return;
        await zx().post("/api/plugins/enable", { plugin_id: PLUGIN_ID });
    }

    // Waits for a freshly started plugin process to finish its first cycle.
    async function firstCycle(ready = () => true, timeoutMs = 30000) {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
            try {
                const st = await state();
                if (st.last_run && ready(st)) return st;
            } catch { /* not listening yet */ }
            await sleep(100);
        }
        throw new Error(`the plugin never completed a cycle within ${timeoutMs}ms\n${zx().log.slice(-3000)}`);
    }

    // One triggered cycle; see plugin.test.js for why it waits for a new
    // second first.
    async function triggerAndWait(timeoutMs = 30000) {
        const prev = (await state()).last_run;
        if (prev) {
            const wait = Date.parse(prev) + 1000 - Date.now();
            if (wait > 0) await sleep(wait + 20);
        }
        await post("/api/refresh");
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
            const st = await state();
            if (st.last_run !== prev) return st;
            await sleep(100);
        }
        throw new Error(`no cycle completed within ${timeoutMs}ms of a refresh`);
    }

    // Returns once a cycle that STARTED after the call has completed: the
    // second of two, since the ticker may finish one begun before the call.
    async function cycle() {
        await triggerAndWait();
        return triggerAndWait();
    }

    // waitJob polls api/job until the reconcile loop has run the job.
    async function waitJob(id, timeoutMs = 30000) {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
            const st = await zx().pluginGet(PLUGIN_ID, `/api/job?id=${encodeURIComponent(id)}`);
            if (st.state === "done") return st;
            await sleep(100);
        }
        throw new Error(`job ${id} not done within ${timeoutMs}ms`);
    }

    // preview asks what a change would do; apply saves it under the revision
    // that preview answered, as the panel does after the operator confirms.
    const preview = params => post("/api/preview", params);
    async function previewAndApply(path, op, params) {
        const p = await preview({ op, ...params });
        const res = await post(path, { ...params, revision: p.revision });
        return { preview: p, res };
    }

    return {
        state, view, post, pluginEnabled, ensureEnabled, firstCycle,
        triggerAndWait, cycle, waitJob, preview, previewAndApply,
    };
}

module.exports = { PLUGIN_ID, FOLDER, STATIC_MARKER, buildPlugin, buildTag, find, kit };
