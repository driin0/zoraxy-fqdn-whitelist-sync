"use strict";

// Adapted from another plugin of the same author: start/stop,
// session + CSRF, process-group kill. Its proxy-rule helpers are gone;
// the plugin's config file, its own routes and the whitelist calls are new.

/* Test harness for the end-to-end suite.
 *
 * Starts a real Zoraxy in a throwaway directory, registers the root admin and
 * logs in, so every admin write in these tests travels the path the web UI's
 * does: the administrator's session, with the CSRF token. -noauth exists and
 * is deliberately not used.
 *
 * The plugin, when installed, runs as Zoraxy starts it in production: its own
 * process, its own folder as working directory, its own API key for the
 * /plugin/api routes it declares.
 *
 * The Zoraxy binary comes from ZORAXY_BIN. Without one the suite skips rather
 * than fails, so `node --test e2e/*.test.js` works on any machine.
 */

const { spawn } = require("node:child_process");
const { mkdirSync, rmSync, readdirSync, existsSync, statSync, writeFileSync, appendFileSync, copyFileSync, chmodSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const net = require("node:net");

// Every run keeps its own directory under here. The current run's directory is
// always left behind, and runs older than a day are swept at startup.
const RUNS = join(tmpdir(), "fqdn-sync-e2e");
const KEEP_MS = 24 * 60 * 60 * 1000;

const USERNAME = "e2e";
const PASSWORD = "e2e-test-password";

function skipReason() {
    if (!process.env.ZORAXY_BIN) {
        return "set ZORAXY_BIN to a Zoraxy binary to run the end-to-end suite";
    }
    if (!existsSync(process.env.ZORAXY_BIN)) {
        return `ZORAXY_BIN does not exist: ${process.env.ZORAXY_BIN}`;
    }
    return null;
}

// skipOpts returns the options object for node:test. It must be empty when the
// suite can run: the runner skips on the *presence* of a `skip` key, not on its
// value, so `{skip: null}` silently skips everything.
function skipOpts() {
    const reason = skipReason();
    return reason ? { skip: reason } : {};
}

function sweepOldRuns() {
    if (!existsSync(RUNS)) return;
    const now = Date.now();
    for (const name of readdirSync(RUNS)) {
        const path = join(RUNS, name);
        try {
            if (now - statSync(path).mtimeMs > KEEP_MS) rmSync(path, { recursive: true, force: true });
        } catch { /* a run being swept by a parallel invocation is not our problem */ }
    }
}

function freePort() {
    return new Promise((resolve, reject) => {
        const srv = net.createServer();
        srv.on("error", reject);
        srv.listen(0, "127.0.0.1", () => {
            const { port } = srv.address();
            srv.close(() => resolve(port));
        });
    });
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

class Instance {
    constructor(dir, port, proc) {
        this.dir = dir;
        this.port = port;
        this.proc = proc;
        this.base = `http://127.0.0.1:${port}`;
        this.log = "";
        this.jar = new Map();
        this.csrf = null;
        this.exited = new Promise(r => proc.once("exit", r));
    }

    // ---- cookies ------------------------------------------------------------

    stash(resp) {
        for (const raw of resp.headers.getSetCookie()) {
            const [pair] = raw.split(";");
            const eq = pair.indexOf("=");
            if (eq < 0) continue;
            this.jar.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
        }
    }

    cookies() {
        return [...this.jar].map(([k, v]) => `${k}=${v}`).join("; ");
    }

    // ---- requests -----------------------------------------------------------

    async get(path, { raw = false } = {}) {
        const resp = await fetch(this.base + path, {
            headers: { Cookie: this.cookies() },
            redirect: "manual",
        });
        this.stash(resp);
        return raw ? resp : this.body(resp, path);
    }

    async post(path, params) {
        const resp = await fetch(this.base + path, {
            method: "POST",
            headers: {
                "Content-Type": "application/x-www-form-urlencoded",
                "X-CSRF-Token": this.csrf,
                Cookie: this.cookies(),
            },
            body: new URLSearchParams(params).toString(),
            redirect: "manual",
        });
        this.stash(resp);
        return this.body(resp, path);
    }

    // The plugin's own API, reached the way its panel reaches it: through
    // Zoraxy's UI proxy, as the logged-in administrator. The path carries no
    // "/ui" even though that is the plugin's UIPath: Zoraxy uses it as the
    // proxy target, so /plugin.ui/<id>/api/x arrives at the plugin as
    // /ui/api/x. Form-encoded, because this plugin's handlers read FormValue.
    pluginGet(pluginID, path, opts) {
        return this.get(`/plugin.ui/${pluginID}${path}`, opts);
    }

    pluginPost(pluginID, path, params = {}) {
        return this.post(`/plugin.ui/${pluginID}${path}`, params);
    }

    // Zoraxy answers application-level failures with HTTP 200 and an
    // {"error": ...} envelope, so both are checked.
    async body(resp, path) {
        const text = await resp.text();
        let parsed = null;
        try { parsed = JSON.parse(text); } catch { /* "OK", or empty */ }
        if (!resp.ok) throw new Error(`${path}: HTTP ${resp.status}: ${text.slice(0, 200)}`);
        if (parsed && parsed.error) throw new Error(`${path}: ${parsed.error}`);
        return parsed;
    }

    // ---- whitelist, through the admin API ------------------------------------

    whitelist(ruleID = "default", type = "ip") {
        return this.get(`/api/whitelist/list?type=${type}&id=${encodeURIComponent(ruleID)}`);
    }

    addIP(ip, comment, ruleID = "default") {
        return this.post("/api/whitelist/ip/add", { ip, comment, id: ruleID });
    }

    removeIP(ip, ruleID = "default") {
        return this.post("/api/whitelist/ip/remove", { ip, id: ruleID });
    }

    // createAccessRule adds an access rule and returns the id Zoraxy gave it:
    // create answers no id, so it is read back from the list by name.
    async createAccessRule(name) {
        await this.post("/api/access/create", { name, desc: "" });
        const rule = (await this.get("/api/access/list")).find(r => r.Name === name);
        if (!rule) throw new Error(`access rule ${name} not in the list after create`);
        return rule.ID;
    }

    // ---- lifecycle ----------------------------------------------------------

    async refreshCsrf() {
        const resp = await this.get("/login.html", { raw: true });
        const html = await resp.text();
        const m = html.match(/<meta\s+name="zoraxy\.csrf\.Token"\s+content="([^"]+)"/);
        if (!m) throw new Error("no CSRF token in /login.html");
        this.csrf = m[1];
    }

    async waitUntilUp(timeoutMs = 30000) {
        const deadline = Date.now() + timeoutMs;
        while (Date.now() < deadline) {
            if (this.proc.exitCode !== null) {
                throw new Error(`Zoraxy exited with code ${this.proc.exitCode}\n${this.log}`);
            }
            try {
                await fetch(this.base + "/login.html", { redirect: "manual" });
                return;
            } catch {
                await sleep(150);
            }
        }
        throw new Error(`Zoraxy did not answer within ${timeoutMs}ms\n${this.log}`);
    }

    // Kill the process GROUP, not just Zoraxy: it starts each enabled plugin as
    // its own process, and SIGTERM to Zoraxy does not reliably take them with
    // it. The group exists because spawn() is passed detached: true; killing by
    // name would take a developer's own running plugin too.
    //
    // Resolves once Zoraxy has exited, so the run's log is complete when it is
    // written. The plugin process is in the same group and gets the same
    // signal.
    async stop() {
        if (this.proc.exitCode === null && this.proc.signalCode === null) {
            try {
                process.kill(-this.proc.pid, "SIGTERM");
            } catch {
                this.proc.kill("SIGTERM");
            }
            const timer = setTimeout(() => {
                try { process.kill(-this.proc.pid, "SIGKILL"); } catch { /* gone */ }
            }, 10000);
            await this.exited;
            clearTimeout(timer);
        }
        // Appended: an instance started again in the same directory adds its own.
        appendFileSync(join(this.dir, "zoraxy.log"), this.log);
    }
}

// start brings up an instance with an admin account and a live session.
//
// `plugin` installs one before Zoraxy boots: Zoraxy looks for an executable
// named after its own folder, so plugins/<name>/<name> is all it takes.
// `plugin.files` are written beside it — Zoraxy starts the plugin with its
// folder as working directory, so a config.json there is the one it reads.
//
// `dir` starts Zoraxy again in the directory of an instance already stopped:
// its database, whitelists, account and plugin state are all kept, so it only
// logs in. A `plugin` given with it overwrites the installed binary — the
// operator's upgrade or rollback of a plugin, Zoraxy stopped meanwhile.
async function start({ plugin = null, dir = null } = {}) {
    const bin = process.env.ZORAXY_BIN;
    const reason = skipReason();
    if (reason) throw new Error(reason);

    const reuse = dir !== null;
    if (!reuse) {
        sweepOldRuns();
        dir = join(RUNS, `${process.pid}-${process.hrtime.bigint()}`);
        mkdirSync(dir, { recursive: true });
    }

    if (plugin) {
        const pluginDir = join(dir, "plugins", plugin.name);
        mkdirSync(pluginDir, { recursive: true });
        copyFileSync(plugin.binary, join(pluginDir, plugin.name));
        chmodSync(join(pluginDir, plugin.name), 0o755);
        for (const [name, content] of Object.entries(plugin.files || {})) {
            writeFileSync(join(pluginDir, name), content);
        }
    }

    const port = await freePort();
    const proc = spawn(bin, [
        `-port=:${port}`,
        "-mdns=false",                    // no multicast chatter from a test run
        "-enablelog=false",               // logs to stdout, captured below
        "-default_inbound_enabled=false", // never contend for :443
        "-fastgeoip=false",               // skips loading the geoip table into memory
    ], { cwd: dir, stdio: ["ignore", "pipe", "pipe"], detached: true });

    const inst = new Instance(dir, port, proc);
    proc.stdout.on("data", d => { inst.log += d; });
    proc.stderr.on("data", d => { inst.log += d; });

    try {
        await inst.waitUntilUp();
        await inst.refreshCsrf();
        if (!reuse) await inst.post("/api/auth/register", { username: USERNAME, password: PASSWORD });
        await inst.post("/api/auth/login", { username: USERNAME, password: PASSWORD });
    } catch (err) {
        await inst.stop();
        throw err;
    }
    return inst;
}

module.exports = { start, skipReason, skipOpts, sleep, RUNS };
