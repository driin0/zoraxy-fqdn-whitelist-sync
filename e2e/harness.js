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
const { mkdirSync, rmSync, readdirSync, readFileSync, readlinkSync, existsSync, statSync, writeFileSync, appendFileSync, copyFileSync, chmodSync } = require("node:fs");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const net = require("node:net");

// Every run gets its own directory under here, and deletes it when its process
// exits, whatever the outcome. A failed run keeps only its Zoraxy logs, as
// <run>.zoraxy.log beside the directories; FQDN_E2E_KEEP=1 keeps the whole
// directory. The sweep at startup removes what a killed run could not: the
// directory of a run whose process is gone, and anything older than a day.
//
// Measured on 2026-12-20, before this: /tmp/fqdn-sync-e2e had reached 6.4 GB
// in 624 directories, and a plugin process had outlived its Zoraxy by 1.5 h.
const RUNS = join(tmpdir(), "fqdn-sync-e2e");
const KEEP_MS = 24 * 60 * 60 * 1000;
const KEEP = process.env.FQDN_E2E_KEEP === "1";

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

function alive(pid) {
    try {
        process.kill(pid, 0);
        return true;
    } catch (err) {
        return err.code === "EPERM";
    }
}

// groupAlive tells whether any process is left in the process group `pgid`.
function groupAlive(pgid) {
    try {
        process.kill(-pgid, 0);
        return true;
    } catch (err) {
        return err.code === "EPERM";
    }
}

function killGroup(pgid, signal) {
    try { process.kill(-pgid, signal); } catch { /* gone */ }
}

// killUnder SIGKILLs every process whose working directory is inside `dir`:
// Zoraxy runs in the run's directory and each plugin in its own folder below
// it, so this finds an orphan even after its group leader is gone. Linux only
// (it reads /proc); elsewhere it does nothing, and the process-group kill in
// stop() is all there is. The harness.test.js cases that read /proc skip there.
function killUnder(dir) {
    let pids;
    try { pids = readdirSync("/proc").filter(n => /^\d+$/.test(n)); } catch { return; }
    for (const pid of pids) {
        let cwd;
        try { cwd = readlinkSync(`/proc/${pid}/cwd`); } catch { continue; }
        if (cwd === dir || cwd.startsWith(dir + "/")) {
            try { process.kill(Number(pid), "SIGKILL"); } catch { /* gone */ }
        }
    }
}

function sweepOldRuns() {
    if (!existsSync(RUNS)) return;
    const now = Date.now();
    for (const name of readdirSync(RUNS)) {
        if (name === ".boot.lock") continue;
        const path = join(RUNS, name);
        try {
            const owner = Number(name.split("-")[0]);
            const orphan = statSync(path).isDirectory() && Number.isInteger(owner) && owner !== process.pid && !alive(owner);
            if (orphan || now - statSync(path).mtimeMs > KEEP_MS) {
                if (statSync(path).isDirectory()) killUnder(path);
                rmSync(path, { recursive: true, force: true });
            }
        } catch { /* a run being swept by a parallel invocation is not our problem */ }
    }
}

// Zoraxy picks each plugin's port at random in 5800-6000, after checking it
// is free, and the plugin binds it a few milliseconds later; this plugin exits
// with status 1 when the bind fails. Two instances booting at once in parallel
// suites can pick the same port: seen on 2026-12-20, the plugin was gone
// before the test looked for it. So boots are serialised across processes,
// from spawn until Zoraxy answers (its plugins are bound by then), with a
// lock directory under RUNS. A lock whose owner is dead is broken.
const LOCK = join(RUNS, ".boot.lock");
let lockHeld = false;

async function bootLock(timeoutMs = 120000) {
    mkdirSync(RUNS, { recursive: true });
    const deadline = Date.now() + timeoutMs;
    for (;;) {
        try {
            mkdirSync(LOCK);
            writeFileSync(join(LOCK, "pid"), String(process.pid));
            lockHeld = true;
            return;
        } catch (err) {
            if (err.code !== "EEXIST") throw err;
        }
        let owner = NaN;
        let age = 0;
        try { owner = Number(readFileSync(join(LOCK, "pid"), "utf8")); } catch { /* being written */ }
        try { age = Date.now() - statSync(LOCK).mtimeMs; } catch { /* just released */ }
        const dead = Number.isInteger(owner) && owner > 0 ? !alive(owner) : age > 10000;
        if (dead) {
            try { rmSync(LOCK, { recursive: true, force: true }); } catch { /* raced */ }
            continue;
        }
        if (Date.now() > deadline) throw new Error(`boot lock ${LOCK} held for ${timeoutMs}ms`);
        await sleep(50);
    }
}

function bootUnlock() {
    if (!lockHeld) return;
    lockHeld = false;
    try { rmSync(LOCK, { recursive: true, force: true }); } catch { /* gone */ }
}

// What this process started, for the exit handler: every run directory it
// created, every process group not yet seen empty, and every instance not
// stopped (its log is still only in memory).
const ownDirs = new Set();
const ownGroups = new Set();
const unstopped = new Set();
let failed = false;

// cleanup runs once, synchronously, as the process exits: normal end, a thrown
// before(), a failed test, or a signal. SIGKILL is the only way past it, and
// the next run's sweep covers that.
//
// A run failed when a signal stopped it, or when it exits non-zero: node:test
// sets process.exitCode for a failed test before the process exits, and an
// uncaught error exits 1; the exit event's own code is consulted as well.
// Then each instance's log is kept, the stopped ones' from disk and the
// unstopped ones' from memory, written out first.
let cleaned = false;
function cleanup(code) {
    if (cleaned) return;
    cleaned = true;
    const runFailed = failed || Boolean(code) || Boolean(process.exitCode);
    bootUnlock();
    for (const pgid of ownGroups) killGroup(pgid, "SIGKILL");
    if (runFailed || KEEP) {
        for (const inst of unstopped) {
            try { appendFileSync(join(inst.dir, "zoraxy.log"), inst.log); } catch { /* best effort */ }
        }
    }
    for (const dir of ownDirs) {
        killUnder(dir);
        if (KEEP) continue;
        if (runFailed) {
            const log = join(dir, "zoraxy.log");
            try { if (existsSync(log)) copyFileSync(log, `${dir}.zoraxy.log`); } catch { /* best effort */ }
        }
        try { rmSync(dir, { recursive: true, force: true }); } catch { /* best effort */ }
    }
}
process.on("exit", code => cleanup(code));
for (const sig of ["SIGINT", "SIGTERM", "SIGHUP"]) {
    process.once(sig, () => {
        failed = true;
        cleanup();
        process.exit(128 + (sig === "SIGINT" ? 2 : sig === "SIGTERM" ? 15 : 1));
    });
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
        this.stopping = null;
        unstopped.add(this);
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
    // its own process, which stays in Zoraxy's group (exec.Command, no
    // Setpgid), and SIGTERM to Zoraxy does not reliably take them with it. The group exists because
    // spawn() is passed detached: true; killing by name would take a
    // developer's own running plugin too.
    //
    // Resolves once Zoraxy has exited AND the group is empty, so the run's log
    // is complete when it is written and no plugin outlives its Zoraxy: what
    // is still in the group a few seconds after Zoraxy is gone gets SIGKILL.
    //
    // Only the first call does anything; a later one waits for it. Once the
    // group is empty its pid may be recycled by an unrelated process, so a
    // second round of signals could reach a stranger.
    stop() {
        if (!this.stopping) this.stopping = this.stopOnce();
        return this.stopping;
    }

    async stopOnce() {
        const pgid = this.proc.pid;
        if (this.proc.exitCode === null && this.proc.signalCode === null) {
            killGroup(pgid, "SIGTERM");
            const timer = setTimeout(() => killGroup(pgid, "SIGKILL"), 10000);
            await this.exited;
            clearTimeout(timer);
        }
        const deadline = Date.now() + 6000;
        while (groupAlive(pgid) && Date.now() < deadline) await sleep(100);
        if (groupAlive(pgid)) {
            killGroup(pgid, "SIGKILL");
            while (groupAlive(pgid)) await sleep(20);
        }
        ownGroups.delete(pgid);
        // Appended: an instance started again in the same directory adds its own.
        appendFileSync(join(this.dir, "zoraxy.log"), this.log);
        unstopped.delete(this);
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
        ownDirs.add(dir);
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

    // The lock is taken inside the try whose finally releases it: whatever
    // throws while it is held (the port lookup, the spawn, the wait) releases
    // it, or every later boot would wait on a live owner until it timed out.
    let inst = null;
    try {
        try {
            await bootLock();
            const port = await freePort();
            const proc = spawn(bin, [
                `-port=:${port}`,
                "-mdns=false",                    // no multicast chatter from a test run
                "-enablelog=false",               // logs to stdout, captured below
                "-default_inbound_enabled=false", // never contend for :443
                "-fastgeoip=false",               // skips loading the geoip table into memory
            ], { cwd: dir, stdio: ["ignore", "pipe", "pipe"], detached: true });

            if (proc.pid !== undefined) ownGroups.add(proc.pid);
            const started = new Instance(dir, port, proc);
            inst = started;
            proc.on("error", err => { started.log += `spawn failed: ${err.message}\n`; });
            proc.stdout.on("data", d => { started.log += d; });
            proc.stderr.on("data", d => { started.log += d; });
            // Zoraxy alone does not keep this process alive: a failed test
            // that never reaches stop() would otherwise hang the run forever,
            // its exit handler (which stops Zoraxy and keeps the log) never
            // reached. Every wait on Zoraxy holds a request or a timer.
            proc.unref();
            proc.stdout.unref();
            proc.stderr.unref();
            await inst.waitUntilUp();
        } finally {
            bootUnlock();
        }
        await inst.refreshCsrf();
        if (!reuse) await inst.post("/api/auth/register", { username: USERNAME, password: PASSWORD });
        await inst.post("/api/auth/login", { username: USERNAME, password: PASSWORD });
    } catch (err) {
        if (inst) await inst.stop();
        throw err;
    }
    return inst;
}

module.exports = { start, skipReason, skipOpts, sleep, groupAlive, RUNS };
