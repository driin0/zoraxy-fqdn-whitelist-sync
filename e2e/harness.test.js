"use strict";

/* The harness cleans up after itself: every run deletes its directory and
 * stops every process it started, Zoraxy and the plugin Zoraxy spawned, also
 * when a test fails, setup throws, or the run is interrupted.
 *
 * Measured on 2026-12-20 before this was enforced: /tmp/fqdn-sync-e2e held
 * 6.4 GB in 624 run directories, and a plugin process had outlived its Zoraxy
 * by an hour and a half.
 *
 * The interrupted cases run the harness in a child node process, so the
 * process that exits (or is signalled) is not the one asserting.
 */

const { test, before } = require("node:test");
const assert = require("node:assert");
const { spawn } = require("node:child_process");
const { existsSync, readdirSync, readlinkSync, readFileSync, rmSync } = require("node:fs");
const { join } = require("node:path");
const net = require("node:net");
const { start, skipOpts, sleep, groupAlive, RUNS } = require("./harness.js");
const { FOLDER, PLUGIN_ID, buildPlugin } = require("./pluginkit.js");

const opts = skipOpts();
// The cases that find processes by working directory read /proc: Linux only.
// Elsewhere they skip, saying so, and the harness's own /proc sweep is a
// no-op, so only the process-group kill in stop() is left.
const procOpts = opts.skip ? opts
    : existsSync("/proc/self/cwd") ? {} : { skip: "finds processes through /proc: Linux only" };
let binary = null;

before(() => {
    if (opts.skip) return;
    binary = buildPlugin("harness");
});

// under lists the pids whose working directory is inside `dir`.
function under(dir) {
    const out = [];
    for (const pid of readdirSync("/proc").filter(n => /^\d+$/.test(n))) {
        let cwd;
        try { cwd = readlinkSync(`/proc/${pid}/cwd`); } catch { continue; }
        if (cwd === dir || cwd.startsWith(dir + "/")) out.push(Number(pid));
    }
    return out;
}

// pluginRunning waits until Zoraxy has started the plugin: a process whose
// working directory is the plugin's folder.
async function pluginRunning(dir, timeoutMs = 30000) {
    const folder = `${dir}/plugins/${FOLDER}`;
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
        const pids = under(folder);
        if (pids.length) return pids;
        await sleep(100);
    }
    throw new Error("Zoraxy never started the plugin");
}

test("stop() leaves no process in the group, plugin included", procOpts, async () => {
    const zx = await start({ plugin: { name: FOLDER, binary } });
    try {
        await pluginRunning(zx.dir);
    } finally {
        await zx.stop();
    }
    assert.strictEqual(groupAlive(zx.proc.pid), false, "a process of the run's group outlived stop()");
    assert.deepStrictEqual(under(zx.dir), [], "a process still runs inside the run directory");
});

// child runs a script that starts an instance with the plugin, prints its
// directory, then does what `how` says without ever calling stop().
function child(how) {
    const script = `
        const { start } = require(${JSON.stringify(require.resolve("./harness.js"))});
        (async () => {
            const zx = await start({ plugin: { name: ${JSON.stringify(FOLDER)}, binary: ${JSON.stringify(binary)} } });
            process.stdout.write(zx.dir + "\\n");
            // Waits for the parent's go-ahead: it first checks the plugin is up.
            await new Promise(r => process.stdin.once("data", r));
            ${how}
        })();
    `;
    return spawn(process.execPath, ["-e", script], { stdio: ["pipe", "pipe", "inherit"], env: process.env });
}

async function runChild(how, onDir = async () => {}) {
    const proc = child(how);
    const exited = new Promise(r => proc.once("exit", (code, signal) => r({ code, signal })));
    let out = "";
    const dir = await new Promise((resolve, reject) => {
        proc.stdout.on("data", d => {
            out += d;
            const nl = out.indexOf("\n");
            if (nl >= 0) resolve(out.slice(0, nl));
        });
        proc.once("exit", () => reject(new Error("the child exited before starting Zoraxy")));
    });
    await pluginRunning(dir);
    proc.stdin.write("go\n");
    await onDir(proc, dir);
    const res = await exited;
    // The child's run failed on purpose, so it kept its Zoraxy log: not ours to keep.
    rmSync(`${dir}.zoraxy.log`, { force: true });
    return { dir, ...res };
}

test("a run that throws without stopping removes its directory and its processes", procOpts, async () => {
    const { dir, code } = await runChild(`throw new Error("setup failed on purpose");`);
    assert.notStrictEqual(code, 0);
    assert.deepStrictEqual(under(dir), [], "Zoraxy or the plugin outlived the run");
    assert.strictEqual(existsSync(dir), false, "the run directory was left behind");
});

test("a run interrupted by SIGTERM removes its directory and its processes", procOpts, async () => {
    const { dir } = await runChild(`setInterval(() => {}, 1000);`, async proc => { await sleep(200); proc.kill("SIGTERM"); });
    assert.deepStrictEqual(under(dir), [], "Zoraxy or the plugin outlived the run");
    assert.strictEqual(existsSync(dir), false, "the run directory was left behind");
});

test("the plugin answers in a started run (control for the cases above)", procOpts, async () => {
    const zx = await start({ plugin: { name: FOLDER, binary } });
    try {
        await pluginRunning(zx.dir);
        const list = await zx.get("/api/plugins/list");
        assert.ok(list.find(p => p.Spec && p.Spec.id === PLUGIN_ID), "the plugin was not loaded");
    } finally {
        await zx.stop();
    }
});

// The boot lock is released whatever throws while it is held: here the free
// port lookup. A lock left behind by a live process would hold every other
// boot, this process's included, until it timed out.
test("a boot that throws before Zoraxy answers releases the boot lock", opts, async () => {
    const createServer = net.createServer;
    net.createServer = () => { throw new Error("no port on purpose"); };
    try {
        await assert.rejects(start(), /no port on purpose/);
    } finally {
        net.createServer = createServer;
    }
    let owner = null;
    try { owner = Number(readFileSync(join(RUNS, ".boot.lock", "pid"), "utf8")); } catch { /* not held */ }
    assert.notStrictEqual(owner, process.pid, "the boot lock is still held by this process");
    const zx = await start(); // and the next boot goes through at once
    await zx.stop();
});

// A second stop() must not signal anything: the group's pid may have been
// recycled by then, and the signal would reach a stranger's processes.
test("stop() twice signals nothing the second time", opts, async () => {
    const zx = await start();
    await zx.stop();
    const kill = process.kill;
    const calls = [];
    // Recorded, and answered as for a pid nobody holds, so a probe ends.
    process.kill = (pid, sig) => {
        calls.push([pid, sig]);
        throw Object.assign(new Error("kill ESRCH"), { code: "ESRCH" });
    };
    try {
        await zx.stop();
    } finally {
        process.kill = kill;
    }
    assert.deepStrictEqual(calls, [], "the second stop() signalled");
});

// failedTest runs a node:test file body in a child process: one test that
// starts an instance, prints its directory, fails an assertion, and stops
// the instance or not as `stop` says. The run fails as a test, not by a
// throw or a signal.
function failedTest(stop) {
    const script = `
        const { test } = require("node:test");
        const assert = require("node:assert");
        const { start } = require(${JSON.stringify(require.resolve("./harness.js"))});
        test("fails on purpose", async () => {
            const zx = await start();
            process.stdout.write("DIR " + zx.dir + "\\n");
            try {
                assert.strictEqual(1, 2, "fails on purpose");
            } finally {
                ${stop ? "await zx.stop();" : ""}
            }
        });
    `;
    // Without the runner's NODE_TEST_CONTEXT, which would make the child
    // report to a parent runner in its binary protocol instead of running
    // as a test file of its own.
    const env = { ...process.env };
    delete env.NODE_TEST_CONTEXT;
    return new Promise(resolve => {
        const proc = spawn(process.execPath, ["-e", script], { stdio: ["ignore", "pipe", "ignore"], env });
        let out = "";
        proc.stdout.on("data", d => { out += d; });
        proc.once("exit", code => {
            const m = out.match(/^DIR (.+)$/m);
            resolve({ code, dir: m ? m[1] : null });
        });
    });
}

for (const stop of [true, false]) {
    test(`a failed test keeps its Zoraxy log (${stop ? "stopped" : "never stopped"})`, opts, async () => {
        const { code, dir } = await failedTest(stop);
        assert.ok(dir, "the child never started Zoraxy");
        try {
            assert.notStrictEqual(code, 0, "the failed test did not fail its run");
            assert.strictEqual(existsSync(dir), false, "the run directory was left behind");
            assert.ok(existsSync(`${dir}.zoraxy.log`), "the failed run's Zoraxy log was not kept");
            assert.ok(readFileSync(`${dir}.zoraxy.log`, "utf8").length > 0, "the kept Zoraxy log is empty");
        } finally {
            rmSync(`${dir}.zoraxy.log`, { force: true });
        }
    });
}
