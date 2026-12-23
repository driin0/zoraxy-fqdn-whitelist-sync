"use strict";

/* The panel without Zoraxy: a small server that serves the real www/, the
 * stylesheets and scripts of a Zoraxy source tree, and canned answers to the
 * plugin's API (fixtures.json, captured from a real one by capture.js).
 *
 * The page it opens stands in for Zoraxy's: the same fixed 53px menu bar over
 * a page that scrolls as a whole, the panel in an iframe with the same sandbox
 * and the same height rule (components/plugincontext.html), and a msgbox that
 * writes down what it is told, in window.toasts.
 *
 * Nothing listens beyond 127.0.0.1 and nothing is fetched from elsewhere.
 */

const http = require("node:http");
const { readFileSync, existsSync, statSync } = require("node:fs");
const { join, normalize, resolve, extname, delimiter, sep } = require("node:path");
const { createRequire } = require("node:module");

const WWW = join(__dirname, "..", "..", "www");
const FIXTURES = join(__dirname, "fixtures.json");
const TYPES = { ".html": "text/html", ".js": "text/javascript", ".css": "text/css", ".png": "image/png", ".svg": "image/svg+xml", ".woff2": "font/woff2", ".woff": "font/woff", ".ttf": "font/ttf" };

const HOST = `<!DOCTYPE html><html><head><meta charset="utf-8"><title>host</title>
<link rel="stylesheet" href="/script/semantic/semantic.min.css"><link rel="stylesheet" href="/main.css">
<script>window.toasts = []; window.msgbox = (html, ok) => { window.toasts.push({ html, ok }); };</script>
</head><body><link rel="stylesheet" href="/darktheme.css">
<div class="menubar" style="height:53px"></div>
<div class="wrapper" style="display:block"><iframe id="pluginContextLoader" style="width:100%;border:none;display:block" allow="scripts" sandbox="allow-scripts allow-same-origin"></iframe></div>
<div style="height:120px"></div>
<script>
const f = document.getElementById("pluginContextLoader");
const size = () => { f.style.height = Math.max(400, window.innerHeight - 198) + "px"; };
size(); window.addEventListener("resize", size);
if (localStorage.getItem("theme") === "dark") document.body.classList.add("darkTheme");
f.src = "/panel/" + location.hash;
</script></body></html>`;

// Playwright is not a dependency of the plugin: it is found where node finds
// it, or in the folder "npx -p playwright" puts on the PATH.
function findPlaywright() {
    const places = (process.env.PATH || "").split(delimiter).filter(p => p.endsWith(join("node_modules", ".bin")));
    for (const from of [__filename, ...places.map(p => join(p, "..", "x.js"))]) {
        try { return createRequire(from)("playwright"); } catch { /* next */ }
    }
    return null;
}

function skipReason() {
    const web = process.env.ZORAXY_WEB;
    if (!web) return "set ZORAXY_WEB to the src/web folder of a Zoraxy source tree to run the panel suite";
    if (!existsSync(join(web, "script", "semantic", "semantic.min.css"))) return `ZORAXY_WEB is not Zoraxy's src/web: ${web}`;
    const pw = findPlaywright();
    if (!pw) return "Playwright not found: run the suite through npx -y -p playwright";
    if (!existsSync(pw.chromium.executablePath())) return "Playwright has no browser: npx playwright install chromium";
    return null;
}

const under = (root, path) => {
    root = resolve(root);
    const p = normalize(join(root, path));
    return (p === root || p.startsWith(root + sep)) && existsSync(p) && statSync(p).isFile() ? p : null;
};

// One stub per page. calls holds every POST ({path, params}); answer(path,
// fn) replaces an answer: fn(params, stub) returns the body, or {status, body}
// or a promise of either. state, entries and rules are this stub's own copy.
async function startStub() {
    const fx = JSON.parse(readFileSync(FIXTURES, "utf8"));
    const answers = {};
    const stub = {
        fx, state: fx.state, rules: fx.rules, entries: fx.entries, calls: [], unknown: [],
        answer: (path, fn) => { answers[path] = fn; },
        sent: path => stub.calls.filter(c => c.path === path).map(c => c.params),
    };
    const defaults = {
        "/api/state": () => ({ ...stub.state, last_run: new Date().toISOString() }),
        "/api/rules": () => stub.rules,
        "/api/entries": p => stub.entries[p.rule_id] || { status: 404, body: { error: "unknown rule" } },
        "/api/preview": p => fx.previews[p.op] || { status: 400, body: { error: "no fixture for " + p.op } },
        "/api/import/preview": () => fx.importPreview,
        "/api/job": () => ({ state: "done", outcomes: [] }),
        "/api/export": () => fx.file,
        "/api/adopt-manual": () => ({ ok: true, job: "j1" }),
        "/api/adopt": () => ({ ok: true, job: "j1" }),
        "/api/release": () => ({ ok: true, job: "j1" }),
    };
    const server = http.createServer((req, res) => {
        const url = new URL(req.url, "http://stub");
        const send = (status, type, body) => { res.writeHead(status, { "content-type": type, "cache-control": "no-store" }); res.end(body); };
        const file = p => { send(200, TYPES[extname(p)] || "application/octet-stream", readFileSync(p)); };
        if (url.pathname === "/") return send(200, "text/html", HOST);
        if (url.pathname.startsWith("/panel/api/")) {
            const chunks = [];
            req.on("data", c => chunks.push(c)).on("end", async () => {
                const path = url.pathname.slice("/panel".length);
                const text = Buffer.concat(chunks).toString();
                const params = Object.fromEntries(req.method === "POST" ? readForm(req.headers["content-type"], text) : url.searchParams);
                if (req.method === "POST") stub.calls.push({ path, params });
                const fn = answers[path] || defaults[path] || (req.method === "POST" ? () => ({ ok: true }) : null);
                if (!fn) { stub.unknown.push(path); return send(404, "application/json", '{"error":"no such route"}'); }
                const out = await fn(params, stub);
                const wrapped = out && typeof out.status === "number" && "body" in out;
                send(wrapped ? out.status : 200, "application/json", JSON.stringify(wrapped ? out.body : out));
            });
            return;
        }
        const p = url.pathname === "/panel/" ? join(WWW, "index.html")
            : url.pathname.startsWith("/panel/") ? under(WWW, url.pathname.slice("/panel/".length))
            : under(process.env.ZORAXY_WEB, url.pathname);
        if (p) return file(p);
        stub.unknown.push(url.pathname);
        send(404, "text/plain", "not found");
    });
    await new Promise(r => server.listen(0, "127.0.0.1", r));
    stub.url = `http://127.0.0.1:${server.address().port}/`;
    stub.stop = () => new Promise(r => { server.close(r); server.closeAllConnections(); });
    return stub;
}

// The fields of a urlencoded or multipart body, as [name, value].
function readForm(type, text) {
    const m = /boundary=(.+)$/.exec(type || "");
    if (!m) return new URLSearchParams(text);
    return text.split("--" + m[1]).map(part => /name="([^"]+)"[^\r]*\r\n(?:[^\r]+\r\n)*\r\n([\s\S]*)\r\n$/.exec(part))
        .filter(Boolean).map(x => [x[1], x[2]]);
}

module.exports = { startStub, skipReason, findPlaywright };
