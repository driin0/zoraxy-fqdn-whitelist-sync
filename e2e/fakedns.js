"use strict";

/* A DNS server small enough to read in one sitting, so the plugin's FQDNs
 * resolve to addresses the test chose without touching the machine's resolver.
 *
 * UDP only, A and AAAA records. A name in `answers` gets its addresses of the
 * type asked, and an empty NOERROR when it has none (Go's resolver asks for
 * AAAA beside A, and an NXDOMAIN there would read as "this name does not
 * exist"). An IPv6 address is given in full, its eight groups. Any other
 * name is NXDOMAIN, which the plugin treats as authoritative: no grace.
 *
 * `answers` is read on every query, never copied, so a test can change what a
 * name resolves to by assigning to the object it passed in. A name mapped to
 * SILENT gets no reply at all: the resolver times out, which the plugin reads
 * as an unknown answer — the case its grace window is for.
 */

const dgram = require("node:dgram");

const TYPE_A = 1;
const TYPE_AAAA = 28;
const CLASS_IN = 1;
const RCODE_NXDOMAIN = 3;
const SILENT = Symbol("silent");

// parseQuestion returns the queried name (lower case, no trailing dot), its
// type, and the offset just past the question, or null for a packet that is
// not a single well-formed question.
function parseQuestion(msg) {
    if (msg.length < 12 || msg.readUInt16BE(4) !== 1) return null;
    const labels = [];
    let off = 12;
    for (;;) {
        if (off >= msg.length) return null;
        const len = msg[off];
        if (len === 0) { off++; break; }
        if (len & 0xc0) return null; // no compression in a question we sent ourselves
        labels.push(msg.subarray(off + 1, off + 1 + len).toString("ascii"));
        off += 1 + len;
    }
    if (off + 4 > msg.length) return null;
    return {
        name: labels.join(".").toLowerCase(),
        qtype: msg.readUInt16BE(off),
        end: off + 4,
    };
}

function respond(msg, answers) {
    const q = parseQuestion(msg);
    if (!q) return null;
    const known = Object.prototype.hasOwnProperty.call(answers, q.name);
    if (known && answers[q.name] === SILENT) return null;
    const records = known && (q.qtype === TYPE_A || q.qtype === TYPE_AAAA)
        ? [].concat(answers[q.name]).filter(ip => ip.includes(":") === (q.qtype === TYPE_AAAA)) : [];

    const header = Buffer.alloc(12);
    msg.copy(header, 0, 0, 2);                       // ID
    const rd = msg[2] & 0x01;
    // QR, AA, RD as asked; RA, so an empty answer is not taken for a lame
    // referral.
    header[2] = 0x80 | 0x04 | rd;
    header[3] = 0x80 | (known ? 0 : RCODE_NXDOMAIN);
    header.writeUInt16BE(1, 4);                      // QDCOUNT
    header.writeUInt16BE(records.length, 6);         // ANCOUNT

    const rrs = records.map(ip => {
        const v6 = ip.includes(":");
        const rr = Buffer.alloc(v6 ? 28 : 16);
        rr.writeUInt16BE(0xc00c, 0);                 // pointer to the question name
        rr.writeUInt16BE(q.qtype, 2);
        rr.writeUInt16BE(CLASS_IN, 4);
        rr.writeUInt32BE(1, 6);                      // TTL
        rr.writeUInt16BE(v6 ? 16 : 4, 10);
        if (v6) ip.split(":").forEach((g, i) => rr.writeUInt16BE(parseInt(g, 16), 12 + 2 * i));
        else ip.split(".").forEach((o, i) => { rr[12 + i] = Number(o); });
        return rr;
    });
    return Buffer.concat([header, msg.subarray(12, q.end), ...rrs]);
}

// startFakeDNS listens on 127.0.0.1 on a port the OS picks.
function startFakeDNS(answers) {
    return new Promise((resolve, reject) => {
        const sock = dgram.createSocket("udp4");
        sock.on("error", reject);
        sock.on("message", (msg, rinfo) => {
            const out = respond(msg, answers);
            if (out) sock.send(out, rinfo.port, rinfo.address);
        });
        sock.bind(0, "127.0.0.1", () => {
            resolve({
                port: sock.address().port,
                stop: () => new Promise(r => sock.close(() => r())),
            });
        });
    });
}

module.exports = { startFakeDNS, SILENT };
