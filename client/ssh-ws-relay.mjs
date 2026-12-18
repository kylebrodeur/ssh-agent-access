#!/usr/bin/env node
// ssh ProxyCommand for the ssh-relay Worker. Pipes stdin/stdout to
// wss://<relay>/ssh/<target> as binary WebSocket frames, through HTTPS_PROXY
// when one is set (cloud sessions), trusting NODE_EXTRA_CA_CERTS.
// No dependencies.
//
//   ProxyCommand ssh-ws-relay %n        (%n = the host as typed, e.g. dev.ssh.example.net)
//
// Environment:
//   SSH_RELAY_URL         the relay base, e.g. https://ops.example.com/ssh/
//   SSH_RELAY_TOKEN       sent as x-relay-token when set
//   SSH_RELAY_REASON      shown in the Slack approval request for approval targets
//   SSH_RELAY_REQUESTER   who is asking, shown in the Slack sender name (default "agent session")
//   CLAUDE_CODE_SESSION_ID  sent as x-relay-session when present
//   SSH_RELAY_CONN        32-hex connection id (ssh-remote), sent as x-relay-conn
//   SSH_RELAY_COMMAND     the declared command (ssh-remote sets it); checked against rules.json
//   HTTPS_PROXY           http://host:port of a CONNECT proxy, optional
import net from "node:net";
import tls from "node:tls";
import crypto from "node:crypto";

const clean = (v, n) => String(v || "").replace(/[^\x20-\x7e]/g, "").slice(0, n);
const GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";

export function targetFromArg(arg) {
  const target = String(arg || "").split(".")[0];
  if (!/^[a-z0-9]+$/.test(target)) throw new Error(`bad target name: ${arg}`);
  return target;
}

export function encodeFrame(opcode, payload, mask = crypto.randomBytes(4)) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, 0x80 | len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 0x80 | 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 0x80 | 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  const body = Buffer.alloc(len);
  for (let i = 0; i < len; i++) body[i] = payload[i] ^ mask[i & 3];
  return Buffer.concat([head, mask, body]);
}

// Parses as many whole frames as the buffer holds. Returns { frames, rest }.
export function decodeFrames(buf) {
  const frames = [];
  let off = 0;
  for (;;) {
    if (buf.length - off < 2) break;
    const b0 = buf[off];
    const b1 = buf[off + 1];
    let len = b1 & 0x7f;
    let p = off + 2;
    if (len === 126) {
      if (buf.length - p < 2) break;
      len = buf.readUInt16BE(p);
      p += 2;
    } else if (len === 127) {
      if (buf.length - p < 8) break;
      len = Number(buf.readBigUInt64BE(p));
      p += 8;
    }
    let mask = null;
    if (b1 & 0x80) {
      if (buf.length - p < 4) break;
      mask = buf.subarray(p, p + 4);
      p += 4;
    }
    if (buf.length - p < len) break;
    let payload = buf.subarray(p, p + len);
    if (mask) payload = Buffer.from(payload.map((v, i) => v ^ mask[i & 3]));
    frames.push({ fin: (b0 & 0x80) !== 0, opcode: b0 & 0x0f, payload });
    off = p + len;
  }
  return { frames, rest: buf.subarray(off) };
}

function readHead(sock) {
  return new Promise((resolve, reject) => {
    let buf = Buffer.alloc(0);
    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const end = buf.indexOf("\r\n\r\n");
      if (end === -1) return;
      sock.off("data", onData);
      sock.off("error", reject);
      sock.pause();
      resolve({ head: buf.subarray(0, end).toString("latin1"), rest: buf.subarray(end + 4) });
    };
    sock.on("data", onData);
    sock.once("error", reject);
  });
}

async function openTls(host) {
  const proxy = process.env.HTTPS_PROXY || process.env.https_proxy;
  if (!proxy) return tls.connect({ host, port: 443, servername: host });
  const p = new URL(proxy);
  const raw = net.connect(Number(p.port || 80), p.hostname);
  await new Promise((res, rej) => raw.once("connect", res).once("error", rej));
  raw.write(`CONNECT ${host}:443 HTTP/1.1\r\nHost: ${host}:443\r\n\r\n`);
  const { head } = await readHead(raw);
  if (!/^HTTP\/1\.[01] 200/.test(head)) throw new Error(`proxy refused CONNECT: ${head.split("\r\n")[0]}`);
  return tls.connect({ socket: raw, servername: host });
}

export async function open(target) {
  if (!process.env.SSH_RELAY_URL) throw new Error("SSH_RELAY_URL is not set");
  const base = new URL(process.env.SSH_RELAY_URL);
  const path = base.pathname.replace(/\/?$/, "/") + target;
  const sock = await openTls(base.hostname);
  await new Promise((res, rej) => sock.once("secureConnect", res).once("error", rej));
  const key = crypto.randomBytes(16).toString("base64");
  const token = process.env.SSH_RELAY_TOKEN;
  const reason = String(process.env.SSH_RELAY_REASON || "").replace(/[^\x20-\x7e]/g, "").slice(0, 200);
  sock.write(
    `GET ${path} HTTP/1.1\r\nHost: ${base.hostname}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n` +
      `Sec-WebSocket-Key: ${key}\r\nSec-WebSocket-Version: 13\r\n` +
      (token ? `x-relay-token: ${token}\r\n` : "") +
      (reason ? `x-relay-reason: ${reason}\r\n` : "") +
      (process.env.SSH_RELAY_COMMAND ? `x-relay-command: ${clean(process.env.SSH_RELAY_COMMAND, 300)}\r\n` : "") +
      `x-relay-requester: ${clean(process.env.SSH_RELAY_REQUESTER || "agent session", 60)}\r\n` +
      (/^[a-f0-9]{32}$/.test(process.env.SSH_RELAY_CONN || "") ? `x-relay-conn: ${process.env.SSH_RELAY_CONN}\r\n` : "") +
      (process.env.CLAUDE_CODE_SESSION_ID ? `x-relay-session: ${clean(process.env.CLAUDE_CODE_SESSION_ID, 40)}\r\n` : "") +
      "\r\n",
  );
  const { head, rest } = await readHead(sock);
  if (!/^HTTP\/1\.1 101/.test(head)) {
    // Show the Worker's reason (e.g. "approval requested in Slack ...").
    const more = await new Promise((res) => {
      let b = Buffer.from(rest);
      const t = setTimeout(() => res(b), 1500);
      sock.on("data", (c) => (b = Buffer.concat([b, c])));
      sock.on("end", () => (clearTimeout(t), res(b)));
      sock.resume();
    });
    const text = more.toString("utf8").replace(/^[0-9a-f]+\r\n/i, "").split("\r\n")[0].trim();
    sock.destroy();
    throw new Error(`relay refused: ${head.split("\r\n")[0]}${text ? ` (${text})` : ""}`);
  }
  const accept = crypto.createHash("sha1").update(key + GUID).digest("base64");
  if (!head.toLowerCase().includes(`sec-websocket-accept: ${accept.toLowerCase()}`)) {
    throw new Error("relay sent a bad Sec-WebSocket-Accept");
  }
  return { sock, rest };
}

export async function pipe(target, input = process.stdin, output = process.stdout) {
  const { sock, rest } = await open(target);
  let buf = Buffer.from(rest);
  let done = false;
  const finish = (code) => {
    if (done) return;
    done = true;
    clearInterval(ping);
    sock.destroy();
    output.end?.();
    process.exitCode = code;
  };

  const onFrames = () => {
    const { frames, rest: left } = decodeFrames(buf);
    buf = Buffer.from(left);
    for (const f of frames) {
      if (f.opcode === 0x2 || f.opcode === 0x1 || f.opcode === 0x0) {
        if (!output.write(f.payload)) {
          sock.pause();
          output.once("drain", () => sock.resume());
        }
      } else if (f.opcode === 0x8) {
        finish(0);
      } else if (f.opcode === 0x9) {
        sock.write(encodeFrame(0xa, f.payload));
      }
    }
  };
  sock.on("data", (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    onFrames();
  });
  sock.on("end", () => finish(0));
  sock.on("close", () => finish(0));
  sock.on("error", (err) => {
    process.stderr.write(`ssh-ws-relay: ${err.message}\n`);
    finish(1);
  });
  if (buf.length) onFrames();
  sock.resume();

  input.on("data", (chunk) => {
    for (let i = 0; i < chunk.length; i += 65536) {
      if (!sock.write(encodeFrame(0x2, chunk.subarray(i, i + 65536)))) {
        input.pause();
        sock.once("drain", () => input.resume());
      }
    }
  });
  input.on("end", () => {
    sock.write(encodeFrame(0x8, Buffer.from([0x03, 0xe8])));
  });
  // Cloudflare closes WebSockets idle for about 100 s.
  const ping = setInterval(() => sock.write(encodeFrame(0x9, Buffer.alloc(0))), 30000);
  ping.unref();
}

if (import.meta.url === `file://${process.argv[1]}`) {
  try {
    await pipe(targetFromArg(process.argv[2]));
  } catch (err) {
    process.stderr.write(`ssh-ws-relay: ${err.message}\n`);
    process.exit(1);
  }
}
