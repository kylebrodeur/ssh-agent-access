// SSH relay: accepts a WebSocket at /ssh/<target> and pipes its binary
// frames to the target's ssh host:port over a Workers TCP socket.
// Lets cloud sessions (HTTPS-only egress) use ssh on your targets through
// client/ssh-ws-relay.mjs as an ssh ProxyCommand.
import { connect } from "cloudflare:sockets";
import RULES from "./rules.json";
import * as CORE from "../vendor/slack-agent-access/lib/approvals.js";
export { ApprovalStore } from "../vendor/slack-agent-access/worker/approval-store.js";
import { verifyRequest } from "../vendor/slack-bot-kit/lib/sign.js";
import { parseInteractivity } from "../vendor/slack-bot-kit/lib/interactivity.js";

const PATH = /^\/ssh\/([a-z0-9]+)\/?$/;

export function splitNames(csv) {
  return String(csv || "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
}

export function allowedTargets(env) {
  return splitNames(env.ALLOWED_TARGETS);
}

// The request never names a host or a port: the target name maps to a
// hostname and port here, server-side only.
export function targetFor(name, env) {
  return { hostname: String(env.TARGET_TEMPLATE || "").replace("{name}", name), port: Number(env.TARGET_PORT) || 22 };
}

function ipv4ToInt(ip) {
  const parts = String(ip).split(".");
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

// True when ip (IPv4) is inside one of the comma-separated CIDRs.
export function ipInCidrs(ip, cidrs) {
  const n = ipv4ToInt(ip);
  if (n === null) return false;
  return String(cidrs || "")
    .split(",")
    .map((c) => c.trim())
    .filter(Boolean)
    .some((c) => {
      const [base, bits] = c.split("/");
      const b = ipv4ToInt(base);
      const len = Number(bits);
      if (b === null || !(len >= 0 && len <= 32)) return false;
      const size = 2 ** (32 - len);
      return Math.floor(n / size) === Math.floor(b / size);
    });
}

function sameToken(a, b) {
  const enc = new TextEncoder();
  const x = enc.encode(a);
  const y = enc.encode(b);
  if (x.byteLength !== y.byteLength) return false;
  return crypto.subtle.timingSafeEqual(x, y);
}

export function approvalTargets(env) {
  return splitNames(env.APPROVAL_TARGETS);
}

export function checkRequest(request, env) {
  const url = new URL(request.url);
  const m = url.pathname.match(PATH);
  if (!m) return { status: 404, error: "not found" };
  const target = m[1];
  const needsApproval = approvalTargets(env).includes(target);
  if (!needsApproval && !allowedTargets(env).includes(target)) return { status: 403, error: "target not allowed" };
  // Only the session host's published outbound ranges (cloud sessions egress
  // from them). Shared by all of that host's customers, so this narrows who
  // can try; the token below is what proves it is us.
  if (env.ALLOWED_SOURCE_CIDRS && !ipInCidrs(request.headers.get("cf-connecting-ip"), env.ALLOWED_SOURCE_CIDRS)) {
    return { status: 403, error: "source not allowed" };
  }
  // Fail closed: without the RELAY_TOKEN secret the relay serves nothing.
  // The target template must exist too, or there is no safe host to open.
  if (!env.RELAY_TOKEN || !String(env.TARGET_TEMPLATE || "").includes("{name}")) return { status: 503, error: "relay not configured" };
  if (!sameToken(request.headers.get("x-relay-token") || "", env.RELAY_TOKEN)) {
    return { status: 401, error: "bad relay token" };
  }
  if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
    return { status: 426, error: "websocket upgrade required" };
  }
  return { target, needsApproval };
}

// ---- Declared-command rules (rules.json) ----

export function normalizeCommand(cmd) {
  return String(cmd || "").replace(/[^\x20-\x7e]/g, " ").replace(/\s+/g, " ").trim().slice(0, 300);
}

function globToRegex(glob) {
  return new RegExp("^" + glob.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$");
}

// Returns { ok: true } or { ok: false, why }.
export function checkCommand(rules, target, command) {
  const r = rules.targets?.[target];
  if (!r) return { ok: false, why: `no command rules for ${target}` };
  if (!command) return r.require_declared ? { ok: false, why: `${target} needs a declared command (ssh-remote, or SSH_RELAY_COMMAND)` } : { ok: true };
  // On strict targets one declared command means one command: no chaining,
  // pipes, redirects or substitution that could smuggle a second one past "*".
  if (r.require_declared && /[;&|`$<>\\]|\$\(/.test(command)) return { ok: false, why: "shell operators are not allowed in a declared command here" };
  const hit = (list) => (list || []).find((g) => globToRegex(g).test(command));
  const denied = hit(rules.deny);
  if (denied) return { ok: false, why: `command denied by rule "${denied}"` };
  if (!hit(r.allow)) return { ok: false, why: `command not in the allow list for ${target}` };
  return { ok: true };
}

function store(env) {
  return env.APPROVALS.get(env.APPROVALS.idFromName("global"));
}

function json(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: { "content-type": "application/json" } });
}

// ---- Internal JSON routes (relay token required; the tunnel flow calls the
// same core methods directly). Routed here, delegated to the core's methods.

const INTERNAL = new Set(["/check", "/decide", "/click", "/opened", "/checkin", "/conn"]);

async function handleInternal(request, env, path) {
  if (!env.RELAY_TOKEN) return json(503, { error: "relay not configured" });
  if (!sameToken(request.headers.get("x-relay-token") || "", env.RELAY_TOKEN)) return json(401, { error: "bad relay token" });
  let body = {};
  if (path === "/conn" && request.method === "GET") {
    body = { conn: new URL(request.url).searchParams.get("conn") || "" };
  } else {
    const raw = await request.text();
    if (raw.length > 8192) return json(413, { error: "too large" });
    try {
      body = JSON.parse(raw || "{}");
    } catch {
      return json(400, { error: "bad json" });
    }
  }
  const s = store(env);
  if (path === "/check") {
    return Response.json(await s.windowed({ key: body.key, subject: body.target, command: body.command, reason: body.reason, requester: body.requester, session: body.session, ip: body.ip }));
  }
  if (path === "/decide") {
    return Response.json(await s.decide({ key: body.key, approve: Boolean(body.approve), user: body.user }));
  }
  if (path === "/click") {
    return Response.json(await s.handleClick(body.payload, body.action, { approvers: body.approvers || [] }));
  }
  if (path === "/opened") {
    return Response.json(await s.openConn({ conn: body.conn, target: body.target, command: body.command, ip: body.ip, approved: Boolean(body.approved), key: body.key || null }));
  }
  if (path === "/checkin") {
    return doCheckin(env, body);
  }
  // /conn
  if (!CORE.isConn(String(body.conn || ""))) return json(400, { error: "bad id" });
  const rec = await s.record(body.conn);
  return rec ? Response.json(rec) : new Response("not found\n", { status: 404 });
}

// ---- Phone-home records (target-side receipts) ----
// POST /ssh/_checkin from the target-side helper (target/phone-home.sh); GET
// /ssh/_checkin/<conn> with the relay token lets the agent read the receipt.
// No secret on the target: the 128-bit connection id is the match key, and
// a check-in for an id the relay never opened is logged and dropped.

async function doCheckin(env, c) {
  const rec = await store(env).record(String(c.conn || ""));
  if (!rec) return Response.json({ matched: false, why: "unknown connection" });
  const matched = rec.target === c.target && (!rec.command || rec.command === c.command);
  await store(env).attach(String(c.conn), {
    phase: c.phase === "end" ? "end" : "start",
    at: Date.now(),
    command: c.command,
    exit: Number.isInteger(c.exit) ? c.exit : null,
    secs: Number.isFinite(c.secs) ? c.secs : null,
    host: String(c.host || "").slice(0, 80),
    matched,
  });
  return Response.json({ matched });
}

async function handleCheckin(request, env, url) {
  if (request.method === "GET") {
    const conn = url.pathname.split("/")[3] || "";
    if (!env.RELAY_TOKEN || !sameToken(request.headers.get("x-relay-token") || "", env.RELAY_TOKEN)) return new Response("bad relay token\n", { status: 401 });
    if (!CORE.isConn(conn)) return new Response("bad id\n", { status: 400 });
    const rec = await store(env).record(conn);
    return rec ? Response.json(rec) : new Response("not found\n", { status: 404 });
  }
  if (request.method !== "POST") return new Response("method not allowed\n", { status: 405 });
  const raw = await request.text();
  if (raw.length > 4096) return new Response("too large\n", { status: 413 });
  let c;
  try {
    c = JSON.parse(raw);
  } catch {
    return new Response("bad json\n", { status: 400 });
  }
  const target = String(c.target || "");
  if (!CORE.isConn(String(c.conn || "")) || ![...allowedTargets(env), ...approvalTargets(env)].includes(target)) {
    console.log(JSON.stringify({ event: "checkin_dropped", target, ip: request.headers.get("cf-connecting-ip") }));
    return new Response("ignored\n", { status: 202 });
  }
  const body = {
    conn: c.conn,
    target,
    phase: c.phase === "end" ? "end" : "start",
    command: normalizeCommand(String(c.command || "")),
    exit: Number.isInteger(c.exit) ? c.exit : null,
    secs: Number.isFinite(c.secs) ? c.secs : null,
    host: String(c.host || "").slice(0, 80),
  };
  const res = await doCheckin(env, body);
  const r = await res.json();
  console.log(JSON.stringify({ event: "checkin", ...body, matched: r.matched, ip: request.headers.get("cf-connecting-ip") }));
  return Response.json(r);
}

// Slack clicks for live grants. The Slack app has one interactivity URL (see
// examples/slack-shared-app-router.js): clicks whose action_id carries this
// bot's prefix are routed here, and the signature is verified here.
async function handleSlack(request, env) {
  const body = await request.text();
  if (!(await verifyRequest(env.SLACK_SIGNING_SECRET, request.headers, body))) return new Response("bad signature", { status: 401 });
  const parsed = parseInteractivity(body);
  const payload = parsed.payload || {};
  const action = payload.actions?.[0];
  const prefix = env.ACTION_PREFIX || "ssh_relay_";
  if (!action || !String(action.action_id || "").startsWith(prefix)) return new Response("", { status: 200 });
  const key = String(action.value || "");
  const target = key.split(":")[0];
  const user = payload.user?.id;
  const approvers = splitNames(env.APPROVERS);
  if (!approvers.includes(user) || !approvalTargets(env).includes(target)) {
    console.log(JSON.stringify({ event: "approval_refused", user, target }));
    return new Response("", { status: 200 });
  }
  // The core decides once and stamps the request card in place.
  const out = await store(env).handleClick(payload, action, { approvers });
  console.log(JSON.stringify({ event: action.action_id === prefix + "approve" ? "approved" : "denied", user, target, until: out?.until ?? 0 }));
  return new Response("", { status: 200 });
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/ssh-relay/slack" && request.method === "POST") return handleSlack(request, env);
    if (url.pathname === "/ssh/_checkin" || url.pathname.startsWith("/ssh/_checkin/")) return handleCheckin(request, env, url);
    if (INTERNAL.has(url.pathname)) return handleInternal(request, env, url.pathname);
    const checked = checkRequest(request, env);
    if (checked.error) return new Response(checked.error + "\n", { status: checked.status });
    const { target, needsApproval } = checked;
    const ip = request.headers.get("cf-connecting-ip");
    const command = normalizeCommand(request.headers.get("x-relay-command"));
    const verdict = checkCommand(RULES, target, command);
    if (!verdict.ok) {
      console.log(JSON.stringify({ event: "command_refused", target, ip, command, why: verdict.why }));
      return new Response(verdict.why + "\n", { status: 403 });
    }

    let key = null;
    if (needsApproval) {
      const reason = CORE.cleanReason(request.headers.get("x-relay-reason"));
      const requester = CORE.cleanReason(request.headers.get("x-relay-requester")).replace("(no reason given)", "agent session").slice(0, 60);
      const session = CORE.cleanReason(request.headers.get("x-relay-session")).replace("(no reason given)", "unknown").slice(0, 40);
      key = `${target}:${(await CORE.sha256Full(command)).slice(0, 16)}`;
      const a = await store(env).windowed({ key, subject: target, command, reason, requester, session, ip });
      if (!a.granted) {
        console.log(JSON.stringify({ event: "approval_needed", target, ip, reason, ...a }));
        const msg = a.pending
          ? `approval pending in Slack for ${target}; retry once an approver approves`
          : a.requested
            ? `approval requested in Slack for ${target}; retry once an approver approves`
            : `approval needed for ${target}, but the Slack request failed`;
        return new Response(msg + "\n", { status: 403 });
      }
    }

    let socket;
    try {
      socket = connect(targetFor(target, env));
      await socket.opened;
    } catch (err) {
      console.log(JSON.stringify({ event: "connect_failed", target, error: String(err) }));
      return new Response("upstream connect failed\n", { status: 502 });
    }
    const conn = request.headers.get("x-relay-conn") || "";
    if (CORE.isConn(conn)) {
      await store(env).openConn({ conn, target, command, ip, approved: needsApproval, key });
    }
    console.log(JSON.stringify({ event: "open", target, ip, conn: conn || null, command: command || "(undeclared)", approved: needsApproval }));

    const [client, server] = Object.values(new WebSocketPair());
    // Newer compatibility dates deliver binary messages as Blob by default.
    server.binaryType = "arraybuffer";
    server.accept();

    const writer = socket.writable.getWriter();
    let chain = Promise.resolve();
    let closed = false;
    const shut = (code, reason) => {
      if (closed) return;
      closed = true;
      try {
        server.close(code, reason);
      } catch {}
      socket.close().catch(() => {});
    };

    server.addEventListener("message", (event) => {
      const d = event.data;
      chain = chain
        .then(async () => {
          const data =
            typeof d === "string"
              ? new TextEncoder().encode(d)
              : d instanceof Blob
                ? new Uint8Array(await d.arrayBuffer())
                : new Uint8Array(d);
          await writer.write(data);
        })
        .catch(() => shut(1011, "upstream write failed"));
    });
    server.addEventListener("close", () => shut(1000, "client closed"));
    server.addEventListener("error", () => shut(1011, "client error"));

    (async () => {
      const reader = socket.readable.getReader();
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        server.send(value);
      }
      shut(1000, "upstream closed");
    })().catch(() => shut(1011, "upstream read failed"));

    return new Response(null, { status: 101, webSocket: client });
  },
};
