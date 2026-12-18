// node --test tests/worker.test.mjs
// Worker policy and route behaviour, offline (the cloudflare:sockets import
// is stubbed; the core and rules resolve as real relative files).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { encodeFrame, decodeFrames, targetFromArg } from "../client/ssh-ws-relay.mjs";
import { verifyRequest } from "../vendor/slack-bot-kit/lib/sign.js";
import { lintBlocks } from "../vendor/slack-bot-kit/testkit/blockkit-lint.mjs";
import * as CORE from "../vendor/slack-agent-access/lib/approvals.js";

const rulesJson = readFileSync(new URL("../worker/rules.json", import.meta.url), "utf8");
const RULES = JSON.parse(rulesJson);
const src = readFileSync(new URL("../worker/relay.js", import.meta.url), "utf8")
  .replace(/^import .*cloudflare:sockets.*$/m, "const connect = null;")
  .replace(/^import RULES from .*$/m, `const RULES = ${rulesJson};`);
const tmpUrl = new URL("../worker/.under-test-worker.mjs", import.meta.url);
writeFileSync(tmpUrl, src);
const w = await import(tmpUrl.href);
unlinkSync(tmpUrl);
globalThis.crypto.subtle.timingSafeEqual ??= (a, b) => a.every((v, i) => v === b[i]);

const CIDRS = "160.79.104.0/21,153.61.208.0/20";
const env = {
  ALLOWED_TARGETS: "dev,staging",
  APPROVAL_TARGETS: "live",
  ALLOWED_SOURCE_CIDRS: CIDRS,
  RELAY_TOKEN: "t0k",
  TARGET_TEMPLATE: "{name}.ssh.example.net",
  TARGET_PORT: "22",
};
const req = (path, h = {}) =>
  new Request("https://relay.example.com" + path, {
    headers: { "cf-connecting-ip": "160.79.106.1", upgrade: "websocket", "x-relay-token": "t0k", ...h },
  });

test("ipInCidrs", () => {
  for (const [ip, want] of [
    ["160.79.106.231", true], ["160.79.111.255", true], ["160.79.112.0", false],
    ["153.61.223.1", true], ["153.61.224.1", false], ["1.2.3.4", false], ["", false], ["2607:6bc0::1", false],
  ]) assert.equal(w.ipInCidrs(ip, CIDRS), want, ip);
});

test("checkRequest refusals", () => {
  assert.deepEqual(w.checkRequest(req("/ssh/dev"), env), { target: "dev", needsApproval: false });
  assert.deepEqual(w.checkRequest(req("/ssh/live"), env), { target: "live", needsApproval: true });
  assert.equal(w.checkRequest(req("/x"), env).status, 404);
  assert.equal(w.checkRequest(req("/ssh/live"), { ...env, APPROVAL_TARGETS: "" }).status, 403);
  assert.equal(w.checkRequest(req("/ssh/other"), env).status, 403);
  assert.equal(w.checkRequest(req("/ssh/live", { "x-relay-token": "bad" }), env).status, 401);
  assert.equal(w.checkRequest(req("/ssh/../dev"), env).status, 404);
  assert.equal(w.checkRequest(req("/ssh/dev", { "cf-connecting-ip": "1.2.3.4" }), env).status, 403);
  assert.equal(w.checkRequest(req("/ssh/dev", { "x-relay-token": "bad" }), env).status, 401);
  assert.equal(w.checkRequest(req("/ssh/dev", { upgrade: "" }), env).status, 426);
  assert.equal(w.checkRequest(req("/ssh/dev"), { ...env, RELAY_TOKEN: "" }).status, 503);
  // Fail closed on a target template that cannot build a host.
  assert.equal(w.checkRequest(req("/ssh/dev"), { ...env, TARGET_TEMPLATE: "" }).status, 503);
  assert.equal(w.checkRequest(req("/ssh/dev"), { ...env, TARGET_TEMPLATE: "{nope}.ssh.example.net" }).status, 503);
});

test("targets resolve server-side only", () => {
  assert.deepEqual(w.targetFor("dev", env), { hostname: "dev.ssh.example.net", port: 22 });
  assert.deepEqual(w.targetFor("dev", { ...env, TARGET_PORT: "2222" }), { hostname: "dev.ssh.example.net", port: 2222 });
});

test("client frames round-trip at every length class", () => {
  for (const n of [0, 5, 125, 126, 65535, 65536, 200000]) {
    const p = Buffer.alloc(n, 7);
    const { frames, rest } = decodeFrames(encodeFrame(0x2, p));
    assert.equal(rest.length, 0);
    assert.equal(frames[0].opcode, 0x2);
    assert.ok(frames[0].payload.equals(p), String(n));
  }
  const two = Buffer.concat([encodeFrame(0x2, Buffer.from("a")), encodeFrame(0x2, Buffer.from("bc")).subarray(0, 3)]);
  const { frames, rest } = decodeFrames(two);
  assert.equal(frames.length, 1);
  assert.equal(rest.length, 3);
});

test("targetFromArg", () => {
  assert.equal(targetFromArg("dev.ssh.example.net"), "dev");
  assert.throws(() => targetFromArg("../x"));
  assert.throws(() => targetFromArg(""));
});

test("verifyRequest: good signature, bad signature, stale timestamp", async () => {
  const { createHmac } = await import("node:crypto");
  const secret = "s3cret";
  const body = "payload=%7B%7D";
  const ts = 1_800_000_000;
  const sig = "v0=" + createHmac("sha256", secret).update(`v0:${ts}:${body}`).digest("hex");
  const h = (s, t = ts) => new Headers({ "x-slack-signature": s, "x-slack-request-timestamp": String(t) });
  assert.equal(await verifyRequest(secret, h(sig), body, ts + 10), true);
  assert.equal(await verifyRequest(secret, h(sig.replace(/.$/, "0")), body, ts + 10), false);
  assert.equal(await verifyRequest(secret, h(sig), body, ts + 301), false);
  assert.equal(await verifyRequest("", h(sig), body, ts), false);
});

test("cleanReason strips control characters and caps length", () => {
  assert.equal(CORE.cleanReason("ok\n<@U1> *run*"), "ok@U1 run");
  assert.equal(CORE.cleanReason(""), "(no reason given)");
  assert.equal(CORE.cleanReason("x".repeat(500)).length, 200);
});

test("request card: sender name, icon, actions, decision stamp", () => {
  const cfg = {
    ...CORE.DEFAULTS,
    channel: "C000000000",
    subjectLabel: "Target",
    actionNoun: "SSH access",
    actionPrefix: "ssh_relay_",
    confirmTitle: "Open SSH access?",
    confirmText: "The command is declared, not verified.",
    usernamePrefix: "Agent Access",
  };
  const rec = {
    key: "live:abc",
    requester: "agent session",
    subject: "live",
    command: "uptime",
    reason: "pre-promotion check",
    session: "s1",
    ip: "160.79.106.1",
    at: 0,
  };
  const m = CORE.requestCard(cfg, rec);
  assert.equal(m.username, `Agent Access · ${rec.requester}`);
  assert.equal(m.icon_emoji, ":closed_lock_with_key:");
  assert.match(JSON.stringify(m.blocks), /uptime/);
  const actions = m.blocks.find((b) => b.type === "actions").elements;
  assert.deepEqual(actions.map((a) => a.action_id), ["ssh_relay_approve", "ssh_relay_deny"]);
  assert.ok(actions[0].confirm);
  assert.equal(lintBlocks(m.blocks).length, 0);
  const d = CORE.decisionBlocks(m.blocks, { headerText: "SSH access approved", line: "approved" });
  assert.equal(d.filter((b) => b.type === "actions").length, 0);
  assert.equal(lintBlocks(d).length, 0);
});

test("declared-command rules", () => {
  const fixture = {
    targets: {
      dev: { require_declared: false, allow: ["*"] },
      live: { require_declared: true, allow: ["wp core version*", "wp option get *", "ops/*.sh * --dry-run*"] },
    },
    deny: ["*rm -rf*", "*wp db drop*"],
  };
  const c = (t, cmd) => w.checkCommand(fixture, t, w.normalizeCommand(cmd));
  assert.equal(c("dev", "").ok, true);
  assert.equal(c("dev", "wp plugin list").ok, true);
  assert.equal(c("dev", "wp db drop --yes").ok, false);
  assert.equal(c("live", "").ok, false);
  assert.equal(c("live", "wp core version").ok, true);
  assert.equal(c("live", "wp   option  get home").ok, true);
  assert.equal(c("live", "wp option update home x").ok, false);
  assert.equal(c("live", "wp option get home; wp db drop --yes").ok, false);
  assert.equal(c("live", "wp eval 'x'").ok, false);
  assert.equal(c("live", "ops/sync.sh live --dry-run").ok, true);
  assert.equal(c("live", "ops/sync.sh live").ok, false);
  assert.equal(c("live", "wp option get home && wp option update home x").ok, false);
  assert.equal(c("live", "wp option get $(whoami)").ok, false);
  assert.equal(c("live", "wp post list | tee x").ok, false);
  assert.equal(c("nope", "x").ok, false);
});

test("shipped rules.json refuses the obvious foot guns on live", async () => {
  const call = (path, h = {}) => w.default.fetch(req(path, h), env);
  const rm = await call("/ssh/live", { "x-relay-command": "rm -rf /" });
  assert.equal(rm.status, 403);
  assert.match(await rm.text(), /command denied by rule "\*rm -rf\*"/);
  const chain = await call("/ssh/live", { "x-relay-command": "echo a; uptime" });
  assert.equal(chain.status, 403);
  assert.match(await chain.text(), /shell operators are not allowed in a declared command here/);
});
