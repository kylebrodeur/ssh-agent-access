// node --test tests/relay-flow.test.mjs
// The relay's wiring over the vendored core: windowed grants, decisions,
// connection records and receipts, with in-memory storage and a stubbed
// Slack API.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, unlinkSync } from "node:fs";
import { memStorage } from "../vendor/slack-bot-kit/testkit/mock-storage.mjs";
import { makeMockSlack } from "../vendor/slack-bot-kit/testkit/mock-client.mjs";

const rulesJson = readFileSync(new URL("../worker/rules.json", import.meta.url), "utf8");
const src = readFileSync(new URL("../worker/relay.js", import.meta.url), "utf8")
  .replace(/^import .*cloudflare:sockets.*$/m, "const connect = null;")
  .replace(/^import RULES from .*$/m, `const RULES = ${rulesJson};`);
const tmpUrl = new URL("../worker/.under-test-flow.mjs", import.meta.url);
writeFileSync(tmpUrl, src);
const w = await import(tmpUrl.href);
unlinkSync(tmpUrl);
globalThis.crypto.subtle.timingSafeEqual ??= (a, b) => a.every((v, i) => v === b[i]);

const CIDRS = "160.79.104.0/21,153.61.208.0/20";

function harness() {
  const mock = makeMockSlack();
  const env = {
    ALLOWED_TARGETS: "dev,staging",
    APPROVAL_TARGETS: "live",
    ALLOWED_SOURCE_CIDRS: CIDRS,
    RELAY_TOKEN: "t0k",
    TARGET_TEMPLATE: "{name}.ssh.example.net",
    TARGET_PORT: "22",
    APPROVAL_CHANNEL: "C000000000",
    APPROVERS: "U00000000001",
    GRANT_MINUTES: "30",
    SUBJECT_LABEL: "Target",
    ACTION_PREFIX: "ssh_relay_",
    BRAND: "Agent Access",
    FOOTER: "approval covers this request only",
    SLACK_BOT_TOKEN: "x",
  };
  const obj = new w.ApprovalStore({ storage: memStorage() }, env, { slackApi: mock.api });
  env.APPROVALS = { idFromName: () => "global", get: () => obj };
  const call = (path, body) =>
    w.default.fetch(
      new Request("https://relay.example.com" + path, {
        method: "POST",
        body: JSON.stringify(body ?? {}),
        headers: { "x-relay-token": "t0k", "cf-connecting-ip": "160.79.106.1" },
      }),
      env,
    );
  return { env, call, mock, obj };
}

const checkBody = (over = {}) => ({
  key: "live:0123456789abcdef",
  target: "live",
  command: "uptime",
  reason: "pre-promotion check",
  requester: "agent session",
  session: "s1",
  ip: "160.79.106.1",
  ...over,
});

test("windowed: no grant posts one card and asks for approval", async () => {
  const { call, mock } = harness();
  const res = await (await call("/check", checkBody())).json();
  assert.deepEqual(res, { granted: false, requested: true });
  assert.equal(mock.sent.length, 1);
  assert.equal(mock.sent[0].method, "chat.postMessage");
  assert.equal(mock.sent[0].payload.channel, "C000000000");
});

test("decide: approve then retry is granted for the window; deny clears it", async () => {
  const { call } = harness();
  await call("/check", checkBody());
  const decided = await (await call("/decide", { key: checkBody().key, approve: true, user: "U00000000001" })).json();
  assert.equal(decided.status, "approved");
  const before = Date.now();
  const granted = await (await call("/check", checkBody())).json();
  assert.equal(granted.granted, true);
  assert.ok(granted.until >= before + 30 * 60 * 1000 - 5000, `until ${granted.until}`);

  // Deny clears the grant: the next attempt requests again.
  await call("/decide", { key: "live:fedcba9876543210", approve: false, user: "U00000000001" });
  const again = await (await call("/check", checkBody({ key: "live:fedcba9876543210" }))).json();
  assert.equal(again.granted, false);
  assert.equal(again.requested, true);
});

test("checkin: matching command threads start and a non-zero exit", async () => {
  const { call, mock } = harness();
  await call("/check", checkBody());
  await call("/opened", { conn: "a".repeat(32), target: "live", command: "sh -c 'exit 3'", ip: "160.79.106.1", approved: true, key: checkBody().key });
  const start = await (await call("/checkin", { conn: "a".repeat(32), target: "live", phase: "start", command: "sh -c 'exit 3'", host: "host-a" })).json();
  assert.deepEqual(start, { matched: true });
  const end = await (await call("/checkin", { conn: "a".repeat(32), target: "live", phase: "end", command: "sh -c 'exit 3'", exit: 3, secs: 1, host: "host-a" })).json();
  assert.deepEqual(end, { matched: true });
  const replies = mock.sent.filter((s) => s.payload.thread_ts);
  assert.equal(replies.length, 2);
  for (const r of replies) assert.equal(r.payload.thread_ts, "1");
  assert.match(replies[0].payload.text, /confirmed start/);
  assert.match(replies[1].payload.text, /finished: exit 3 in 1s/);
});

test("checkin: a mismatched command warns and reports matched false", async () => {
  const { call, mock } = harness();
  await call("/check", checkBody());
  await call("/opened", { conn: "b".repeat(32), target: "live", command: "uptime", ip: "160.79.106.1", approved: true, key: checkBody().key });
  const res = await (await call("/checkin", { conn: "b".repeat(32), target: "live", phase: "start", command: "something else", host: "host-a" })).json();
  assert.deepEqual(res, { matched: false });
  const warn = mock.sent.filter((s) => s.payload.thread_ts).at(-1);
  assert.match(warn.payload.text, /is not what was declared/);
});

test("checkin: unknown connection is dropped with why", async () => {
  const { call } = harness();
  const res = await (await call("/checkin", { conn: "c".repeat(32), target: "live", phase: "start", command: "uptime", host: "host-a" })).json();
  assert.deepEqual(res, { matched: false, why: "unknown connection" });
});

test("conn: 404s unknown ids and returns the record with target after opened", async () => {
  const { call } = harness();
  const missing = await call("/conn", { conn: "d".repeat(32) });
  assert.equal(missing.status, 404);
  assert.match(await missing.text(), /not found/);

  await call("/opened", { conn: "e".repeat(32), target: "live", command: "uptime", ip: "160.79.106.1", approved: true, key: checkBody().key });
  const rec = await (await call("/conn", { conn: "e".repeat(32) })).json();
  assert.equal(rec.target, "live");
  assert.equal(rec.command, "uptime");
  assert.deepEqual(rec.events, []);
});

test("click: the route delegates to handleClick and stamps the card", async () => {
  const { call, mock } = harness();
  await call("/check", checkBody());
  const payload = { user: { id: "U00000000001" }, channel: { id: "C000000000" }, message: { ts: "1", blocks: [] }, actions: [{ action_id: "ssh_relay_approve", value: checkBody().key }] };
  const res = await call("/click", { payload, action: payload.actions[0], approvers: ["U00000000001"] });
  assert.equal(res.status, 200);
  // The core stamps the request card in place after deciding.
  assert.equal(mock.sent.at(-1).method, "chat.update");
  const status = await (await call("/check", checkBody())).json();
  assert.equal(status.granted, true);
});
