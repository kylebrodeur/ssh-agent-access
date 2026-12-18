/**
 * The Agent Access approval core: the doorbell.
 *
 * Two grant kinds over one injected storage and one injected Slack callable:
 *
 *   windowed  a live grant per key (subject + declared command), for a window
 *   single    one redemption per declaration hash + session nonce
 *
 * A request names exactly what is being done, an approver taps once, and the
 * grant covers only that and expires. Values never travel to Slack or to the
 * store: cards and records carry names, hashes and shapes only. The redeeming
 * side derives the same declaration object and compares hashes, so no
 * different shape rides on an approval.
 *
 * Storage is injected (anything with async get/put/delete/list works: a
 * Durable Object, a Map, a sqlite table) and so is the Slack client (a
 * makeSlackApi-shaped `async (method, payload) => data`), so this stays
 * testable offline. No Cloudflare or node API here beyond WebCrypto.
 */
import {
  header,
  textSection,
  fieldsSection,
  contextLine,
  button,
  actionsRow,
  decisionBlocks,
} from "../vendor/slack-bot-kit/lib/blocks.js";
import { routeAction } from "../vendor/slack-bot-kit/lib/interactivity.js";

export { decisionBlocks };

/** A request id (32 hex) or a connection id: 16 random bytes as hex. */
export const ID = /^[a-f0-9]{32}$/;
export const HEX64 = /^[a-f0-9]{64}$/;
export const CONN = /^[a-f0-9]{32}$/;

export const isId = (s) => ID.test(String(s || ""));
export const isHex64 = (s) => HEX64.test(String(s || ""));
export const isConn = (s) => CONN.test(String(s || ""));

/** A 1Password-style item id: 26 lowercase base32-ish characters. */
const ITEM_ID = /^[a-z0-9]{26}$/;
const LABEL = /^[A-Za-z0-9 _.-]{1,40}$/;
const WEBSITE = /^https:\/\/[A-Za-z0-9.-]+(\/[A-Za-z0-9\-._~:/?#[\]@!$'()+,;=%]*)?$/;

/** A pending request expires 15 minutes after it was filed. */
const PENDING_MS = 15 * 60 * 1000;

export const DEFAULTS = {
  brand: "Agent Access",
  iconEmoji: ":closed_lock_with_key:",
  grantMinutes: 30,
  pendingMs: 900000,
  timezone: "UTC",
  timezoneLabel: "UTC",
  footer: "approval covers this request only",
  approveLabel: "Approve",
  denyLabel: "Deny",
};

const tsOf = (v) => (typeof v === "number" ? v : Date.parse(String(v ?? "")));

/** Full sha256 of a string, lowercase hex. */
export async function sha256Full(s) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Printable ASCII only, no Slack mrkdwn characters, capped. */
export function printable(s, max) {
  const v = String(s ?? "");
  return v.length > 0 && v.length <= max && /^[\x20-\x7e]+$/.test(v) && !/[<>&*_~`]/.test(v);
}

/** Same normalisation as the broker's field ids (the op-write broker's fieldId). */
export function fieldId(label) {
  return String(label).toLowerCase().replace(/[^a-z0-9]+/g, "_").replace(/^_+|_+$/g, "") || "field";
}

/** Plain ASCII, no Slack mrkdwn characters, capped at 200. */
export function cleanReason(s) {
  return String(s || "").replace(/[^\x20-\x7e]|[<>&*_~`]/g, "").slice(0, 200).trim() || "(no reason given)";
}

/** 16 random bytes as 32 hex: request ids and connection ids. */
export function randomId() {
  const b = new Uint8Array(16);
  crypto.getRandomValues(b);
  return [...b].map((x) => x.toString(16).padStart(2, "0")).join("");
}

/**
 * Canonical form of what is approved. The redeeming side derives the same
 * object from what it is asked to do and compares hashes. Keys and order are
 * the scheme the ssh-relay Worker and the op-write broker hash; field order is
 * byte order on the label so the hash matches across lanes. `item` is added
 * for updates, `websites` and `targets` when present (sorted).
 */
export function canonicalDeclaration(d) {
  const fields = (Array.isArray(d?.fields) ? d.fields : [])
    .map((f) => ({ label: String(f?.label ?? ""), type: String(f?.type ?? "") }))
    .sort((a, b) => (a.label < b.label ? -1 : a.label > b.label ? 1 : 0));
  const out = {
    action: String(d?.action ?? ""),
    vault: String(d?.vault ?? ""),
    category: String(d?.category ?? ""),
    title: String(d?.title ?? ""),
    fields,
  };
  if (out.action === "update") out.item = String(d?.item ?? "");
  if (Array.isArray(d?.websites) && d.websites.length) out.websites = d.websites.map(String).sort();
  if (Array.isArray(d?.targets) && d.targets.length) out.targets = d.targets.map(String).sort();
  return out;
}

/** Stable hash of a declaration: sha256 of the canonical JSON. */
export async function declarationHash(d) {
  return sha256Full(JSON.stringify(canonicalDeclaration(d)));
}

/**
 * Validate a declaration against a ruleset. Returns
 * `{ ok: true, declaration }` (the canonical form) or `{ ok: false, why }`.
 *
 * `rules` = { kind, actions, categories, fieldTypes, labelPattern, maxTitle,
 * maxFields, allowTargets? }. The op-write ruleset in docs/approvals.md is the
 * worked example; its refusal strings are the ones this emits.
 */
export function validateDeclaration(raw, rules = {}) {
  const actions = Array.isArray(rules.actions) && rules.actions.length ? rules.actions : ["create", "update"];
  const maxTitle = Number(rules.maxTitle ?? 100);
  const maxFields = Number(rules.maxFields ?? 20);
  if (raw === null || typeof raw !== "object") return { ok: false, why: "declaration must be an object" };
  const d = canonicalDeclaration(raw);
  if (!actions.includes(d.action)) return { ok: false, why: `action must be ${actions.join(" or ")}` };
  if (d.action === "update" && !ITEM_ID.test(d.item)) return { ok: false, why: "update needs an item id" };
  if (!Array.isArray(rules.categories) || !rules.categories.includes(d.category)) {
    return { ok: false, why: `category must be one of ${(rules.categories ?? []).join(", ")}` };
  }
  if (!printable(d.title, maxTitle)) return { ok: false, why: `title must be 1-${maxTitle} plain characters` };
  if (d.fields.length < 1 || d.fields.length > maxFields) return { ok: false, why: `1-${maxFields} fields` };
  const seen = new Set();
  for (const f of d.fields) {
    const labelPattern = rules.labelPattern ?? LABEL;
    if (!labelPattern.test(f.label)) return { ok: false, why: `bad field label "${f.label}"` };
    if (!Array.isArray(rules.fieldTypes) || !rules.fieldTypes.includes(f.type)) {
      return { ok: false, why: `bad field type for "${f.label}"` };
    }
    // The broker stores each label under fieldId(label); two labels with one id
    // would overwrite each other.
    const id = fieldId(f.label);
    if (seen.has(id)) {
      return { ok: false, why: `duplicate field "${f.label}" (labels must differ by more than case or punctuation)` };
    }
    seen.add(id);
  }
  if (d.action === "update" && d.websites) return { ok: false, why: "websites can only be set on create" };
  for (const u of d.websites || []) {
    // No Slack mrkdwn characters: websites are shown on the approval card.
    if (!WEBSITE.test(u) || u.length > 200) return { ok: false, why: `bad website ${u}` };
  }
  if (Array.isArray(rules.allowTargets)) {
    for (const t of d.targets || []) {
      if (!rules.allowTargets.includes(t)) return { ok: false, why: `bad target ${t}` };
    }
  }
  return { ok: true, declaration: d };
}

/** The status a requester should see, including expiry of stale records. */
export function effectiveStatus(rec, now = Date.now()) {
  if (rec?.status === "pending" && tsOf(rec.at) < now - PENDING_MS) return "expired";
  if (rec?.status === "approved" && tsOf(rec.until) <= now) return "expired";
  return rec?.status;
}

/** Clock line for the card: "3:45 PM UTC" and friends. */
export function ctTime(ms, cfg = {}) {
  const c = { ...DEFAULTS, ...cfg };
  const t = tsOf(ms);
  return (
    new Date(Number.isFinite(t) ? t : Date.now()).toLocaleTimeString("en-US", {
      timeZone: c.timezone,
      hour: "numeric",
      minute: "2-digit",
    }) + " " + c.timezoneLabel
  );
}

/**
 * The request card: what an approver sees in Slack. `rec` carries
 * { key, requester, subject, command, reason, session, ip, at } for a windowed
 * grant or { id, ... } for a single-use grant (the button value is
 * `rec.key || rec.id`).
 */
export function requestCard(cfg = {}, rec = {}) {
  const c = { ...DEFAULTS, ...cfg };
  const noun = c.actionNoun || c.brand;
  const value = rec.key || rec.id || "";
  const prefix = c.actionPrefix || "";
  const confirm =
    c.confirmTitle || c.confirmText
      ? {
          title: { type: "plain_text", text: String(c.confirmTitle ?? "Approve this request?") },
          text: { type: "mrkdwn", text: String(c.confirmText ?? "") },
          confirm: { type: "plain_text", text: "Approve" },
          deny: { type: "plain_text", text: "Cancel" },
        }
      : undefined;
  const command = String(rec.command ?? "").replace(/`/g, "'");
  return {
    channel: c.channel,
    username: `${c.usernamePrefix ?? c.brand} · ${rec.requester}`.slice(0, 80),
    icon_emoji: c.iconEmoji,
    text: `${rec.requester} asks: ${command} on ${rec.subject} (${rec.reason})`,
    blocks: [
      header(`🔐 ${noun} requested`),
      fieldsSection([
        ["Requester", rec.requester],
        [c.subjectLabel ?? "Subject", rec.subject],
        ["Window", `${c.grantMinutes} min from approval`],
        ["Requested", ctTime(rec.at, c)],
        ["Session", `\`${rec.session}\``],
        ["Source IP", rec.ip],
      ]),
      textSection(`*Request/Command*\n\`\`\`${command}\`\`\``),
      textSection(`*Reason*\n>${rec.reason}`),
      actionsRow([
        button({
          text: `${c.approveLabel} ${c.grantMinutes} min`,
          actionId: `${prefix}approve`,
          value,
          style: "primary",
          confirm,
        }),
        button({ text: c.denyLabel, actionId: `${prefix}deny`, value, style: "danger" }),
      ]),
      contextLine(c.footer),
    ],
  };
}

function decisionHeader(cfg, approve) {
  const noun = cfg.actionNoun || cfg.brand;
  return approve ? `🔓 ${noun} approved` : `🔒 ${noun} denied`;
}

function threadIdentity(cfg) {
  return { username: cfg.usernamePrefix ?? cfg.brand, icon_emoji: cfg.iconEmoji };
}

/**
 * One approval state machine over injected storage and Slack. Records:
 *
 *   grant:<key>    until (ms) of a live windowed grant
 *   pending:<key>  { at, ok } of the last request for a key
 *   msg:<key>      { channel, ts } of the request card for a key
 *   aa:<id>        a single-use grant record (see docs/approvals.md)
 *   conn:<conn>    a connection record (openConn), receipts attach here
 */
export class ApprovalCore {
  constructor({ storage, slack, cfg = {} } = {}) {
    this.storage = storage;
    this.slack = slack;
    this.cfg = { ...DEFAULTS, ...cfg };
    this.cfg.usernamePrefix = cfg.usernamePrefix ?? this.cfg.brand;
  }

  /**
   * Windowed grant for `key` (subject + declared command). Returns
   * `{ granted: true, until }` for a live grant, `{ granted: false, pending:
   * true }` while the last request is younger than `cfg.pendingMs`, else posts
   * the card and returns `{ granted: false, requested }`.
   */
  async windowed({ key, subject, command, reason, requester, session, ip } = {}) {
    const now = Date.now();
    const k = String(key ?? "");
    const until = (await this.storage.get(`grant:${k}`)) || 0;
    if (until > now) return { granted: true, until };
    const pending = await this.storage.get(`pending:${k}`);
    if (pending && pending.at > now - this.cfg.pendingMs) return { granted: false, pending: true };
    const rec = { key: k, requester, subject, command, reason, session, ip, at: now };
    const msg = await this.slack("chat.postMessage", requestCard(this.cfg, rec));
    await this.storage.put(`pending:${k}`, { at: now, ok: Boolean(msg.ok) });
    if (msg.ok) await this.storage.put(`msg:${k}`, { channel: msg.channel, ts: msg.ts });
    return { granted: false, requested: Boolean(msg.ok) };
  }

  /**
   * Single-use grant over one declaration + session nonce. Returns
   * `{ id, requested, minutes }`, or `{ ok: false, why }` when the declaration
   * is refused. The card and the record carry names and shapes only.
   */
  async single({ declaration, nonceHash, reason, requester, session, ip } = {}) {
    const now = Date.now();
    const minutes = Number(this.cfg.grantMinutes) || DEFAULTS.grantMinutes;
    const checked = validateDeclaration(declaration, this.cfg.rules ?? {});
    if (!checked.ok) return { ok: false, why: checked.why };
    if (!isHex64(String(nonceHash ?? ""))) return { ok: false, why: "bad nonce hash" };
    const d = checked.declaration;
    const id = randomId();
    const rec = {
      kind: this.cfg.rules?.kind,
      declaration: d,
      dhash: await declarationHash(d),
      nonceHash,
      status: "pending",
      at: now,
      until: 0,
      requester,
      session,
      reason,
      ip,
      msg: null,
      events: [],
      result: null,
    };
    const cardRec = {
      id,
      requester,
      subject: d.title,
      command: `${d.action} ${d.category}: ${d.fields.map((f) => `${f.label} (${f.type})`).join(", ")}`,
      reason,
      session,
      ip,
      at: now,
    };
    const msg = await this.slack("chat.postMessage", requestCard(this.cfg, cardRec));
    if (msg.ok) rec.msg = { channel: msg.channel, ts: msg.ts };
    await this.storage.put(`aa:${id}`, rec);
    await this.prune(now);
    return { id, requested: Boolean(msg.ok), minutes };
  }

  /**
   * Approve or deny, by windowed `key` or single-use `id`. Deny clears the
   * grant (and the pending request); approve opens `cfg.grantMinutes` from
   * now. A single-use request is decided once: `{ error: "request is <st>" }`
   * otherwise. Returns `{ status, until }`.
   */
  async decide({ id, key, approve, user } = {}) {
    const now = Date.now();
    const minutes = Number(this.cfg.grantMinutes) || DEFAULTS.grantMinutes;
    if (id !== undefined && id !== null) {
      const rec = await this.storage.get(`aa:${String(id)}`);
      if (!rec) return { error: "unknown request" };
      const st = effectiveStatus(rec, now);
      if (st !== "pending") return { error: `request is ${st}`, status: rec.status, until: rec.until };
      rec.status = approve ? "approved" : "denied";
      rec.until = approve ? now + minutes * 60 * 1000 : 0;
      rec.decidedBy = user ?? null;
      await this.storage.put(`aa:${String(id)}`, rec);
      return { status: rec.status, until: rec.until };
    }
    const k = String(key ?? "");
    await this.storage.delete(`pending:${k}`);
    if (!approve) {
      await this.storage.delete(`grant:${k}`);
      return { status: "denied", until: 0 };
    }
    const until = now + minutes * 60 * 1000;
    await this.storage.put(`grant:${k}`, until);
    return { status: "approved", until };
  }

  /** `{ status, until }` for a single-use request, `{ status: "unknown" }` otherwise. */
  async status({ id } = {}) {
    const rec = await this.storage.get(`aa:${String(id ?? "")}`);
    if (!rec) return { status: "unknown" };
    return { status: effectiveStatus(rec), until: rec.until };
  }

  /**
   * Consume a single-use grant once. `{ ok: true, declaration, requester,
   * session, decidedBy }` or `{ ok: false, why }` with the refusal strings:
   * "unknown request", "request is <status>", "wrong session",
   * "submitted item does not match what was approved".
   */
  async redeem({ id, nonceHash, dhash } = {}) {
    const now = Date.now();
    const rec = await this.storage.get(`aa:${String(id ?? "")}`);
    if (!rec) return { ok: false, why: "unknown request" };
    const st = effectiveStatus(rec, now);
    if (st !== "approved") return { ok: false, why: `request is ${st}` };
    if (!isHex64(String(nonceHash ?? "")) || nonceHash !== rec.nonceHash) return { ok: false, why: "wrong session" };
    if (dhash !== rec.dhash) return { ok: false, why: "submitted item does not match what was approved" };
    rec.status = "used";
    rec.usedAt = now;
    await this.storage.put(`aa:${String(id)}`, rec);
    return { ok: true, declaration: rec.declaration, requester: rec.requester, session: rec.session, decidedBy: rec.decidedBy };
  }

  /**
   * Record the outcome of a single-use grant and thread it under the request
   * card: `✅ ...` or `❌ write failed: <error>`.
   */
  async result({ id, ok, item = null, error = "" } = {}) {
    const rec = await this.storage.get(`aa:${String(id ?? "")}`);
    if (!rec) return { ok: false };
    rec.result = { ok: Boolean(ok), item, error: ok ? null : String(error).slice(0, 200) };
    await this.storage.put(`aa:${String(id)}`, rec);
    if (rec.msg) {
      const text = this.cfg.resultText
        ? this.cfg.resultText(rec)
        : rec.result.ok
          ? `✅ written: *${rec.declaration.title}* is item \`${rec.result.item}\``
          : `❌ write failed: ${rec.result.error}`;
      await this.slack("chat.postMessage", { channel: rec.msg.channel, thread_ts: rec.msg.ts, text, ...threadIdentity(this.cfg) });
    }
    return { ok: true };
  }

  /**
   * Open a connection record (the phone-home side of a session):
   * `conn:<conn>` = { conn, target, command, ip, approved, key, at, events }.
   * `key` is the windowed grant key, which is how the receipt thread finds the
   * request card.
   */
  async openConn({ conn, target, command, ip, approved, key } = {}) {
    const rec = {
      conn: String(conn ?? ""),
      target,
      command,
      ip,
      approved: Boolean(approved),
      key: key ?? null,
      at: new Date().toISOString(),
      events: [],
    };
    await this.storage.put(`conn:${rec.conn}`, rec);
    await this.prune(Date.now());
    return rec;
  }

  /**
   * The stored record for an id or key, or null. Covers `aa:<id>`,
   * `conn:<conn>` and a windowed key (assembled from its `grant:`/`pending:`/
   * `msg:` entries as { key, grant, pending, msg }); a full storage key
   * (`grant:`, `pending:`, `msg:`, ...) reads that entry as stored.
   */
  async record(idOrKey) {
    const x = String(idOrKey ?? "");
    if (!x) return null;
    if (/^(aa|conn|grant|pending|msg):/.test(x)) return (await this.storage.get(x)) ?? null;
    const aa = await this.storage.get(`aa:${x}`);
    if (aa !== undefined && aa !== null) return aa;
    const cn = await this.storage.get(`conn:${x}`);
    if (cn !== undefined && cn !== null) return cn;
    const grant = await this.storage.get(`grant:${x}`);
    const pending = await this.storage.get(`pending:${x}`);
    const msg = await this.storage.get(`msg:${x}`);
    if (grant === undefined && pending === undefined && msg === undefined) return null;
    return { key: x, grant: grant ?? 0, pending: pending ?? null, msg: msg ?? null };
  }

  /**
   * Append a receipt event to a record (single-use or connection) and thread
   * the line under its request card. `event` carries { phase, at, command,
   * exit, secs, host, matched }; `matched` defaults to command equality with
   * the record's declared command. Returns the record (the caller answers
   * `{ matched }` from it), or null for an unknown id.
   */
  async attach(idOrKey, event = {}) {
    const x = String(idOrKey ?? "");
    let key = null;
    let rec = null;
    if (/^(aa|conn):/.test(x)) {
      key = x;
      rec = (await this.storage.get(x)) ?? null;
    } else {
      const aa = await this.storage.get(`aa:${x}`);
      if (aa !== undefined && aa !== null) {
        key = `aa:${x}`;
        rec = aa;
      } else {
        const cn = await this.storage.get(`conn:${x}`);
        if (cn !== undefined && cn !== null) {
          key = `conn:${x}`;
          rec = cn;
        }
      }
    }
    if (!rec) return null;
    const matched =
      typeof event.matched === "boolean" ? event.matched : !rec.command || rec.command === event.command;
    const ev = {
      phase: event.phase,
      at: event.at ?? Date.now(),
      command: event.command,
      exit: event.exit,
      secs: event.secs,
      host: event.host,
      matched,
    };
    if (!Array.isArray(rec.events)) rec.events = [];
    rec.events.push(ev);
    rec.matched = matched;
    await this.storage.put(key, rec);
    const subject = rec.subject ?? rec.target ?? rec.declaration?.title ?? "";
    const msg = rec.msg ?? (rec.key ? (await this.record(rec.key))?.msg : undefined);
    if (msg) {
      const text = this.cfg.threadText
        ? this.cfg.threadText(ev, rec)
        : !matched
          ? `⚠️ ${subject} reported \`${ev.command}\`, which is not what was declared`
          : ev.phase === "start"
            ? `▶️ ${subject} confirmed start: \`${ev.command}\``
            : `${ev.exit === 0 ? "✅" : "❌"} ${subject} finished: exit ${ev.exit} in ${ev.secs}s`;
      await this.slack("chat.postMessage", { channel: msg.channel, thread_ts: msg.ts, text, ...threadIdentity(this.cfg) });
    }
    return rec;
  }

  /**
   * Slack button click: route by action_id prefix (the shared-URL router key),
   * allowlist the approver, record the decision and stamp the card. A user
   * outside `approvers` is logged (`approval_refused`) and nothing is decided.
   */
  async handleClick(payload, action, { approvers = this.cfg.approvers } = {}) {
    const cfg = this.cfg;
    const onDecide = async () => {
      const user = payload?.user?.id;
      const value = String(action?.value ?? "");
      if (!(approvers || []).includes(user)) {
        console.log(JSON.stringify({ event: "approval_refused", user, value }));
        return { handled: false };
      }
      const approve = String(action?.action_id ?? "") === `${cfg.actionPrefix || ""}approve`;
      const res = await this.decide({ ...(isId(value) ? { id: value } : { key: value }), approve, user });
      if (res.error) return { handled: false, error: res.error };
      const blocks = decisionBlocks(payload?.message?.blocks, {
        headerText: decisionHeader(cfg, approve),
        line: approve
          ? `🔓 *Approved* by <@${user}> · until *${ctTime(res.until, cfg)}*`
          : `🔒 *Denied* by <@${user}>`,
      });
      await this.slack("chat.update", {
        channel: payload?.channel?.id,
        ts: payload?.message?.ts,
        text: approve
          ? `${cfg.actionNoun || cfg.brand} approved until ${ctTime(res.until, cfg)}.`
          : `${cfg.actionNoun || cfg.brand} denied.`,
        blocks,
      });
      return { handled: true, ...res };
    };
    const handler = routeAction(String(action?.action_id ?? ""), [[cfg.actionPrefix || "", onDecide]]);
    if (!handler) return { handled: false };
    return handler();
  }

  /**
   * The Durable Object style router: JSON in, JSON out over
   * /check | /decide | /status | /redeem | /result | /attach, 404 "not found"
   * otherwise, so a Worker can expose this directly.
   */
  async fetch(request) {
    const url = new URL(request.url);
    const body = await request.json();
    switch (url.pathname) {
      case "/check":
        return Response.json(await this.windowed(body));
      case "/decide":
        return Response.json(await this.decide(body));
      case "/status":
        return Response.json(await this.status(body));
      case "/redeem":
        return Response.json(await this.redeem(body));
      case "/result":
        return Response.json(await this.result(body));
      case "/attach": {
        const rec = await this.attach(body.id, body.event);
        return rec ? Response.json(rec) : new Response("not found", { status: 404 });
      }
      default:
        return new Response("not found", { status: 404 });
    }
  }

  /** Drop stale records: connections after 24 h, single-use after 7 days. */
  async prune(now = Date.now()) {
    const windows = [
      ["conn:", now - 24 * 3600 * 1000],
      ["aa:", now - 7 * 24 * 3600 * 1000],
    ];
    for (const [prefix, before] of windows) {
      const old = await this.storage.list({ prefix, limit: 200 });
      for (const [k, v] of old) if (tsOf(v?.at) < before) await this.storage.delete(k);
    }
  }
}
