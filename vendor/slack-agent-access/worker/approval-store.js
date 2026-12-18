/**
 * The Durable Object wrapper: bind `ApprovalStore` to storage, the Slack bot
 * token and the site config, and delegate to the core. The constructor's third
 * argument (`deps`) is the only test seam: `{ slackApi }` replaces the real
 * client.
 */
import { ApprovalCore } from "../lib/approvals.js";
import { makeSlackApi } from "../vendor/slack-bot-kit/lib/api.js";

export class ApprovalStore {
  constructor(state, env, deps = {}) {
    this.state = state;
    this.env = env;
    this.deps = deps;
  }

  /** The core this wrapper delegates to (shared by fetch and the methods). */
  core() {
    return new ApprovalCore({
      storage: this.state.storage,
      slack: this.deps.slackApi || makeSlackApi({ token: this.env.SLACK_BOT_TOKEN }),
      cfg: cfgFromEnv(this.env),
    });
  }

  async fetch(request) {
    return this.core().fetch(request);
  }

  // The core's method surface, delegated. A Durable Object stub only
  // forwards fetch() over the wire, so a Worker in the same isolate calls
  // these directly; a remote consumer uses fetch() instead.
  windowed(args) {
    return this.core().windowed(args);
  }

  single(args) {
    return this.core().single(args);
  }

  decide(args) {
    return this.core().decide(args);
  }

  status(args) {
    return this.core().status(args);
  }

  redeem(args) {
    return this.core().redeem(args);
  }

  result(args) {
    return this.core().result(args);
  }

  attach(idOrKey, event) {
    return this.core().attach(idOrKey, event);
  }

  handleClick(payload, action, opts) {
    return this.core().handleClick(payload, action, opts);
  }

  record(idOrKey) {
    return this.core().record(idOrKey);
  }

  openConn(args) {
    return this.core().openConn(args);
  }

  prune(now) {
    return this.core().prune(now);
  }
}

/** The site config: env vars to core cfg. Missing keys keep their defaults. */
export function cfgFromEnv(env = {}) {
  const cfg = {};
  if (env.APPROVAL_CHANNEL !== undefined) cfg.channel = env.APPROVAL_CHANNEL;
  if (env.APPROVERS !== undefined) {
    cfg.approvers = String(env.APPROVERS)
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
  }
  if (env.GRANT_MINUTES !== undefined) cfg.grantMinutes = Number(env.GRANT_MINUTES);
  if (env.APPROVAL_TIMEZONE !== undefined) cfg.timezone = env.APPROVAL_TIMEZONE;
  if (env.APPROVAL_TIMEZONE_LABEL !== undefined) cfg.timezoneLabel = env.APPROVAL_TIMEZONE_LABEL;
  if (env.ACTION_PREFIX !== undefined) cfg.actionPrefix = env.ACTION_PREFIX;
  if (env.BRAND !== undefined) cfg.brand = env.BRAND;
  if (env.FOOTER !== undefined) cfg.footer = env.FOOTER;
  if (env.SUBJECT_LABEL !== undefined) cfg.subjectLabel = env.SUBJECT_LABEL;
  if (env.CONFIRM_TITLE !== undefined) cfg.confirmTitle = env.CONFIRM_TITLE;
  if (env.CONFIRM_TEXT !== undefined) cfg.confirmText = env.CONFIRM_TEXT;
  return cfg;
}
