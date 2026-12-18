/**
 * The one interactivity front door: body cap, `payload=` parsing, signature
 * check and action_id dispatch. Every Slack app rewrites this boilerplate;
 * here it lives once.
 */
import { verifyRequest } from "./sign.js";

/**
 * Parse an `application/x-www-form-urlencoded` interactivity body and return
 * `{ payload }` or `{ error }` where error is exactly `"too large"` (over
 * `maxBytes`, default 65536) or `"bad json"` (the `payload` field is missing
 * or not valid JSON).
 */
export function parseInteractivity(rawBody, { maxBytes = 65536 } = {}) {
  const raw = typeof rawBody === "string" ? rawBody : String(rawBody ?? "");
  if (new TextEncoder().encode(raw).byteLength > maxBytes) return { error: "too large" };
  const json = new URLSearchParams(raw).get("payload");
  if (json === null) return { error: "bad json" };
  let payload;
  try {
    payload = JSON.parse(json);
  } catch {
    return { error: "bad json" };
  }
  return { payload };
}

/** Verify the Slack signature first, then parse. `{ payload }` or `{ error: "bad signature" }`. */
export async function verifyAndParse(secret, headers, rawBody, nowSec) {
  if (!(await verifyRequest(secret, headers, rawBody, nowSec))) return { error: "bad signature" };
  return parseInteractivity(rawBody);
}

/**
 * Find the handler for an action_id in an ordered array of `[prefix, handler]`
 * pairs: the first pair whose prefix is a prefix of `actionId` wins, so longer
 * prefixes must come first. A `""` prefix is the fallback. Returns the handler
 * or null.
 */
export function routeAction(actionId, registry) {
  for (const [prefix, handler] of registry) {
    if (actionId.startsWith(prefix)) return handler;
  }
  return null;
}
