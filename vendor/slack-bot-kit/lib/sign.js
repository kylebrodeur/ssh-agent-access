/** Slack request signing and verification: the one canonical copy of the signature scheme. */

const enc = new TextEncoder();

/** Hex HMAC-SHA256 of `data` with `secret` (WebCrypto only: runs in node and Workers). */
export async function hmacHex(secret, data) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(data));
  return [...new Uint8Array(sig)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** Constant-time compare of two hex signature strings. */
export function timingSafeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

/** Read a header case-insensitively from a Headers, a plain object, or a getter. */
function headerValue(headers, name) {
  if (typeof headers?.get === "function") return headers.get(name) ?? headers.get(name.toLowerCase());
  for (const [k, v] of Object.entries(headers ?? {})) {
    if (k.toLowerCase() === name.toLowerCase()) return v;
  }
  return undefined;
}

/**
 * Verify a Slack request against the app signing secret.
 * The scheme is `v0=HMAC_SHA256(secret, "v0:<timestamp>:<body>")`, timestamps
 * more than 300 seconds from `nowSec` are refused (that is Slack's own
 * replay window), a non-finite timestamp is refused, and signatures are
 * compared in constant time. Returns true or false.
 */
export async function verifyRequest(secret, headers, body, nowSec = Math.floor(Date.now() / 1000)) {
  // Fail closed on a missing or empty secret: HMAC refuses a zero-length
  // key by throwing, and a verifier must answer false, never throw.
  if (typeof secret !== "string" || secret.length === 0) return false;
  const timestamp = headerValue(headers, "x-slack-request-timestamp");
  const signature = headerValue(headers, "x-slack-signature");
  if (!timestamp || !signature) return false;
  const ts = Number(timestamp);
  if (!Number.isFinite(ts)) return false;
  if (Math.abs(nowSec - ts) > 300) return false;
  const expected = `v0=${await hmacHex(secret, `v0:${ts}:${body}`)}`;
  return timingSafeEqual(expected, String(signature));
}

/**
 * Sign a request body the way Slack does. Returns the two headers Slack sends
 * (the fixture-generator side: tests post these straight at an endpoint).
 */
export async function signRequest(secret, body, ts = Math.floor(Date.now() / 1000)) {
  return {
    "x-slack-request-timestamp": String(ts),
    "x-slack-signature": `v0=${await hmacHex(secret, `v0:${ts}:${body}`)}`,
  };
}
