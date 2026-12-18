/**
 * Fixtures for driving a bot's interactivity endpoint offline: form bodies in
 * the shape Slack posts, signed the way Slack signs them.
 */
import { signRequest } from "../lib/sign.js";

/** The `payload=` form body of a `block_actions` interactivity post. */
export function interactivityBody({
  userId = "U1",
  actionId,
  value = "",
  channelId = "C1",
  messageTs = "1",
  blocks = [],
} = {}) {
  const payload = {
    type: "block_actions",
    user: { id: userId },
    channel: { id: channelId },
    message: { ts: messageTs, blocks },
    actions: [{ action_id: actionId, value }],
  };
  return new URLSearchParams({ payload: JSON.stringify(payload) }).toString();
}

/** Sign a raw body with `secret`: `{ headers, body }`, ready to POST. */
export async function signedPost(secret, body, ts = Math.floor(Date.now() / 1000)) {
  return { headers: await signRequest(secret, body, ts), body };
}
