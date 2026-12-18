/**
 * A recording stand-in for a `makeSlackApi` client. Tests assert on `sent`
 * instead of reaching Slack.
 */
export function makeMockSlack() {
  const sent = [];
  const api = async (method, payload) => {
    sent.push({ method, payload, at: Date.now() });
    return { ok: true, channel: "C1", ts: String(sent.length) };
  };
  return { api, sent };
}
