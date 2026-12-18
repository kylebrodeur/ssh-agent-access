/**
 * The Slack Web API client in its smallest useful form.
 * Zero dependencies: fetch only, so it runs under node >= 20 and in
 * Cloudflare Workers.
 */

/**
 * Build `async (method, payload)` -> the parsed JSON `data`.
 *
 * Errors are logged, never thrown: Slack answers 200 OK with `ok: false` and
 * an `error` string, and most callers want the `data` (and its `error`) rather
 * than an exception. The log line is one JSON object per line with the event
 * name `slack_error`, so a log pipeline can pick it up.
 *
 * `token` is read by the caller from its own secret source and never logged.
 */
export function makeSlackApi({ token, fetchImpl = fetch, base = "https://slack.com/api" }) {
  return async (method, payload) => {
    const res = await fetchImpl(`${base}/${method}`, {
      method: "POST",
      headers: {
        "content-type": "application/json; charset=utf-8",
        authorization: `Bearer ${token}`,
      },
      body: JSON.stringify(payload ?? {}),
    });
    const data = await res.json();
    if (!data.ok) {
      console.log(JSON.stringify({ event: "slack_error", method, error: data.error }));
    }
    return data;
  };
}

/**
 * Resolve a user id (or an existing channel id) to the channel to post in.
 *
 * Gotcha: posting to a user id routes the message through Slackbot, which
 * means no custom name or icon and threads get lost. Resolve to the DM channel
 * id first (open it once with conversations.open and keep the id).
 */
export async function openDmChannel(api, userIdOrChannel) {
  if (/^[CDG]/.test(userIdOrChannel)) return userIdOrChannel;
  const data = await api("conversations.open", { users: userIdOrChannel });
  return data.channel.id;
}
