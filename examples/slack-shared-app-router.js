// Sharing one Slack app's interactivity URL across several Workers.
//
// A Slack app has exactly one interactivity request URL. When an existing
// app already owns that URL (another Worker, another service), approval
// clicks for this relay still arrive there first. The owner of that URL
// routes on the action_id prefix: each approval bot owns one prefix (its
// ACTION_PREFIX), so a click is dispatched to exactly one Worker over a
// service binding, and each Worker verifies Slack's signature itself.
//
// This is the generic form of that router: the prefix branch below is the
// load-bearing line. If you control the Slack app outright, give the relay
// its own interactivity URL instead and skip this file entirely.
//
// For dispatching inside one Worker, routeAction from
// slack-bot-kit/lib/interactivity.js is the same idea as an ordered
// [prefix, handler] registry.

const PATH_PREFIX = "/my-router";

async function handleRequest(request, env) {
  const url = new URL(request.url);

  if (!url.pathname.startsWith(PATH_PREFIX)) {
    return fetch(request);
  }

  const forwardedPath = url.pathname.slice(PATH_PREFIX.length) || "/";

  // The Slack app has one interactivity URL (this one). Clicks on the relay's
  // approval buttons go to the relay Worker over its service binding; it
  // verifies Slack's signature itself. Everything else continues onward.
  if (forwardedPath === "/slack/interactivity" && request.method === "POST" && env.SSH_RELAY) {
    const body = await request.text();
    let actionId = "";
    try {
      const payload = JSON.parse(new URLSearchParams(body).get("payload") || "{}");
      actionId = String(payload.actions?.[0]?.action_id || "");
    } catch {}
    const headers = new Headers(request.headers);
    if (actionId.startsWith("ssh_relay_")) {
      return env.SSH_RELAY.fetch("https://ssh-relay/ssh-relay/slack", { method: "POST", headers, body });
    }
    return fetch(`${env.UPSTREAM_ORIGIN}${forwardedPath}${url.search}`, { method: "POST", headers, body });
  }

  const originUrl = `${env.UPSTREAM_ORIGIN}${forwardedPath}${url.search}`;
  const originRequest = new Request(originUrl, {
    method: request.method,
    headers: request.headers,
    body: request.body,
    redirect: "follow",
  });

  return fetch(originRequest);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
