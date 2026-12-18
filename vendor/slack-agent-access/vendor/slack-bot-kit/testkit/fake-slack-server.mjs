/**
 * A local fake Slack for tests: the Web API surface your bot calls and an
 * interactivity endpoint that verifies signatures exactly like Slack does
 * (and answers 401 "bad signature" for what Slack would reject).
 * Everything binds 127.0.0.1 on an ephemeral port: tests stay offline.
 */
import { createServer } from "node:http";
import { verifyAndParse } from "../lib/interactivity.js";
import { interactivityBody, signedPost } from "./fixtures.mjs";

export async function startFakeSlack({ signingSecret = "test-secret", host = "127.0.0.1" } = {}) {
  const calls = [];
  const interactivity = [];

  const server = createServer(async (req, res) => {
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks).toString("utf8");

    if (req.method === "POST" && req.url.startsWith("/api/")) {
      const method = req.url.slice("/api/".length);
      const payload = JSON.parse(body);
      calls.push({ method, payload });
      let data;
      if (method === "chat.postMessage" || method === "chat.update") {
        data = { ok: true, channel: payload.channel, ts: String(calls.length) };
      } else if (method === "conversations.open") {
        data = { ok: true, channel: { id: "D1" } };
      } else {
        data = { ok: true };
      }
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify(data));
      return;
    }

    if (req.method === "POST" && req.url === "/interactivity") {
      const result = await verifyAndParse(signingSecret, req.headers, body);
      if (result.error) {
        res.writeHead(401, { "content-type": "text/plain" });
        res.end("bad signature");
        return;
      }
      interactivity.push(result.payload);
      res.writeHead(200);
      res.end();
      return;
    }

    res.writeHead(404);
    res.end();
  });

  await new Promise((resolve) => server.listen(0, host, resolve));
  const url = `http://${host}:${server.address().port}`;

  return {
    url,
    apiBase: `${url}/api`,
    calls,
    interactivity,
    /** Round trip: build an interactivity post and send it to our own endpoint. */
    async postInteractivity(payload, opts) {
      const fields = {
        userId: payload.user?.id,
        actionId: payload.actions?.[0]?.action_id,
        value: payload.actions?.[0]?.value,
        channelId: payload.channel?.id,
        messageTs: payload.message?.ts,
        blocks: payload.message?.blocks,
        ...opts,
      };
      for (const k of Object.keys(fields)) if (fields[k] === undefined) delete fields[k];
      const signed = await signedPost(signingSecret, interactivityBody(fields), opts?.ts);
      return fetch(`${url}/interactivity`, { method: "POST", headers: signed.headers, body: signed.body });
    },
    stop() {
      return new Promise((resolve) => server.close(resolve));
    },
  };
}
