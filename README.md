# ssh-agent-access

SSH from cloud sessions to your own targets through a small relay Worker:
a WebSocket relay over HTTPS (the one egress cloud sessions have), a
ProxyCommand client, live targets behind Slack approvals, receipts from the
target side, and keys that live only in a session ssh-agent.

- Engines: `bin/ssh-remote` (declared commands and receipts),
  `bin/ssh-agent-load` (session ssh-agent, key piped in, never on disk),
  `bin/ssh-relay` (the ProxyCommand wrapper).
- Client: `client/ssh-ws-relay.mjs` (dependency-free Node ProxyCommand).
- Setup: `setup/install.sh`, per session. Targets: `target/phone-home.sh`
  (generic) and `target/wpengine/phone-home.sh` (WP Engine shaped).
- Worker: `worker/relay.js` + `worker/rules.json` +
  `worker/wrangler.template.jsonc`.
- Claude Code plugin: `claude-plugin/ssh-agent-access/` (session setup hook,
  PreToolUse guard, skill).
- Site template: `targets/_template.env`. No site envs ship here: site envs
  are install state and live in your overlay dir.

Vendored (see `VENDORED.txt`): `vendor/slack-agent-access` (the approval
core and store) and `vendor/slack-bot-kit` (Slack signing, interactivity and
Block Kit helpers). Both pinned at tagged releases, never edited here.

```sh
bash tests/run-tests.sh
```

Part of the secure-agent-access family: the family directory holds the map,
the `agsec` CLI and the release machinery; each lane is its own repo with
its own history and tags.

MIT
