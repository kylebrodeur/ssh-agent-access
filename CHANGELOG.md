# Changelog

## v0.1.1 (2026-12-18)

Vendor refresh only: the pins follow the kit's CLI rename to `sbk` and
the doorbell lane's v0.1.1. No relay behavior changes.

- Vendored `vendor/slack-agent-access` and `vendor/slack-bot-kit` at
  their new tags (see `VENDORED.txt`).

## v0.1.0 (2026-12-17)

First release.

The relay moved here from a private production ops repo where it has run
live since 2026-12-15; every site name, account and identifier was replaced
by scope config.

- `worker/relay.js` + `worker/rules.json`: the relay Worker (WebSocket to
  TCP pipe, declared-command policy, receipts) on the vendored
  `slack-agent-access` approval core (Durable Object `ApprovalStore`).
- `client/ssh-ws-relay.mjs`: the ProxyCommand client (no dependencies).
- `bin/ssh-remote`, `bin/ssh-agent-load`, `bin/ssh-relay`: the engines.
- `setup/install.sh`: the per-session installer.
- `target/phone-home.sh`, `target/wpengine/phone-home.sh`: target-side
  receipt helpers.
- `claude-plugin/ssh-agent-access/`: SessionStart install hook, PreToolUse
  guard (site-env parameterized), skill `ssh-from-cloud`, guard table.
- `examples/`: a WP Engine shaped rules + site env pair and the shared Slack
  app interactivity router.
- Vendored `vendor/slack-agent-access` and `vendor/slack-bot-kit` at
  v0.1.0 (see `VENDORED.txt`).
