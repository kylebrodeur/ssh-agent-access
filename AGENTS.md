# AGENTS.md (ssh-agent-access)

## What this tool is

SSH from cloud sessions to your own targets through a relay Worker, with
Slack approvals for live targets and receipts from the target side. One
engine (`bin/ssh-remote`), one client (`client/ssh-ws-relay.mjs`), one
target-side helper per platform (`target/`), one Worker (`worker/relay.js`).
Node for the client and tests; bash for the engines and setup; the Worker
runs on a Workers runtime with `cloudflare:sockets`.

This is the **SSH lane** of the secure-agent-access family. The family
directory holds the family map, the `agsec` CLI and the release machinery;
this repo holds the engines, so the lane has its own history, tags and
release.

**This tree ships with no site envs.** Site envs are install state: they
name real relay URLs, token commands and key commands, so they belong
outside this directory. Set `SSH_AGENT_SITES_EXTRA` to a colon-separated
list of overlay site dirs (the plugin also discovers
`./overlays/ssh-agent-access/*.env` relative to the consumer project and
`~/.config/ssh-agent-access/sites/*.env`; first match wins). Nothing in this
tree may hardcode a real host, token, vault, channel or home directory.

## Layout

- `bin/ssh-remote` - the engine. `--list` | `<site> --check` (read-only) |
  `<site> --install-helper <target>` | `<site> <target> -- <cmd...>`.
- `bin/ssh-agent-load` - the ssh `Match exec` loader: session ssh-agent,
  key piped from the site's `KEY_CMD` into `ssh-add -t`, never on disk.
- `bin/ssh-relay` - the ProxyCommand wrapper: resolves the token per
  connection via the site's `TOKEN_CMD`, then execs the client.
- `client/ssh-ws-relay.mjs` - the WebSocket relay client (RFC 6455 framing,
  `HTTPS_PROXY` CONNECT, 30 s pings).
- `setup/install.sh` - per-session installer (client + engines + helper +
  one `~/.ssh/config` marker block per site).
- `target/phone-home.sh`, `target/wpengine/phone-home.sh` - target-side
  receipt helpers ("phone-home"): start/end/exit/secs to the relay.
- `targets/_template.env` - what a site env defines.
- `worker/relay.js` - the relay Worker (routes below),
  `worker/rules.json` - declared-command policy, `worker/wrangler.template.jsonc`.
- `claude-plugin/ssh-agent-access/` - SessionStart install hook, PreToolUse
  guard (parameterized by the site env), skill `ssh-from-cloud`, guard table.
- `examples/` - a WP Engine shaped rules + site env pair, and the shared
  Slack app interactivity router.
- `tests/` - the offline suite (Worker policy and relay wiring with node
  `--test`, the engine receipt flow, the guard table). No network, no Slack,
  no ssh.

## The overlay boundary (family convention)

The engines and the Worker here are SOURCE. Site decisions never edit this
tree; they live in overlays:

```
overlays/ssh-agent-access/<site>.env   # in each consumer project
~/.config/ssh-agent-access/sites/      # per user
<any dir> via SSH_AGENT_SITES_EXTRA="dir1:dir2"
```

- **Hooks:** a site env may set `PRE_REQUEST` (sourced before the request is
  sent; non-zero refuses it), `POST_DECIDE` (sourced after the receipt;
  non-zero is logged only, the decision stands) and `POST_SETUP` (sourced by
  `setup/install.sh` after a successful install; non-zero fails the setup).
- The plugin's guard reads the same site env (first match wins) for its
  protected target names, live targets and host pattern.

## Hard rules

1. **Targets resolve server-side only.** The request never names a host or a
   port; `TARGET_TEMPLATE` builds it in the Worker from the URL's target
   name.
2. **Fail closed without `RELAY_TOKEN`** (and without a `{name}` in
   `TARGET_TEMPLATE`): 503. Deleting the secret is the kill switch.
   **No secret on disk**: `TOKEN_CMD`/`KEY_CMD` stream per use; the key goes
   only into `ssh-add -t` on a session socket.
3. **Declared-command policy is declared, not verified.** The command
   travels inside SSH, encrypted; `x-relay-command` is a declaration the
   Worker checks before opening the tunnel. Every doc keeps saying so.
4. **Approvals are signature-checked, allowlisted and scoped** per key +
   command hash for a window; deny always clears. The vendored
   `slack-agent-access` core owns the state machine; this lane never
   reimplements it.
5. **`--check` never changes state** (and prints no token or key).
6. **No site values in this tree**: placeholders only in templates and
   examples (example.com, replace-me, mydev/mystaging/mylive, all-zero ids).
7. **Prose standard** (family rule): real commands with expected output,
   errors carrying their fix, no em or en dashes, no filler words, a check
   date on factual claims.
8. **The guard is a seatbelt, not a lock.** It keeps a well-meaning agent on
   `ssh-remote` and keeps keys off disk; a hostile client can skip it. The
   real controls are server side (token, source filter, declared commands,
   approvals, receipts).

## Verification (run before declaring done)

```bash
bash tests/run-tests.sh
bin/ssh-remote --list            # empty with no sites
SSH_AGENT_SITES_EXTRA=<dir> bin/ssh-remote <site> --check
shellcheck bin/ssh-remote bin/ssh-agent-load bin/ssh-relay setup/install.sh \
  target/phone-home.sh target/wpengine/phone-home.sh tests/run-tests.sh \
  tests/ssh-remote.test.sh claude-plugin/ssh-agent-access/scripts/*.sh \
  claude-plugin/ssh-agent-access/tests/guard.test.sh
```

Expected: the suite ends `OK`; `--list` prints only site names/labels/paths;
`--check` ends `summary: all checks passed`; shellcheck prints nothing.

## Out of scope

- op-write and Agent Access grants (their own kit, the slack lane).
- The Slack stand-up tooling (`slack-bot-kit`).
- Any deploy or live publish: a deploy (`wrangler deploy`) and a real
  `ssh` through the relay are the human's action.
