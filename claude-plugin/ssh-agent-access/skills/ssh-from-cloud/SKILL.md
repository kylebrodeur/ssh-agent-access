---
name: ssh-from-cloud
description: Use when a cloud session needs SSH or a shell on your targets via the ssh-relay: setup, ssh-remote, live Slack approval, receipts, keys.
---

# SSH from a cloud session

Cloud sessions cannot open port 22. The ssh-relay (a small Cloudflare Worker
at `/ssh/*`) carries SSH over HTTPS: the session's own ssh runs as usual, an
ssh ProxyCommand moves the bytes, and the Worker opens the real TCP
connection to the target's SSH host. Full reference: `docs/SYSTEM.md` in the
ssh-agent-access repo.

This plugin's SessionStart hook installs the client for you in cloud
sessions. Its PreToolUse guard sends target SSH through `ssh-remote` and
refuses to write private keys to disk.

## 1. Setup (only if the session hook said it failed)

```bash
sh setup/install.sh <site.env>
```

(unpack the release archive first, or set `RELEASE_REPO` in the site env so
the hook can fetch the pieces). The relay token is read per connection by the
site's `TOKEN_CMD`, and the key by `KEY_CMD`, straight into a session
ssh-agent. Nothing is written to disk.

## 2. Run commands with ssh-remote

```bash
ssh-remote demo dev -- uptime
ssh-remote demo staging -- df -h
```

Each run prints the output, then the target's receipt (start, end, exit code,
matches declared command), for example:

```
dev receipt: start, end exit 0 in 1s on host-a, matches declared command
```

If the helper is missing, ssh-remote reinstalls it and retries once.

Plain `ssh <target>@<host>` is blocked by the guard for protected targets: it
gives no receipt. `scp -O` / `rsync` to non-live targets are allowed; to live
targets they are blocked.

## 3. Approval targets (live)

```bash
SSH_RELAY_REQUESTER="agent · <thread title>" \
SSH_RELAY_REASON="<one line why>" \
  ssh-remote demo live -- uptime
```

- The first try is refused, and the approvers get an "Agent Access" request
  in Slack. Say so in the thread, then retry after Approve. A grant covers
  that exact command for the configured window.
- Only commands in `worker/rules.json` are allowed on live. Chained commands
  (`; | && $( )`) are refused. To allow a new command, change rules.json in a
  PR and redeploy the Worker.
- Start and finish lines post in the Slack thread under the approval.

## 4. Keys and logins

- Never write a private key to a file. Pipe it into `ssh-add` (that is what
  `ssh-agent-load` does).
- New keys are generated in your secret manager, never with `ssh-keygen` on
  disk.
- Refer to every secret by id, never by pasting its value.

## 5. Gotchas

- WP Engine targets (if you use them): 5 connections per user, 10-minute
  session timeout, `scp -O`, only `~/sites/<install>/` persists (`_wpeprivate`
  for scripts). The gateway re-splits quoted commands; pipes inside quotes
  break. Put complex work in a script under `_wpeprivate`.
- The relay client pings every 30 s because idle WebSockets are dropped at
  about 100 s; a Workers runtime update can still end a connection after 20
  minutes, so make long jobs resumable.
- If refused with 401/403/503, read the reason the client prints.
- Kill switch: remove the Worker secret `RELAY_TOKEN`; everything answers 503.
- A human-approved one-off that the guard blocks: `SSH_GUARD_OFF=1` in the env
  (say why in the thread).

## 6. What needs a human

Live approval (Slack), merges into main, production deploys.
