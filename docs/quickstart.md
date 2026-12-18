# Quickstart: SSH from a cloud session

Who this is for: anyone (or any agent thread) that needs a shell on dev,
staging or live without a laptop. Full system reference: `docs/SYSTEM.md`.

## 1. Set up the session

In repos with the plugin `ssh-agent-access` turned on, a cloud session sets
itself up at start; skip to step 2. Anywhere else, run this once (about 20
seconds), from the release archive:

```bash
sh setup/install.sh <site.env>
```

The setup reads nothing secret: the relay token is read per connection by
the site's `TOKEN_CMD` and the key by `KEY_CMD` (straight into a session
ssh-agent), so nothing needs pasting.

## 2. Run commands

```bash
ssh-remote demo dev -- uptime
ssh-remote demo staging -- df -h
```

Each command prints its output, then a receipt from the target, for example
`dev receipt: start, end exit 0 in 1s on host-a, matches declared command`.

## 3. Live (approval targets)

```bash
SSH_RELAY_REQUESTER="agent · <thread title>" \
SSH_RELAY_REASON="why you need it, one line" \
  ssh-remote demo live -- uptime
```

- The first try is refused, and the approvers get an "Agent Access" request
  in Slack. Say so in the thread, then retry after Approve. The approval
  covers that exact command for the configured window.
- Only commands in `worker/rules.json` are allowed on live. These are
  read-mostly commands plus ops scripts with `--dry-run` or `--save-only`.
  Chained commands (`;`, `|`, `&&`) are refused. If you need a new command,
  change rules.json in a PR.
- Start and finish lines post under the approval in Slack.

## 4. Gotchas

- WP Engine targets: 5 connections per user, 10-minute session timeout,
  `scp -O`, only `~/sites/<install>/` persists. The gateway re-splits quoted
  commands, so pipes inside quotes break. Run simple commands, or write a
  script into `_wpeprivate/`.
- The client pings every 30 s (idle WebSockets drop at about 100 s), and a
  Workers runtime update can still end a connection after 20 minutes: make
  long jobs resumable.
- With the plugin on, plain `ssh` to a protected target is blocked: use
  `ssh-remote`. `scp -O`/`rsync` work on non-live targets, not on live. Keys
  are never written to disk (generate new ones in your secret manager). For
  a one-off a person approved, set `SSH_GUARD_OFF=1` and say why in the
  thread.
- If something breaks, see section 9 of `docs/SYSTEM.md`. Kill switch: remove
  the Worker secret `RELAY_TOKEN`.

## 5. What still needs a human

- Approving live access (Slack).
- Merges into main and production deploys.
- New allow-list rules for live (a PR to the deployed `rules.json` and a
  redeploy).
- Anything in the live test checklist of `docs/SYSTEM.md` (deploy, real ssh).
