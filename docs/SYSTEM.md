# The ssh-relay system: SSH from cloud sessions

Status: extracted from a private production deployment that has run live
since 2026-12-15. This document explains what the system is, why each piece
exists, how a request flows end to end, how it is secured and operated, and
how to port it. Read it top to bottom once; the sections after "Operating it"
are reference. Checked 2026-12-17 (platform facts below carry their sources).

## 0. The inventory: everything here

| Thing | Where | Notes |
| --- | --- | --- |
| `ssh-relay` Worker | `worker/relay.js`, `worker/wrangler.template.jsonc` | Route `*ops.example.com/ssh/*` (your zone), `workers_dev` off, observability on. |
| `ApprovalStore` Durable Object | vendored `slack-agent-access/worker/approval-store.js`, re-exported from `worker/relay.js`, binding `APPROVALS`, SQLite class, migration `v1` | Keys: `grant:<target>:<sha16(command)>`, `pending:<...>` (10 min), `msg:<...>` (Slack channel + ts of the request), `conn:<32-hex id>` (connection record + target check-ins, kept 24 h). |
| Endpoints | `GET /ssh/<target>` (WebSocket), `POST /ssh/_checkin`, `GET /ssh/_checkin/<id>` (relay token), `/ssh-relay/slack` (the click route) | Plus internal JSON routes (`/check`, `/decide`, `/click`, `/opened`, `/checkin`, `/conn`, relay token) used by the tunnel flow and the tests. |
| Declared-command rules | `worker/rules.json` | Per target `require_declared` + `allow` globs, global `deny`; shell operators refused on strict targets. |
| Client | `client/ssh-ws-relay.mjs` | ssh ProxyCommand; headers `x-relay-token`, `-reason`, `-command`, `-requester`, `-session`, `-conn`. |
| Session setup | `setup/install.sh` | Writes `~/.local/bin/ssh-ws-relay.mjs`, `ssh-relay`, `ssh-remote`, `ssh-agent-load`, the chosen helper to `~/.local/share/ssh-agent-access/`, and a `Match host` block in `~/.ssh/config` per site. Per session, nothing persistent. |
| `ssh-remote` | `bin/ssh-remote` | `ssh-remote <site> <target> -- <cmd>`: declares the command, random connection id, runs through the target helper, prints the target's receipt; reinstalls a missing helper once. `--install-helper <target>`; `SSH_REMOTE_HELPER=0` to skip. |
| Target-side helper | `target/phone-home.sh` (generic), `target/wpengine/phone-home.sh` (WP Engine shaped) | Phones home start/end (exit code, seconds, container host) to `/ssh/_checkin`; logs `phone-home.log` beside the helper. Never blocks. |
| Claude Code plugin | `claude-plugin/ssh-agent-access/` | SessionStart hook installs the client in cloud sessions; PreToolUse guard sends target `ssh` through `ssh-remote`, refuses scp/rsync to live, `ssh-keygen` key generation, `op read` of a private key into a file, any PRIVATE KEY block in Bash/Write/Edit (`SSH_GUARD_OFF=1` for an approved one-off) and cloud identity switching outside the owner-escalation command; skill `ssh-from-cloud`; tests `tests/guard.test.sh`. |
| Docs | this file; `docs/quickstart.md` (the session how-to); `docs/designs.md` (DESIGN, not built) | |

## 1. The problem

Cloud coding sessions run in a managed container whose egress is HTTPS only:
HTTP `CONNECT` on port 443, TLS re-terminated by the proxy (trust its CA via
`NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`), and raw TCP, SSH (port 22) and
non-443 ports refused. Managed hosts (WP Engine among them) are reached over
SSH, so ops tooling that speaks `ssh user@host "cmd"` stops working the
moment the session is not on somebody's laptop.

## 2. The idea

Carry the SSH byte stream inside a WebSocket over HTTPS, which the egress
proxy allows, to a small server you control outside the sandbox; that server
opens the real TCP connection to the target's SSH port.

```mermaid
flowchart LR
  subgraph Cloud["Cloud session"]
    SSH["ssh / shell scripts"] -->|stdin/stdout| PC["ssh-ws-relay<br/>(ProxyCommand, Node)"]
  end
  PC -->|"CONNECT :443, TLS (proxy CA)<br/>WebSocket upgrade"| EP["Egress proxy"]
  EP -->|"wss:// ops.example.com/ssh/&lt;target&gt;"| CF["Cloudflare edge<br/>Worker: ssh-relay"]
  CF -->|"TCP :22 (cloudflare:sockets)"| T["Target SSH host<br/>({name} from TARGET_TEMPLATE)"]
  T --> H["Target host<br/>(shell, wp-cli, files, DB)"]
```

SSH's own encryption and key authentication run end to end between the
container and the target. The Worker only moves bytes; it never sees
plaintext commands or the private key.

### Why these components (and not others)

| Choice | Why | Rejected alternatives |
| --- | --- | --- |
| WebSocket over 443 | The egress proxy passes a `CONNECT` tunnel to any allowed host and does not block the `Upgrade: websocket` inside it (verified 2026-12-10 in the source deployment: `101`, binary echo intact, survives 70 s idle). | Raw TCP / SSH on 22 (refused); tunnel clients that need their own protocol and a daemon on the target (managed hosts will not run one). |
| Cloudflare Worker as the server end | Managed hosting means no daemon on the target side, so the server end must be elsewhere. A Worker accepts WebSockets, opens outbound TCP with `connect()`, has no server to patch, and costs almost nothing. | VM + wstunnel + Caddy (patching, uptime, more credentials); Cloud Run (a container, cold starts, still a public endpoint). |
| A ~150-line own Node client | Honours `HTTPS_PROXY` and the proxy CA, dependency-free, auditable; the framing is RFC 6455 and fits in one file. | `websocat`, `wstunnel` (extra binaries to download and trust; their destination-in-JWT protocol is untested against a Worker). |
| Slack approval for live | Reachable from a phone, deliberately not silent; the approval app already has an interactivity endpoint. | Email approval (slower, needs link tokens); no live access (forces a laptop). |
| Durable Object for approval state | Grants must be shared across Worker isolates and survive redeploys; a SQLite-backed Durable Object needs only Worker deploy rights. | Workers KV (token scope); stateless signed grants (the client cannot receive a grant pushed from Slack). |

### What this is and is not, policy-wise

The WebSocket upgrade through the egress proxy works today but is not a
contract; if the session host stops passing it, this relay stops (fallbacks
in section 9). It is also, deliberately, a route around the sandbox's port
policy, which is why every layer in section 5 exists. The trade-off was
reviewed and chosen by the operator of the first deployment (2026-12-14).

## 3. Components

See the inventory (section 0) for where each piece lives. What matters at
runtime: the client (`ssh-ws-relay.mjs`) is an ssh `ProxyCommand`; the
wrapper (`ssh-relay`) resolves the relay token per connection; the loader
(`ssh-agent-load`) runs before each connection (`Match exec`) and keeps the
key in a session ssh-agent; `ssh-remote` is the declared-command front door
with receipts; the Worker checks, approves and pipes.

## 4. Flows

### 4.1 Non-approval target (no approval)

```mermaid
sequenceDiagram
  autonumber
  participant S as ssh (cloud session)
  participant C as ssh-ws-relay client
  participant P as Egress proxy
  participant W as ssh-relay Worker
  participant G as Target SSH :22
  S->>C: spawn ProxyCommand %h (dev.ssh.example.net)
  C->>C: token from TOKEN_CMD (wrapper)
  C->>P: CONNECT ops.example.com:443
  P-->>C: 200
  C->>W: TLS + GET /ssh/dev, Upgrade: websocket, x-relay-token
  W->>W: path, target allowlist, source IP in the ranges, token
  W->>G: connect({hostname:"dev.ssh.example.net", port:22})
  W-->>C: 101 Switching Protocols
  loop SSH session
    S->>C: bytes
    C->>W: binary frame (masked)
    W->>G: bytes
    G->>W: bytes
    W->>C: binary frame
    C->>S: bytes
  end
```

### 4.2 Live (Slack approval)

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent / ssh
  participant W as ssh-relay Worker
  participant D as ApprovalStore (DO)
  participant K as Slack (approval channel)
  A->>W: /ssh/live + token + x-relay-reason
  W->>D: windowed {key, subject: target, command, reason}
  alt active grant
    D-->>W: granted until T
    W-->>A: 101, SSH proceeds
  else no grant, no recent request
    D->>K: chat.postMessage (Approve 30 min / Deny)
    D-->>W: requested
    W-->>A: 403 "approval requested in Slack for live; retry once an approver approves"
  else request pending (< 10 min old)
    W-->>A: 403 "approval pending in Slack for live; retry once an approver approves"
  end
  K->>W: button click (POST interactivity, signed)
  W->>W: verify Slack signature, approver allowlist
  W->>D: handleClick (decide + card stamp)
  D-->>W: until = now + 30 min (or denied)
  A->>W: retry /ssh/live
  W->>D: windowed → granted
  W-->>A: 101, SSH proceeds
```

The Slack request is Block Kit, posted with `chat:write.customize` as
"Agent Access · <requester>" with the `:closed_lock_with_key:` icon: a
header, fields (requester, target, window, requested time, session id,
source IP), the reason as a quote, Approve (with a confirm dialog) and Deny
buttons, and a context line. After a decision the message is replaced with a
stamped header and who decided until when. The requester comes from
`SSH_RELAY_REQUESTER` (default "agent session") and the session from
`CLAUDE_CODE_SESSION_ID`.

Notes: the grant is per target, not per session; any session with the relay
token can use live during the window. Connections opened inside the window
keep running after it ends (SSH sessions are not cut). Denying clears any
grant.

## 5. Security model

```mermaid
flowchart TB
  R[Request to /ssh/&lt;target&gt;] --> P{Path /ssh/[a-z0-9]+ ?}
  P -- no --> E404[404]
  P -- yes --> I{target in ALLOWED_TARGETS<br/>or APPROVAL_TARGETS?}
  I -- no --> E403a[403 target not allowed]
  I -- yes --> IP{cf-connecting-ip in<br/>ALLOWED_SOURCE_CIDRS?}
  IP -- no --> E403b[403 source not allowed]
  IP -- yes --> T{RELAY_TOKEN set, TARGET_TEMPLATE ok<br/>and x-relay-token matches?}
  T -- unset/bad template --> E503[503 fail closed]
  T -- wrong --> E401[401]
  T -- ok --> U{Upgrade: websocket?}
  U -- no --> E426[426]
  U -- yes --> L{target needs approval?}
  L -- no --> OPEN[connect :22, pipe]
  L -- yes --> G{active Slack grant?}
  G -- no --> E403c[403 + Slack request]
  G -- yes --> OPEN
  OPEN --> K[SSH key auth at the target]
```

| Layer | Stops | Config |
| --- | --- | --- |
| Fixed targets | Using the Worker as a general TCP proxy. Only hosts `TARGET_TEMPLATE` builds on port 22 (or `TARGET_PORT`); target names match `^[a-z0-9]+$` and an allowlist. | `ALLOWED_TARGETS=dev,staging`, `APPROVAL_TARGETS=live` |
| Source IP | Callers outside the session host's published outbound ranges (for Claude Code cloud: https://platform.claude.com/docs/en/api/ip-addresses). Shared by all of that host's customers: this narrows, it does not prove. | `ALLOWED_SOURCE_CIDRS=160.79.104.0/21,153.61.208.0/20` (checked 2026-12-17) |
| Relay token | Anyone without your 256-bit token; constant-time compare; no token configured = 503. | Worker secret `RELAY_TOKEN`; client copy read per connection via the site's `TOKEN_CMD`, never on disk or in env vars |
| Slack approval (live) | Unattended or unnoticed live access. Only Slack users in `APPROVERS` can decide; Slack request signature (HMAC-SHA256, 5-minute window) verified in the Worker. | `APPROVERS`, `APPROVAL_CHANNEL` (a DM channel id, not a user id), `GRANT_MINUTES`; secrets `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET` |
| SSH key | Everything else: the target authenticates the key; the relay never holds it. | A dedicated key per agent fleet in your secret manager, read by `KEY_CMD` into a session ssh-agent for `KEY_LIFETIME` seconds; never written to disk |
| Reason text | Slack mention or formatting injection from the reason header. Control chars and `<>&*_~\`` stripped, 200 chars max. | `cleanReason()` in the vendored core |
| Logs | Audit: every open, approval needed, approve/deny, refused click is a JSON log line (Workers observability). | `observability.enabled` |

Known gaps, accepted for now:

- Host keys use `StrictHostKeyChecking accept-new` per session (the Worker
  connects by hostname to the target, so a MITM would have to sit between
  Cloudflare and the target). Pinning the host key in the setup script is a
  cheap improvement.
- Agent-side guardrails (the plugin hooks) are a seatbelt, not a lock: they
  keep a well-meaning agent on `ssh-remote` and keep keys off disk; a hostile
  client can skip them.

### Declared commands (`x-relay-command`, `rules.json`)

The relay cannot see what runs: the command travels inside SSH, encrypted
end to end between the session and the target. So the client declares it in
a header and the Worker checks the declaration against `worker/rules.json`
before it opens the socket.

- `ssh-remote <site> <target> -- <command>` sets `SSH_RELAY_COMMAND`; the
  client sends it as `x-relay-command` (plus `x-relay-requester`,
  `x-relay-session`).
- `rules.json` has per-target `require_declared` and `allow` globs, and a
  global `deny` list (deny wins). Dev and staging allow `*`; live
  (`mylive` in the example) requires a declared command and allows only
  read-mostly commands plus ops scripts with `--dry-run`/`--save-only`.
- On strict targets any shell operator (semicolon, `&`, `|`, backtick, `$`,
  `<`, `>`, backslash, `$(`) is refused, so a `*` glob cannot be used to
  chain a second command.
- The Slack request shows the declared command; a grant is keyed
  `target:sha256(command)[:16]`, so an approval covers that one command for
  `GRANT_MINUTES`, not the target.

This is **declared, not verified**: a session that holds the token and key
could declare one command and send another inside SSH. It stops mistakes and
makes approvals specific; it is not enforcement. Real enforcement has to
happen where the command runs (see `docs/designs.md`, the broker mode).

## 6. Operating it

### Use from a cloud session

```bash
sh setup/install.sh <site.env>
ssh-remote demo dev -- uptime                      # prints the target's receipt after the output
# live: declare an allow-listed command, say why, retry after approval in Slack
SSH_RELAY_REQUESTER="agent · <thread title>" SSH_RELAY_REASON="check live before promotion" \
  ssh-remote demo live -- uptime
```

Plain `ssh <target>@<host> "<cmd>"` also works at the relay (no helper
receipt; on live only with a declared command), but in repos with the plugin
the guard hook refuses it as a Bash command and points to `ssh-remote`. Ops
scripts work unchanged once `~/.ssh/config` has the block (the hook checks
the command the agent runs, not what a script calls inside).

### Deploy / change

```bash
cp worker/wrangler.template.jsonc worker/wrangler.jsonc   # fill in
wrangler deploy --config worker/wrangler.jsonc
wrangler tail ssh-relay --format pretty                   # live logs
```

| Change | How |
| --- | --- |
| Add/remove a target, approver, window | Edit `vars`, redeploy. |
| Rotate relay token | New value in your secret manager, then `wrangler secret put RELAY_TOKEN` with the same value. No client change. |
| Kill switch | `wrangler secret delete RELAY_TOKEN` (everything answers 503), or remove the route. |
| Revoke an active live grant | Press Deny on any pending request, or redeploy with `APPROVAL_TARGETS` emptied. |

### Limits to know

- Cloudflare closes idle WebSockets after about 100 s (checked 2026-12-17):
  the client pings every 30 s, ssh sets `ServerAliveInterval 30`.
- A Workers runtime update can end a connection after up to 20 minutes; long
  jobs should be resumable.
- Workers deliver binary WebSocket messages as `Blob` at the pinned
  compatibility date unless `binaryType = "arraybuffer"` is set. Without it
  every frame reached the target as 0 bytes and ssh hung after
  `SSH2_MSG_KEXINIT sent`.
- `connect()` refuses port 25 and Cloudflare IP ranges.
- One approval request per target + command per 10 minutes; retries inside
  that window get "pending". A grant covers that exact command for
  `GRANT_MINUTES`.

## 7. What you can do with it

- Run read-mostly commands on dev/staging from any cloud thread: plugin
  lists and activation, option reads, cache flushes, dry runs, user checks,
  cron checks.
- Run your own ops scripts from cloud with `--dry-run`/`--save-only` on live
  (pre-promotion checks, license checks, release steps).
- Live work with a tap from an approver's phone: read-only checks before
  promotions, emergency fixes, DB exports.
- `scp`/`rsync` over the same ProxyCommand (files to/from targets), and
  `git` over SSH if that host is added to the Worker's targets.

It does not replace: CI deploys (they keep their own key and audit trail),
REST APIs for content and platform settings (faster, narrower permissions).

## 8. Configuration reference

One row per knob (the extraction is done; every site value is config).

| Key | Where | Meaning |
| --- | --- | --- |
| `SITE_NAME` | site env | Key used on the command line. |
| `SITE_LABEL` | site env | Optional, shown in output. |
| `RELAY_URL` | site env | The relay base, trailing slash. |
| `TARGET_TEMPLATE` | site env + Worker `vars` | Host template with `{name}`; both sides must agree. |
| `TARGET_PORT` | site env + Worker `vars` | Remote port (22). |
| `USER_TEMPLATE` | site env | ssh user template (`{name}`). |
| `HOST_GLOBS` | site env | ssh `Match host` patterns for the config block. |
| `TOKEN_CMD` | site env | Prints the relay token to stdout (any secret manager). |
| `KEY_CMD`, `KEY_CMD_FALLBACK`, `KEY_LIFETIME` | site env | Key source and `ssh-add -t` lifetime; `SSH_KEY_SOURCE=fallback` picks the fallback. |
| `HELPER`, `HELPER_PATH` | site env | Which phone-home helper and where it lives on the target (`{name}` substituted). |
| `RELEASE_REPO`, `RELEASE_REF` | site env | Where `setup/install.sh` and the plugin hook may fetch siblings from. |
| `POST_SETUP`, `PRE_REQUEST`, `POST_DECIDE` | site env (overlay-only) | Sourced hooks; non-zero refuses the request / is logged only / fails the setup. |
| `TARGET_NAMES`, `LIVE_TARGETS`, `HOST_PATTERN`, `REMOTE_COMMAND`, `OWNER_ESCALATION`, `IDENTITY_PROFILE` | site env | Guard inputs for the plugin's PreToolUse hook. |
| `ALLOWED_TARGETS`, `APPROVAL_TARGETS` | Worker `vars` | Targets without and with Slack approval. |
| `ALLOWED_SOURCE_CIDRS` | Worker `vars` | Source filter (a filter, not auth). |
| `APPROVERS`, `APPROVAL_CHANNEL`, `GRANT_MINUTES` | Worker `vars` | Who decides, where the card posts, window length. |
| `APPROVAL_TIMEZONE`, `APPROVAL_TIMEZONE_LABEL` | Worker `vars` | Times on the card and its stamps. |
| `ACTION_PREFIX`, `BRAND`, `FOOTER`, `SUBJECT_LABEL` | Worker `vars` | Card identity and the shared-URL router key. |
| `RELAY_TOKEN`, `SLACK_BOT_TOKEN`, `SLACK_SIGNING_SECRET` | Worker secrets | The only secrets. |

## Live test checklist (owner-run: deploy + real ssh)

Not run by this change (deploys and live calls are the human's action):

- Binary echo through the proxy (all three WebSocket length classes).
- Idle over 100 s (the ping keeps it alive).
- 401/403/404/426/503 paths.
- Slack signature good/bad/stale; approval, retry, connect; deny clears the
  grant.
- A real `ssh <target> "true"` end to end.
- Declared-command allow/deny/operator cases against the deployed
  `rules.json`.
- Receipt start/end/exit code (a failing command must report its non-zero
  exit); helper missing, reinstall, retry; Slack thread replies land under
  the approval.

## 9. If it breaks

| Symptom | Likely cause | Check |
| --- | --- | --- |
| `relay refused: 401` | Token mismatch | Your secret manager's value vs Worker secret (rotate both). |
| `relay refused: 403 (source not allowed)` | Egress IP outside the CIDRs | Compare `cf-connecting-ip` in `wrangler tail` with the published list; update `ALLOWED_SOURCE_CIDRS`. |
| `relay refused: 403 (approval ...)` | Live, no grant | Approve in Slack, retry. |
| Hangs after `SSH2_MSG_KEXINIT sent` | Frames not reaching the target | `binaryType`; `wrangler tail` shows message sizes. |
| `proxy refused CONNECT` | Proxy policy changed | Read the session host's proxy notes; fall back below. |
| Slack buttons do nothing | Interactivity URL changed or router misrouted | `wrangler tail` on the router and the relay; the Slack app config. |

Fallbacks: CI workflows that already hold a deploy key, REST APIs, the
platform's own API, or a remote-control session on a trusted machine.
