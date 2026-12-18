# Designs, not built

Two designs from the original system review, kept because the gaps they
address are real. Both are **DESIGN, not built**: nothing here exists in
this repo. Example JSON below uses placeholder names only.

## 8b. Configurable routes, environments, ports and tools (DESIGN, not built)

The ask (2026-12-14): assign a route (for example "my platform"), give it a
number of environments, allowed/denied tools, and the ports to allow and
forward on each side.

### What the relay can and cannot enforce

The relay sees TLS-terminated WebSocket frames that carry an **encrypted SSH
stream**. This table is load-bearing: what the relay cannot enforce is the
whole reason the declared-command layer is a declaration.

| Policy | Enforceable at the Worker? | Where it can be enforced |
| --- | --- | --- |
| Which route/env (target host) | Yes | Worker config, server-side only |
| Which remote port | Yes | Worker config (`connect()` target) |
| Which local port the client listens on | Client only | Client config (`--listen`), advisory |
| Who may use it, when (token, IP, approval, time window) | Yes | Worker + approval store |
| Protocol (SSH vs other) | Partly: first bytes can be checked (`SSH-2.0-` banner from the target) | Worker sniff of the first server bytes |
| Which commands/tools run | **No**: encrypted inside SSH | The target (forced commands in `authorized_keys`, where the platform allows it), a client wrapper (advisory: an agent can call `ssh` directly), or a **command broker** that holds the key and runs only allowlisted commands |

So "allowed/denied tools" is real only in two shapes: (1) on targets we
control, an `authorized_keys` `command="..."` forced command (with
`restrict`) that dispatches an allowlist; (2) a broker mode where the Worker
or a small service holds the key, terminates SSH itself, and exposes
`POST /run {route, env, tool, args}` against a per-route allowlist. Shape
(2) is how an allowlisted CI script works today; it could become a small
HTTPS service with the same allowlist, callable from cloud sessions (no
relay needed for those commands). A client-side wrapper allowlist is still
useful as a guard-rail against mistakes, but must be labelled advisory.

### Config model

One JSON document per deployment (Worker `vars` for small sets, or a
Durable Object / KV entry edited by a script for larger ones):

```jsonc
{
  "routes": {
    "my-platform": {
      "description": "my sites on managed hosting",
      "auth": { "token_secret": "RELAY_TOKEN", "source_cidrs": ["160.79.104.0/21", "153.61.208.0/20"] },
      "envs": {
        "dev":     { "host": "mydev.example.net",     "approval": "none" },
        "staging": { "host": "mystaging.example.net", "approval": "none" },
        "live":    { "host": "mylive.example.net",    "approval": { "via": "slack", "approvers": ["U00000000000"], "channel": "D00000000000", "minutes": 30 } }
      },
      "ports": [
        { "name": "ssh", "remote": 22, "local": null, "protocol": "ssh" }
      ],
      "tools": {
        "mode": "advisory",
        "allow": ["wp", "rsync", "scp", "ops/*.sh"],
        "deny": ["wp db drop", "wp db reset", "wp site empty", "rm -rf"],
        "live_overrides": { "allow": ["wp core version", "wp option get", "wp plugin list", "ops/sync.sh --dry-run"] }
      }
    },
    "example-vps": {
      "envs": { "prod": { "host": "vps.example.net", "approval": "slack" } },
      "ports": [
        { "name": "ssh", "remote": 22, "protocol": "ssh" },
        { "name": "postgres", "remote": 5432, "local": 15432, "protocol": "tcp" }
      ],
      "tools": { "mode": "forced-command", "allow": ["deploy", "logs", "psql-readonly"] }
    }
  }
}
```

URL scheme: `wss://ops.example.com/t/<route>/<env>/<port-name>`. The Worker
resolves host and remote port from config only; the request never names a
host or a port number. Approval keys become `grant:<route>/<env>`.

```mermaid
flowchart LR
  subgraph Client["Cloud session"]
    A1["ssh (ProxyCommand)"] --> C["relay client"]
    A2["psql to 127.0.0.1:15432 (--listen)"] --> C
    A3["ssh-remote wp ... (advisory tool allowlist)"] --> A1
  end
  C -->|"wss /t/route/env/port"| W["Worker: auth, route/env lookup, approval, port"]
  W -->|"host:22"| T1["Target SSH"]
  W -->|"host:5432"| T2["Target DB"]
  B["Command broker (holds key, allowlist)"] -->|"ssh, allowlisted cmd only"| T1
  Client -->|"HTTPS POST /run"| B
```

### Client changes

- `relay ssh <route> <env>` writes ssh config per route (`Host
  <env>.<route>.relay` aliases), so agents do not need to know real
  hostnames.
- `relay forward <route> <env> <port-name>` listens on the configured local
  port and opens one WebSocket per accepted TCP connection.
- `ssh-remote <route> <env> -- <command>`: runs over ssh after checking the
  route's tool policy; refuses denied commands; for live, sets the approval
  reason from the command line automatically.
- Key loading stays per route: `KEY_CMD` per route/env, loaded into the
  session agent.

### Build order (suggested)

1. Generalise the Worker: config document, `/t/<route>/<env>/<port>`,
   per-route auth and approvals; keep `/ssh/<target>` as an alias for the
   current shape.
2. Client: route-aware setup, `forward` mode, advisory `ssh-remote`.
3. Command broker for real tool enforcement on managed hosting (same
   allowlist as the CI scripts, Slack approval reused for live).
4. Package it once two different routes run on it.

## 8c. Signed handshake checked on the target (DESIGN, not built)

The ask (2026-12-15): something on the target side that reads a signed
handshake and confirms what is about to run. Facts from the WP Engine SSH
Gateway docs and tests on a dev install (checked 2026-12-17):

- Each SSH connection gets a fresh sidecar container as an unprivileged
  user: no root/sudo, 10-minute timeout, only `/sites/<env>/` persists
  (`_wpeprivate` for private scripts), 5 connections per user, lockout after
  6+ failed keys, `scp -O`. Nothing of ours can sit in front of sshd.
- Keys are ed25519 and belong to a portal user; a partial-role user reaches
  only its environments. This is the only identity WP Engine itself
  enforces.
- `ssh -o SetEnv` is not forwarded; an inline `VAR=x wp ...` assignment is.
  The gateway re-tokenizes quoted commands (pipes inside quotes break).

```mermaid
sequenceDiagram
  autonumber
  participant A as Agent (ssh-remote)
  participant W as ssh-relay Worker (Ed25519 private key)
  participant K as Slack approver
  participant G as Target gateway / sidecar
  participant P as Command guard (public key in repo)
  A->>W: /ssh/live + x-relay-command
  W->>K: approval request (live)
  K-->>W: Approve
  W-->>A: ticket = sign({target, argv, exp, nonce, requester})
  A->>G: SSH: TICKET=<ticket> <argv>
  G->>P: before_invoke hook
  P->>P: verify signature, exp, target, exact argv, unused nonce
  alt valid
    P-->>A: run + signed receipt (command, time, exit)
  else invalid / missing (enforce mode)
    P-->>A: refuse + log
  end
```

Build pieces: (1) a command guard hook in the target's app layer
(`before_invoke` style), report-only first, enforcing on live only;
(2) Worker signing key (secret) + ticket endpoint, client passes the ticket
inline; (3) a dedicated portal user (partial role) with its own key from the
secret manager. Gap: plain shell commands (`cat`, `rsync`) have no hook; only
the dedicated user limits those.
