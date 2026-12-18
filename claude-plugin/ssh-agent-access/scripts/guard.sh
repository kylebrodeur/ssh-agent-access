#!/usr/bin/env bash
# PreToolUse guard for SSH access and keys. Parameterized by the site env
# (TARGET_NAMES, LIVE_TARGETS, HOST_PATTERN, REMOTE_COMMAND, OWNER_ESCALATION,
# IDENTITY_PROFILE), discovered like ssh-remote: SSH_AGENT_SITES_EXTRA first,
# then the consumer project's overlay dir, then the per-user site dir.
# The guard is a seatbelt, not a lock: with no site env the name/host rules
# skip and the key rules still run. A hostile client can skip this entirely;
# the real controls are server side (relay token, source filter, declared
# commands, Slack approvals, receipts).
#  1. Bash `ssh` to a protected target must go through the remote command
#     (receipt, declared command, live approval). Plain ssh gives none of that.
#  2. scp/sftp/rsync to live targets is refused; other targets are fine.
#  3. A private key must never be written to disk: no key generation outside a
#     secret manager, no `op read` of a private key into a file, no Write/Edit
#     whose content holds a PRIVATE KEY block.
#  4. Agents never switch the cloud identity of the profile they run in (an
#     identity-switch login silently makes later agent commands run as the
#     owner). Owner work goes through the command in OWNER_ESCALATION.
# Escape hatch for a human-approved one-off: SSH_GUARD_OFF=1 in the env.
set -u
[[ "${SSH_GUARD_OFF:-0}" == 1 ]] && exit 0
input=$(cat)
tool=$(jq -r '.tool_name // empty' <<<"$input")

deny() {
  jq -n --arg r "$1" '{hookSpecificOutput:{hookEventName:"PreToolUse",permissionDecision:"deny",permissionDecisionReason:$r}}'
  exit 0
}

# Site env discovery (first match wins).
site_env=""
for d in ${SSH_AGENT_SITES_EXTRA:-} "$PWD/overlays/ssh-agent-access" "${HOME}/.config/ssh-agent-access/sites"; do
  [ -n "$d" ] || continue
  d="${d/#\~/$HOME}"
  for f in "$d"/*.env; do
    [ -f "$f" ] || continue
    site_env="$f"
    break 2
  done
done
if [[ -n "$site_env" ]]; then
  # shellcheck disable=SC1090
  . "$site_env"
fi

key_block='-----BEGIN ([A-Z]+ )?PRIVATE KEY-----'

case "$tool" in
  Write|Edit|MultiEdit)
    body=$(jq -r '[.tool_input.content, .tool_input.new_string, (.tool_input.edits // [] | .[].new_string)] | map(select(. != null)) | join("\n")' <<<"$input")
    if grep -Eq -- "$key_block" <<<"$body"; then
      deny "ssh-agent-access: this would write a private key to a file. Keys live only in your secret manager and a session ssh-agent (ssh-agent-load). Reference the key by its id instead."
    fi
    exit 0 ;;
  Bash) ;;
  *) exit 0 ;;
esac

cmd=$(jq -r '.tool_input.command // empty' <<<"$input")
[[ -z "$cmd" ]] && exit 0

# Command position: start of line or after ; & | ( ` , optionally behind env
# assignments, timeout N, sudo or command. Quoted text (commit messages) is not.
lead='(^|[;&|(`])[[:space:]]*(([A-Za-z_][A-Za-z0-9_]*=[^[:space:]]*|timeout[[:space:]]+[0-9]+[smh]?|command|exec)[[:space:]]+)*'

remote="${REMOTE_COMMAND:-ssh-remote}"
names="${TARGET_NAMES:-}"
if [[ -n "$names" || -n "${HOST_PATTERN:-}" ]]; then
  names_a="$(printf '%s' "$names" | tr -d '[:space:]' | tr ',' '|')"
  alts=""
  [[ -n "$names_a" ]] && alts="${names_a}@"
  [[ -n "${HOST_PATTERN:-}" ]] && alts="${alts:+$alts|}${HOST_PATTERN}"
  wpe="(${alts})"
  # 1. ssh to a protected host outside the remote command (it and the relay
  #    client call ssh themselves).
  if grep -Eq "${lead}ssh[[:space:]]" <<<"$cmd" && grep -Eq "$wpe" <<<"$cmd" \
     && ! grep -Eq "${lead}${remote}[[:space:]]" <<<"$cmd"; then
    deny "ssh-agent-access: run target commands with ${remote} <site> <target> -- <cmd> (it declares the command, prints the target's receipt, and handles live approval)"
  fi
  # 2. file copy to/from live targets.
  if [[ -n "${LIVE_TARGETS:-}" ]]; then
    live_a="$(printf '%s' "$LIVE_TARGETS" | tr -d '[:space:]' | tr ',' '|')"
    if grep -Eq "${lead}(scp|sftp|rsync)[[:space:]]" <<<"$cmd" && grep -Eq "(${live_a})(@|\.${HOST_PATTERN:-.*})" <<<"$cmd"; then
      deny "ssh-agent-access: file copies to or from live are refused"
    fi
  fi
fi

# 3a. generating a key pair on disk.
if grep -Eq "${lead}ssh-keygen[[:space:]]" <<<"$cmd" && ! grep -Eq 'ssh-keygen[[:space:]]+(-[a-zA-Z]*[lyFR]|-E)' <<<"$cmd"; then
  deny "ssh-agent-access: do not generate SSH keys on disk; generate them in your secret manager and read them by ID"
fi

# 3b. reading a private key or private key ref into a file instead of ssh-add.
if grep -Eiq '((op[[:space:]]+read)|op-read).*private[ _]?key' <<<"$cmd"; then
  if grep -Eq '(^|[^0-9&])>[[:space:]]*[^&[:space:]]|[[:space:]]tee[[:space:]]|--out-file|[[:space:]]-o[[:space:]]' <<<"$cmd" \
     && ! grep -Eq '>[[:space:]]*/dev/null' <<<"$cmd"; then
    deny "ssh-agent-access: a private key may only be piped into ssh-add (see ssh-agent-load), never written to a file"
  fi
fi

# 3c. a PRIVATE KEY block written through the shell (heredoc, echo, printf).
if grep -Eq -- "$key_block" <<<"$cmd"; then
  deny "ssh-agent-access: this command contains a private key. Keys live only in your secret manager and a session ssh-agent"
fi

# 4. switching the cloud identity (login, account, configuration, SA key
#    activation).
gauth='gcloud[[:space:]]+(auth[[:space:]]+(login|application-default[[:space:]]+login|activate-service-account)|config[[:space:]]+(set[[:space:]]+(core/)?account|configurations[[:space:]]+activate))'
if grep -Eq "${lead}${gauth}" <<<"$cmd"; then
  if [[ -n "${OWNER_ESCALATION:-}" ]] && grep -Eq "${OWNER_ESCALATION}" <<<"$cmd"; then
    exit 0
  fi
  deny "ssh-agent-access: agents do not change the cloud identity${IDENTITY_PROFILE:+ ($IDENTITY_PROFILE)}"
fi

exit 0
