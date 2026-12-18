#!/usr/bin/env bash
# SessionStart: in a cloud session, install the ssh-relay client
# (ssh-ws-relay, ssh-remote, ssh-agent-load) if it is missing.
# Writes scripts only; no key or token is read here. Hooks never fail the
# session: every path ends in exit 0 with a note.
set -u
emit() { jq -n --arg c "$1" '{hookSpecificOutput:{hookEventName:"SessionStart",additionalContext:$c}}'; }

[[ "${CLAUDE_CODE_REMOTE:-}" == true ]] || exit 0
[[ "${SSH_AGENT_ACCESS_SETUP:-1}" == 0 ]] && exit 0

if command -v ssh-remote >/dev/null 2>&1; then
  emit "ssh-agent-access: SSH from this session goes through ssh-remote <site> <target> -- <cmd> (receipts; live targets need a Slack approval). Skill: ssh-from-cloud."
  exit 0
fi

# Site discovery, same order as ssh-remote: SSH_AGENT_SITES_EXTRA, then the
# consumer project's overlay dir, then the per-user site dir. First match wins.
site_env=""
checked=()
for d in ${SSH_AGENT_SITES_EXTRA:-} "$PWD/overlays/ssh-agent-access" "${HOME}/.config/ssh-agent-access/sites"; do
  [ -n "$d" ] || continue
  d="${d/#\~/$HOME}"
  checked+=("$d")
  for f in "$d"/*.env; do
    [ -f "$f" ] || continue
    site_env="$f"
    break 2
  done
done

if [[ -z "$site_env" ]]; then
  emit "ssh-agent-access: no site env found (checked ${checked[*]}); copy targets/_template.env to overlays/ssh-agent-access/<site>.env in this project"
  exit 0
fi

# shellcheck disable=SC1090
. "$site_env"
if [[ -n "${RELEASE_REPO:-}" ]] \
   && script=$(gh api "repos/$RELEASE_REPO/contents/setup/install.sh?ref=${RELEASE_REF:-main}" --jq .content 2>/dev/null | base64 -d 2>/dev/null) \
   && [[ -n "$script" ]] && bash -c "$script" _ "$site_env" >/dev/null 2>&1 && command -v ssh-remote >/dev/null 2>&1; then
  emit "ssh-agent-access: ssh-relay client installed. Run target commands with ssh-remote <site> <target> -- <cmd> (receipts; approval targets need a Slack approval). Skill: ssh-from-cloud."
else
  emit "ssh-agent-access: could not install the ssh-relay client at session start (needs gh and a site env); run setup/install.sh from the release archive"
fi
exit 0
