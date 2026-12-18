#!/usr/bin/env bash
# Per-session installer for the ssh-relay client stack:
#
#   sh setup/install.sh <site.env path-or-name>
#
# Installs the relay client, the engines and the chosen target helper, then
# writes one idempotent marker block per site into ~/.ssh/config so plain ssh
# to the site's hosts goes through the relay and a session ssh-agent. Reads
# no key and no token; TOKEN_CMD/KEY_CMD are used later, per connection.
set -euo pipefail

site="${1:?usage: sh setup/install.sh <site.env path-or-name>}"
here="$(cd "$(dirname "$0")" && pwd)"

resolve_site() {
  local arg="$1" d f
  case "$arg" in
    */* | *.env)
      [ -f "$arg" ] && { printf '%s\n' "$arg"; return 0; }
      return 1
      ;;
  esac
  local dirs="${SSH_AGENT_SITES_EXTRA:-}:$here/../targets"
  local IFS=:
  for d in $dirs; do
    [ -n "$d" ] || continue
    d="${d/#\~/$HOME}"
    for f in "$d"/*.env; do
      [ -f "$f" ] || continue
      if [ "$(basename "$f" .env)" = "$arg" ] || grep -q "^SITE_NAME=\"$arg\"" "$f" 2>/dev/null; then
        printf '%s\n' "$f"
        return 0
      fi
    done
  done
  return 1
}

site_file="$(resolve_site "$site")" || { echo "setup: no such site: $site" >&2; exit 2; }
set -a
# shellcheck disable=SC1090
. "$site_file"
set +a
site_name="${SITE_NAME:-$(basename "$site_file" .env)}"

# Sibling sources, fetched from the release archive's repo when this tree is
# not complete (a bare install.sh run from the release).
sibling() { # <repo-relative path>
  local rel="$1" p="$here/../$1"
  if [ -f "$p" ]; then
    printf '%s\n' "$p"
    return 0
  fi
  if [ -n "${RELEASE_REPO:-}" ]; then
    gh api "repos/$RELEASE_REPO/contents/$rel?ref=${RELEASE_REF:-main}" --jq .content | base64 -d >"$TMPDIR/sibling.tmp"
    printf '%s\n' "$TMPDIR/sibling.tmp"
    return 0
  fi
  echo "setup: $rel is missing and RELEASE_REPO is not set (owner/repo); run the unpacked release archive or set it" >&2
  exit 2
}
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

if ! command -v ssh >/dev/null 2>&1; then
  apt-get install -y -q openssh-client >/dev/null 2>&1 || { apt-get update -q >/dev/null && apt-get install -y -q openssh-client >/dev/null; }
fi

bin="${HOME}/.local/bin"
share="${HOME}/.local/share/ssh-agent-access"
mkdir -p "$bin" "$share" "${HOME}/.ssh"
chmod 700 "${HOME}/.ssh"

for rel in client/ssh-ws-relay.mjs bin/ssh-remote bin/ssh-agent-load bin/ssh-relay; do
  install -m 0755 "$(sibling "$rel")" "$bin/$(basename "$rel")"
done

case "${HELPER:-generic}" in
  generic | wpengine)
    rel="target/phone-home.sh"
    [ "${HELPER}" = "wpengine" ] && rel="target/wpengine/phone-home.sh"
    install -m 0644 "$(sibling "$rel")" "$share/phone-home-${HELPER}.sh"
    ;;
  none) ;;
  *)
    echo "setup: bad helper kind ${HELPER} (generic, wpengine or none)" >&2
    exit 2
    ;;
esac

cfg="${HOME}/.ssh/config"
touch "$cfg"
chmod 600 "$cfg"
# Replace any earlier block for this site (it ends at the ProxyCommand line).
sed -i '' "/^# ssh-agent-access ${site_name}\$/,/ProxyCommand/d" "$cfg" 2>/dev/null \
  || sed -i "/^# ssh-agent-access ${site_name}\$/,/ProxyCommand/d" "$cfg"
cat >>"$cfg" <<CFG
# ssh-agent-access ${site_name}
Match host ${HOST_GLOBS:-*} exec "${bin}/ssh-agent-load ${site_file}"
    IdentityAgent ${HOME}/.ssh/ssh-agent-access.sock
    BatchMode yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
    StrictHostKeyChecking accept-new
    ProxyCommand ${bin}/ssh-relay ${site_file} %h
CFG

if [ -n "${POST_SETUP:-}" ]; then
  # shellcheck disable=SC1090
  ( . "$POST_SETUP" ) || { echo "setup: POST_SETUP hook failed" >&2; exit 1; }
fi

echo "ssh-setup: ready. Try: ssh ${USER_TEMPLATE:-\{name\}}@${TARGET_TEMPLATE:-} (fill {name} with a target name)"
