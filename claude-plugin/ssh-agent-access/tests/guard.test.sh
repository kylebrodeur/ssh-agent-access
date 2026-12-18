#!/usr/bin/env bash
# Run: bash claude-plugin/ssh-agent-access/tests/guard.test.sh
# Offline guard table: stub tools through the PreToolUse hook JSON and assert
# allow/deny per case. The fixture site env is discovered through
# SSH_AGENT_SITES_EXTRA, exactly like a consumer's overlay dir.
set -u
here=$(cd "$(dirname "$0")/.." && pwd)
fail=0
tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

cat >"$tmpdir/demo.env" <<'EOF'
SITE_NAME="demo"
TARGET_NAMES="dev,staging,live"
LIVE_TARGETS="live"
HOST_PATTERN="ssh\\.example\\.net"
REMOTE_COMMAND="ssh-remote"
OWNER_ESCALATION="as-me\\.sh"
IDENTITY_PROFILE="the agent profile"
EOF

check() { # expect(allow|deny) tool json-input-field value
  local expect=$1 tool=$2 field=$3 value=$4 out got
  out=$(jq -n --arg t "$tool" --arg f "$field" --arg v "$value" '{tool_name:$t, tool_input:{($f):$v}}' | SSH_AGENT_SITES_EXTRA="$tmpdir" bash "$here/scripts/guard.sh")
  if grep -q '"deny"' <<<"$out"; then got=deny; else got=allow; fi
  if [[ $got != "$expect" ]]; then echo "FAIL ($expect, got $got): $tool $value"; fail=1; else echo "ok   $expect: $value"; fi
}

check deny  Bash command 'ssh dev@dev.ssh.example.net wp core version'
check deny  Bash command 'timeout 60 ssh live@live.ssh.example.net ls'
check deny  Bash command 'cd /tmp && ssh -o BatchMode=yes staging@staging.ssh.example.net'
check allow Bash command 'ssh-remote demo dev -- wp core version'
check allow Bash command 'SSH_RELAY_REASON=x ssh-remote demo live -- wp core version'
check allow Bash command 'git commit -m "docs: plain ssh dev@dev.ssh.example.net gives no receipt"'
check allow Bash command 'ssh -T git@github.com'
check deny  Bash command 'scp -O x.sql live@live.ssh.example.net:sites/live/'
check allow Bash command 'scp -O x.sql dev@dev.ssh.example.net:sites/dev/'
check deny  Bash command 'ssh-keygen -t ed25519 -f /tmp/k -N ""'
check allow Bash command 'ssh-keygen -lf /tmp/k.pub'
check allow Bash command 'ssh-keygen -y -f /dev/stdin'
check deny  Bash command 'op read --no-newline "op://v/i/private key?ssh-format=openssh" > /tmp/k'
check deny  Bash command 'op read "op://v/i/private key" | tee /tmp/k'
check allow Bash command '{ op read --no-newline "op://v/i/private key?ssh-format=openssh"; echo; } | ssh-add -q -t 3600 - >/dev/null 2>&1'
# Key-block literals are quote-split so this file never contains a full key header.
keybegin='-----BEGIN OPENSSH PRI''VATE KEY-----'
keyend='-----END OPENSSH PRI''VATE KEY-----'
check deny  Bash command "printf '%s\n' \"$keybegin\" > k"
check deny  Write content "$keybegin
abc
$keyend"
check allow Write content 'ssh-ed25519 AAAAC3Nz... demo-key'
check deny  Edit new_string '-----BEGIN RSA PRI''VATE KEY-----'
check allow Read file_path '/root/.ssh/id_ed25519'
check deny  Bash command 'gcloud auth login owner@example.com'
check deny  Bash command 'CLOUDSDK_CONFIG=~/.config/gcloud-demo gcloud auth login owner@example.com --update-adc'
check deny  Bash command 'gcloud auth application-default login'
check deny  Bash command 'gcloud config set account owner@example.com'
check deny  Bash command 'cd /tmp && gcloud config configurations activate default'
check deny  Bash command 'gcloud auth activate-service-account --key-file=/tmp/k.json'
check allow Bash command 'as-me.sh gcloud auth login owner@example.com'
check allow Bash command 'gcloud auth list'
check allow Bash command 'gcloud config get account'
check allow Bash command 'git commit -m "docs: never run gcloud auth login in the agent profile"'

# With no site env discoverable the name/host rules skip and the key rules run.
check_noenv() {
  local out got
  out=$(jq -n '{tool_name:"Bash", tool_input:{command:"ssh dev@dev.ssh.example.net true"}}' | SSH_AGENT_SITES_EXTRA="$tmpdir/empty" bash "$here/scripts/guard.sh")
  if grep -q '"deny"' <<<"$out"; then got=deny; else got=allow; fi
  if [[ $got != allow ]]; then echo "FAIL (allow, got $got): no site env, plain ssh"; fail=1; else echo "ok   allow: no site env, plain ssh"; fi
}
check_noenv
check_key_only() {
  local out got
  out=$(jq -n --arg k '-----BEGIN OPENSSH PRI''VATE KEY-----' '{tool_name:"Write", tool_input:{content:$k}}' | SSH_AGENT_SITES_EXTRA="$tmpdir/empty" bash "$here/scripts/guard.sh")
  if grep -q '"deny"' <<<"$out"; then got=deny; else got=allow; fi
  if [[ $got != deny ]]; then echo "FAIL (deny, got $got): no site env, key block"; fail=1; else echo "ok   deny: no site env, key block"; fi
}
check_key_only
check_noprofile() {
  mkdir -p "$tmpdir/noprofile"
  sed '/^IDENTITY_PROFILE=/d' "$tmpdir/demo.env" >"$tmpdir/noprofile/demo.env"
  local out got
  out=$(jq -n '{tool_name:"Bash", tool_input:{command:"gcloud auth login owner@example.com"}}' | SSH_AGENT_SITES_EXTRA="$tmpdir/noprofile" bash "$here/scripts/guard.sh")
  if grep -q '"deny"' <<<"$out"; then got=deny; else got=allow; fi
  if [[ $got != deny ]]; then echo "FAIL (deny, got $got): empty IDENTITY_PROFILE"; fail=1; else echo "ok   deny: empty IDENTITY_PROFILE"; fi
}
check_noprofile
exit $fail
