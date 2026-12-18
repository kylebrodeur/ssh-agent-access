#!/usr/bin/env bash
# The offline suite for ssh-agent-access. No network, no Slack, no ssh.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
fail=0
node --test "$ROOT/tests/worker.test.mjs" "$ROOT/tests/relay-flow.test.mjs" || fail=1
bash "$ROOT/tests/ssh-remote.test.sh" || fail=1
bash "$ROOT/claude-plugin/ssh-agent-access/tests/guard.test.sh" || fail=1
if [ "$fail" -eq 0 ]; then echo OK; fi
exit $fail
