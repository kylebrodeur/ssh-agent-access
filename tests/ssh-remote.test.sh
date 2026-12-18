#!/usr/bin/env bash
# The ssh-remote engine suite: offline, no network, no Slack, no real ssh.
# Stub ssh and curl on PATH and drive the engine against fixture site envs.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE="$ROOT/bin/ssh-remote"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
export HOME="$TMP/home"
mkdir -p "$HOME" "$TMP/sites" "$TMP/bin"

PASS=0
FAIL=0
ok()   { PASS=$((PASS + 1)); echo "ok   - $1"; }
bad()  { FAIL=$((FAIL + 1)); echo "FAIL - $1"; }
check() { if [ "$1" = 0 ]; then ok "$2"; else bad "$2"; fi; }

export STUB_SSH_LOG="$TMP/ssh.log"
export STUB_SSH_STDIN="$TMP/ssh.stdin"
export STUB_SSH_FAIL_FIRST="$TMP/ssh.fail-once"
export STUB_CURL_LOG="$TMP/curl.log"

cat > "$TMP/bin/ssh" <<'EOF'
#!/usr/bin/env bash
echo "$*" >> "$STUB_SSH_LOG"
case "$*" in
  *" tee "*) cat > "$STUB_SSH_STDIN"; exit 0 ;;
esac
if [ -n "${STUB_SSH_FAIL_FIRST:-}" ] && [ ! -f "$STUB_SSH_FAIL_FIRST" ]; then
  : > "$STUB_SSH_FAIL_FIRST"
  exit 127
fi
exit 0
EOF

cat > "$TMP/bin/curl" <<'EOF'
#!/usr/bin/env bash
body=""
while [ $# -gt 0 ]; do
  case "$1" in
    --data-binary) body="$2"; shift 2 ;;
    *) shift ;;
  esac
done
if [ -n "$body" ]; then
  printf '%s\n' "$body" >> "$STUB_CURL_LOG"
  exit 0
fi
if [ -n "${STUB_CURL_FILE:-}" ] && [ -f "$STUB_CURL_FILE" ]; then
  cat "$STUB_CURL_FILE"
else
  printf '{}'
fi
exit 0
EOF
chmod +x "$TMP/bin/ssh" "$TMP/bin/curl"
export PATH="$TMP/bin:$PATH"

write_site() { # <file> <extra assignments...>
  local f="$TMP/sites/$1"
  shift
  cat > "$f" <<EOF
SITE_NAME="demo"
SITE_LABEL="demo"
RELAY_URL="https://relay.example.com/ssh/"
TARGET_TEMPLATE="{name}.ssh.example.net"
TARGET_PORT="22"
USER_TEMPLATE="{name}"
HOST_GLOBS="*.ssh.example.net"
TOKEN_CMD="echo test-token"
KEY_CMD="echo test-private-key"
KEY_LIFETIME="3600"
HELPER="generic"
HELPER_PATH=".ssh-relay/phone-home.sh"
$*
EOF
}
write_site demo.env ""
write_site wpe.env 'SITE_NAME="wpe"
HELPER="wpengine"
HELPER_PATH="sites/{name}/_wpeprivate/phone-home.sh"'
printf 'exit 1\n' > "$TMP/refuse.sh"
write_site pre.env "PRE_REQUEST=\"$TMP/refuse.sh\""
export SSH_AGENT_SITES_EXTRA="$TMP/sites"
run_engine() { bash "$ENGINE" "$@"; }

# 1. --list shows the fixture sites and prints no secret material.
out="$(run_engine --list)"
echo "$out" | grep -q "demo"; check $? "--list shows the demo site"
if echo "$out" | grep -qiE "token|private key"; then r=1; else r=0; fi
check $r "--list prints no token or key material"

# 2. --check passes and writes no file.
ls -a "$HOME" > "$TMP/home-before"
out="$(run_engine demo --check 2>&1)"
echo "$out" | grep -q "summary: all checks passed"; check $? "--check summary passes"
ls -a "$HOME" > "$TMP/home-after"
cmp -s "$TMP/home-before" "$TMP/home-after"; check $? "--check writes no file"

# 3. an unknown site fails loudly on both paths.
out="$(run_engine nosuch --check 2>&1)"; rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q "no such site"; check $? "unknown site (--check) exits non-zero with no such site"
out="$(run_engine nosuch dev -- true 2>&1)"; rc=$?
[ $rc -ne 0 ] && echo "$out" | grep -q "no such site"; check $? "unknown site (run) exits non-zero with no such site"

# 4. --install-helper pushes the helper byte-identical through stub ssh.
: > "$STUB_SSH_LOG"; : > "$STUB_SSH_STDIN"
run_engine demo --install-helper dev >/dev/null 2>&1
cmp -s "$STUB_SSH_STDIN" "$ROOT/target/phone-home.sh"; check $? "generic helper installs byte-identical"
: > "$STUB_SSH_LOG"; : > "$STUB_SSH_STDIN"
run_engine wpe --install-helper mydev >/dev/null 2>&1
cmp -s "$STUB_SSH_STDIN" "$ROOT/target/wpengine/phone-home.sh"; check $? "wpengine helper installs byte-identical"

# 5. helper JSON escaping and exit reporting.
cp "$ROOT/target/phone-home.sh" "$TMP/phone-home.sh"
: > "$STUB_CURL_LOG"
SSH_RELAY_CONN=abc SSH_RELAY_TARGET=dev SSH_RELAY_CHECKIN_URL=http://x \
  sh "$TMP/phone-home.sh" echo 'a"b\c' >/dev/null 2>&1
grep -F 'a\"b\\c' "$STUB_CURL_LOG" >/dev/null; check $? "start body escapes quotes and backslashes in the command"
grep -F '"exit":0' "$STUB_CURL_LOG" >/dev/null; check $? "end body carries exit 0"
grep -E '"secs":[0-9]+' "$STUB_CURL_LOG" >/dev/null; check $? "end body carries an integer secs"
: > "$STUB_CURL_LOG"
rc=0
SSH_RELAY_CONN=abc SSH_RELAY_TARGET=dev SSH_RELAY_CHECKIN_URL=http://x \
  sh "$TMP/phone-home.sh" sh -c 'exit 3' >/dev/null 2>&1 || rc=$?
[ $rc -eq 3 ] && grep -F '"exit":3' "$STUB_CURL_LOG" >/dev/null; check $? "a failing command reports its non-zero exit"
: > "$STUB_CURL_LOG"
rc=0
sh "$TMP/phone-home.sh" true >/dev/null 2>&1 || rc=$?
if [ $rc -eq 0 ] && [ ! -s "$STUB_CURL_LOG" ]; then r=0; else r=1; fi
check $r "no check-in url: nothing posts and the command still runs"

# 6. the receipt line, exactly, and its mismatch variant.
cat > "$TMP/receipt-ok.json" <<'EOF'
{"target":"dev","events":[{"phase":"start","at":0,"command":"uptime","exit":null,"secs":null,"host":"host-a","matched":true},{"phase":"end","at":0,"command":"uptime","exit":0,"secs":1,"host":"host-a","matched":true}]}
EOF
export STUB_CURL_FILE="$TMP/receipt-ok.json"
rm -f "$STUB_SSH_FAIL_FIRST"
out="$(run_engine demo dev -- uptime 2>&1 >/dev/null)"
echo "$out" | grep -F 'dev receipt: start, end exit 0 in 1s on host-a, matches declared command' >/dev/null; check $? "receipt line is exact for a matching run"
cat > "$TMP/receipt-bad.json" <<'EOF'
{"target":"dev","events":[{"phase":"start","at":0,"command":"other","exit":null,"secs":null,"host":"host-a","matched":false}]}
EOF
export STUB_CURL_FILE="$TMP/receipt-bad.json"
out="$(run_engine demo dev -- uptime 2>&1 >/dev/null)"
echo "$out" | grep -F 'MISMATCH or missing' >/dev/null; check $? "receipt line flags a mismatch"

# 7. helper missing: reinstall once and rerun once.
printf '{}\n' > "$TMP/receipt-empty.json"
export STUB_CURL_FILE="$TMP/receipt-empty.json"
rm -f "$STUB_SSH_FAIL_FIRST"
: > "$STUB_SSH_LOG"
out="$(run_engine demo dev -- uptime 2>&1 >/dev/null)"
echo "$out" | grep -q "helper missing on dev; reinstalling and retrying"; check $? "helper missing is reported"
if [ "$(grep -c 'phone-home.sh uptime' "$STUB_SSH_LOG")" = 2 ]; then r=0; else r=1; fi
check $r "the command runs twice (original and retry)"
if [ "$(grep -c ' tee ' "$STUB_SSH_LOG")" = 1 ]; then r=0; else r=1; fi
check $r "the helper is reinstalled once"

# 8. PRE_REQUEST refusing refuses the request and runs nothing.
: > "$STUB_SSH_LOG"
out="$(run_engine pre dev -- uptime 2>&1)"; rc=$?
[ $rc -eq 1 ] && echo "$out" | grep -q "request refused by the site's PRE_REQUEST hook"; check $? "PRE_REQUEST non-zero refuses the request"
[ ! -s "$STUB_SSH_LOG" ]; check $? "a refused request never reaches ssh"

echo
echo "passed: $PASS, failed: $FAIL"
[ "$FAIL" -eq 0 ]
