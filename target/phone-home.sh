#!/bin/sh
# phone-home: generic target-side receipt helper for the ssh-relay.
# Lives wherever HELPER_PATH points on the target (pushed by
# `ssh-remote <site> --install-helper <target>`). ssh-remote runs every
# command through it:  SSH_RELAY_CONN=<id> sh <helper> <command...>
# It tells the relay "starting <command>" before running it and "finished,
# exit N" after, so the target side confirms what ran. It never blocks the
# command: if the relay cannot be reached, the command still runs and the log
# keeps a line. Any POSIX host with curl.
set -u
self="$0"
priv="$(dirname "$self")"
conn="${SSH_RELAY_CONN:-none}"
target="${SSH_RELAY_TARGET:-unknown}"
url="${SSH_RELAY_CHECKIN_URL:-}"
json_str() { printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g;'; }
cmd_json="\"$(json_str "$*")\""
host="$(hostname 2>/dev/null || echo unknown)"

post() {
	[ -n "$url" ] || return 0
	curl -s -m 5 -o /dev/null -X POST "$url" -H 'content-type: application/json' --data-binary "$1" 2>/dev/null || true
}
log() {
	printf '%s %s conn=%s %s\n' "$(date -u +%FT%TZ)" "$target" "$conn" "$1" >>"$priv/phone-home.log" 2>/dev/null || true
}

post "{\"phase\":\"start\",\"conn\":\"$conn\",\"target\":\"$(json_str "$target")\",\"host\":\"$(json_str "$host")\",\"command\":$cmd_json}"
log "start $*"
t0=$(date +%s)
"$@"
rc=$?
secs=$(( $(date +%s) - t0 ))
post "{\"phase\":\"end\",\"conn\":\"$conn\",\"target\":\"$(json_str "$target")\",\"host\":\"$(json_str "$host")\",\"command\":$cmd_json,\"exit\":$rc,\"secs\":$secs}"
log "end exit=$rc secs=$secs"
exit $rc
