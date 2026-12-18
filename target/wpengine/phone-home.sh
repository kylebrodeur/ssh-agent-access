#!/bin/sh
# phone-home: WP Engine variant of the target-side receipt helper.
# Lives at ~/sites/<name>/_wpeprivate/phone-home.sh on each install (pushed by
# `ssh-remote <site> --install-helper <name>`; _wpeprivate persists between
# sessions). Same flow as target/phone-home.sh, plus the platform facts: the
# target name derives from the helper's own path when SSH_RELAY_TARGET is
# unset, and the command JSON is built with php when it exists (more faithful
# quoting) with the generic fallback otherwise.
set -u
self="$(readlink -f "$0" 2>/dev/null || echo "$0")"
priv="$(dirname "$self")"
conn="${SSH_RELAY_CONN:-none}"
if [ -n "${SSH_RELAY_TARGET:-}" ]; then
	target="$SSH_RELAY_TARGET"
else
	# sites/<name>/_wpeprivate/<helper>: the target name is two levels up.
	target="$(basename "$(dirname "$priv")")"
fi
url="${SSH_RELAY_CHECKIN_URL:-}"
if command -v php >/dev/null 2>&1; then
	# The encoder is php, not shell: its single quotes are php on purpose.
	# shellcheck disable=SC2016
	cmd_json="$(php -r 'echo json_encode(implode(" ", array_slice($argv, 1)));' -- "$@" 2>/dev/null || echo '""')"
else
	json_str() { printf '%s' "$1" | tr -d '\000-\037' | sed 's/\\/\\\\/g; s/"/\\"/g;'; }
	cmd_json="\"$(json_str "$*")\""
fi
host="$(hostname 2>/dev/null || echo unknown)"

post() {
	[ -n "$url" ] || return 0
	curl -s -m 5 -o /dev/null -X POST "$url" -H 'content-type: application/json' --data-binary "$1" 2>/dev/null || true
}
log() {
	printf '%s %s conn=%s %s\n' "$(date -u +%FT%TZ)" "$target" "$conn" "$1" >>"$priv/phone-home.log" 2>/dev/null || true
}

post "{\"phase\":\"start\",\"conn\":\"$conn\",\"target\":\"$target\",\"host\":\"$host\",\"command\":$cmd_json}"
log "start $*"
t0=$(date +%s)
"$@"
rc=$?
secs=$(( $(date +%s) - t0 ))
post "{\"phase\":\"end\",\"conn\":\"$conn\",\"target\":\"$target\",\"host\":\"$host\",\"command\":$cmd_json,\"exit\":$rc,\"secs\":$secs}"
log "end exit=$rc secs=$secs"
exit $rc
