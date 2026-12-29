#!/usr/bin/env bash
# End-to-end test of the guard behind a real Traefik with a real Valkey.
# Build the image first: docker build -t localhost/coalmine:test .
set -euo pipefail
cd "$(dirname "$0")"
WORK="$(mktemp -d)"; export WORK
chmod 755 "$WORK"
CURL=docker.io/curlimages/curl:8.16.0
failures=0
dc() { docker compose -f compose.yaml "$@" 2>/dev/null; }
cleanup() { dc down -v -t 1 >/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

rules() { # rules <mode>: the shipped file with test addresses
  sed -e "s/^mode: .*/mode: $1/" -e 's/^allow_cidrs: .*/allow_cidrs: []/' -e 's/^allow_hostnames: .*/allow_hostnames: []/' \
    -e 's|^  - 173.245.48.0/20|  - 203.0.113.64/26|' ../../rules.yaml
  # A header outside authRequestHeaders must never arrive.
  printf '  - { id: leak, action: ban, match: { header: { Authorization: . } } }\n'
}
write() { cat > "$WORK/next"; chmod 644 "$WORK/next"; mv "$WORK/next" "$WORK/rules.yaml"; }
# ask <client address> <host> <path> [curl options]: prints the status code
ask() {
  local ip="$1" host="$2" path="$3"; shift 3
  docker run --rm --network coalmine-e2e_edge --ip "$ip" "$CURL" -sk --max-time 10 --path-as-is -o /dev/null \
    -w '%{http_code}' --connect-to "::203.0.113.2:448" "$@" "https://$host$path" || true
}
expect() { # expect <what> <want> <got>
  if [[ "$3" == "$2" ]]; then echo "ok    $1"; else echo "FAIL  $1: want $2, got $3"; failures=$((failures + 1)); fi
}
logs() { dc logs --no-log-prefix guard; }
last_ban() { logs | grep '"event":"ban"' | tail -1 | grep -oE '"client_ip":"[^"]*"' | cut -d'"' -f4; }
wait_mode() { for _ in $(seq 30); do logs | grep '"event":"config"' | tail -1 | grep -q "$1" && return; sleep .5; done; echo "FAIL  config never showed $1"; failures=$((failures + 1)); }
ready() { for _ in $(seq 40); do [[ "$(ask 203.0.113.9 nulteck.com /)" == 200 ]] && return; sleep .5; done; echo "stack did not start"; logs; exit 1; }

rules enforce | write
dc up -d >/dev/null
ready

expect "clean request" 200 "$(ask 203.0.113.10 nulteck.com /)"
expect "forged address headers do not stop a ban" 403 "$(ask 203.0.113.10 nulteck.com /.env \
  -H 'X-Forwarded-For: 198.51.100.1' -H 'X-Real-Ip: 198.51.100.2' -H 'Cf-Connecting-Ip: 198.51.100.3' -H 'X-Forwarded-Uri: /' -H 'X-Forwarded-Host: other')"
expect "the ban is on the real peer" 203.0.113.10 "$(last_ban)"
expect "the ban covers other hosts" 403 "$(ask 203.0.113.10 immich.nulteck.com /)"
expect "other clients are unaffected" 200 "$(ask 203.0.113.11 nulteck.com /)"
expect "Authorization does not reach the guard" 200 "$(ask 203.0.113.11 nulteck.com / -H 'Authorization: Basic eDp5')"
expect "encoded canary" 403 "$(ask 203.0.113.12 nulteck.com /%2F.env)"
expect "canary in an embedded image" 403 "$(ask 203.0.113.13 nulteck.com /.env -H 'Sec-Fetch-Site: cross-site')"
expect "which does not ban" 200 "$(ask 203.0.113.13 nulteck.com /)"
expect "visitor through the proxy" 403 "$(ask 203.0.113.70 nulteck.com /.git/config -H 'Cf-Connecting-Ip: 198.51.100.77')"
expect "is banned by its own address" 198.51.100.77 "$(last_ban)"
expect "not the proxy's" 200 "$(ask 203.0.113.70 nulteck.com / -H 'Cf-Connecting-Ip: 198.51.100.78')"
expect "plain http reaches the guard" 403 "$(docker run --rm --network coalmine-e2e_edge --ip 203.0.113.14 "$CURL" -s -o /dev/null -w '%{http_code}' http://203.0.113.2:88/.env)"

dc exec -T guard coalmine bans | sed 's/^/      /'
dc exec -T guard coalmine unban 203.0.113.12 >/dev/null
expect "unban" 200 "$(ask 203.0.113.12 nulteck.com /)"
dc exec -T guard coalmine healthcheck && echo "ok    healthcheck"

dc restart -t 5 guard >/dev/null; ready
expect "a ban survives a restart" 403 "$(ask 203.0.113.10 nulteck.com /)"
expect "an unban does too" 200 "$(ask 203.0.113.12 nulteck.com /)"

dc stop -t 1 valkey >/dev/null
expect "valkey down: clean request" 200 "$(ask 203.0.113.15 nulteck.com /)"
expect "valkey down: canary" 403 "$(ask 203.0.113.15 nulteck.com /.env)"
dc restart -t 5 guard >/dev/null; ready
expect "valkey down: the guard still starts" 200 "$(ask 203.0.113.16 nulteck.com /)"
dc start valkey >/dev/null

echo 'mode: [' | write; wait_mode '"ok":false'
expect "a broken rules file keeps the old rules" 403 "$(ask 203.0.113.17 nulteck.com /.env)"
rules observe | write; wait_mode '"mode":"observe"'
expect "switching to observe lets banned clients in" 200 "$(ask 203.0.113.17 nulteck.com /)"
expect "observe answers a canary normally" 200 "$(ask 203.0.113.18 nulteck.com /.env)"

dc stop -t 1 guard >/dev/null
echo "info  guard stopped: a clean request gets $(ask 203.0.113.19 nulteck.com /)"
rm "$WORK/rules.yaml"; dc start guard >/dev/null; ready
expect "no rules file: everything is allowed" 200 "$(ask 203.0.113.20 nulteck.com /.env)"

echo; ((failures == 0)) && echo "all passed" || { echo "$failures failed"; logs | tail -20; exit 1; }
