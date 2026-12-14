#!/usr/bin/env bash
# Device-hosted services end to end (run as root on Linux;
# service-publication.md §6). A desktop behind NAT, with no inbound path,
# runs a web server on its own host and an ordinary arc-client; the relay
# reaches the server at the desktop's tunnel address, from its provider
# source (the tunnel network's last host). A laptop of the same account
# and a phone of another account, granted the service, reach it by its
# name and address; the laptop also reaches the desktop by its device
# name, and the phone does not. A port bound to loopback is not exposed,
# the service is offline while the desktop is, and it returns with it.
# Needs dig, curl and python3.
#
# Usage: provider.sh BIN_DIR   (BIN_DIR holds arc-client and arc-relay)
set -euo pipefail

BIN=$(cd "${1:?usage: provider.sh BIN_DIR}" && pwd)
source "$(dirname "$0")/lib.sh"
WORK=$(mktemp -d)
failures=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

P="ip netns exec arc-p"
cleanup() {
  teardown_topology
  ip netns del arc-p 2>/dev/null || true
  if [[ $failures -ne 0 || -n "${KEEP_LOGS:-}" ]]; then
    for f in "$WORK"/*.log; do echo "--- $f"; tail -n 40 "$f"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

wait_for() { # wait_for SECONDS DESCRIPTION COMMAND...
  local secs=$1 what=$2; shift 2
  wait_until "$secs" "$@" || { fail "$what (timed out)"; return 1; }
}

for tool in dig curl python3; do
  command -v "$tool" >/dev/null || { echo "provider: $tool is required"; exit 1; }
done

setup_topology 10.77.0.0/16

# The desktop's home: arc-p behind a NAT in arc-i, which reaches the
# relay's address through r1. Nothing outside can open a connection in.
ip netns add arc-p
ip -n arc-p link set lo up
ip link add p0 netns arc-p type veth peer name i1 netns arc-i
ip -n arc-p addr add 192.168.40.2/24 dev p0
ip -n arc-p link set p0 up
ip -n arc-p route add default via 192.168.40.1
ip -n arc-i addr add 192.168.40.1/24 dev i1
ip -n arc-i link set i1 up
ip -n arc-i route add 192.168.10.0/24 via 192.168.20.1
$I sysctl -qw net.ipv4.ip_forward=1
$I iptables -t nat -A POSTROUTING -s 192.168.40.0/24 -o i0 -j MASQUERADE

"$BIN/arc-relay" genkey >"$WORK/relay.key"
: >"$WORK/tokens"
CTL="$WORK/control"
cat >"$WORK/relay.yaml" <<EOF
listen: 192.168.10.2:4433
key-file: $WORK/relay.key
reset-secret-file: $WORK/reset.secret
tokens-file: $WORK/tokens
network: 10.77.0.1/16
accounts:
  store: file:$WORK/accounts
  control: $CTL
EOF
$R "$BIN/arc-relay" run -config "$WORK/relay.yaml" >"$WORK/relay.log" 2>&1 &
PIDS+=($!)
wait_for 10 "relay holds the lease" grep -q "accounts lease acquired" "$WORK/relay.log"

ACCOUNTS=("$BIN/arc-relay" accounts -control "$CTL")
SERVICES=("$BIN/arc-relay" services -control "$CTL")
"${ACCOUNTS[@]}" add alexei >/dev/null
"${ACCOUNTS[@]}" add bob >/dev/null
"${SERVICES[@]}" subnet 10.78.0.0/16 >/dev/null

enroll() { # enroll NS BIND ACCOUNT DEVICE
  local invite
  invite=$("${ACCOUNTS[@]}" invite -address 192.168.10.2 "$3" | tail -n 1)
  ip netns exec "$1" "$BIN/arc-client" enroll -bind "$2" -timeout 60s -profile "$WORK/$4" -device "$4" "$invite" \
    >"$WORK/enroll-$4.log" 2>&1 || fail "enroll $4: $(tail -n 3 "$WORK/enroll-$4.log")"
}
enroll arc-p p0 alexei desktop
enroll arc-c c0 alexei laptop
enroll arc-c c0 bob phone

# The desktop's own servers: a site on all interfaces, and one on
# loopback only.
mkdir "$WORK/site" "$WORK/private"
echo hello-from-desktop >"$WORK/site/index.html"
echo private >"$WORK/private/index.html"
$P python3 -m http.server --bind 0.0.0.0 --directory "$WORK/site" 8000 >"$WORK/site.log" 2>&1 &
PIDS+=($!)
$P python3 -m http.server --bind 127.0.0.1 --directory "$WORK/private" 9000 >"$WORK/private.log" 2>&1 &
PIDS+=($!)

DESKTOP_RUNS=0
start_desktop() {
  DESKTOP_RUNS=$((DESKTOP_RUNS + 1))
  local log="$WORK/desktop$DESKTOP_RUNS.log"
  $P "$BIN/arc-client" run -profile "$WORK/desktop" -route 10.77.0.0/16 -bind p0 -tun arc0 -service-dns=false >"$log" 2>&1 &
  DESKTOP_PID=$!
  PIDS+=($DESKTOP_PID)
  wait_for 15 "the desktop connects" grep -q "session established" "$log"
  DESKTOP=$(grep -m1 'session established' "$log" | grep -o ' address=[0-9.]*' | head -n 1 | cut -d= -f2)
}
stop_desktop() {
  kill "$DESKTOP_PID" 2>/dev/null || true
  wait "$DESKTOP_PID" 2>/dev/null || true
}
start_desktop

"${SERVICES[@]}" add alexei/web -port 80 -provider alexei/desktop -device-port 8000 >/dev/null
"${SERVICES[@]}" add alexei/private -port 80 -provider alexei/desktop -device-port 9000 >/dev/null
for svc in web private; do
  "${SERVICES[@]}" grant "alexei/$svc" alexei >/dev/null
  "${SERVICES[@]}" grant "alexei/$svc" bob/phone >/dev/null
done
WEB=10.78.0.2 PRIVATE=10.78.0.3 # the subnet's first service addresses

CLIENT_PID=
run_client() { # run_client DEVICE
  $C "$BIN/arc-client" run -profile "$WORK/$1" -route 10.77.0.0/16 -bind c0 -tun arc0 -service-dns=false >"$WORK/run-$1.log" 2>&1 &
  CLIENT_PID=$!
  PIDS+=($CLIENT_PID)
  wait_for 15 "$1 connects" grep -q "session established" "$WORK/run-$1.log"
}
stop_client() {
  kill "$CLIENT_PID" 2>/dev/null || true
  wait "$CLIENT_PID" 2>/dev/null || true
}
ask() { $C dig +time=3 +tries=2 +short @10.78.0.1 "$@"; }
get() { $C curl -s --max-time 10 "$@"; }

# --- The laptop, of the desktop's account.
run_client laptop
[[ $(ask web.alexei.arc.internal A) == "$WEB" ]] && pass "the device's service resolves" ||
  fail "web.alexei.arc.internal: $(ask web.alexei.arc.internal A)"
[[ $(get "http://$WEB/") == hello-from-desktop ]] && pass "the laptop reaches the desktop's service through NAT" ||
  fail "curl http://$WEB/ from the laptop"
grep -q '^10\.77\.255\.254 ' "$WORK/site.log" && pass "the desktop sees the relay's provider source" ||
  fail "the site's clients: $(cut -d' ' -f1 "$WORK/site.log" | sort -u | tr '\n' ' ')"
[[ $(ask desktop.alexei.arc.internal A) == "$DESKTOP" ]] && pass "the desktop's device name resolves to its tunnel address" ||
  fail "desktop.alexei.arc.internal: $(ask desktop.alexei.arc.internal A), want $DESKTOP"
[[ $(get "http://$DESKTOP:8000/") == hello-from-desktop ]] && pass "and the laptop reaches it there directly" ||
  fail "curl http://$DESKTOP:8000/ from the laptop"
[[ -z $(get "http://$PRIVATE/") ]] && pass "a port bound to loopback is not exposed" ||
  fail "reached the desktop's loopback-only server"
stop_client

# --- The phone, of another account, granted the service.
run_client phone
[[ $(get "http://$WEB/") == hello-from-desktop ]] && pass "another account's device reaches the service" ||
  fail "curl http://$WEB/ from the phone"
[[ -z $(ask desktop.alexei.arc.internal A) ]] && pass "but not the desktop's name" ||
  fail "the phone resolved desktop.alexei.arc.internal"
[[ -z $(get "http://$DESKTOP:8000/") ]] && pass "nor its tunnel address" ||
  fail "the phone reached the desktop's tunnel address"

# --- The desktop goes offline, and comes back.
stop_desktop
wait_for 10 "the relay ends the desktop's session" grep -q "session closed.*device=desktop" "$WORK/relay.log"
started=$SECONDS
[[ -z $(get "http://$WEB/") ]] && pass "the service is offline with the desktop" ||
  fail "reached the service with the desktop offline"
((SECONDS - started < 5)) && pass "and says so at once" || fail "an offline service took $((SECONDS - started)) s to refuse"
start_desktop
[[ $(get "http://$WEB/") == hello-from-desktop ]] && pass "the service returns with the desktop" ||
  fail "curl http://$WEB/ after the desktop reconnected"
stop_client

if [[ $failures -ne 0 ]]; then
  echo "$failures failure(s)"
  exit 1
fi
echo "all provider checks passed"
