#!/usr/bin/env bash
# The private resolver end to end (run as root on Linux): an enrolled
# device resolves a service's name at its relay's resolver, the tunnel
# network's last host, over UDP and TCP, and connects to it by the
# address it got (service-publication.md §5.3). An ungranted service and
# an unknown name get the same empty answer, and other names are
# forwarded to the relay's upstream resolver. Then, with the client
# managing the host's DNS as it does by default, ordinary applications
# resolve service names through systemd-resolved (split DNS) beside the
# host's own resolver, the zone is withdrawn when the relay stops
# offering a resolver and restored when it does again, the client fails
# closed when it cannot remove a stale resolver, and stopping it removes
# the zone; and in a full tunnel, where the private resolver is the only
# one, it gives way to the relay's resolver and back, likewise failing
# closed. Needs dig, curl, python3, dbus-daemon and systemd-resolved
# (not running: the test runs its own, in the client's namespaces).
#
# Usage: dns.sh BIN_DIR   (BIN_DIR holds arc-client and arc-relay)
set -euo pipefail

BIN=$(cd "${1:?usage: dns.sh BIN_DIR}" && pwd)
source "$(dirname "$0")/lib.sh"
WORK=$(mktemp -d)
failures=0

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

cleanup() {
  teardown_topology
  if [[ -e "$WORK/ns/mnt" ]]; then umount "$WORK/ns/mnt" 2>/dev/null || true; fi
  if [[ -d "$WORK/ns" ]]; then umount "$WORK/ns" 2>/dev/null || true; fi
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

for tool in dig curl python3 dbus-daemon nsenter unshare /usr/lib/systemd/systemd-resolved; do
  command -v "$tool" >/dev/null || { echo "dns: $tool is required"; exit 1; }
done
id systemd-resolve >/dev/null || { echo "dns: the systemd-resolve user is required"; exit 1; }

setup_topology 10.77.0.0/16

# The relay's upstream resolver, in the "internet": every A question is
# 192.0.2.1, over UDP and TCP.
cat >"$WORK/upstream.py" <<'EOF'
import socket, struct, threading

def answer(q):
    if len(q) < 17:
        return None
    i = 12
    while i < len(q) and q[i] != 0:
        i += q[i] + 1
    question = q[12:i + 5]
    header = q[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0)
    record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([192, 0, 2, 1])
    return header + question + record

def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("192.168.20.2", 53))
    while True:
        q, peer = s.recvfrom(4096)
        a = answer(q)
        if a:
            s.sendto(a, peer)

def tcp():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("192.168.20.2", 53))
    s.listen()
    while True:
        c, _ = s.accept()
        with c:
            n = struct.unpack(">H", c.recv(2))[0]
            q = b""
            while len(q) < n:
                q += c.recv(n - len(q))
            a = answer(q)
            c.sendall(struct.pack(">H", len(a)) + a)

threading.Thread(target=udp, daemon=True).start()
tcp()
EOF
$I python3 "$WORK/upstream.py" >"$WORK/upstream.log" 2>&1 &
PIDS+=($!)

# The service's upstream, on the relay host's loopback.
mkdir "$WORK/site" && echo hello-arc >"$WORK/site/index.html"
$R python3 -m http.server --bind 127.0.0.1 --directory "$WORK/site" 8080 >"$WORK/http.log" 2>&1 &
PIDS+=($!)

"$BIN/arc-relay" genkey >"$WORK/relay.key"
: >"$WORK/tokens"
CTL="$WORK/control"
relay_config() { # relay_config PRIVATE_DNS
  cat >"$WORK/relay.yaml" <<EOF
listen: 192.168.10.2:4433
key-file: $WORK/relay.key
reset-secret-file: $WORK/reset.secret
tokens-file: $WORK/tokens
network: 10.77.0.1/16
dns: 192.168.20.2
services:
  dns: $1
accounts:
  store: file:$WORK/accounts
  control: $CTL
EOF
}
RELAY_RUNS=0
start_relay() { # start_relay PRIVATE_DNS
  relay_config "$1"
  RELAY_RUNS=$((RELAY_RUNS + 1))
  local log="$WORK/relay$RELAY_RUNS.log"
  $R "$BIN/arc-relay" run -config "$WORK/relay.yaml" >"$log" 2>&1 &
  RELAY_PID=$!
  PIDS+=($RELAY_PID)
  wait_for 10 "relay holds the lease" grep -q "accounts lease acquired" "$log"
}
stop_relay() {
  kill "$RELAY_PID" 2>/dev/null || true
  wait "$RELAY_PID" 2>/dev/null || true
}
start_relay true

ACCOUNTS=("$BIN/arc-relay" accounts -control "$CTL")
SERVICES=("$BIN/arc-relay" services -control "$CTL")
"${ACCOUNTS[@]}" add alexei >/dev/null
"${SERVICES[@]}" subnet 10.78.0.0/16 >/dev/null
"${SERVICES[@]}" add alexei/web -port 80 -provider relay -upstream tcp:127.0.0.1:8080 >/dev/null
"${SERVICES[@]}" add alexei/mail -port 25 -provider relay -upstream tcp:127.0.0.1:1 >/dev/null
"${SERVICES[@]}" grant alexei/web alexei >/dev/null
WEB=10.78.0.2 # the subnet's first service address
RES=10.77.255.254 # the private resolver: the tunnel network's last host

# An enrolled (key-bound) laptop, connected. It leaves the host's DNS
# alone: the test asks the resolver directly.
invite=$("${ACCOUNTS[@]}" invite -address 192.168.10.2 alexei | tail -n 1)
$C "$BIN/arc-client" enroll -bind c0 -timeout 60s -profile "$WORK/laptop" -device laptop "$invite" >"$WORK/enroll.log" 2>&1 ||
  fail "enroll: $(tail -n 3 "$WORK/enroll.log")"
$C "$BIN/arc-client" run -profile "$WORK/laptop" -route 10.77.0.0/16 -bind c0 -tun arc0 -service-dns=false >"$WORK/client.log" 2>&1 &
CLIENT_PID=$!
PIDS+=($CLIENT_PID)
wait_for 15 "client connects" grep -q "session established" "$WORK/client.log"

ask() { $C dig +time=3 +tries=2 @$RES "$@"; }

[[ $(ask +short web.alexei.arc.internal A) == "$WEB" ]] && pass "a granted service's name resolves over UDP" ||
  fail "UDP: $(ask web.alexei.arc.internal A 2>&1 | tail -n 20)"
[[ $(ask +tcp +short WEB.Alexei.arc.internal A) == "$WEB" ]] && pass "and over TCP, in any case" ||
  fail "TCP: $(ask +tcp web.alexei.arc.internal A 2>&1 | tail -n 20)"

# Ungranted and unknown alike: NOERROR, no answer, the zone's SOA.
negative() { ask +noall +comments +authority "$1" A | grep -Eo 'status: [A-Z]+|ANSWER: [0-9]+|IN[[:space:]]+SOA' | sort | tr '\n' ' '; }
ungranted=$(negative mail.alexei.arc.internal)
unknown=$(negative nope.alexei.arc.internal)
if [[ $ungranted == "$unknown" && $unknown == *"status: NOERROR"* && $unknown == *"ANSWER: 0"* && $unknown == *SOA* ]]; then
  pass "an ungranted service and an unknown name get the same empty answer"
else
  fail "ungranted [$ungranted] unknown [$unknown]"
fi

[[ $(ask +short example.com A) == 192.0.2.1 ]] && pass "other names are forwarded to the relay's upstream over UDP" ||
  fail "forwarded: $(ask example.com A 2>&1 | tail -n 20)"
[[ $(ask +tcp +short example.com A) == 192.0.2.1 ]] && pass "and over TCP" ||
  fail "forwarded over TCP: $(ask +tcp example.com A 2>&1 | tail -n 20)"

addr=$(ask +short web.alexei.arc.internal A)
[[ $($C curl -s --max-time 10 "http://$addr/") == hello-arc ]] && pass "the resolved address reaches the service" ||
  fail "curl http://$addr/ failed"

# Ungranting it hides the name at once.
"${SERVICES[@]}" ungrant alexei/web alexei >/dev/null
[[ -z $(ask +short web.alexei.arc.internal A) ]] && pass "an ungranted name no longer resolves" ||
  fail "still resolved after the ungrant"

# --- Host resolution: the client manages the host's DNS (the default),
# and applications resolve service names as they resolve any other.
"${SERVICES[@]}" grant alexei/web alexei >/dev/null
kill "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true

# The client's host gets its own systemd-resolved and system bus: a mount
# namespace (kept at $WORK/ns/mnt, so each command below can enter it)
# over the client's network namespace, with its own /run/dbus,
# /run/systemd and resolv.conf, which points at resolved's stub.
NS="$WORK/ns"
mkdir -p "$NS" /run/dbus /run/systemd
mount --bind "$NS" "$NS"
mount --make-private "$NS"
touch "$NS/mnt"
echo "nameserver 127.0.0.53" >"$WORK/resolv.conf"
RESOLV=$(readlink -f /etc/resolv.conf)
export WORK RESOLV
unshare --mount="$NS/mnt" --propagation private sh -ec '
  mount -t tmpfs tmpfs /run/dbus
  mount -t tmpfs tmpfs /run/systemd
  mkdir -p /run/systemd/resolve
  chown systemd-resolve:systemd-resolve /run/systemd/resolve
  case "$RESOLV" in
    /run/systemd/*) mkdir -p "$(dirname "$RESOLV")"; cp "$WORK/resolv.conf" "$RESOLV" ;;
    *) mount --bind "$WORK/resolv.conf" "$RESOLV" ;;
  esac
'
IN_HOST=(nsenter --mount="$NS/mnt" --net=/run/netns/arc-c)
H() { "${IN_HOST[@]}" "$@"; } # not for background processes: their PIDs are the function's
H dbus-daemon --system --fork
PIDS+=("$(H cat /run/dbus/pid)")

# The host's own resolver, on a link of its own: it knows example.org
# (198.51.100.7, where the relay's upstream would say 192.0.2.1), and
# no other name.
cat >"$WORK/hostdns.py" <<'EOF'
import socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("198.18.0.53", 53))
while True:
    q, peer = s.recvfrom(4096)
    if len(q) < 17:
        continue
    i = 12
    while i < len(q) and q[i] != 0:
        i += q[i] + 1
    question = q[12:i + 5]
    if question[:-4].lower() == b"\x07example\x03org\x00":
        header = q[:2] + b"\x81\x80" + struct.pack(">HHHH", 1, 1, 0, 0)
        record = b"\xc0\x0c" + struct.pack(">HHIH", 1, 1, 60, 4) + bytes([198, 51, 100, 7])
        s.sendto(header + question + record, peer)
    else:
        s.sendto(q[:2] + b"\x81\x83" + struct.pack(">HHHH", 1, 0, 0, 0) + question, peer)
EOF
H ip link add hostdns type veth peer name hostdns-peer
H ip addr add 198.18.0.53/32 dev hostdns
H ip link set hostdns-peer up
H ip link set hostdns up
"${IN_HOST[@]}" python3 "$WORK/hostdns.py" >"$WORK/hostdns.log" 2>&1 &
PIDS+=($!)

start_resolved() {
  "${IN_HOST[@]}" /usr/lib/systemd/systemd-resolved >>"$WORK/resolved.log" 2>&1 &
  RESOLVED_PID=$!
  PIDS+=($RESOLVED_PID)
  wait_for 10 "systemd-resolved starts" H resolvectl status
  H resolvectl dns hostdns 198.18.0.53
  H resolvectl domain hostdns '~.'
  H resolvectl default-route hostdns yes
}
start_resolved

lookup() { H getent ahostsv4 "$1" | awk 'NR == 1 { print $1 }'; }
resolves() { [[ $(lookup "$1") == "$2" ]]; }
unresolved() { [[ -z $(lookup "$1") ]]; }

resolves example.org 198.51.100.7 && pass "the host resolves through its own resolver" ||
  fail "host DNS: [$(lookup example.org)] $(H resolvectl status 2>&1 | tail -n 20)"

CLIENT_RUNS=0
start_client() {
  CLIENT_RUNS=$((CLIENT_RUNS + 1))
  HOST_LOG="$WORK/host-client$CLIENT_RUNS.log"
  "${IN_HOST[@]}" "$BIN/arc-client" run -profile "$WORK/laptop" -route 10.77.0.0/16 -bind c0 -tun arc0 >"$HOST_LOG" 2>&1 &
  CLIENT_PID=$!
  PIDS+=($CLIENT_PID)
  wait_for 15 "client connects" grep -q "session established" "$HOST_LOG"
}
sessions() { grep -c "session established" "$HOST_LOG"; }
reconnected() { (($(sessions) > $1)); }
start_client

wait_for 10 "the service name resolves on the host" resolves web.alexei.arc.internal "$WEB" &&
  pass "applications resolve a service's name with the host's ordinary DNS"
[[ $(H curl -s --max-time 10 http://web.alexei.arc.internal/) == hello-arc ]] &&
  pass "curl http://web.alexei.arc.internal/ reaches the service" ||
  fail "curl by name: $(H curl -sS --max-time 10 http://web.alexei.arc.internal/ 2>&1)"
resolves example.org 198.51.100.7 && pass "other names still go to the host's resolver" ||
  fail "other names: example.org is [$(lookup example.org)]"

# The relay stops offering a resolver: the client withdraws the zone at
# its reconnect, and restores it when the relay offers one again.
n=$(sessions)
stop_relay
start_relay false
wait_for 20 "client reconnects" reconnected "$n"
wait_for 10 "the zone is withdrawn" unresolved web.alexei.arc.internal &&
  pass "a relay without a resolver: the zone is withdrawn"
resolves example.org 198.51.100.7 || fail "the host's resolver went with the zone"
n=$(sessions)
stop_relay
start_relay true
wait_for 20 "client reconnects" reconnected "$n"
wait_for 10 "the zone is restored" resolves web.alexei.arc.internal "$WEB" &&
  pass "and restored when it offers one again"

# The client cannot remove a resolver it must (resolved is gone): it
# fails closed rather than run with stale DNS, and recovers when started
# again.
kill "$RESOLVED_PID"
wait "$RESOLVED_PID" 2>/dev/null || true
stop_relay
start_relay false
if wait_until 30 bash -c "! kill -0 $CLIENT_PID"; then
  grep -q "removing DNS settings" "$HOST_LOG" && pass "a resolver that cannot be removed stops the client" ||
    fail "client stopped, but not for its DNS: $(tail -n 5 "$HOST_LOG")"
else
  fail "client kept running with a resolver it could not remove: $(tail -n 5 "$HOST_LOG")"
fi
start_resolved
stop_relay
start_relay true
start_client
wait_for 10 "the zone after recovery" resolves web.alexei.arc.internal "$WEB" &&
  pass "started again, the client resolves service names again"

# Stopping the client removes the zone, and only the zone.
kill "$CLIENT_PID"
wait "$CLIENT_PID" 2>/dev/null || true
wait_for 10 "the zone is removed" unresolved web.alexei.arc.internal &&
  pass "stopping the client removes the zone"
resolves example.org 198.51.100.7 && pass "and leaves the host's resolver" ||
  fail "host DNS after the client stopped: [$(lookup example.org)]"

# --- A full tunnel: the private resolver is the host's only resolver
# (it answers every name), and depends on the tunnel network's route as the zone
# does. The host's own resolver steps aside, as a full tunnel's would.
H resolvectl revert hostdns
link_dns() { H resolvectl dns arc0 2>/dev/null | grep -qw "$1"; }
# The link's cache outlives a change of its servers: look up afresh.
fresh() { H resolvectl flush-caches && "$@"; }
start_full_client() {
  CLIENT_RUNS=$((CLIENT_RUNS + 1))
  HOST_LOG="$WORK/host-client$CLIENT_RUNS.log"
  "${IN_HOST[@]}" "$BIN/arc-client" run -profile "$WORK/laptop" -full-tunnel -bind c0 -tun arc0 >"$HOST_LOG" 2>&1 &
  CLIENT_PID=$!
  PIDS+=($CLIENT_PID)
  wait_for 15 "full-tunnel client connects" grep -q "session established" "$HOST_LOG"
}
start_full_client
wait_for 10 "the full tunnel's resolver is the private one" link_dns $RES &&
  pass "full tunnel: the private resolver is the only resolver"
fresh resolves web.alexei.arc.internal "$WEB" && fresh resolves example.org 192.0.2.1 &&
  pass "it answers service names and forwards the rest" ||
  fail "full tunnel lookups: web [$(lookup web.alexei.arc.internal)] example.org [$(lookup example.org)]"

n=$(sessions)
stop_relay
start_relay false
wait_for 20 "client reconnects" reconnected "$n"
if wait_for 10 "the relay's resolver replaces the private one" link_dns 192.168.20.2; then
  # The relay's upstream answers every name, the zone's too, with
  # 192.0.2.1: only the private resolver gives the service's address.
  ! link_dns $RES && ! fresh resolves web.alexei.arc.internal "$WEB" && fresh resolves example.org 192.0.2.1 &&
    pass "full tunnel: without a private resolver, the relay's resolver replaces it" ||
    fail "after the private resolver went: $(H resolvectl dns arc0 2>&1) web [$(lookup web.alexei.arc.internal)]"
fi
n=$(sessions)
stop_relay
start_relay true
wait_for 20 "client reconnects" reconnected "$n"
wait_for 10 "the private resolver returns" link_dns $RES && fresh resolves web.alexei.arc.internal "$WEB" &&
  pass "and returns when the relay offers it again"

# The private resolver cannot be removed (resolved is gone) when the
# relay stops offering it: the client stops rather than keep it.
kill "$RESOLVED_PID"
wait "$RESOLVED_PID" 2>/dev/null || true
stop_relay
start_relay false
if wait_until 30 bash -c "! kill -0 $CLIENT_PID"; then
  grep -q "removing DNS settings" "$HOST_LOG" && pass "full tunnel: a private resolver that cannot be removed stops the client" ||
    fail "full-tunnel client stopped, but not for its DNS: $(tail -n 5 "$HOST_LOG")"
else
  fail "full-tunnel client kept running with a private resolver it could not remove: $(tail -n 5 "$HOST_LOG")"
fi

echo
if [[ $failures -ne 0 ]]; then
  echo "dns: $failures check(s) failed"
  exit 1
fi
echo "dns: all checks passed"
