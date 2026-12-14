#!/usr/bin/env bash
# The private resolver end to end (run as root on Linux): an enrolled
# device resolves a service's name at its relay's resolver, the service
# subnet's first host, over UDP and TCP, and connects to it by the
# address it got (service-publication.md §5.3). An ungranted service and
# an unknown name get the same empty answer, and other names are
# forwarded to the relay's upstream resolver. Needs dig, curl and
# python3.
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
cat >"$WORK/relay.yaml" <<EOF
listen: 192.168.10.2:4433
key-file: $WORK/relay.key
reset-secret-file: $WORK/reset.secret
tokens-file: $WORK/tokens
network: 10.77.0.1/16
dns: 192.168.20.2
accounts:
  store: file:$WORK/accounts
  control: $CTL
EOF
$R "$BIN/arc-relay" run -config "$WORK/relay.yaml" >>"$WORK/relay.log" 2>&1 &
PIDS+=($!)
wait_for 10 "relay holds the lease" grep -q "accounts lease acquired" "$WORK/relay.log"

ACCOUNTS=("$BIN/arc-relay" accounts -control "$CTL")
SERVICES=("$BIN/arc-relay" services -control "$CTL")
"${ACCOUNTS[@]}" add alexei >/dev/null
"${SERVICES[@]}" subnet 10.78.0.0/16 >/dev/null
"${SERVICES[@]}" add alexei/web -port 80 -provider relay -upstream tcp:127.0.0.1:8080 >/dev/null
"${SERVICES[@]}" add alexei/mail -port 25 -provider relay -upstream tcp:127.0.0.1:1 >/dev/null
"${SERVICES[@]}" grant alexei/web alexei >/dev/null
WEB=10.78.0.2 # the subnet's first service address

# An enrolled (key-bound) laptop, connected. It leaves the host's DNS
# alone: the test asks the resolver directly.
invite=$("${ACCOUNTS[@]}" invite -address 192.168.10.2 alexei | tail -n 1)
$C "$BIN/arc-client" enroll -bind c0 -timeout 60s -profile "$WORK/laptop" -device laptop "$invite" >"$WORK/enroll.log" 2>&1 ||
  fail "enroll: $(tail -n 3 "$WORK/enroll.log")"
$C "$BIN/arc-client" run -profile "$WORK/laptop" -route 10.77.0.0/16 -bind c0 -tun arc0 -service-dns=false >"$WORK/client.log" 2>&1 &
PIDS+=($!)
wait_for 15 "client connects" grep -q "session established" "$WORK/client.log"

ask() { $C dig +time=3 +tries=2 @10.78.0.1 "$@"; }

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

echo
if [[ $failures -ne 0 ]]; then
  echo "dns: $failures check(s) failed"
  exit 1
fi
echo "dns: all checks passed"
