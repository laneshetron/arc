#!/usr/bin/env bash
# The client's console end to end (run as root on Linux): a stderr nobody
# reads must not stop the tunnel, a reader that goes away must not kill the
# client, and a client that fails must still exit while its stderr is full.
# The client logs from its event loop; before the console was made
# nonblocking, a full stderr pipe stalled the loop, and the relay expired
# the session as idle (a tester's 5-minute reset cycle).
#
# Usage: stderr.sh BIN_DIR   (BIN_DIR holds arc-client and arc-relay)
set -euo pipefail

BIN=$(cd "${1:?usage: stderr.sh BIN_DIR}" && pwd)
source "$(dirname "$0")/lib.sh"
WORK=$(mktemp -d)
failures=0
HOLDERS=()

pass() { echo "PASS: $*"; }
fail() { echo "FAIL: $*"; failures=$((failures + 1)); }

cleanup() {
  for pid in "${HOLDERS[@]}"; do kill "$pid" 2>/dev/null || true; done
  teardown_topology
  if [[ $failures -ne 0 || -n "${KEEP_LOGS:-}" ]]; then
    for f in "$WORK"/*.log; do echo "--- $f"; tail -n 40 "$f"; done
  fi
  rm -rf "$WORK"
}
trap cleanup EXIT

# stalled_pipe FIFO ROOM: a pipe held open by a reader that never reads,
# filled to its capacity, whatever that is, then with ROOM bytes read back
# out, so the client fills the rest in seconds rather than hours. Opens fd 3
# as its writer. Nonblocking writes stop at EAGAIN: 512-byte writes (under
# PIPE_BUF, so each fits whole or not at all), then single bytes for the
# remainder. Every step is bounded, so a surprise fails setup, not hangs it.
stalled_pipe() {
  mkfifo "$1"
  # shellcheck disable=SC2217 # it holds the pipe open and never reads it
  sleep infinity <"$1" &
  HOLDER=$!
  HOLDERS+=("$HOLDER")
  exec 3>"$1"
  timeout 10 dd if=/dev/zero of="$1" bs=512 oflag=nonblock status=none 2>/dev/null || true
  timeout 10 dd if=/dev/zero of="$1" bs=1 oflag=nonblock status=none 2>/dev/null || true
  if (($2 > 0)) && ! timeout 5 head -c "$2" "$1" >/dev/null; then
    fail "could not make room in the stalled pipe"; exit 1
  fi
}
in_pipe_write() { grep -q anon_pipe_write /proc/"$1"/task/*/wchan 2>/dev/null; }

setup_topology 10.77.0.0/16
"$BIN/arc-relay" genkey > "$WORK/relay.key"
RELAY_PUB=$("$BIN/arc-relay" pubkey < "$WORK/relay.key")
echo "stderr-token" > "$WORK/tokens"
echo "stderr-token" > "$WORK/token"
cat >"$WORK/relay.yaml" <<EOF
listen: 192.168.10.2:4433
key-file: $WORK/relay.key
reset-secret-file: $WORK/reset.secret
tokens-file: $WORK/tokens
network: 10.77.0.1/16
EOF
$R "$BIN/arc-relay" run -config "$WORK/relay.yaml" >>"$WORK/relay.log" 2>&1 &
PIDS+=("$!")
wait_until 10 $R ip addr show arc0 || { fail "relay did not start"; exit 1; }

# --- a stderr nobody reads --------------------------------------------------
stalled_pipe "$WORK/stderr" 4096
$C "$BIN/arc-client" run -relay 192.168.10.2:4433 -relay-key "$RELAY_PUB" -token-file "$WORK/token" \
  -route 192.168.20.0/24 -bind c0 -status 100ms >&3 2>&3 &
CLIENT=$!
PIDS+=("$CLIENT")
exec 3>&-
if ! wait_until 20 grep -q "session established" "$WORK/relay.log"; then
  fail "no session"; exit 1
fi
if wait_until 30 in_pipe_write "$CLIENT"; then
  pass "client's stderr is full: a thread is blocked writing to it"
else
  fail "client's stderr never filled"
fi
ok=0
for _ in $(seq 10); do
  $C ping -c1 -W1 192.168.20.2 >/dev/null 2>&1 && ok=$((ok + 1))
  sleep 1
done
if ((ok == 10)) && ! grep -q "session closed" "$WORK/relay.log"; then
  pass "tunnel carries traffic with stderr full (10/10 pings over 10 s)"
else
  fail "tunnel with stderr full: $ok/10 pings; relay: $(grep -c 'session closed' "$WORK/relay.log") session(s) closed"
fi

# --- the reader goes away ---------------------------------------------------
kill "$HOLDER"
sleep 2
if kill -0 "$CLIENT" 2>/dev/null && $C ping -c3 -i0.3 -W1 192.168.20.2 >/dev/null 2>&1; then
  pass "client survives its stderr reader going away (EPIPE), and still carries traffic"
else
  fail "client after its stderr reader went away: $(kill -0 "$CLIENT" 2>/dev/null && echo alive || echo dead)"
fi
kill "$CLIENT" 2>/dev/null || true
wait "$CLIENT" 2>/dev/null || true

# --- a failing client exits with stderr full --------------------------------
# An unknown token ends the client; its last words go to a full pipe.
echo "not-a-token" > "$WORK/bad-token"
stalled_pipe "$WORK/stderr2" 0
start=$SECONDS
$C "$BIN/arc-client" run -relay 192.168.10.2:4433 -relay-key "$RELAY_PUB" -token-file "$WORK/bad-token" \
  -route 192.168.20.0/24 -bind c0 >&3 2>&3 &
BAD=$!
PIDS+=("$BAD")
exec 3>&-
if wait_until 20 bash -c "! kill -0 $BAD 2>/dev/null"; then
  code=0; wait "$BAD" || code=$?
  if ((code != 0)); then
    pass "a client refused by the relay exits ($code) after $((SECONDS - start))s with stderr full"
  else
    fail "a refused client exited 0"
  fi
else
  fail "a refused client with stderr full had not exited after 20s"
fi

echo
if [[ $failures -eq 0 ]]; then echo "stderr: all checks passed"; else echo "stderr: $failures check(s) failed"; exit 1; fi
