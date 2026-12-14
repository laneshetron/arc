# ARC — Adaptive Relay Connectivity

ARC is a multipath, carrier-agnostic overlay VPN. A TUN interface gives applications an ordinary IP network. Underneath, one encrypted session runs over any permitted mix of carriers (UDP, TLS/TCP, and experimentally DNS and ICMP) to a relay that forwards traffic to the Internet.

**Status:** pre-alpha. The wire format is provisional (spec 0.2).

## Layout

| Path | Contents |
|---|---|
| `spec/` | Protocol spec, wire registry, fixtures, and their generator |
| `internal/wire` | Packet, frame, and cell codec |
| `internal/crypto` | Noise IK handshake, packet protection, rekeying, replay windows, cookies, reset tokens |
| `internal/reassembly` | Bounded IP datagram reassembly |
| `internal/session` | Client and relay session state machines (sans-IO) |
| `internal/carrier/udp` | UDP carrier with batched I/O |
| `internal/tun` | TUN device, and address, route and DNS setup on Linux and macOS |
| `internal/gateway` | Relay address pool, token authorization, routing to sessions |
| `internal/engine` | Event loops that run sessions on real sockets and TUN devices |
| `internal/client` | Client setup shared by `arc-client` and libarc: carriers, config, run |
| `cmd/arc-client`, `cmd/arc-relay` | The client and relay commands |
| `cmd/libarc` | The client as a C library for a macOS or iOS packet tunnel provider; `include/arc.h` is its interface |
| `test/netns` | End-to-end tunnel test in network namespaces |

## Development

Use Go 1.26.12 or a newer supported patched release. CI checks reachable
vulnerabilities with govulncheck as well as running the tests.

```sh
go test -race ./...
go test -run='^$' -fuzz='^FuzzPacket$' -fuzztime=1m ./internal/wire   # also FuzzFrames
go test -run='^$' -bench=. ./internal/...                           # benchmarks

# Regenerate the wire fixtures after a spec change
python3 -m venv .venv && .venv/bin/pip install -r spec/requirements.txt
.venv/bin/python spec/generate_arc_fixtures.py

# libarc for macOS and iOS (needs Xcode): static archives and an
# xcframework in dist/; CI uploads the same as the libarc artifact
cmd/libarc/build.sh dist
```

## Running a tunnel (Linux)

```sh
go build -o bin/ ./cmd/...

# Relay host
bin/arc-relay genkey > relay.key
bin/arc-relay pubkey < relay.key          # give this to clients
echo "lane some-token relay" > tokens      # NAME TOKEN [relay]: see Accounts below
sudo sysctl -w net.ipv4.ip_forward=1
sudo iptables -t nat -A POSTROUTING -s 10.77.0.0/16 -o eth0 -j MASQUERADE
printf 'listen: 0.0.0.0:4433\nnetwork: 10.77.0.1/16\n' > relay.yaml   # see Relay configuration
sudo bin/arc-relay run -config relay.yaml

# Client host
echo "some-token" > token
sudo bin/arc-client run -relay RELAY_IP:4433 -relay-key RELAY_PUBLIC_KEY -full-tunnel -dns 1.1.1.1

# Several links at once (e.g. Wi-Fi and cellular): one carrier per interface,
# with flows spread across them, failover, and traffic moved off a link that
# turns lossy (-status 5s logs each path's state)
sudo bin/arc-client run -relay RELAY_IP:4433 -relay-key RELAY_PUBLIC_KEY -full-tunnel -dns 1.1.1.1 -bind wlan0 -bind wwan0

# Where UDP may be blocked, also carry the session over TLS/TCP (used only
# while no UDP path works); the relay sets tls.listen: 0.0.0.0:443, and
# `arc-relay gencert -hosts ...` makes a certificate for -tls-ca if needed
sudo bin/arc-client run ... -tls RELAY_HOST:443

# Where the network watches TLS, pose the TLS carrier as a host the network
# permits: -tls-cover presents that name instead of the relay's own, and
# -tls-fingerprint chrome shapes the ClientHello like a browser's (with
# -tls-fragment N, the ClientHello is sent in small TCP segments). With
# -tls-cover, no -tls-ca is needed: ARC's own session authenticates the relay
# underneath. Without it, the relay's certificate is verified as usual. The relay
# sets tls.camouflage: true to accept browser-alike carrier connections, and its
# certificate should list the cover name: arc-relay gencert -hosts COVER_HOST
sudo bin/arc-client run ... -tls RELAY_HOST:443 -tls-cover COVER_HOST -tls-fingerprint chrome

# The relay can also present itself as an ordinary HTTPS site: with
# front.listen: 0.0.0.0:443 (instead of tls.listen), every visitor gets
# cover content (from front.site, or a minimal page), while the client's
# carrier rides an authenticated HTTP upgrade through it, so an active
# prober sees only a website. The certificate should be publicly valid for
# the domain clients dial; the admission token is the client's ordinary
# -token-file token.
sudo bin/arc-client run ... -front cdn.example.com:443 -tls-fingerprint chrome

# Forward error correction is on by default (-fec auto): while a link loses
# 0.5% or more, repair packets let the far end rebuild losses without TCP
# retransmitting; -fec off disables it, -fec always keeps it on

# On links losing tens of percent, TCP over any tunnel stalls. Split TCP ends
# TCP connections at the client and carries their bytes reliably to the
# relay, which opens the real connection ("auto" splits new connections
# while the link loses 10% or more; the relay declines with split-tcp: off)
sudo bin/arc-client run ... -split-tcp auto

# When every link is lossy, send each packet on two links while the best one
# loses over 1% (doubles traffic while on; "always" duplicates everything)
sudo bin/arc-client run ... -bind wlan0 -bind wwan0 -redundancy auto
```

Full-tunnel mode requires either an explicit trusted `-dns ADDRESS` or a
resolver supplied by the authenticated relay (its `dns: ADDRESS` setting).
By default the client configures systemd-resolved with `resolvectl` and
restores the interface's DNS settings on exit. It fails if that setup is
unavailable. On hosts with another resolver manager, configure that manager
to use the chosen resolver, then pass `-dns-mode manual -dns ADDRESS`.
The namespace tests use manual mode because they do not run a resolver
service or make DNS queries.

Full-tunnel policy includes LAN destinations, so a LAN resolver cannot
bypass the tunnel via a more-specific main-table route. Only marked
carrier sockets bypass it. Local-network access is available in split
tunnel mode with explicit `-route` prefixes. Existing custom routing rules
with higher priority remain the administrator's responsibility.

The relay caps authenticated sessions (`limits.sessions`, 1024) independently
of pending Noise handshakes (`limits.pending-handshakes`, 4096),
global Noise handshake work (`limits.handshakes-per-second`, 256), per-source UDP-IP
handshake work (`limits.handshakes-per-source`, 8), and pending plus established
TLS connections (`tls.max-conns`, 4096). TLS handshakes have a smaller
separate budget (`tls.max-handshakes`, 128), a ten-second timeout
(`tls.handshake-timeout`; lossy networks, where TLS is the fallback, need
several seconds), and
at most four pending handshakes per actual TCP peer IP. Total TLS
connections per peer IP are capped by `tls.max-conns-per-source` (64).
Handshake limits use token buckets
with a burst equal to the rate; tune the per-source rate for clients sharing
a NAT. TLS carriers use distinct synthetic source addresses and share the
global work limit. Failed handshakes consume the same budget as successful attempts.
Refilled source buckets are discarded. At source-table saturation, a new
source must prove reachability with a cookie before replacing the oldest
bucket. A cookie-validated, valid Noise handshake may replace the oldest
unauthenticated session when the pending budget is full; active sessions
are never displaced. Authentication rechecks active capacity before leasing
an address.
FEC decoders cap repair bytes and block metadata independently of source
storage. Path IDs only increase, so a retired path's nonce space is never
reused, and no history of retired paths is kept; a session ends only if
its 32-bit path ID space runs out.

The client resolves a TLS relay hostname once before installing tunnel
routes, then rotates through the cached IP endpoints on reconnect while
still verifying the original TLS hostname. This lets fallback recover when
tunnel DNS is unavailable. If that first lookup fails (DNS not up yet),
the client starts anyway and the TLS carrier retries the lookup with each
connection attempt until one succeeds. Restart the client to refresh endpoints after
the operator changes the relay's DNS records. Managed DNS reconnects with
the same resolver are no-ops; resolver changes update the link in place
and restore the previous resolver on failure. `-dns` and `-dns-mode` are
rejected in split-tunnel mode; configure that mode's DNS externally (service
names under `arc.internal` are routed to the relay either way: see Services).

These bounds do not replace operator firewall policy. Static bearer tokens
still require operator rotation/restart for revocation; this pre-alpha does
not provide expiring credentials.

### Relay configuration

`arc-relay run` takes its settings from a YAML file: `/etc/arc/relay.yaml`
if it exists, or the file named by `-config` (which must exist; `-config ''`
reads none). With no file, every setting has its default. `run`'s only
other flags are `-cpuprofile` and `-memprofile`, for profiling a single run.
The file is one YAML document: a second (after `---`) is an error, not
ignored. An unknown key or a value of the wrong type is an error naming
its line, and settings that cannot work together (such as `tls.listen`
with `front.listen`) are refused before the relay starts.
`arc-relay check-config [-config FILE]` runs the same checks and nothing
else (no secrets created, sockets opened, leases taken or interfaces
configured), for deployment scripts or a systemd `ExecStartPre`. Relative paths are
relative to the relay's working directory, so prefer absolute ones.

Every setting, with its default:

```yaml
# /etc/arc/relay.yaml
listen: 0.0.0.0:4433              # UDP address
key-file: relay.key               # static private key (arc-relay genkey)
reset-secret-file: reset.secret   # stateless reset secret; created if missing, keep it across restarts
network: 10.77.0.1/16             # relay tunnel address and client network
mtu: 1280                         # tunnel MTU
tun: arc0                         # TUN interface name
dns: ""                           # IPv4 resolver offered to clients (none)
deny: []                          # IPv4 prefixes no client may reach, e.g. the relay's VPC
tokens-file: tokens               # accounts (see Accounts), unless accounts.store is set
diagnostics-dir: ""               # keep clients' diagnostics uploads here (off)
status-interval: 0s               # log each session's paths at this interval (off)
offload: true                     # UDP GSO/GRO
redundancy: true                  # honor clients' requests to duplicate downlink traffic
fec: true                         # forward error correction for clients' traffic
split-tcp: all                    # clients' TCP streams: all, services-only or off
accounts:
  store: ""                       # s3://BUCKET/KEY or file:PATH (off: tokens-file)
  control: /run/arc-relay         # control socket and writer lock directory
  holder: HOSTNAME                # this relay's name in the writer lease
  lease: 15m                      # writer lease length; at least 3m (renewed every minute)
  invite-key-file: ""             # lets devices mint invites; created if missing (off)
tls:
  listen: ""                      # TCP address for TLS/TCP carriers, e.g. 0.0.0.0:443 (off)
  cert: relay.crt                 # certificate (PEM), also the front's
  key: relay.tls.key
  camouflage: false               # accept browser ALPN (h2, http/1.1) instead of arc/1
  handshake-timeout: 10s          # also each front request's headers
  max-conns: 4096                 # pending and established connections (with front: all)
  max-handshakes: 128
  max-conns-per-source: 64
front:
  listen: ""                      # fail-closed HTTPS front, e.g. 0.0.0.0:443 (off; exclusive with tls.listen)
  site: ""                        # cover content directory (a minimal built-in page)
limits:
  sessions: 1024                  # authenticated sessions
  pending-handshakes: 4096        # pending Noise handshakes
  handshakes-per-second: 256      # global Noise handshake work rate and burst
  handshakes-per-source: 8        # per-source-IP Noise handshake work rate and burst
services:
  dns: true                       # the private resolver at the service subnet's .1
  max-streams-per-session: 128    # of a session's 256 streams
  max-conns-per-service: 1024     # across the relay
  max-conns: 4096                 # all services and sessions
  max-conns-per-provider: 256     # to one device's services
```

A typical file sets only what differs:

```yaml
key-file: /etc/arc/relay.key
reset-secret-file: /var/lib/arc/reset.secret
deny: [172.31.0.0/16]
tls:
  listen: 0.0.0.0:443
  cert: /etc/arc/relay.crt
  key: /etc/arc/relay.tls.key
accounts:
  store: s3://example-bucket/arc/accounts
```

`arc-relay accounts` and `arc-relay services` read the same file for
`accounts.control` and `accounts.store` (their `-control` and `-store`),
so they find the relay without repeating them. The two name one
deployment, so the file supplies them only together: a `-store` or
`-control` that differs from the file's needs the other flag too, and a
command never reaches one relay's control socket with another's store.

#### Migrating from `run` flags

**Breaking change:** `arc-relay run` no longer takes setting flags; a
former flag such as `-listen` is an error. Move each into the file,
dropping the leading `-` and nesting the grouped ones:

```sh
# before
arc-relay run -listen 0.0.0.0:4433 -key-file /etc/arc/relay.key \
  -tls-listen 0.0.0.0:443 -tls-cert /etc/arc/relay.crt -tls-camouflage \
  -accounts-store s3://bucket/arc -accounts-control /run/arc-relay \
  -max-sessions 2048 -max-service-total 8192 \
  -deny 172.31.0.0/16 -deny 10.0.0.0/8 -no-fec -split-tcp-services-only
# after
arc-relay run -config /etc/arc/relay.yaml
```

```yaml
listen: 0.0.0.0:4433
key-file: /etc/arc/relay.key
deny: [172.31.0.0/16, 10.0.0.0/8]   # was repeated -deny
fec: false                          # was -no-fec
split-tcp: services-only            # was -split-tcp-services-only
tls:
  listen: 0.0.0.0:443               # was -tls-listen, and so on for -tls-*
  cert: /etc/arc/relay.crt
  camouflage: true
accounts:
  store: s3://bucket/arc            # was -accounts-store, and so on for -accounts-*
  control: /run/arc-relay
limits:
  sessions: 2048                    # was -max-sessions
services:
  max-conns: 8192                   # was -max-service-total
```

The renamed settings:

| Flag | Key |
|---|---|
| `-no-offload`, `-no-redundancy`, `-no-fec` | `offload: false`, `redundancy: false`, `fec: false` |
| `-no-split-tcp`, `-split-tcp-services-only` | `split-tcp: off`, `split-tcp: services-only` |
| `-invite-key-file` | `accounts.invite-key-file` |
| `-tls-*`, `-front-*`, `-accounts-*` | the rest of the name under `tls`, `front`, `accounts` |
| `-status` | `status-interval` |
| `-max-sessions`, `-max-pending` | `limits.sessions`, `limits.pending-handshakes` |
| `-handshakes-per-second`, `-handshakes-per-source` | `limits.handshakes-per-second`, `limits.handshakes-per-source` |
| `-max-service-streams`, `-max-service-conns`, `-max-service-total` | `services.max-streams-per-session`, `services.max-conns-per-service`, `services.max-conns` |
| `-max-tls-conns`, `-max-tls-handshakes`, `-max-tls-conns-per-source` | `tls.max-conns`, `tls.max-handshakes`, `tls.max-conns-per-source` |

The other flags (`-listen`, `-network`, `-dns`, `-deny`, `-tokens-file`,
`-diagnostics-dir`, `-mtu`, `-tun` and the rest) become top-level keys
of the same name. Check the result with `arc-relay check-config` before
restarting the relay.

### Accounts

Each line of the relay's `tokens-file` is a credential of an account:

```
lane    3f9c…   relay
lane    81d2…   relay
friend  c47a…
```

A name may repeat, giving its account several tokens. The relay reads
the file only at startup, so changing it means restarting the relay, which
interrupts every session.

#### Changing accounts while the relay runs

With `accounts.store` set, the relay keeps its accounts in a store instead,
and changes them without restarting
([spec/self-service-accounts.md](spec/self-service-accounts.md)). An empty
store is seeded from `tokens-file` (each token becomes a device named
`legacy-N`), and the store keeps only hashes of tokens. The store is one
object, replaced whole by conditional writes:

- `s3://BUCKET/KEY`: an S3 object, so accounts outlive the relay's host.
  Credentials and the region (`AWS_REGION`) come from the environment or
  the instance role, which needs `s3:GetObject` and `s3:PutObject` on the
  object and `s3:ListBucket` on the bucket (without it, S3 answers a
  missing object with 403, and the relay will not seed an empty store).
  With SSE-KMS, it also needs `kms:GenerateDataKey` (writes) and
  `kms:Decrypt` (reads, including the read-back after an unconfirmed
  write) on the bucket's key: granted already for the AWS-managed
  `aws/s3` key by its key policy, but for a customer-managed key in both
  the key policy and the role's policy. Turn on versioning, which keeps
  every generation as history.
- `file:PATH`: a local file, for a relay whose accounts need not survive
  its host.

```sh
arc-relay accounts list
arc-relay accounts add alexei                 # -relay, -max-devices N
arc-relay accounts add-token alexei laptop    # prints the new token once
arc-relay accounts revoke alexei/laptop       # closes its session at once
arc-relay accounts remove alexei
```

The commands talk to the running relay through its control socket
(`accounts.control`, default `/run/arc-relay`, root only). With the relay
stopped, they change the store themselves (`accounts.store`, or `-store`
with `-control`; see Relay configuration). Either way, a command succeeds only once the store has
the change. If the store does not confirm a write and cannot be read back,
the command says the outcome is unknown (and `add-token` still prints the
token, in case the device was added): run `list` to see.

The store also holds a **writer lease**: the relay authenticates clients
only while it holds it, renewing it every minute (`accounts.lease`,
default 15 minutes). A relay that cannot renew it, because the store is
unreachable or another relay took it, stops after the lease runs out and
closes its sessions; its clients are told the relay is full and keep
retrying. A clean shutdown releases the lease. After a crash, the relay
restarted with the same `accounts.control` directory retakes it at once,
proven its own by the lease token it keeps there; any other relay, even one
with the same `accounts.holder` name, waits for it to expire, or for
`arc-relay accounts takeover`, which you run only when the old relay is
gone: on the waiting relay's host, that relay takes the lease at once
(with no relay running, it uses the store directly). `front.listen` still
needs `tokens-file`, without `accounts.store`.

Clients of one account can reach each other's tunnel addresses; clients of
different accounts never can. (Split TCP never connects a stream to another
client, even within an account.) Only accounts marked `relay` reach the
relay host, where the operator may run services: its tunnel address, and
the addresses of its interfaces (read at startup), whether by IP
forwarding or by split TCP. A bare `TOKEN` line is an account of its own,
named by its line number (`line3`), without relay access; since inserting
a line above it renames it, prefer named accounts. The relay logs each
session's account. All accounts share the relay's exit address.

No account reaches loopback, link-local (cloud metadata services among
them), multicast or broadcast destinations. The `deny` list of prefixes
closes networks private to the operator, such as the relay's VPC, to every
account, by IP forwarding and split TCP alike. Split TCP connects from the
relay host itself, so host firewall rules on forwarded traffic do not
cover it; `deny` does. The relay host's own addresses stay reachable for
`relay` accounts even inside a denied network.

An address that reaches the host without being on one of its interfaces,
such as a cloud provider's public IP mapped by NAT, is not a host address;
if the host serves anything private on it, list it in `deny`. Where no
account needs the host's other addresses, a host firewall rule such as
`iptables -A INPUT -i arc0 ! -d 10.77.0.1 -j DROP` adds a second line of
defense for IP forwarding (not for split TCP, which only the relay's own
checks cover).

#### Enrolling devices with invites

With `accounts.store`, a device can enroll itself: the operator prints a
single-use invite for an account, and its holder redeems it with
`arc-client enroll`, over ARC itself, on the carriers the invite names
([spec/self-service-accounts.md](spec/self-service-accounts.md) §3.3–3.4).

```sh
# on the relay host (or through its control socket)
arc-relay accounts invite -address 203.0.113.7 alexei            # UDP 4433
arc-relay accounts invite -address 203.0.113.7 -tls-port 443 \
    -tls-cover s3.amazonaws.com -tls-fingerprint chrome -ttl 24h alexei
# on the device
arc-client enroll -profile ~/.config/arc/relay arc1:...
sudo arc-client run -profile ~/.config/arc/relay -full-tunnel
```

A TLS invite's device poses as a browser (the cover name, and the
fingerprint if given), so a relay inviting with `-tls-port` sets
`tls.camouflage: true`. An invite without a UDP port makes a profile with
`no-udp=true`: the device opens only its TLS carrier. Invites are for
IPv4 addresses only, as clients reach relays over IPv4.

The invite (about 100 characters) holds the relay's address, ports and
pinned key, and a secret that only travels inside the Noise handshake.
`enroll` makes the device a key and a token, writes them with the relay's
settings to the profile directory **before** connecting, and registers
the token, bound to that key: a copied token is refused from any other
machine. An interrupted enrollment is rerun with the same command and
resumes with the same key and token, which the relay recognizes even
after the invite has expired. An invite another device already redeemed,
or one past its expiry (48 hours by default), is refused, and the relay
logs a warning for the first. `run -profile` fills in `-relay`,
`-relay-key`, `-token-file`, `-key-file` and the TLS settings; flags given
on the command line win. The store keeps only the invite's hash.

An enrolled device can invite another device to its own account, without
the operator, when the relay sets `accounts.invite-key-file`
([spec/self-service-accounts.md](spec/self-service-accounts.md) §3.6):

```yaml
# relay.yaml
accounts:
  store: s3://...
  invite-key-file: /etc/arc/invite.key
```

```sh
arc-client invite -profile ~/.config/arc/relay        # prints arc1:..., valid 24 hours
```

Only devices that enrolled with a key may mint, and only while their
account allows it (`invites=yes`, the default). An account may have 2
unredeemed invites outstanding, and no more devices than its cap; a chain
of devices inviting devices is at most 8 long. The invite's secret is
derived from the invite key, which is kept apart from the accounts store
(a copy of the store yields no secret): every relay serving the store
needs the same key. `invite` keeps its request in the profile until it is
answered, so a rerun after an interruption prints the same invite, never a
second one. The relay logs each minted invite.

Each device remembers the device that invited it. For a device known to
be compromised, `arc-relay accounts revoke -descendants ACCOUNT/DEVICE`
also revokes every device enrolled through its invites, and theirs in
turn. When it is unclear which device was compromised, `arc-relay
accounts rotate ACCOUNT` (with the invite flags) revokes all the account's
devices and invites, keeps its policy, and prints a fresh operator invite.

A device can also list its account's devices and revoke them, so a person
who loses a laptop can cut it off from their desktop at once
([spec/self-service-accounts.md](spec/self-service-accounts.md) §3.8):

```sh
arc-client devices -profile ~/.config/arc/relay        # a tree of who invited whom
arc-client revoke -profile ~/.config/arc/relay laptop  # -descendants: its invitees too
```

Only devices that enrolled with a key may, while their account allows it
(`manage=yes`, the default), and a device may revoke others only once it
has been enrolled for 24 hours (it may always revoke itself, but not its
descendants with it). A revoked
device's sessions close at once, and its client stops reconnecting. Since
a stolen device can use these commands too, revocations by devices are
soft: the relay logs each as a warning, and for 7 days the operator can
undo them, then revoke the thief's device:

```sh
arc-relay accounts list                        # shows devices revoked by devices
arc-relay accounts restore alexei/desktop      # same ID, token and key as before
arc-relay accounts revoke -descendants alexei/laptop
```

Operator revocations are final, and `rotate` makes earlier revocations by
devices final too.

### Services

A relay keeps a registry of named services: each a stable virtual
address and TCP port in a service subnet, provided by an upstream on the
relay or by a key-bound device, and reachable only by the devices and
accounts it is granted to
([spec/service-publication.md](spec/service-publication.md)). The
registry lives in the accounts store, so it needs `accounts.store`.
Clients reach relay-provided services by address: the relay announces
its service subnet to each session, and the client routes it through the
tunnel and carries its TCP connections there as streams to the relay,
which admits each one against the registry and connects it to the
service's upstream. The subnet must be private (10/8, 172.16/12,
192.168/16 or 100.64/10); changing it reconnects the relay's sessions. Raw IP to the subnet goes
nowhere, but for DNS to its resolver.

A device-provided service is a port on one of an account's devices: the
relay connects to it at the device's tunnel address, through the device's
own session, so the device needs nothing but the service and an ordinary
client, behind NAT or not. The service must listen on the tunnel
interface (or all interfaces); the relay connects from the tunnel
network's last address (`10.77.255.254` for a /16), the account's other
devices reach it there anyway, and a host firewall can narrow it to those.
The connection to the device is plain TCP through the tunnel, and it is
reset when the device's session ends; while the device is offline,
connecting to the service fails.

```sh
arc-relay services subnet 10.78.0.0/16        # once; .1 is kept for the resolver
arc-relay services add ops/mailbox -port 443 -provider relay -upstream unix:/run/mailbox.sock
arc-relay services add alexei/ssh -port 22 -provider alexei/desktop   # the desktop's sshd, port 22
arc-relay services add alexei/dev -port 80 -provider alexei/desktop -device-port 3000
arc-relay services grant alexei/ssh ops/laptop -ttl 72h   # a key-bound device
arc-relay services grant ops/mailbox alexei               # every key-bound device of an account
arc-relay services list
```

```sh
# Client: nothing to configure. The announced subnet is routed and its TCP
# is always split, even with -split-tcp off; service names resolve.
sudo bin/arc-client run ...
curl http://mailbox.ops.arc.internal/   # or its address, from services list
```

The relay answers DNS at the subnet's first host (`.1`, port 53, UDP and
TCP), for each session alone
([spec/service-publication.md](spec/service-publication.md) §5.3). A
service is `NAME.ACCOUNT.arc.internal`, and resolves only for a device
granted it; an unknown name and one the device may not use get the same
empty answer. A device is `DEVICE.ACCOUNT.arc.internal` too (its name
lowercased), resolving to its tunnel address for the other devices of
its account, which reach it there by IP already: `ssh
desktop.alexei.arc.internal` with sshd running on the desktop. A
service's name takes precedence, and a name two devices share resolves
to neither. Other names go to the relay's `dns` resolver, if set, else
are refused. The relay caches nothing, so a revoked grant stops resolving
at once, and every connection is still checked. `services.dns: false`
turns the resolver off.

The client routes `arc.internal` to the resolver through the host's
resolver manager (systemd-resolved, or macOS's), in split and full
tunnels alike, so browsers and other applications resolve service names
with no configuration; `-service-dns=false` opts out. A full tunnel whose
relay offers a resolver uses `.1` as its only one, since it answers every
name. On Linux, a full tunnel with `-dns` cannot also route the zone (a
link has one resolver list), so services are reached by address there.
The resolver stays installed only while the service subnet is routed:
it is withdrawn when the relay stops offering one, and a client that
cannot remove a stale one stops rather than run with it. The macOS
resolver has not yet been validated on a real host.
Browsers that send DNS over HTTPS strictly (bypassing the system
resolver) do not see service names. A name gives only the address: a
service on a port other than 80 or 443 still needs its port in the URL,
and no public certificate authority issues certificates for
`arc.internal`.

A relay may accept service streams only, leaving clients' other TCP to
raw IP: `split-tcp: services-only`. Revoking a grant,
the consumer or the provider, or changing the service, resets its open
connections. A session holds at most `services.max-streams-per-session` (128)
service connections, a service at most `services.max-conns-per-service`
(1024), one device's services together at most
`services.max-conns-per-provider` (256), and the relay at most
`services.max-conns` (4096); opens past them are reset. An expired
grant or service closes its connections within about 5 s.

A service is named by a DNS label (lowercase letters, digits, inner
`-`), and its canonical name is `NAME.ACCOUNT` in lowercase. The account
must have a DNS-style name. Addresses are allocated in order and never
reused. A removed service's canonical name is never registered again, so
a stale address or name cannot reach another service. `list` shows what
is left of each resource. Registry changes stop 64 KiB short of the
store's size limit, which keeps room for revocations. If the subnet
overlaps the relay's tunnel network, denied networks or host addresses,
which a subnet set offline with `-store` can, the relay disables
services and logs why, and `list` shows it as `DISABLED`. To recover,
change the relay's networks. Revoking a device removes its grants and detaches the
services it provides; restoring it brings neither back, and
`arc-relay services provider ACCOUNT/NAME -provider ...` re-approves a
provider.

### Diagnostics

When someone else runs a client on a network that interferes with ARC,
the relay's operator can receive that client's diagnostics without asking
for them. The relay accepts uploads when it sets `diagnostics-dir`; the
client opts in with `-share-diagnostics`:

```sh
echo 'diagnostics-dir: /var/lib/arc/diagnostics' >> /etc/arc/relay.yaml
sudo bin/arc-client run ... -share-diagnostics
```

The client keeps a journal, `journal.jsonl` by default (`-journal FILE`):
its log at debug level, including each carrier's failures (a TLS
handshake reset, a timeout), path quality every ten minutes, and the
version, platform and carriers it runs with. The journal persists across
runs, up to 4 MiB, so a run that never connected is uploaded by the next
one that does. It belongs to the relay whose key the client pins: a client
pointed at a different relay discards what the journal held rather than
send it to another operator. Uploads go over the session 5 s after it
comes up and every ten minutes after; what the relay confirms it stored
leaves the journal. The journal holds addresses (the relay's, and those of
the client's own links as the relay sees them). ARC does not log traffic
or credentials, but the journal is the client's whole debug log: read it
before sharing it anywhere else.

The relay stores each upload as `DIR/ACCOUNT/TIME-ADDRESS.jsonl` and logs
`diagnostics received` with the account. Uploads are client-chosen data
on the relay's disk, so they are bounded: at most 8 MiB per upload, and
64 MiB and 256 uploads per account: each new upload, once stored, deletes
the account's oldest as needed to stay within them (an upload that fails
deletes nothing). One upload runs at a time per client and four per
account, an upload that stalls for two minutes or runs past thirty is
abandoned, and empty uploads are refused. Other files you put in an
account's directory count toward its 64 MiB but are never deleted.
`-journal` without `-share-diagnostics` keeps the journal locally only.

A client that never gets a session up never uploads, so the relay logs
what it sees of attempts, with each client's address:

- `handshake not completed`: a handshake arrived and the relay answered,
  but the client never authenticated. `init_resends` counts how often the
  client resent its first message; it does so only until it hears the
  answer, so resends mean the relay's replies were not reaching it.
  None means nothing after the first message arrived.
- `handshake rejected: unknown token`; `handshake rejected: relay at
  capacity`; `handshake rejected: authorization failed` for a valid token
  refused for another `reason`, such as an exhausted address pool; and
  `handshake failed`, for a client pinning another relay key (or a
  corrupted packet).
- `tls connection failed`, with the `stage` it stopped at: `tcp` (nothing
  arrived), `client_hello` (a ClientHello started but did not finish, or
  did not parse), `after_client_hello` (the relay parsed it but sent
  nothing back), `after_server_hello` (the relay answered and the
  handshake then failed), or `alpn`; with its SNI and ALPN (cut short if
  long), bytes each way and duration. A carrier that ends logs `tls
  carrier closed` likewise.
- `session established` names the TLS carrier's TCP peer, not its
  internal address, and adds `handshake_seconds` and `init_resends`.
- `connections refused by admission limits`, at most once a minute and
  only if any were: handshakes dropped because the relay was full
  (`udp_relay_full`) or over its handshake rate (`udp_rate_limited`), and
  TCP connections closed before TLS because a limit was reached, by
  which limit, with how many sources and the one refused most
  (`tls_top_source`).

These lines are unauthenticated, so they are limited to 60 a minute; the
next line logged counts those dropped as `suppressed`.

The end-to-end test builds this setup in three network namespaces:

```sh
sudo test/netns/e2e.sh bin                                   # Linux
docker build -f test/netns/Dockerfile -t arc-e2e . && docker run --rm --privileged arc-e2e   # macOS
```

`test/netns/accounts.sh` checks account isolation, the relay host's addresses and `deny` with
two clients and split TCP (`docker run --rm --privileged arc-e2e accounts`).
`test/netns/dns.sh` checks the private resolver: a granted service's name over UDP and TCP, the
same empty answer for an ungranted and an unknown name, forwarding, and connecting by the resolved
address; then, with its own systemd-resolved in the client's namespaces, that applications resolve
service names through the host's DNS beside its own resolver, and that the client withdraws,
restores and removes the zone, stopping when it cannot remove a stale one (needs `dig`, `curl`,
`python3`, `dbus-daemon` and systemd-resolved installed).
`test/netns/degraded.sh` runs plain routing, ARC, and WireGuard under netem loss, delay, jitter, and
bandwidth limits, and measures ARC's failover across two links, whether it moves traffic off a lossy
link, and what redundancy does when both links are lossy (`docker run --rm --privileged arc-e2e degraded`).
`test/netns/fec.sh` compares FEC off, auto, and always under uniform and bursty loss, as medians of
repeated runs (`docker run --rm --privileged arc-e2e fec [SECONDS] [REPS]`).
`test/netns/split.sh` compares TCP through ARC with split TCP off and on, from a clean link to 90%
loss (`docker run --rm --privileged arc-e2e split [SECONDS] [REPS]`).
`test/netns/stall.sh` compares TCP downloads through plain routing and ARC while the client's link
stalls periodically, as Wi-Fi does when AWDL takes the radio off-channel, with the access point
holding only a few frames meanwhile (`docker run --rm --privileged arc-e2e stall [SECONDS] [REPS]`).
`test/netns/bench.sh` compares ARC's throughput with kernel WireGuard over the same topology
(`docker run --rm --privileged arc-e2e bench` on macOS). Treat its numbers as relative: both ends
share one machine.

## The client on macOS

The relay runs on Linux; the client also runs on macOS, with the same flags:

```sh
go build -o bin/ ./cmd/arc-client
sudo bin/arc-client run -relay RELAY_IP:4433 -relay-key RELAY_PUBLIC_KEY -full-tunnel -dns 1.1.1.1
```

The interface is the next free `utunN` (`-tun utunN` picks one). macOS has
no socket marks or policy routing, so a full tunnel works differently:

- **Carriers are bound to their interface** (`IP_BOUND_IF`), which routes
  them by that interface's own routes rather than the tunnel's. With no
  `-bind`, the client binds to the default route's interface at startup and
  stays there: if the Mac moves from Wi-Fi to Ethernet, restart it, or pass
  `-bind en0 -bind en7` to use both.
- **Routes** `0.0.0.0/1` and `128.0.0.0/1` go through the tunnel, and IPv6
  is rejected. Directly connected networks keep their more specific
  routes, so unlike on Linux the local network stays reachable outside the
  tunnel. DNS still goes through the tunnel's resolver.
- **DNS** is published to configd's dynamic store as a service that
  overrides the primary one (`-dns-mode scutil`, the default), as VPN
  clients do, and removed on exit. Nothing persistent changes. If the
  client is killed before it can clean up, the next run replaces the
  entry, or remove it with
  `printf 'remove State:/Network/Service/arc/IPv4\nremove State:/Network/Service/arc/DNS\n' | sudo scutil`.

`test/macos/e2e.sh` checks split and full tunnels against a relay in
Docker Desktop.

## License

Copyright (C) 2026 Lane Shetron.

ARC is free software: you can redistribute it and/or modify it under the
terms of the GNU Affero General Public License, version 3, as published by
the Free Software Foundation. See [LICENSE](LICENSE) for the full text.

If you run a modified version as a network service, the AGPL requires you to
offer its users the corresponding source code. For other licensing terms,
contact the copyright holder.
