# ARC — Private DNS: device names

**Status:** implemented. Wire contract: [ARC/1](ARC-v1-Protocol-and-Implementation-Handoff.md)
§11.6 and the [wire registry](wire-registry.md) (features bit 8).

ARC is a private network between an account's devices. A relay with an
accounts store answers DNS for its sessions, so a device finds another
device of its account by name and reaches it at its tunnel address,
over IP, as it would without DNS. DNS is discovery, not authorization:
it grants nothing, and the relay's forwarding policy decides every
packet as before.

Discovery of what devices offer (DNS-SD, RFC 6763) builds on this zone
and is a separate design. Names do not yet survive a device's address
changing between sessions: persistent addressing is a separate design
too.

## 1. Placement

- **Address.** The resolver answers in the relay, port 53, UDP and TCP,
  at the tunnel network's last host (`wire.TunnelResolver`:
  `10.77.255.254` in a /16, `10.77.0.254` in a /24). `AUTH_RESULT`
  features bit 8 offers it. A tunnel network smaller than /29 has no
  resolver, so a /30's one client address stays leasable.
- **Reservation.** The relay never leases that address, whether or not
  it runs the resolver: the address belongs to the resolver
  permanently, so turning `private-dns` on or off never changes which
  addresses clients may hold. A network gives up that one client
  address.
- **Configuration.** The resolver runs only with `accounts.store`,
  whose devices it names; a `tokens-file` relay does not offer it.
  `private-dns: false` turns it off; `dns`, the relay's upstream
  resolver, is a separate setting.

## 2. Session binding

UDP queries are taken from the session's packets before the gateway's
forwarding policy. TCP queries (DNS over TCP, RFC 7766 framing) arrive
as a stream to the resolver's port 53, answered in process with no
dial. Bit 8 allows that one stream even without bit 2 (`STREAM_OPEN` in
general), so a relay with `split-tcp: off` still carries DNS over TCP,
which answers truncated to fit the tunnel need; it ignores a stream to
any other destination. Its TCP to the resolver is the one TCP into the
tunnel network a client splits.

The session is the asker: answers go back on it alone, never decided by
a source address or anything in the query. Only an unfragmented UDP
datagram to port 53 is a query; every other packet to the resolver's
address is dropped, and the client sends nothing else there.

## 3. Admission

Each UDP query, each stream, each query on a stream, and each forwarded
answer before it is sent, needs the session's lease live and bound to
it; a session revoked, or whose binding was refused, gets nothing more,
and its streams' work upstream is canceled at once. The resolver is
exempt from destination policy as the operator's infrastructure, not
from session validity. The writer gate is not consulted, as for
forwarding.

## 4. Names

- **Zone.** Fixed, `arc.internal`, so no wire field names it.
- **Devices.** A device is `DEVICE.ACCOUNT.arc.internal`
  (`accounts.DeviceHostName`: its name lowercased, which must then be
  one DNS label, under its account's DNS name), in any case. It is
  answered only to a device of the same account, which reaches it by
  tunnel address already, with the A records of its live sessions'
  tunnel addresses (one, or briefly two while it reconnects), TTL 30 s.
- **Uniqueness.** A name belongs to a device only if no other device
  enrolled in the account has it, connected or not: `Desktop` and
  `desktop` resolve to neither, whichever is online, so a name never
  follows availability.
- **Everything else in the zone.** A device that is not connected,
  another account's device, a shared name or an unknown name gets one
  answer: NOERROR, no records, the zone's SOA (negative TTL 30 s). Not
  NXDOMAIN, which would deny names below it; accounts' names may have
  several labels. A device name's other types are NOERROR with no
  records too.
- **Other names.** Forwarded to the relay's `dns` resolver, if set: UDP
  under a relay-chosen ID, matched to its question and returned only to
  the asking session while it lives; TCP one connection per query.
  Without `dns`, refused (REFUSED). Nothing in the zone is forwarded.
- **Caching.** None in the relay: every query is decided against the
  applied state. Clients' caches are bounded by the TTLs.

## 5. Bounds

Per session, 50 queries a second (burst 100) over UDP and TCP together,
32 forwarded UDP queries waiting, and 4 resolver TCP streams (each at
most 64 queries, one at a time, closed after 10 s idle; a fifth is reset
CAPACITY). The relay has 1024 places upstream for UDP and TCP queries
together, each held until its query settles (an answer, its 4 s timeout,
or cancellation); a TCP query refused a place gets SERVFAIL. A stream's
reset, its session's end or the relay's shutdown cancels its work
upstream at once, and its place among the session's streams is held
until that work has settled. Forwarded UDP queries past their timeout
are forgotten within a second, and a reply after it is dropped. An
upstream answer, over UDP or TCP, must be a response with the query's ID
and its one question. Queries are at most 1232 bytes. A UDP reply larger
than the tunnel MTU is truncated to its question with TC set, so the
client retries over TCP.

## 6. Clients

arc-client routes the zone to the resolver through the host's resolver
manager (systemd-resolved: `~arc.internal` on the tunnel link; macOS: a
supplemental resolver matching the zone), in split and full tunnels;
`-private-dns=false` opts out. A full tunnel whose relay offers a
resolver uses the private one as its only one, as it answers every
name; with `-dns` on Linux, where a link has one resolver list, device
names are not resolved. libarc reports `private_resolver` and
`private_zone` for the app's match domains.

A private resolver, the zone's or a full tunnel's only one, stays
installed only while the tunnel network's route is in place: the client
withdraws it before the route changes or goes (or the relay stops
offering it), before installing anything else, so a failed update
cannot restore it, and a removal it cannot confirm fails the network's
setup (the client stops), keeping the removal to retry at exit. A public
resolver, not tied to the route, is restored by a failed update.

## 7. Validation

`test/netns/dns.sh` runs systemd-resolved in the client's namespaces and
resolves device names as applications do (`getent`), beside the host's
own resolver, through withdrawal, restoration, a failed removal and the
client's exit; and a full tunnel whose only resolver is the private one,
giving way to the relay's and back, and failing closed. The macOS
supplemental resolver, and the libarc fields on iOS/macOS, are covered
by unit tests only: validating them on real hosts is a rollout
requirement.
