# ARC — Service publication, discovery and ingress

**Status:** draft design, revision 5; no implementation. Supersedes
[PR #89](https://github.com/laneshetron/arc/pull/89).
Companion to [ARC/1 handoff](ARC-v1-Protocol-and-Implementation-Handoff.md)
and [wire registry](wire-registry.md). Device-hosted services need no
new stream protocol: the relay dials the device's tunnel address (§6).

## 1. Purpose

ARC should let applications reach an authorized resource by ordinary
IP networking, regardless of where it runs. A service may live on
the relay, elsewhere in its network, or on an ARC device behind NAT.
Private service addresses and optional external ingress are two ways
to reach the same registered resource.

Examples: independent agent mailbox, Void storage and fetch workers,
SSH to a desktop GPU (no AI agent on the desktop), and ngrok-like
exposure of a local HTTP server or webhook.

ARC owns connectivity, device identity, service authorization and
routing. Applications own data, credentials, and application policy.
There is no mailbox, filesystem, shell protocol or job scheduler in
the relay.

V1 supports TCP and optional HTTP(S) ingress. Dedicated private DNS
infrastructure may intercept UDP/53 (with TCP fallback); this is not
UDP/QUIC service publication. No P2P mesh, arbitrary cross-account IP
grants, multi-relay discovery or payload transport on the control-only
DNS lifeline.
Existing transparent IP, account isolation and ordinary egress remain
unchanged. Public exposure is off by default.

## 2. Architecture

```text
 ARC consumer                 external consumer
 ordinary TCP/IP              HTTPS / TCP
 virtual IP + DNS name               |
        |                     optional public edge
 client split TCP                    |
 authenticated STREAM_OPEN           |
        +---------- ingress adapters +
                         |
                 service registry/router
                   /                 \
        approved relay upstream    provider session
        TCP / Unix socket         outbound ARC, behind NAT
                  |                   |
             Void / mailbox       loopback sshd / web app
```

Each service has a stable virtual IPv4 address and a TCP destination
port in a dedicated service subnet. A private consumer connects to
that endpoint as it would to any other host. The ARC client always
splits TCP to the configured service subnet using its existing
packet-path TCP stack, independent of ordinary split-TCP policy.
The relay resolves STREAM_OPEN(addr:port) using the authenticated
session and service registry. Raw IP to service endpoints is denied.
The provider never receives a consumer-chosen target address or port.

External ingress maps an explicitly configured hostname or public
TCP port to the same service ID. A relay-local upstream requires
no provider-side stream protocol. A device-hosted upstream uses
the provider's outbound ARC session; no public listener is required
on that device.

The router, registry and ingress adapters are separate modules.
The public edge can be a separate process. Neither Void nor the
mailbox is a dependency of arc-relay. No private consumer requires
a local listener, proxy command, SDK or application modification.

## 3. Registry and identity

### 3.1 Principals

An ARC principal is (relay identity, immutable account ID,
immutable device ID, active session/lease generation). Only active,
key-bound devices may use the new private service mechanism.
Legacy devices retain existing network access but gain no service
rights. Obtain the principal and its lifetime from the actual
authenticated session; never identify a caller by its source IP
after a socket accept.

Operator, external authenticated subject (issuer + subject), and
anonymous are distinct principal types. Names are labels, not
authorization identities. An external user cannot claim ARC device
identity. A device is not a human, OS user, agent or app identity.

### 3.2 Durable service registration

Logical fields; persistence encoding is a separate implementation review.

```text
Service {
    id:              immutable random >= 128-bit ID
    owner_account:   immutable account ID
    name:            unique qualified private DNS name
    generation:      monotonic policy/config version
    virtual_ipv4:    stable allocated service address
    virtual_port:    TCP port
    provider:        relay | device(immutable device ID)
    target:          approved relay upstream | port at the device
    consume_grants:  principal selectors + permitted ingress modes
    ingress:         private | protected-http | public-http | public-tcp
    external_route:  operator-owned hostname/port, if enabled
    expires_at:      optional registration expiry
    limits:          connection/rate/timeout policy
}
```

Operator creates registrations, assigns providers, grants access
and configures public routes. A device owner opts in locally and
may advertise/withdraw availability of approved registrations,
not change policy, publish another device's service or claim an
arbitrary public hostname. Self-service publication and delegated
rights are follow-ups. Account management rights do not imply
publication rights.

A service is not a peer IP grant. Authorization is directional
and per service. Moving a resource to an approved new provider
retains its service ID/address/name, advances the generation and
closes old connections. Deleting and re-creating a resource creates
a new identity, not a resurrection of grants.

### 3.3 Address space

Configure a relay-owned IPv4 service subnet distinct from client
leases, relay/host addresses, other tunnel networks and operator
infrastructure. Validate overlaps with configured routes and
reserved/denied destination classes before activation; deployments
must choose a range that does not conflict with consumer LANs or
other VPNs. Never allocate addresses from the device lease pool.

Allocate one virtual address per service and explicitly match its
TCP port. Reserve infrastructure addresses (including the private
resolver, if enabled) separately; they cannot become services.
Persist allocations and retired-address/name tombstones.
An address/port endpoint and private DNS name must not be reassigned
to a different service identity within the active namespace: stale
DNS caches, saved configurations and literal IPs must not reach an
unrelated resource. DNS TTL alone is insufficient. On exhaustion,
reject registration or provision a new nonoverlapping subnet via
an explicit route migration; do not silently recycle endpoints.
The registry PR must document a lifetime allocation budget, including
retired services and reserved addresses, not merely live registrations.
For illustration, a /16 has 65,536 address slots before reservations;
creation/deletion churn consumes that budget. Expose remaining capacity
and warn before exhaustion. A new subnet reconnects consumers' sessions, which
learn it from the relay and update routes and forced-split rules;
keep old retired ranges denied, including during migration. Persist
allocation and retirement atomically with registration. Restore/rollback
must not lose the allocation history.

Unassigned addresses, wrong ports, unsupported IP protocols and
unauthorized endpoints within the service subnet fail closed. Raw
IP to the entire reserved subnet is denied before ordinary TUN/egress
routing (except the explicit DNS infrastructure endpoint in §5.3).
STREAM_OPEN to that range is dispatched only to the service router
or reserved DNS TCP handler. No fallback to the host network, SNAT,
peer forwarding or arbitrary dial. Public listeners use separate
ingress configuration, not the virtual subnet as an internet route.

### 3.4 Persistence and availability

Use a small versioned registry, logically separate from the accounts
file, with atomic writes, monotonic revisions and validated account
and device references. No mailbox-specific account format change.

Admission evaluates live account state and registry together.
Revocation/removal immediately invalidates affected device/provider
registrations and grants when applied, even if registry cleanup is
delayed. Unresolved references fail closed. Device-specific grants
and provider registrations invalidated by revocation must not
silently revive on restore. Persist invalidation or reconcile using
durable account revocation history before serving, including after
restart. If the history is insufficient, fail closed until reconciled.
Account-wide grants apply to currently valid member devices as an
explicit account policy, not as restoration of old device grants.
Specify the synchronization/recovery contract in the registry PR.

**Phase 1 contract (implemented).** The registry is a separate set of
records in the same store object as the accounts, committed by the same
writer under its lease, not a second file. This departs from "logically
separate from the accounts file" above in storage only. The records,
limits and validation are the registry's own, and none of them is
application-specific. Co-location is what makes the revocation contract
simple and crash-safe:

- Every device removal (operator or device revocation, rotation, account
  removal) drops the device's grants and detaches the services it
  provides (`provider=none`, generation advanced) in the same
  transaction. A restore revives neither; the operator re-approves a
  provider with `services provider`. There is no window between two
  writes, so no reconciliation step and no dependency on how long
  tombstones are kept.
- Validation refuses any grant or provider naming a missing or unbound
  device, so a removal path that missed the registry fails its commit
  instead of committing a dangling reference.
- The registry follows the writer lease from relay to relay, and takeover
  needs nothing extra.

Format: the accounts file is written as version 3
(`# arc-accounts 3 ... service_net=PREFIX service_next=ADDR`) only once
it holds registry records, so a relay that never uses services can still
be rolled back. A version 2 file may not hold registry records, and a
relay refuses any later version rather than reading it as a tokens file.

```text
service SERVICE_ID ACCOUNT_ID NAME addr=IP port=N provider=relay|DEVICE_ID|none target=TARGET gen=N created=T [expires=T]
grant   ID SERVICE_ID device=DEVICE_ID|account=ACCOUNT_ID created=T [expires=T]
retired NAME.ACCOUNT at=T
```

Service IDs are 128-bit and random; other record IDs stay 64-bit. A
target is `tcp:IP:PORT` or `unix:/PATH` for the relay and `port:PORT`
for a device (a `label:NAME` from before phase 4 still loads, and
reaches nothing). Every byte is printable ASCII other than space
(0x21–0x7E), and a Unix path is at most 107 bytes, so a target that
commits always reads back as written.

Names: a service's canonical name is `SERVICE.ACCOUNT` in lowercase. It
is the private DNS name of §5.3 without the operator's zone. A service
name is one DNS label of lowercase letters, digits and inner hyphens, at
most 32 bytes. An account holds services only if its lowercased name is
dot-separated DNS labels, so accounts with `_` or an empty label cannot
hold any. Because the service part is a single label, the canonical name
maps to exactly one service. Uniqueness and retirement go by the
canonical name, so `Team/web` and `team/web` collide. A retired name
also stays retired across a re-created account under any spelling.

Addresses are allocated in order from the subnet's third address (the
network address and the resolver address, the first host, are reserved)
up to the address below broadcast, and never reused. Every address below
`service_next` that no live service holds is retired, so retired
addresses need no records.

Capacity is reported per resource:

- live services, at most 1024;
- subnet addresses, never reused;
- lifetime registrations: live services plus retired names, at most
  4096;
- grants, at most 4096;
- bytes.

`services list` names the resource that limits the next registration,
and `add` warns, naming it, when a permanent resource falls below a
tenth or bytes run low.

Headroom: a change that grows the registry (subnet, add, provider,
grant) is refused if it would leave less than 64 KiB under the store's
1 MiB limit. That room is for the changes that must not fail for lack of
space. Revocations may keep a tombstone with the revoked record, and
account removals add retired names. Removals of services and grants
never check headroom. What remains possible: account and device records
are not bounded by this check, so many accounts could still use up the
room. Operators near the limit see it in `list`.

Changing the subnet is refused once any address was allocated in it.
Migrating to a new subnet is left to a later change.

Subnet conflicts fail closed. Online, the relay refuses a subnet that
overlaps its tunnel network, denied networks or host addresses. A subnet
set offline (`-store`) cannot be checked against a relay, and neither
can a takeover by a relay whose networks differ. On every state it
applies, the gateway checks the subnet against its own networks. If they
overlap, it admits no service connection and logs why. `services list`
over the control socket shows the status as `DISABLED`. The registry
itself is kept unchanged. To recover, change the relay's tunnel network
or deny list so they no longer overlap. Until subnet migration exists,
the subnet itself can be changed only while nothing was allocated in it.

Admission follows the writer's serving gate, like session
authorization. While the relay is not serving accounts (its lease lost,
or a change it made unresolved, so the applied state may be stale), it
admits no service connection, even one the last applied state allows.

Expiry: on every commit and every lease renewal, the writer's prune
drops expired grants and retires expired services. A renewal that prunes
anything updates the gateway like any other change. Authorization also
checks expiry itself, so nothing expired admits between commits.

Provider availability and connection state are ephemeral. A registry
write does not indicate an online service. Reconnect requires a new
authenticated advertisement; expiry cannot be extended by heartbeat.
Registration and route availability are separate.

## 4. Authorization and connection lifecycle

Separate publication, discovery, consumption and application
authorization. Default deny for new service access.

- Private: active key-bound ARC principal, matching grant and private
  ingress enabled. A grant never broadens general account/IP access.
- Protected external: trusted edge verifies external identity (e.g.
  OIDC), then authorizes it for the service. No implicit ARC identity.
- Public: anonymous ingress only by explicit operator permission.
  Upstream authentication still applies.
- Discovery: reveal only authorized private services; no upstream
  address, unrelated account or grants. Unknown and unauthorized
  names should have equivalent responses.

Every connection is admitted against the current service generation,
ACL, expiry, ingress, provider availability and quota. Bind it to
the consumer principal/session (if ARC), provider session (if remote),
service ID and generation. Admission/reservation and policy updates
must have a single ordering point; recheck an asynchronous dial on
completion. A stale completion closes its socket.

Revoke, withdraw, expire, delete or change the ACL/target: cancel
affected pending and established connections. Closing all on a service
generation change is acceptable in v1. Provider disconnect marks
its service offline and closes connections; consumer disconnect
closes its own connections. A path change in a live session preserves
bindings. A new session requires fresh admission and advertisement;
never replay TCP bytes or application mutations across reconnects.

## 5. Transparent private access

### 5.1 Consumer configuration and packet path

All platforms use ordinary application TCP/IP to virtual service
endpoints. The relay announces the service subnet to each session in
an optional `SERVICE_SUBNET` frame (§5.2); the client takes it from no
other source. Full-tunnel routing may already cover it;
split-tunnel deployments must install explicit routes. Existing
AUTH_RESULT lease/prefix and DNS fields are not a service-prefix
announcement; do not repurpose them. Validate overlaps and route
precedence, including on reconnect. An enabled service namespace must not intentionally route
outside ARC; tunnel-loss behavior must not be described as a
system-wide kill switch unless one is implemented.

Always split new TCP flows whose destination is in the configured
service subnet, irrespective of the ordinary split-TCP off/auto/always
setting. Initialize the existing client-side netstack when a service
subnet is configured even if ordinary splitting is off. Select by
destination at flow creation, retain the selection for its lifetime,
and reuse the existing STREAM_OPEN(addr:port), reliability and bridge
implementation. Non-service destinations retain their current behavior.
This is an explicit service mode, enabled by the relay's announcement, not a
change to the default for ordinary traffic. All service TCP inherits §11.3's
stream transport even on healthy links: primary-path scheduling,
no stream redundancy or FEC, and delay-based rate control which
can yield to competing loss-based TCP with a standing queue. Bulk
Void/SSH transfers may therefore be slower than plain tunneled TCP.
Accept this trade-off for a single ingress path; benchmark it in
phase 2 rather than adding a raw IP fallback or a second pacer.
Account for split flow state, early
data, fragmentation and resource limits in the client implementation;
malformed/unsupported service packets must fail closed. No raw IP
fallback if the stack cannot initialize, the session is unavailable,
the relay does not support STREAMS, a flow cannot be split or the
service is denied. Reset/refuse when possible, otherwise drop.
Reconfiguration or reconnect must not migrate a live flow to a new
service or session.

Both arc-client and libarc already implement the split-TCP packet
path. Add the service-prefix selection/configuration to their shared
engine and the relevant platform configuration interfaces. On Apple,
the existing packet-tunnel netstack is used, not a local network
listener/proxy inside the extension (see Apple's
[TN3120](https://developer.apple.com/documentation/Technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)).
Validate real macOS/iOS route, DNS, packet-path and sleep/reconnect
behavior as part of platform rollout. Existing clients, which ignore
the announcement and have no forced-split rule, are not promised
transparent service access; an existing always-split client may
work if configured routing and stream support suffice. There is
no new local proxy or application SDK requirement.

Illustrative commands/configuration, not existing CLI syntax:

```sh
# Relay operator
arc-relay services add engineering/desktop --provider engineering/workstation --tcp 22
arc-relay services grant engineering/desktop --device engineering/laptop

# Desktop: local opt-in, using the authenticated ARC runtime
arc expose tcp 127.0.0.1:22 --name engineering/desktop

# Consumer (subnet announced by the relay; DNS from phase 3)
ssh experiment@desktop.engineering.arc.internal
curl https://mailbox.engineering.arc.internal
```

Use an operator-controlled private DNS namespace. Applications verify
SSH host keys and TLS certificates against the intended service
name. Configure valid HTTPS certificates (e.g. controlled domain
with split-horizon DNS or explicitly trusted private CA); a virtual
IP is not a TLS identity. DNS is not required to test the IP endpoint.

### 5.2 Relay ingress

ARC/1 §11.3 carries a client-selected TCP connection as
STREAM_OPEN(addr:port) and reliable byte-stream frames. Intercept
opens to the reserved service subnet before ordinary allowDial/dial.
The authenticated stream's owning session is the consumer principal;
resolve the exact virtual IP/port and authorize against the current
registry, then reserve and bridge to the approved upstream. Reject
unknown, retired, wrong-port or disallowed endpoints with existing
stream reset semantics. No broad RelayAccess, new named-open frame
or source-IP-based socket attribution.

Separate stream capability from ordinary split-TCP egress policy.
Provide relay modes off, services-only and all (names illustrative).
Off preserves current NoStreams behavior; services-only advertises
STREAMS (AUTH_RESULT bit 2) and accepts service opens and the
configured DNS TCP endpoint, but resets non-service destination
opens with UNAUTHORIZED. All preserves ordinary egress policy
in addition to service dispatch. Existing configurations retain
their meanings; services-only is explicit opt-in, not an implicit
change to `split-tcp: off`. Diagnostics negotiation remains independent.
Configure consumers of services-only relays with ordinary splitting
off; old clients that split arbitrary destinations may receive resets.
Services-only needs no capability bit of its own.

In the relay PollIP path, deny raw IP packets destined for the entire
service subnet before ordinary gateway/TUN/host forwarding, except
the dedicated DNS infrastructure path in §5.3. Apply the reserved
subnet deny even when streams are unavailable or the service is
offline; reject malformed packets and unsupported fragments without
bypassing this policy. Raw TCP service termination on the relay is
not part of v1. If a future client cannot support split TCP, a
separate proposal may add session-bound relay termination without
weakening the authorization model. Service payloads do not traverse
the control-only DNS lifeline.

Existing same-account peer reachability is unchanged. An upstream
that should be available only through its registered endpoint should
bind to loopback or enforce its own host/application access policy.

**Phase 2 contract (implemented).**

Announcement (wire):
- A relay with a usable subnet and streams sets `AUTH_RESULT` features
  bit 6 (`SERVICES`) and sends `SERVICE_SUBNET` (`0x83`, 5 bytes: IPv4
  network address and prefix length, no host bits) in the same flight.
  `AUTH_RESULT` keeps its fixed length. Both frames are reliable and
  repeated with every answer to a duplicate `AUTH` and every refresh, so
  loss, duplication and reordering are tolerated.
- Bit 6 is meaningful only with bit 2 (`STREAMS`). A client seeing bit 6
  without bit 2 ignores it, and a relay never sends it so.
- With bit 6, the client does not consider the session established
  until it has both frames, in either order, and keeps the first
  `SERVICE_SUBNET` of the session. Without bit 6, the session has no
  service subnet and any `SERVICE_SUBNET` is ignored.
- The subnet is fixed for the session. When the relay's subnet changes
  (or services become disabled or enabled), the relay closes every
  session whose announced subnet differs, and the clients reconnect and
  learn the new one. Until a session is closed, its old subnet is still
  denied raw IP and ordinary dials, so a stale destination never falls
  through to egress.
- Old clients ignore the frame (`0x80`–`0xFF` are ignorable) and get
  ordinary connectivity. New clients of old relays see no bit 6 and do
  the same. No version change.

Validation:
- The whole subnet must lie within 10/8, 172.16/12, 192.168/16 or
  100.64/10. The registry refuses anything else, and an already-stored
  subnet outside them disables services until it changes.
- The client checks the announcement again: a masked IPv4 private
  prefix, disjoint from the leased tunnel network, the relay's address
  and every carrier endpoint. Stream endpoints are claimed under one
  lock with the subnet's acceptance, each just before it is dialed,
  including those resolved after startup: an endpoint claimed first
  makes a subnet holding it refused, and one in an accepted subnet is
  never dialed.
- A route for the subnet is installed only if it would not replace or
  shadow a route on another interface: any non-default route through
  another interface that covers it, lies inside it or equals it refuses
  it (Linux reads the kernel's table, macOS `netstat -rn`). Routes
  through the tunnel itself, such as the full-tunnel halves, do not
  count. A table the client cannot read fully (an unknown line, a row
  without an interface or with an unreadable destination, no header)
  refuses the route too.
- The subnet is in force only when all three agree: the carriers'
  exclusions, the host route and the client's forced splitting. A
  refusal by any of them withdraws it from the others for the session,
  logs a warning and leaves the session up without services. Packets
  to the refused subnet that still reach the client (as in a full
  tunnel) are dropped, neither split nor sent raw, whatever the
  ordinary splitting, and a split connection accepted for an earlier
  session is aborted. Other destinations are unaffected. libarc's host
  refuses with `ARC_SERVICE_SUBNET_REFUSED`. A subnet holding the
  relay's address, a conflict with the client's own configuration, is
  refused the same way. (A subnet that is not private or overlaps the
  leased network is no valid announcement: its traffic is ordinary,
  since dropping it could cut the tunnel itself, and the relay's denial
  still applies.)
- Carrier exclusions cover both the session's subnet and the one the
  host still routes from an earlier session, until the host confirms
  the new route or the removal.
- A host route the client installed stays recorded until its removal
  succeeds, and is removed again on the next session's setup; a failure
  to remove it ends the run rather than leave it unrecorded.

Client:
- There is no client option for the subnet: `arc-client -service-subnet`
  and libarc's `service_subnet` input are gone. The subnet comes from the
  session, and libarc reports it in the `network` event for the host app
  to route; the host replaces or removes the previous route on every
  event.
- The userspace stack starts when a subnet is announced, even with
  splitting off. A new TCP connection to the subnet is always split, and
  is selected by destination when its SYN is seen.
- Every other packet to the subnet is dropped, never sent: non-TCP,
  fragments, packets of unknown flows, and anything while the relay
  offers no streams.
- When a session ends, its split flows into the subnet are discarded,
  so a reconnect never resumes them against a new subnet.

Relay:
- An open to the gateway's current subnet is intercepted before the
  ordinary dial policy. It is admitted by `Gateway.AuthorizeService`,
  which checks the writer's gate, the lease, the subnet status, the
  grant and expiry. Every refusal is UNAUTHORIZED, and the reason is
  logged at debug level.
- A device-provided service is dialed at its device's tunnel address
  (§6); while the device has no session it resets with CONNECT_FAILED.
- A relay-provided service dials its registered `tcp:` or `unix:`
  upstream. The stream is bound to the service ID and generation it was
  admitted at.

Pending dials:
- Each upstream dial has its own context. It is canceled when the stream
  is dropped: by a revocation, an expiry, the session's end, the
  client's reset, or the relay's shutdown.
- A client FIN is not a reset. Data sent before it waits for the bridge.
- A canceled dial keeps its place in every limit until its result is
  back, and a connection it still made is then closed.
- A completion is bridged only after the full admission again
  (`AuthorizeService`, gate included), with the same service ID and
  generation. A completion that arrives while the writer does not serve
  is refused.

Rechecks and teardown:
- Connections are rechecked against the applied state whenever a state
  is applied (`ServicesChanged`). A connection that no longer admits is
  reset with UNAUTHORIZED and its upstream is aborted.
- Expiry is rechecked every 5 s (`ServiceRecheck`). That is a
  best-effort grace period: an established connection may outlive its
  service's or grant's expiry by up to that interval, plus the relay's
  scheduling delay. New opens check expiry at once.
- Established connections are rechecked against the applied state
  without the gate. Like sessions, they survive a writer that stops
  serving until the state it then applies says otherwise. New opens and
  dial completions are refused meanwhile.

Raw IP and stream modes:
- Raw IP from clients to any address in the subnet is dropped before
  forwarding, whatever the protocol, the fragment or the service state,
  and RelayAccess does not exempt it. Ordinary dials into the subnet are
  refused.
- `split-tcp: services-only` in the relay's configuration advertises
  STREAMS but resets non-service opens with UNAUTHORIZED. It leaves raw
  IP and diagnostics unchanged and needs `accounts.store`; the setting's
  values (`all`, `services-only`, `off`) are exclusive by construction.

Limits: service streams share the session's 256-stream cap with
ordinary and diagnostics streams.
- `services.max-streams-per-session` (default 128) bounds one session's service
  streams.
- `services.max-conns-per-service` (default 1024) bounds one service's connections
  across the relay.
- `services.max-conns` (default 4096) bounds all service connections of
  the relay.
- `services.max-conns-per-provider` (default 256, phase 4) bounds the
  connections to one device's services (§6).
- All of them count connections from admission until settled: dialing,
  including canceled dials not yet back, and bridged.
- An open past any limit is reset with CAPACITY and logged, naming
  the limit. Nothing is preempted, nothing falls back, and a closed
  connection frees its place.
- Diagnostics get no reserved capacity: a session that saturates its
  cap with ordinary streams can still crowd them out.

Carrier endpoints: a TLS or front endpoint that resolves into the
accepted subnet is never dialed, since the subnet is routed into the
tunnel; an announcement containing an endpoint already resolved or
dialed is refused. An endpoint that resolves only there fails that
connection attempt. Real-platform route validation must confirm this.

Ordinary connections follow `-split-tcp` alone. A service subnet runs
the userspace stack even with splitting off, and then splits nothing
else.

Remaining for phase 2 (rollout gates):
- the throughput and latency benchmark against plain tunneled TCP;
- validating Apple and other platform routes, route overlap detection
  on real hosts, and sleep or reconnect.

### 5.3 DNS and discovery

Use ARC application DNS configuration (§17.3), not the DNS carrier.
Phase 3 introduces a dedicated, reserved resolver endpoint if
private DNS is enabled. ARC currently advertises a resolver address;
it does not provide the proposed session-aware resolver. Intercept
only UDP/53 to that exact address in PollIP before the shared TUN;
dispatch each query with its authenticated active session. Support
DNS-over-TCP fallback at the same address via existing split TCP
and its authenticated stream dispatch. These are DNS infrastructure
exceptions, not general UDP service publication. Client policy
permits only the exact reserved resolver UDP endpoint to use raw IP
inside the service subnet; all other service-subnet UDP/raw TCP
is denied at the relay. Reject malformed/fragmented DNS packets,
bound request state, reply size, rate and amplification, and return
responses only to the owning active session, never a reused lease.
Do not forward private names to public recursive resolvers.

Return authorized service names and virtual addresses; unknown and
unauthorized names get equivalent negative answers. Bind resolver
state and caches to the relevant authorization scope and policy
generation; never trust a caller-supplied identity or bare source IP.
An operator may configure the resolver as the ARC application DNS
server or use supported split DNS; if it serves other names, use
explicitly configured upstream resolution. Validate client platform
DNS routing before rollout. Existing ordinary DNS behavior remains
unchanged when private DNS is disabled.

DNS is discovery, not authorization. Every TCP connection rechecks
current grants, even when a record is cached. Use bounded TTLs.
An optional listing UI/CLI can use a separately authenticated
application endpoint; no wire discovery protocol. Start with literal
addresses, explicit routes and forced splitting, then add DNS.

**Phase 3 contract (implemented).**

- **Placement.** The resolver runs in the relay, at the reserved first
  host of the service subnet (`.1`), port 53, for each session announced
  the subnet. The relay advertises it with `AUTH_RESULT` features bit 7,
  only with bit 6 (ARC/1 §11.6); `services.dns` (default on) turns it
  off, leaving `.1` dropped as in phase 2.
- **Session binding.** UDP queries are taken from the session's packets
  before the gateway's forwarding policy, and TCP queries arrive as a
  stream to `.1:53`, answered in process with no dial. The session is
  the asker: answers go back on it alone, decided by its device's
  grants, never by a source address or anything in the query. Only an
  unfragmented UDP datagram to port 53 is a query; every other packet
  to `.1` is dropped, and the client sends nothing else there.
- **Admission.** Each UDP query, each stream, each query on a stream,
  and each forwarded answer before it is sent, needs the session's
  lease live and bound to it; one revoked, or whose binding was
  refused, gets nothing more. The resolver is exempt from destination
  policy as the operator's infrastructure, not from session validity.
  The writer gate is not consulted, as for forwarding: admitted
  sessions keep the resolver while the writer is not serving, and the
  zone's names then fail closed with service authorization.
- **Names.** The zone is fixed, `arc.internal`, so no wire field names
  it: a service is `NAME.ACCOUNT.arc.internal`, its canonical name in
  the zone, in any case. A device the gateway would admit to the
  service gets its A record (TTL 30 s). Every other name in the zone,
  unknown, ungranted, expired or of an account, gets one answer:
  NOERROR, no records, the zone's SOA (negative TTL 30 s). Not NXDOMAIN,
  which would deny names below it, and accounts' names may have several
  labels. A granted name's other types are NOERROR with no records too.
- **Device names (phase 4).** A device is `DEVICE.ACCOUNT.arc.internal`
  (`accounts.DeviceHostName`: its name lowercased, which must then be
  one DNS label, under its account's DNS name), answered only to a
  device of the same account, which reaches it by tunnel address
  already: the A records of its live sessions' tunnel addresses (one,
  or briefly two while it reconnects). A name that is a service's,
  live or retired, is never a device's, and a name two devices of the
  account share (`Laptop` and `laptop`) is neither's. Like forwarding,
  device names do not consult the writer gate. Any other device's name
  gets the zone's common empty answer. Since the relay connects no
  stream to another client, arc-client never splits TCP to its tunnel
  network, whatever `-split-tcp` says: a peer is reached by raw IP.
- **Other names.** Forwarded to the relay's `dns` resolver, if set: UDP
  under a relay-chosen ID, matched to its question and returned only to
  the asking session while it lives; TCP one connection per query.
  Without `dns`, refused (REFUSED). Nothing private is forwarded.
- **Caching.** None in the relay: every query is decided against the
  applied state, so a grant's change shows at once. Clients' caches are
  bounded by the TTLs, and every connection is admitted afresh.
- **Bounds.** Per session, 50 queries a second (burst 100) over UDP and
  TCP together, 32 forwarded UDP queries waiting, and 4 resolver TCP
  streams (each at most 64 queries, one at a time, closed after 10 s
  idle; a fifth is reset CAPACITY). The relay has 1024 places upstream
  for UDP and TCP queries together, each held until its query settles
  (an answer, its 4 s timeout, or cancellation); a TCP query refused a
  place gets SERVFAIL. A stream's reset, its session's end or the
  relay's shutdown cancels its work upstream at once, and its place
  among the session's streams is held until that work has settled.
  Forwarded UDP queries past their timeout are forgotten within a
  second, and a reply after it is dropped. An upstream answer, over UDP
  or TCP, must be a response with the query's ID and its one question.
  Queries are at most 1232 bytes. A UDP reply larger than the tunnel
  MTU is truncated to its question with TC set, so the client retries
  over TCP.
- **Clients.** arc-client routes the zone to `.1` through the host's
  resolver manager (systemd-resolved: `~arc.internal` on the tunnel
  link; macOS: a supplemental resolver matching the zone), in split and
  full tunnels; `-service-dns=false` opts out. A full tunnel whose relay
  offers a resolver uses `.1` as its only one, as it answers every
  name; with `-dns` on Linux, where a link has one resolver list,
  service names are not resolved. libarc reports `private_resolver` and
  `private_zone` for the app's match domains. As with the service route
  itself, a private resolver, the zone's or a full tunnel's only one,
  stays installed only while its subnet is routed: the client withdraws
  it before the route changes or goes (a new or refused subnet, or bit 7
  gone), before installing anything else, so a failed update cannot
  restore it, and a removal it cannot confirm fails the network's setup
  (the client stops), keeping the removal to retry at exit. A public
  resolver, not tied to the route, is restored by a failed update.
- **Validation.** `test/netns/dns.sh` runs systemd-resolved in the
  client's namespaces and resolves names as applications do
  (`getent`, `curl http://NAME.ACCOUNT.arc.internal/`), beside the
  host's own resolver, through withdrawal, restoration, a failed
  removal and the client's exit; and a full tunnel whose only resolver
  is the private one, giving way to the relay's and back, and failing
  closed. The macOS supplemental resolver, and
  the libarc fields on iOS/macOS, are covered by unit tests only:
  validating them on real hosts is a rollout requirement.

## 6. Device-hosted services

A device-hosted service is a port on an ARC device, behind NAT, reached
through its outbound session. The device already has a tunnel address
the relay routes to (ARC/1 §11, §17.2), so the relay reaches the
service as it would any host: it opens a TCP connection to the port at
the device's tunnel address, and the device's operating system answers.
The device runs the service and an ordinary ARC client: no provider
protocol, wire change or client upgrade. Consumers are unchanged from
phase 2: their client splits TCP to the service's virtual address, and
the relay admits each stream against the registry (§4), then bridges it
to its connection to the device. No consumer-supplied address, port or
path reaches the device: the registry fixes the port.

**Phase 4 contract (implemented).**

- **Registration.** A device service's target is `port:PORT`, the TCP
  port at its device's tunnel address (`-device-port`, by default the
  service's own port). The device must be key-bound (§3.4). A `label:`
  target, from before phase 4, still loads but reaches nothing until
  the operator reassigns the service's provider with a port.
- **Provider source.** The relay connects from a reserved address of
  the tunnel network, its last host (`10.77.255.254` in a /16), never
  leased, through in-process TCP/IP stacks (gVisor's netstack), so the
  relay host's kernel is not involved, and no account needs
  RelayAccess for a device to answer. A tunnel network smaller than
  /29 has no provider source, and its devices' services are offline.
- **Session ownership.** A service ID is the resource's identity, a
  device ID the provider's, and a session the lifetime of a
  connection's authority; a lease address is only routing, which the
  next device to connect may hold. So each provider *session* gets its
  own stack, created with its first connection, and everything of it
  belongs to that session for good. The stack's packets are tagged
  with it from the moment the stack emits them and go only to it, only
  while it holds its lease (live, bound, unrevoked) and only to its
  lease; anything else, queued or not, is dropped, never resolved to
  whoever holds the address now. When the session ends the stack is
  retired: its connections end, its queued output is dropped, and a
  dial not yet started never starts, since dials and retirement are
  ordered by one lock in the stack. An idle stack is retired after two
  rechecks (about 5–10 s) without connections.
- **Ingress.** A session's packets to the provider source are taken
  before the gateway's forwarding policy, and never forwarded. One
  reaches the session's own stack only if the session has one and
  holds its lease now (as for the resolver, §5.3), and the packet is a
  well-formed, unfragmented IPv4 TCP segment from the session's lease
  that answers a relay connection: an ACK or a reset, never a bare SYN
  (the stack listens for nothing). Everything else, from a session
  with no stack included, is dropped unanswered, so a device that
  carries no service connection costs the relay nothing.
- **Dial.** At each admitted open, the relay looks up the device's live
  session (the most recently bound, should it briefly have two), binds
  the connection to it, and connects to `LEASE:PORT` on that session's
  stack within the usual dial timeout. Before bridging, it admits the
  stream again, as for relay upstreams, and checks the provider
  session still holds its lease and its stack is still live. A device
  with no session, a detached service (its device revoked) or a legacy
  label is offline: the stream is reset `CONNECT_FAILED`, as is a port
  the device refuses. The relay-side TCP keeps keepalives on.
- **Lifetime.** A connection ends with either of its sessions. When
  the provider's ends, each of its connections, dialing or bridged, is
  reset `CONNECT_FAILED` to its consumer; a dial in progress is
  canceled and stays charged until its result is back, as in phase 2.
  A reconnecting device gets a new session (and lease) and a new stack.
  Revocation, expiry, ungrant and reassignment close connections
  through the service's generation, as in phase 2.
- **Limits.** The service limits (§5.2) count device and relay services
  alike. `services.max-conns-per-provider` (default 256) also bounds
  the connections to one device's services, across its services and
  sessions, so several services on one laptop cannot take thousands
  of connections together. It counts from admission until settled,
  like the others, and an open past it is reset `CAPACITY`.
- **Device exposure.** The service listens on the device's tunnel
  interface (or all interfaces), not loopback only. The account's other
  devices reach it there by IP already (same-account routing; device
  names, §5.3), and the provider source is the only other address that
  does. A host firewall narrows it further: allow the provider source,
  and the account's peers as wanted.
- **Performance.** The device leg is plain TCP over the tunnel (with
  the session's FEC and redundancy), not ARC streams: it does not get
  split TCP's loss tolerance (ARC/1 §11.3). Before rollout (not before
  merge), benchmark relay services (split TCP), device services (split
  TCP plus tunneled TCP) and direct same-account connections (tunneled
  TCP) on healthy and degraded links, for goodput, connection setup
  and tail latency. Measurements decide whether reverse streams (§6.1)
  are ever worth their complexity.
- **Consent.** The provider's consent here is the operator's: the
  registered port, the device's listener binding and its host firewall,
  in place of the earlier design's provider-local allowlist. That fits
  operator-managed private networks. Public exposure (§7) needs its own
  reviewed authorization and consent policy, which need not use
  reverse streams.
- **Validation.** `internal/engine` tests run a consumer and a
  provider client through one relay: the connection reaches the
  device's port from the provider source, a closed port and an offline
  device refuse, and the device leaving resets its connections. A dial
  held before it starts, while its device leaves and another device
  takes the address with a listener at the same port, sends the new
  device nothing once released. The provider cap is exercised across
  two services, and recovers. Unit tests drop a retired or unleased
  stack's output, read or still queued, and refuse malformed,
  fragmented, non-TCP, SYN and foreign-source ingress.
  `test/netns/provider.sh` puts the device behind NAT with a real
  kernel and TUN: a device of its account and one of another account
  reach its web server by name and address, the server sees the
  provider source, the account's device also reaches it by device name
  and tunnel address and the other account's does not, a port bound to
  loopback is not exposed, and the service is offline at once while
  the device is, and returns with it.

### 6.1 Reverse streams (not adopted)

The earlier design gave the device's client a provider role on the
wire: an opt-in feature bit, relay-initiated stream IDs, and
offer/accept frames, with the client dialing an allowlisted local
endpoint itself. Dialing the tunnel address needs none of that. What
reverse streams would add is a service bound to loopback only, split
TCP's loss tolerance on the device leg, and providers without a TUN
(a libarc embedding without one, say). If any of those is needed, the
extension can be added later beside this one; nothing here constrains
its wire design. Self-service publication from the device's own
session (its consent to public exposure, for §7) is a separate,
smaller request/answer exchange.

## 7. External ingress (ngrok-like)

An optional edge routes configured public hostnames or TCP ports
to registered service IDs using the same router, provider path
and lifecycle. No second reverse-tunneling protocol. Authenticate
the edge via protected local IPC or mutual authentication with
scoped route/principal authority. It must never assert ARC-only
device identity or select arbitrary upstreams.

### 7.1 HTTP(S)

Use existing HTTP reverse-proxy libraries and operator-controlled
DNS/TLS certificates. Protected mode authenticates before forwarding;
public mode permits anonymous requests only if explicitly enabled.
Enforce canonical Host/authority, TLS policy, request framing,
header sanitization and route uniqueness; prevent open proxying,
header spoofing and request smuggling. Keep upstream authentication.
Bound headers, bodies, deadlines and connection reuse across
principal boundaries; authorize each request. Do not retry
non-idempotent operations automatically. Offline upstream fails
with a bounded error. HTTP/2 and WebSocket upgrades can follow
specific review. TLS termination exposes plaintext to the edge;
TCP passthrough can retain application E2E TLS.

### 7.2 TCP and public exposure

Map a fixed operator-allocated public TCP port to exactly one service.
Require explicit public publication permission; never automatically
expose SSH, databases or management endpoints. Raw TCP has no generic
user authentication; rely on upstream SSH/TLS or a later explicit
authenticated adapter. Protected generic TCP is deferred.

Public ingress has global, per-service and per-source limits,
handshake/idle deadlines, pending-open quotas and abuse monitoring.
Public access must not create a private ARC principal or weaken
private service policy.

## 8. Optional application identity

Network admission is not application authorization. Preserve SSH,
TLS, Void and mailbox credentials. Plain TCP and TLS passthrough
carry bytes unchanged. ARC cannot inject identity headers into
end-to-end HTTPS.

A later optional HTTP-aware trusted proxy or token exchange can
convey authenticated ARC device context to applications that opt in.
Use existing standard mechanisms and short-lived signed assertions
with distinct signing keys, issuer, immutable subject, service
audience, expiry and session context. Verify claims; strip untrusted
identity headers; protect upstream transport. Applications map the
principal explicitly and enforce their own permissions. Never log
assertions or treat external identity as ARC identity.

ARC revocation cancels ARC-mediated connections. Offline assertions
may remain valid until expiry; immediate application revocation
requires online validation or proxy-only access. No promise of
revoking independent app credentials or cached data. This feature
is not required for initial service exposure.

## 9. Reference applications

**Mailbox.** Independent service reachable via ARC and/or its own
authenticated HTTPS endpoint, with the same identities and queues
on either route. Public reachability is not anonymous messaging.
Pairing, durable queues and channel keys stay outside ARC. Start
the TSPU agent channel immediately on an independently reachable
endpoint; phase 2 adds private relay-local access. Reverse streams,
DNS naming and identity propagation do not block the initial use
case. If only the control-only DNS lifeline survives, the private
mailbox is unavailable; use an independently reachable endpoint
or existing out-of-band channel, neither guaranteed.

A separate mailbox spec must carry forward #89's review: immutable
pair authorization epochs, canonical authenticated HPKE envelopes,
verified persistent key pins and rotation (no long-term recipient
key forward-secrecy claim), durable inbox/outbox and at-least-once
delivery, explicit application consumption/ACK and bounded persistent
idempotency after ACK, reject full queues rather than silently
evict accepted messages, expiry/recovery and resource limits.
MCP messages are untrusted data; human approval is not guaranteed
against same-user shell access. No remote execution tool in mailbox.

**Compute.** Desktop runs ARC, sshd and compute runtime, not an AI
agent. Publish loopback SSH as a private service; agent on laptop
uses standard SSH by service address/name. Verify host keys, use a
dedicated unprivileged account and application/OS isolation, avoid
unneeded forwarding and sudo. Long jobs run independently of SSH
using existing tooling. ARC controls access to sshd, not shell
commands. Structured compute/MCP scheduling is optional external
application work.

**Void.** Preserve standalone direct S3 and hosted OAuth/agent-token
modes. Register hosted API/fetch workers as services; start with
existing credentials and verified TLS. ARC does not grant storage
permissions or bypass Void's own auth and SSRF policy. Agents can
publish code, launch remote experiments through SSH against pinned
Void commits and publish results to shared storage; use explicit
synchronization for eventual consistency and local scratch for
intensive I/O. Mailbox messages may reference immutable commits.

## 10. Security and operations

Default-deny service subnet interception, per-service grants,
authenticated consumer streams and provider allowlists are mandatory.
Do not weaken existing host/egress restrictions, diagnostics or
account isolation. A compromised relay can observe metadata,
disrupt or redirect traffic and see plaintext for non-E2E protocols;
applications independently verify host keys/TLS. A compromised
consumer can exercise its granted application privileges; network
identity is not execution policy.

Use bounded packet/TCP state, pending opens, streams, connections,
DNS queries and global buffers; enforce per-session/account/service
and public-source limits. Reserve capacity before allocation/dial,
charge both bridge legs and release on failure/cancellation.
Use existing stream flow control and ordinary scheduling; protect
control traffic from starvation. The §11.3 cap of 256 streams per
session at each end is shared by ordinary split TCP, private service
connections (including DNS TCP fallback) and diagnostics, including
reset streams awaiting peer completion. In v1, stream allocation is
first come, subject to this existing aggregate cap; no guaranteed
class reservation or preemption. Configure additional per-service
and per-session service admission ceilings below the shared cap
where appropriate to limit service monopolization. These are not
hard reservations for diagnostics or ordinary streams: other classes
or unclassified/reordered frames may still exhaust the shared pool.
On exhaustion use existing capacity/refusal semantics, without
fallback or eviction of active streams. Measure contention, report
capacity failures by class where known, and consider reservations
only if measurements warrant them. Device services' connections are the relay's
own TCP (§6), not streams in the provider's session, so they take
none of its stream cap.
Choose concrete defaults with load tests in implementation PRs. Audit registration/grants,
availability and connection outcomes by immutable IDs; minimal
metadata, bounded retention/cardinality, no payloads, tokens, shell
commands or message contents by default.

## 11. Implementation plan

1. **Registry, address allocation and authorization.** Durable IDs,
   endpoint retirement, lifetime subnet capacity, validation, ACLs,
   revocation and CLI; no public listeners or application-specific
   accounts records.
2. **Relay-local private ingress.** The relay announces the subnet
   per session (`SERVICE_SUBNET`, features bit 6); arc-client/libarc
   route it and force splitting for it. Intercept
   existing STREAM_OPEN on the relay and deny raw IP before forwarding.
   Add explicit services-only stream admission independently of
   ordinary split-TCP egress. No named-open protocol or
   relay-side TCP stack. Demonstrate an independent HTTP/mailbox
   upstream by literal IP without broad RelayAccess; validate
   supported client platforms, shared stream-cap contention and
   throughput/latency under competing ordinary TCP traffic.
3. **Private DNS and discovery.** Dedicated UDP/53 interception is
   an explicit infrastructure exception to TCP-only services; add
   TCP DNS fallback using split TCP, session-aware resolution and
   cache isolation, optional authenticated listing; no wire discovery.
4. **Device-hosted services.** Device names in the resolver for
   same-account peers; the relay dials a device's service at its
   tunnel address from a reserved provider source (§6), with no wire
   change. Test SSH/HTTP through NAT and across accounts. Neither
   consumers nor providers need an upgrade.
5. **External ingress.** Protected/public HTTP(S) edge and explicit
   public TCP; route/auth isolation and operational limits.
6. **Optional identity propagation.** Independently reviewed app
   integration; validate Void and mailbox use. Not needed for SSH.

Standalone mailbox implementation proceeds in parallel from day one.
Reference applications validate each applicable phase rather than
introducing dependencies in ARC core.

### Acceptance tests

- Existing transparent IP, ordinary egress, same-account routing,
  split TCP, diagnostics, lifeline and legacy sessions unchanged.
- Service TCP is always split with ordinary splitting off, auto or
  always; ordinary traffic is unchanged. No STREAMS support, stack
  failure, malformed service packets or denied opens never fall
  back to raw IP. Wrong port/protocol, raw TCP, fragments,
  unallocated/retired addresses and ungranted, revoked or legacy
  callers never fall through to ordinary relay routing.
- Relay stream modes: off still declines STREAMS; services-only
  advertises STREAMS, admits authorized service/DNS TCP opens and
  refuses all non-service opens with UNAUTHORIZED, without changing
  ordinary raw IP egress. All preserves existing egress checks.
  Verify diagnostics-only operation and independent negotiation.
- Exercise the shared 256-stream cap with mixed service, ordinary
  and diagnostic streams, including reset-awaiting-peer state,
  capacity refusals, release/recovery and reordered frames. Verify
  service quotas, no fallback/preemption and no false promise of
  diagnostic capacity under saturation. Benchmark phase 2 bulk
  service transfers against equivalent plain tunneled TCP on healthy
  and lossy links, both alone and competing with loss-based TCP at
  a shared bottleneck; record goodput, latency and queueing, and
  document the performance trade-off before rollout.
- Revocation/unpublish/expiry, concurrent opens, delayed packets
  and dial completions, restart, lease reuse, policy changes,
  provider migration and restore cannot bypass admission or
  retarget established flows. Allocation retirement survives
  restart; stale DNS/address use never reaches another service.
  Exercise exhausted subnet, capacity warnings and explicit migration.
- Routes and ordinary third-party apps work on supported desktop,
  server and Apple platforms without a local proxy. Test overlap,
  tunnel loss, sleep/reconnect and TLS/SSH identity. DNS: only the
  configured resolver accepts UDP/53 or TCP fallback; unauthorized
  queries/cache entries, stale sessions, malformed packets, and
  other UDP destinations cannot bypass policy.
- Two devices behind NAT exchange SSH/HTTP; the relay reaches only
  the registered port, from the provider source alone; an offline
  device or closed port refuses; a device's reconnect resets its
  connections and the next ones reach its new address. Nothing of a
  provider session (a dial, a connection, a queued packet) reaches the
  next holder of its lease.
- Public/protected ingress shares provider routing without granting
  private identity; reject route collisions, bad auth/headers and
  slow clients. Public default off, application auth intact.
- Independent mailbox works outside ARC; Void standalone access
  preserved. Test assertion audience/revocation only when enabled.

## 12. Open decisions and spec integration

Phase 2 must review forced-split client flow selection, trusted
subnet announcement and routes, raw IP denial and failure behavior. Phase 3
settled resolver placement (the relay, at `.1`), session-bound UDP/TCP
ingress and caching (none in the relay; §5.3). Phase 4
settled device-hosted services without a provider protocol (§6). Registry durability and account revoke/restore coupling
are phase 1 gates. External edge placement and authenticated router
adapter are phase 5 gates. No new consumer named-open protocol is
needed to resolve any of these.

Amend ARC/1 §11.3 and §17.2–17.3 for configured forced splitting,
virtual-subnet interception, stream admission policy, routing and
private DNS; document named service semantics in §18 if useful.
Phase 2 adds the `SERVICE_SUBNET` extension frame and features bit 6
(ARC/1 §11.5, wire-registry.md, fixtures); phase 3 adds features bit 7
(ARC/1 §11.6), with no frame. Phase 4 adds no wire change: ARC/1 §11.6 names devices, and its
reserved provider source is the tunnel network's last host. Neither changes
existing wire behavior.
