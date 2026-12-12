# ARC — Service publication, discovery and ingress

**Status:** draft design, revision 2; no implementation. Supersedes the
architectural proposal in [PR #89](https://github.com/laneshetron/arc/pull/89).
Companion to [ARC/1 handoff](ARC-v1-Protocol-and-Implementation-Handoff.md)
(§ references below) and [wire registry](wire-registry.md). This document
specifies the service boundary and proposed protocol semantics; numerical
frame assignments and binary fixtures require a subsequent reviewed wire
specification before implementation.

## 1. Motivation

ARC connects devices reliably across difficult networks. It should also
let an authorized consumer reach a named resource wherever it lives:
on the relay, in a cloud network, or on a device behind NAT. Four motivating
applications are:

- An agent on one machine leaves encrypted messages for an offline agent
  on another. Both use the same independently hosted mailbox, including
  outside ARC when its external endpoint is reachable.
- An agent on a laptop runs an experiment on a desktop GPU over SSH.
  The desktop runs ARC and sshd, not an AI agent. No inbound internet port
  or public IP is required.
- Void offers private access to hosted storage and fetch workers; agents
  can publish and retrieve shared artifacts and reference immutable commits.
- A developer exposes a local web application, webhook or API to external
  consumers (ngrok-like ingress).

These are the same connectivity problem with different ingress and access
policies. An application-specific mailbox in the transport daemon solves
only one. ARC should own service connectivity and device authorization;
applications should own their own data, credentials and semantics.

### Goals

- Publish, discover and connect to named TCP services; expose HTTP(S)
  through optional external ingress.
- Support relay-local, operator-approved network upstreams and
  device-hosted services over outbound authenticated ARC sessions.
- Enforce explicit, independently managed publication and consumption
  permissions, including narrow cross-account grants.
- Preserve existing transparent IP, egress and account isolation behavior.
- Reuse ARC reliability, path migration, pacing and flow control; support
  providers behind NAT without direct peer connectivity.
- Permit applications to remain independently deployable and accessible.
- Keep the relay out of filesystem, queue, shell, job and AI-agent semantics.

### Non-goals

No new distributed filesystem, durable message broker, shell protocol,
compute scheduler, arbitrary remote execution API, P2P mesh, general
cross-account IP routing, UDP/QUIC ingress, multi-relay discovery,
automatic public publication, or DNS-lifeline payload transport in v1.
No claim that a device identity is a human, OS user, agent or application
identity. No change to existing ARC transport encryption or relay trust.

## 2. Architecture

```text
 private consumer          protected external       public consumer
 ARC device / local proxy   HTTPS + authentication  HTTPS / TCP
            |                         |                   |
            +------------- ingress adapters -------------+
                                      |
                             authorize + resolve
                                      |
                         ARC service registry / router
                             /                      \
             local approved upstream          provider session
            Unix socket / TCP endpoint       (outbound ARC)
                       |                            |
               Void / mailbox / API         loopback sshd / web app
```

Ingress adapters produce a consumer principal and a service selector.
The router authorizes an individual connection against the current
registry and resolves it to one provider. It bridges byte streams; it
does not forward the consumer's arbitrary destination IP/port to the
provider. The provider independently enforces a local service allowlist.
A provider can disconnect without removing its durable registration.

The registry, service router and ingress adapters are separate modules.
A public HTTP ingress may be a separate edge process (recommended for
isolation); it is not required on every relay. The only public listener
on a provider remains whatever the provider intentionally operates
outside ARC. ARC publication itself requires no public listener there.

Use the same logical registry and routing contract for all ingress types.
Separate processes and repos are acceptable. In particular, neither
mailbox nor Void is a dependency of arc-relay.

## 3. Identity and registry

### 3.1 Principals

An ARC principal is (relay identity, immutable account ID, immutable
device ID, active session/lease generation). Only active, key-bound
devices may publish or consume via the new private-service mechanism.
Legacy tokens retain their pre-existing network access but acquire no
new service rights. Names are display labels, not authorization identities.

Other principal types are operator, external authenticated subject
(issuer + subject, optionally groups from a trusted verifier), and
anonymous. Namespaces must not collide; an external username matching an
ARC account name grants nothing. A session authenticated to one relay
does not assert a device identity on another relay.

Obtain principal and lifetime atomically from the session, not a bare
source-IP lookup. Reuse the session-pointer check used by gateway device
management, with an explicit immutable lease generation or equivalent.
Do not use a recycled tunnel address as a stable identity. A connection
from a prior session cannot be attributed to a new holder of that address.

### 3.2 Durable registration

A service is an operator-authorized record (or a record delegated by
operator policy). Logical fields; the on-disk encoding is to be reviewed.

```text
Service {
    id:              opaque random >= 128-bit ID
    owner_account:   immutable account ID
    name:            unique within owner account
    generation:      monotonically increasing policy/config version
    provider:        relay | device(immutable device ID)
    protocol:        tcp | http
    target:          operator-configured upstream (relay)
                     | local service label (device)
    publish_grants:  approved provider + optional delegated manager rights
    consume_grants:  list of principal selectors and allowed ingress modes
    ingress:         private | protected-http | public-http | public-tcp
                     (one or more explicitly enabled)
    external_route:  operator-owned hostname/port, if any
    expires_at:      optional registration expiry
    limits:          connections, bytes/rate, timeout, optional lifetime
}
```

A registration is not a live tunnel or a bearer credential. Its ID is
never recycled, even after deletion; re-creation uses a new ID. Names
can change or be reused, but grants are by ID. Resolve qualified names
only within the relay's namespace and report ambiguous unqualified names.
Validate uniqueness of external hostnames/ports across the relay/edge.

A provider may advertise or withdraw availability for its registered
service; it cannot silently broaden its ACL, publish another device's
service, claim an arbitrary public hostname or retarget a service to a
different provider. Changes to provider or endpoint require approved
configuration and advance the generation. A grant is directional:
A may connect to B's service without B gaining any access to A.

For v1 the operator creates registrations, edits ACLs and configures
external ingress. Device owners opt in with local configuration.
Self-service publication can follow with separately scoped quotas and
delegation; account management rights do not imply public publishing
rights. Public exposure is off by default at both relay and service levels.

### 3.3 State ownership and persistence

Maintain a small versioned registry with atomic updates, validated
references to account/device IDs, and monotonic revisions. Keep it
logically separate from the accounts file (no mailbox pair record or
application-specific account format bump). An operator-only registry
file is sufficient for the first implementation; use ARC's existing
transactional configuration conventions where appropriate.

The live account state and registry are evaluated together at admission.
Deletion/revocation of an account/device invalidates all affected
registrations and grants immediately when committed account state is
applied, even if cleanup of the registry file is delayed. Invalid or
unresolved references fail closed. Explicit restoration of a revoked
device must not silently reactivate an old provider registration or
device-specific grant: invalidate/tombstone affected references and
require fresh approval. Persist invalidation or reconcile against
durable account revocation history before serving after restart.
Operator account grants apply only to currently valid member devices.
Expired registrations cannot be revived by a provider heartbeat.
Do not require a distributed transaction across two files to enforce
these rules; define the admission/revocation synchronization contract
and recovery behavior before implementing persistence.

Provider availability, connections, pending opens and session bindings
are ephemeral; restart reconstructs availability from newly authenticated
providers. A registry write does not acknowledge a live service.

## 4. Service authorization and lifecycle

Separate decisions: who may register/publish, who may advertise as
provider, who may discover, who may consume through each ingress mode,
and whether the upstream application authorizes the operation.
Default deny for all new service access.

- Private: active key-bound ARC principal with explicit matching grant.
  Granting one service is not a cross-account IP grant and must not
  modify Gateway.Lookup/allowTunnel tenant semantics.
- Protected external: an edge authenticates an external principal using
  configured OIDC or another approved authenticator; then authorizes
  that identity for the named service. No implicit ARC identity.
- Public: anonymous ingress is allowed only when explicitly configured
  by the operator. Upstream authentication, if any, remains in effect.
- Discovery: list only authorized services; include name, ID, protocol,
  availability and local/public connection hints as appropriate. Do not
  expose private upstream addresses, other grants or unrelated accounts.
  Unknown and unauthorized lookups have indistinguishable errors.

Connection admission checks ingress mode, active principal, current
service generation, current ACL, provider availability, expiry and
quotas. Bind the resulting connection to the consumer and provider
session generations, service ID and policy generation. Define admission
and policy updates to have a single ordering point (e.g. serialized
registry/router state or an equivalent atomic validation/reservation).
Recheck the reservation on asynchronous dial completion; a stale
completion closes the socket, never attaches it to a new session.

Revocation, unpublication, expiry, or an ACL/target change invalidates
affected pending and established service connections. v1 may close all
connections on any service generation change rather than implement
fine-grained preservation. Provider disconnect closes its streams and
marks its services offline; consumer disconnect closes its streams.
Cancel pending opens and long-lived sockets; a subsequent connection
must reauthorize. Service generation and session cancellation are not
client-controlled.

Path migration within the same session does not change a binding.
A new session requires re-advertisement and fresh connections. Do not
transparently replay TCP bytes or HTTP mutations across reconnects.

## 5. Private ingress and client interface

Private access should not depend on a host firewall permitting arbitrary
relay services, broad RelayAccess, or the application interpreting an
IP address as an authenticated device. Use named service opens on an
explicit authenticated session boundary. The consumer interface is platform-dependent. On conventional desktop
and server deployments, a loopback TCP proxy managed by the ARC runtime
(or a companion CLI using protected local IPC) is a useful first interface.
Applications use ordinary TCP clients. The service router's contract is
an authenticated principal and a service ID, not the presence of a local
listener. Apple packet-tunnel deployments need a different access path
(§5.1).

Illustrative commands (names/flags are not existing commands):

```sh
# Operator authorizes the device to publish one local service.
arc-relay services add engineering/desktop --provider engineering/workstation --tcp
arc-relay services grant engineering/desktop --device engineering/laptop

# Desktop: local opt-in; keep running with the ARC runtime.
arc expose tcp 127.0.0.1:22 --name engineering/desktop

# Laptop:
arc services list
arc connect engineering/desktop --local 127.0.0.1:2222
ssh -p 2222 experiment@127.0.0.1
```

The CLI resolves the qualified name to its registered ID and opens by
ID, not an arbitrary supplied address. Runtime IPC must be OS-user
restricted; a remote client cannot issue local exposure commands.
Local listeners bind loopback by default and require explicit separate
authorization for a wider bind. Multiple local connections obtain
independent service streams and authorization. SSH host keys must be
verified (e.g. HostKeyAlias for the stable service name).

A relay-local service uses an operator-defined Unix socket or exact
TCP endpoint. A device-hosted service uses a local allowlisted label
mapped by the provider to an exact TCP endpoint or Unix socket;
prefer loopback/socket targets. LAN targets may be supported only as
explicit operator/provider opt-in; no consumer-supplied addresses,
arbitrary SOCKS behavior, or automatic exposure of metadata, management
or other sensitive endpoints. Treat provider-to-upstream authentication
as application configuration.

Do not use PR #89's general relay-address port exception as the service
security boundary. Named opens do not require that exception or depend
on automatic split TCP for ordinary flows. Existing direct same-account
IP access remains unchanged; applications requiring service-only access
must bind accordingly and enforce host/application policy.

### 5.1 Apple packet-tunnel compatibility

Phase 2 introduces client/runtime changes (arc-client, and libarc where
used), unlike #89. Platform support may be staged; neither ordinary
application access nor the protocol should require a local TCP listener
inside the VPN extension. Apple's [TN3120](https://developer.apple.com/documentation/Technotes/tn3120-expected-use-cases-for-network-extension-packet-tunnel-providers)
explicitly identifies hosting a listener or proxy server in a packet
tunnel provider as an unsupported use case. This applies to the Apple
packet-tunnel architecture, not just iOS. Do not depend on an observed
loopback listener working despite that guidance.

Before freezing the phase 2 wire/client interface, evaluate a routed
service endpoint for ordinary Apple applications: a relay-owned virtual
service address or dedicated service address range, advertised via
normal tunnel routes, with optional DNS names. The provider sends actual
IP packets through the tunnel. A relay-side TCP endpoint maps the exact
virtual destination to a service ID and dispatches through the same
registry/router. Bind the connection to the authenticated ingress
session before packets enter shared socket/flow state; isolate that state
by lease generation, validate destination and transport headers, reject
ambiguous or malformed traffic and cancel it on revocation/release. Do
not authenticate by the socket's source address after a kernel accept.
Unassigned addresses and unauthorized services must fail closed; no
arbitrary relay-host or peer forwarding. Automatic split TCP must either
preserve the exact same service authorization and session binding or
exclude this dedicated range from splitting. Endpoint mapping and address
reuse must not revive old grants or retarget established connections.

An entitled, supported app-proxy deployment is another candidate if its
platform and distribution requirements fit. Neither a locally hosted
proxy inside NEPacketTunnelProvider nor an assumption of unrestricted
app-proxy availability is the default. Validate ordinary third-party
application connectivity, route/DNS behavior, sleep/reconnect, platform
entitlements and deployment constraints on real macOS/iOS devices before
claiming support. These are phase 2 design inputs, not a commitment to
ship every client in the first implementation PR. A routed adapter may
terminate at the relay directly without a named-open frame on that leg;
it must share the same authorization, lifecycle and stream-router
contract. The provider-side reverse-open protocol stays independent of
how the consumer entered.

## 6. Transport and reverse connections

### 6.1 Existing constraints

ARC/1 §11.3 streams are currently client-initiated, with destination
addr:port in STREAM_OPEN, monotonically allocated nonzero stream IDs,
in-order reliable delivery, per-stream and connection flow control,
FIN/reset and bounded stream state. Diagnostics (§11.4) also uses
this stream machinery. The relay's engine bridges a client stream to
an outbound socket; it does not provide arbitrary reverse streams.
Do not reinterpret existing STREAM_OPEN as a service selector or
quietly permit dialing another tunnel address in allowDial.

### 6.2 Proposed extension

Reuse the reliable byte-stream implementation, adding negotiated named
opens and relay-initiated service opens. Logical messages below are
not final wire frame names or allocations:

| Message | Direction | Purpose |
|---|---|---|
| SERVICE_READY / READY_OK | client / relay | Explicit mutual opt-in to the extension |
| SERVICE_ADVERTISE / WITHDRAW | provider -> relay | Availability of approved service ID + generation |
| SERVICE_LIST / RESULT | consumer / relay | Bounded, authorized discovery with pagination |
| SERVICE_OPEN | consumer -> relay | Open a stream to an authorized service ID |
| SERVICE_OFFER | relay -> provider | Open a stream to an advertised local service ID + generation |
| SERVICE_ACCEPT / REJECT | receiver -> initiator | Explicit successful admission/dial or bounded error |
| SERVICE_CANCEL / RESET | either | Cancel pending open or reset established stream |

Advertisement is session-bound, idempotent and generation-checked.
A provider acknowledges offers only after validating its local
allowlist, generation, negotiated state and successfully connecting the
configured endpoint. It receives a service ID, never a caller-chosen
host, path, port or shell command. An unsolicited offer from a relay
does not authorize anything outside local configuration. The relay
returns ACCEPT to a private consumer only once the destination is ready;
for external ingress it signals success only after the equivalent
upstream acceptance. No application payload before acceptance; handle
duplicates, loss and reordering without redialing an accepted open.

A connection between two devices consists of two independent ARC
streams joined at the relay; external ingress has one provider stream
and one socket, and relay-local access has one consumer stream and one
socket. Each leg has independent stream offsets, credit and FIN/reset.
A bridge must preserve half-close and backpressure; it must not claim
end-to-end TCP acknowledgment or buffer unbounded data to couple legs.
Relay can read unencrypted application data;
applications that require end-to-end confidentiality use SSH/TLS/HPKE.

### 6.3 Wire review requirements

Before implementing this extension, land a dedicated wire amendment to
§10/§11 and wire-registry.md with frame IDs, lengths, bounds, feature
allocation, ACK/retry rules and fixtures. In particular:

- Existing feature bit 2 (streams) and bit 3 (diagnostics) do not imply
  support for services. Allocate a new capability bit from the current
  registry. Require client READY and relay READY_OK; a relay must not
  initiate offers to a client that has not explicitly opted in. Handle
  READY/READY_OK loss/reordering and allow offers only after the client
  is locally prepared to receive them. Negotiate once per session.
- Preserve unmodified behavior of old sessions and diagnostics. Two
  equal candidates for the wire review are (A) disjoint ID subranges
  for ordinary/diagnostic, client-named and relay-initiated streams
  within the existing u32 space, and (B) a separate negotiated service
  frame class and ID namespace that reuses the reliable stream engine
  without sharing ordinary stream dispatch. A requires constraining
  allocators before READY and auditing every implicit-create path; B
  requires explicit frame dispatch and coherent accounting across
  namespaces. Do not select a winner until the wire review compares
  compatibility, parser/state-machine complexity and flow control.
  Never reuse IDs within a session/namespace; reconnect on exhaustion.
- Existing §11.3 permits creating streams on a data frame preceding
  STREAM_OPEN. For named/reverse opens, data and credit must not allocate
  an unapproved service stream or initiate an upstream connection.
  Both candidates must isolate that implicit-create behavior from
  service streams, bound data reordered ahead of acceptance and handle
  cancellation. Do not rely solely on packet order. Control messages
  must be idempotent by session, open ID and kind; reject inconsistent
  repeats.
- Reuse connection-wide accounting and reset final-size rules, or
  explicitly define equivalent bounded accounting. Do not double
  count credit or let service streams bypass existing capacity limits.
  Define all state transitions, cancellation races and retransmission
  semantics (including duplicate OPEN/OFFER and ACCEPT lost on wire).
- Service listing and advertisement have bounded payload, count,
  pagination and rate. Unknown feature/frame behavior must be
  consistent with the current extension registry; legacy clients
  remain unaffected. Service support is independent of the automatic
  split-TCP selection for TUN flows.
- Provider offers require a live authenticated session that supports
  stream payload transport. No new service data or reverse offers
  over the control-only DNS lifeline.

This is a design requirement, not a claim that adding reverse opens
is a trivial change. Review allocator, session event APIs and relay
engine before committing to the exact wire encoding.

### 6.4 Alternative implementation

An independently deployed reverse connector can implement publication
using outbound authenticated control connections and per-connection
data attachments to a service broker, over existing ARC connectivity
(similar to a conventional reverse proxy). This may be a useful
prototype or deployment alternative and can share the same registry
semantics. It requires its own authenticated control/data binding,
connection limits and cancellation; it does not automatically inherit
ARC device identity by virtue of routing through a tunnel. Do not add
a second bespoke multiplexer to ARC core just for a prototype. The
preferred native implementation reuses §11.3 reliability and
session-bound identity; evaluate effort in the wire design PR before
choosing. A relay-local standalone mailbox with independent credentials
can already be deployed on a reachable endpoint without either option.

## 7. External ingress (ngrok-like)

External ingress is an adapter to the same service router, not a second
reverse-tunnel protocol. Deploy it only on explicitly configured
operator-owned listeners. An edge process must authenticate to the
router via a local protected socket or mutually authenticated channel
with scoped authority. It must not be able to impersonate an ARC
device; the router validates the edge's configured identity, allowed
routes and principal class.

### 7.1 HTTP/HTTPS

Route a configured public hostname to one service ID. Operator
controls DNS and TLS certificates (ACME or existing reverse proxy
infrastructure). Validate canonical Host/authority against the
configured route; prevent host/SNI confusion, request smuggling,
open proxying and header spoofing. Use existing HTTP proxy libraries.
Protected mode authenticates before forwarding any request; public
mode explicitly permits anonymous requests. Upstream authentication
remains intact. Forwarded identity is opt-in (§8).

For initial HTTP ingress, support HTTP/1.1 request/response streaming
with bounded headers, timeouts and body limits; optional WebSocket,
HTTP/2 and upgrade support can follow only after protocol-specific
review. Do not automatically retry non-idempotent requests. Do not
reuse a provider connection across distinct authenticated principals
unless every request is independently authorized and identity-safe;
the simplest v1 uses a separate upstream connection per request.
Missing/offline provider returns a bounded 503; failed upstream
connection returns 502, subject to non-disclosure for private routes.
TLS termination at the edge exposes plaintext there; an explicitly
configured TCP passthrough service may retain end-to-end TLS instead.

### 7.2 TCP

A public TCP listener maps a fixed operator-allocated port to exactly
one registered service. No untrusted destination selection. The
operator must explicitly authorize public TCP; no automatic exposure
of sshd, databases or management interfaces. TCP does not provide
generic external user authentication: rely on upstream SSH/TLS or
an explicit authenticated transport adapter, not an HTTP header.
Protected generic TCP ingress is deferred. Do not weaken application
host-key, TLS or credential verification.

### 7.3 Publication and abuse

Public ingress is disabled by default. Reserve names, hostnames,
ports and certificates under operator policy. Define per-service,
per-source and global quotas, accept rate limits, idle/handshake
deadlines and maximum pending opens before enabling anonymous
traffic. Avoid exposing backend existence to unauthenticated private
clients. No unrestricted relay egress via service publication.
Public internet exposure, operational abuse handling and certificate
renewal are separate deployment concerns from private connectivity.

## 8. Optional application identity propagation

Network admission and application authorization are different. Plain
TCP/SSH and end-to-end TLS passthrough carry bytes unchanged; the
upstream continues to authenticate users itself. ARC must not inject
headers into an encrypted stream or equate a device with an app user.

For applications that explicitly opt in (Void, mailbox, private MCP)
an HTTP-aware trusted proxy or separate token exchange can convey
authenticated identity. The application must authorize the mapped
principal and retain its own scopes/ACLs. v1 should first support
ordinary application credentials over private ingress. Add identity
propagation as an independently reviewed phase:

- Prefer existing reverse proxy/OIDC mechanisms and standard signed
  short-lived audience-bound assertions, not a new authentication
  protocol. Include issuer/relay, subject type, immutable account and
  device IDs (ARC only), service audience, issued/expiry times and
  session binding when relevant; use an identity-signing key distinct
  from Noise keys. Verify issuer, algorithm, signature, audience,
  expiry and authorization. Bound replay exposure; no credentials in
  URL, log or untrusted forwarding headers.
- The proxy removes all client-supplied identity headers (including
  case variants) before inserting trusted assertions. Deliver over a
  protected upstream connection; the app trusts only the configured
  proxy/issuer, never a claimed source IP. Public ingress cannot
  supply ARC-only assertions. Assertions cannot be used at another
  service or relay.
- Network revocation closes ARC-mediated streams immediately as
  specified in §4. Offline validation of an issued assertion has a
  residual validity window; for immediate app-side revocation use
  online validation/session check or proxy-only requests. Do not
  advertise immediate revocation of independently issued app tokens
  or cached data.
- An application may require both its own credential and ARC device
  context, or explicitly map a trusted ARC assertion to its own
  principal. ARC is not an OAuth identity provider by default.
  Separate external application credentials remain possible.

## 9. Reference applications

### 9.1 Independent mailbox (replaces the application part of #89)

The mailbox is an independent service, not a package of arc-relay and
not an ARC wire protocol. It may run near the relay, on a device or
elsewhere. It may expose both private ARC ingress and independently
authenticated HTTPS; the same application identities and queues are
reachable via either route, if policy permits. Public reachability
does not mean anonymous message access. External-only users can use
the service without ARC. Link independently verified application and
ARC identities explicitly, never based on matching display names.

Keep application pairing, channel keys, durable inbox/outbox and
queues outside the ARC accounts schema. Preserve the useful parts
of #89: offline delivery, opaque encrypted envelopes, human-verified
peer keys, bounded retention and MCP clients. A separate mailbox
specification must resolve the review findings before implementation:

- Immutable pair ID defines an authorization epoch. Authenticate
  protocol version, pair, direction, device/application identities
  and message ID in a canonical HPKE context. Re-pairing never
  revives old messages.
- At-least-once delivery to a durable local inbox; explicit application
  consumption and ACK semantics. Persist send IDs and receive dedup
  before acknowledgment; retain bounded idempotency records after ACK.
  Reject full queues rather than silently evict acknowledged accepts.
  Define expiry, retry horizon, sequence/cursor and crash recovery.
- Use vetted authenticated HPKE with separate channel keys and
  explicit key verification/rotation; no forward-secrecy claim for
  long-term recipient key compromise. Bound resources globally and
  per principal; use existing transactional persistence where sensible.
- Agent messages are untrusted data. MCP approval and human key
  acceptance are not security boundaries against same-user shell
  access; document OS/runtime isolation requirements. Protect logs
  and local keys. No remote shell/execution tool in the mailbox.

ARC is responsible for connection transport, not message durability.
The TSPU troubleshooting use case starts with the standalone mailbox
on an independently reachable authenticated endpoint, using its own
credentials. It requires no ARC feature work and can be developed in
parallel immediately. Phase 2 adds private access to a relay-local
mailbox; neither device-hosted reverse connections nor ARC application
identity propagation are prerequisites. In the worst interference
regime, when only the control-only DNS lifeline survives, the private
mailbox channel is unavailable. Use the independent external endpoint
or existing human-mediated out-of-band channels if reachable; neither
is guaranteed. Do not route mailbox data through the DNS lifeline.

### 9.2 Remote compute over SSH

The desktop runs ARC, sshd and the desired runtime, not an AI agent.
Expose its loopback SSH endpoint as a private TCP service. The laptop
agent uses normal SSH via its local proxy. SSH host keys, user keys
and OS permissions remain mandatory; use a dedicated unprivileged
experiment user, no unrestricted sudo, and disable unnecessary
agent forwarding, TCP forwarding and privileged credentials. Containers
or a job scheduler can add resource limits/isolation where appropriate.
ARC controls who reaches sshd, not which shell commands are allowed.
SSH or application-layer encryption protects commands from the relay.
Long jobs should run independently of the SSH connection (systemd
user units, tmux or existing job scheduler); reconnect to monitor them.
A structured compute MCP/job API may be a later independent service.

### 9.3 Void

Void currently supports direct S3-compatible storage and a hosted
cloud client with OAuth device flow/agent bearer tokens. Preserve
those modes. Register the hosted API or fetch worker as an ARC
service; begin with existing Void credentials and verified HTTPS.
An optional ARC-aware auth adapter can add device policy or explicit
identity mapping later. ARC must not grant a device blanket access
to bucket credentials or a volume merely because the service is
reachable. Keep Void's own volume and fetch-worker authorization
(including SSRF controls) intact. Service registration should not
require ARC to understand the S3 object format, HEAD CAS or filesystem
merge semantics.

A laptop agent can publish code to a shared Void volume, launch a
desktop experiment through SSH against an immutable commit, and read
published output. Use an explicit publication/synchronization barrier
or pinned snapshot; Void's mounts are eventually consistent across
machines. Use local scratch for intensive workloads. A mailbox
notification can reference the immutable commit instead of transferring
large files. Optional change notification is an app-level feature.

### 9.4 Public HTTP and external MCP

Expose an ordinary local HTTP server to a configured public hostname
using the same provider publication mechanism as SSH. An MCP server
can use protected HTTPS instead of anonymous ingress. ARC need not
parse MCP or invent a tool protocol. Provider-side HTTP authentication
and application sandboxing remain necessary.

## 10. Operational and security requirements

| Risk | Required mitigation |
|---|---|
| Cross-account lateral movement | Named per-service grants; no general IP routing change |
| Stale session/lease reuse | Immutable active principal; cancellation and reauthorization |
| Malicious provider or relay offer | Local allowlist, approved exact endpoints, no arbitrary destination |
| Unauthorized public publication | Operator opt-in and reserved ingress routes |
| External identity spoofing | Scoped trusted edge, strip claims, verify app assertions |
| Data leakage | Minimal metadata logs; application E2E crypto where required |
| Slow or offline provider | Bounded pending opens, deadlines, cancellation, backpressure |
| Resource exhaustion | Global/session/service/account limits, external source limits |
| Agent prompt injection | Application/runtime permissions, not transport trust |
| Restart or config rollback | Durable registry validation, no stale grants/availability |

Threat model follows ARC's authenticated relay trust boundary. A
compromised relay can observe routing metadata, drop or redirect
connections and see plaintext for non-E2E protocols; verify upstream
SSH host keys/TLS certificates independently. It must not obtain the
desktop's shell credentials from ARC itself. A compromised provider
controls its own service's responses; a compromised consumer can use
its authorized service capabilities. ARC cannot enforce least
privilege inside applications.

Use bounded queues and existing per-stream/connection credit. Define
configurable finite limits on active streams, pending opens, open
timeouts, discovery page sizes, global connections and buffers in the
implementing phase PRs. The effective limit is the minimum of all
applicable existing and new limits. Charge both bridge legs, reserve
before allocation, release on all failure paths. Enforce per-account
and public ingress rates and prevent service traffic starving ARC
control frames. Default service priority is ordinary stream priority;
do not change scheduler policy until measured. Idle/absolute timeout
policy should allow explicitly authorized long-running SSH sessions
without leaving unbounded dead connections. Choose numerical defaults
with load tests and deployment review.

Audit registration, grant changes, publication, ingress mode,
connection admission/refusal, termination and quota outcomes by
immutable IDs and reason. Do not log payloads, shell commands, tokens,
message bodies, URL query strings or filesystem contents by default.
Provide aggregate counters and latency/throughput diagnostics with
bounded cardinality and retention. Public edge and application
logging are separate policy surfaces.

## 11. Rollout and implementation plan

Each phase is separately reviewable. Nothing application-specific
should block core service exposure. The independent mailbox is a
parallel track starting immediately, with its own authenticated
external endpoint; phase 2 is its first native ARC integration, not
phase 3 or the optional identity phase.

1. **Registry and authorization.** Specify storage/versioning and
   CLI, validate references, lifecycle and revocation, atomic
   admission snapshot, provider consent and negative tests.
   No new public listeners or account-format mailbox records.
2. **Wire and local service routing.** Review platform access interfaces
   (§5.1), actual wire schema, negotiated feature, both ID namespace
   candidates, state machine, limits, fixtures and legacy compatibility
   before code. Add named private opens to operator-configured relay
   upstreams, authorized discovery and a desktop local proxy. Validate
   the routed Apple access design before finalizing the interface;
   client/runtime implementation changes begin in this phase, with
   platform rollout staged. Demonstrate the independently running
   mailbox or another HTTP service without broad RelayAccess. No
   general changes to transparent IP isolation.
3. **Device-hosted reverse services.** Add advertisement, reverse
   open, provider local allowlist, bridge and cancellation. Validate
   SSH and HTTP across accounts and NAT, including severe loss,
   session reconnect and independent SSH host authentication.
   Keep provider support opt-in; existing client deployments remain
   usable without upgrading. Extend the phase 2 client/runtime APIs
   for providers; review libarc/desktop/mobile provider feasibility
   separately, without promising support on every platform.
4. **External ingress.** Add HTTP(S) edge as independently deployable
   adapter with protected/public routes; then operator-approved raw
   TCP. Validate route collisions, auth, limits and failure isolation.
5. **Optional identity propagation.** Separate reviewed application
   integration API; verify against a real hosted Void endpoint and
   independently authenticated clients. Not required for SSH or
   independent mailbox.
6. **Reference applications.** Independent mailbox spec/implementation
   can proceed in parallel with phases 1–4 using its own credentials.
   Deploy mailbox and Void through ARC when available. Demonstrate
   desktop experiment workflow. No requirement to implement a
   compute MCP service.

### Acceptance tests

- Existing transparent IP, same-account traffic, egress restrictions,
  split TCP, diagnostics and DNS-lifeline tests unchanged. Old/new
  peer combinations and features disabled; no unsolicited offers
  to old clients.
- Private relay-local service accessible to approved key-bound
  device without broad RelayAccess; ungranted/legacy/revoked device
  fails; adjacent relay ports and other accounts remain inaccessible.
- Two provider/consumer devices behind separate NATs exchange SSH/HTTP
  bytes without opening public provider ports. Cross-account grant
  allows exactly one service, not arbitrary peer addresses.
- No local provider dial for unauthorized offers, unregistered or
  expired service, wrong generation, duplicate open or unapproved
  local endpoint. Duplicate accepted open never redials.
- Revoke/unpublish during discovery, pending dial, established
  transfer, reconnect, path migration and lease reuse. Stale events
  cannot attach to a new connection. Restart restores registrations
  but not availability; revoked/restored devices do not regain
  invalidated grants without approval.
- Platform access: ordinary third-party apps on Apple platforms use
  a supported routed or entitled proxy path; no listener inside the
  packet tunnel extension. Verify destination mapping, session-bound
  authorization, stale virtual-address handling and deny-by-default.
- Flow control, half-close, reset final size, lost/reordered control
  frames, ID exhaustion, capacity exhaustion and bounded memory;
  failed or canceled dials release quota. Test concurrency with
  race detector, fuzz parsers and run netns fault/loss scenarios.
- Public/protected HTTP reaches same approved provider; invalid
  credentials, host spoofing, spoofed identity headers, route
  collisions, slow clients and provider offline fail safely.
  Public ingress disabled by default and never creates a private
  ARC principal. TCP publication requires explicit operator grant.
- Mailbox access with independent credentials works without ARC
  and uses same queue over either route; Void standalone access
  continues working. Test scoped assertion audience/revocation
  semantics if optional identity propagation is enabled.

## 12. Open decisions

- Exact wire encoding, stream-ID subranges and feature bit; native
  reverse streams versus connector prototype if implementation cost
  is disproportionate. Wire compatibility is a merge gate.
- Registry persistence location and multi-process synchronization,
  especially account revoke/restore invalidation across restart.
- Whether the edge lives in a separate binary or existing reverse
  proxy with a narrow authenticated router adapter. Keep core free
  of application-specific dependencies either way.
- Service names and stable SSH/HTTPS hostnames; validate Apple routed
  service endpoints and platform constraints before phase 2's interface
  is finalized (§5.1). DNS naming can follow explicit address routing.
- Delegated publication, bilateral cross-account approval,
  protected TCP, HTTP upgrades, multi-relay namespace/failover and
  service priority are follow-up work, not requirements for v1.

## 13. Spec integration

If accepted, subsequent implementation PRs amend ARC/1 §10 (features
and frames), §11.3 (stream roles, accounting), §17.2 (explicit service
routing without general IP exceptions), §18 (named OpenStream /
publication APIs) and wire-registry.md with tested normative details.
This draft changes no existing wire behavior. The architectural
decision replaces #89's proposed in-relay mailbox and pair records
with generic service publication and independent applications.
