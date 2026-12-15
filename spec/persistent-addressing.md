# ARC — Persistent device addresses and durable host names

**Status:** draft design, revised after review; no implementation. Builds
on [private-dns.md](private-dns.md). It changes no wire format.

## 1. Problem

A relay leases each session an address from a free list. Today:

- **Addresses don't last.** A device usually gets its address back when it
  reconnects, because the free list is last-in, first-out, but nothing
  guarantees it. It gets a different one whenever the relay restarts, its
  writer lease moves to another relay, or another session takes the
  address first.
- **Two sessions can hold two addresses.** A device that reconnects before
  its old session times out briefly holds both. So does a profile copied to
  two hosts, indefinitely.
- **Names can be ambiguous.** Device names are unique only by suppression:
  two enrolled devices whose names lowercase alike (`Desktop`, `desktop`)
  both lose the name.
- **Addresses and names are reused.** Once a device is revoked, its
  address goes back to the pool and its name can be enrolled again, by any
  device.

So `desktop.alexei.arc.internal` resolves to whatever the desktop holds
right now. Anything that outlives a session can go stale or point at the
wrong device: a firewall rule, an SSH `known_hosts` entry, a peer's
config, a Caddy route, a DNS cache, or a future DNS-SD record.

## 2. Goals

1. **Stable address.** Each device enrolled in an accounts store has one
   tunnel address for its whole enrolled life. That holds across
   reconnects, relay restarts and writer failover.
2. **One device per name.** A device's host name belongs to it alone, and
   that is enforced when the device is enrolled, not only suppressed when
   resolving.
3. **No silent reuse.** An address or name that once identified a device
   either still identifies that device or identifies nothing. It changes
   owner only when an operator deliberately reclaims it (§6).
4. **One owner per address.** At most one authenticated session owns a
   device's address, and every decision the data plane makes on its
   behalf checks that exact session (§7).
5. **No change for clients.** `AUTH_RESULT` already carries the address,
   so existing clients just keep getting the same one.

An address or name is a routing and naming fact, not an authorization
credential. Applications reached over ARC still authenticate their peers.

Not goals:

- IPv6.
- Addresses chosen by the operator. Deferred.
- `tokens-file` relays, which have no durable store. They keep dynamic
  leasing, unchanged.

## 3. Layers

The design keeps three layers apart, each derived from the one before:

1. **The accounts store** holds durable identity:
   - each device's immutable ID, its address and its name;
   - reservations: the addresses and names of devices that are gone.
   Only the writer changes it, by committed writes (§3.1).
2. **The gateway** holds live ownership: which authenticated session, if
   any, currently owns each assigned address. It changes only in the
   relay's process, and it never assigns an address the store doesn't
   (§7).
3. **Private DNS, and later DNS-SD,** are derived from both. A name
   resolves to its device's address while that device has a live session.
   Discovery describes what exists; it grants no network or application
   access.

### 3.1 Records

The address is a field of the device's record:

```
device ID ACCOUNT NAME token=… front=… addr=10.77.4.17 … created=…
```

A device that is gone leaves a reservation, keyed by its immutable ID:

```
reserved ID account=ACCOUNT_ID addr=10.77.4.17 host=desktop.alexei since=… why=revoked
```

- **`addr`.** The device's last address.
- **`host`.** The device's canonical name within the zone,
  `DEVICE.ACCOUNT`, from `accounts.DeviceHostName`, as of when it went.
  It is absent if the device's name wasn't a host name.
- **`why`.** One of `revoked`, `rotated`, `account-removed`.

The store is already the one durable, shared state that every relay
serving the deployment reads. A successor relay sees the same addresses
and reservations.

Alternatives considered:

- **Derive the address from the device ID** (a hash into the network).
  This needs no store change, but collisions need probing whose outcome
  depends on order. A /24 makes collisions certain, and resizing the
  network moves every device. Rejected.
- **Keep addresses in relay-local state.** This doesn't survive failover
  or a new host. Rejected.

## 4. Network binding and renumbering

An address means something only within a network. The store header
records the tunnel network its addresses belong to, as the relay's
`network` setting gives it: the relay's own address and the prefix,
`network=10.77.0.1/16`. A relay whose setting differs in either refuses
the store, so every relay serving it excludes the same relay address.

- **First upgrade.** The relay that upgrades a store (§5) writes its
  configured network there.
- **Mismatch.** A relay whose configured network differs refuses to
  serve the store. It reports a configuration error naming both networks
  before it takes the lease, as with other settings that can't work
  together.
- **Never assigned.** The network address, the broadcast address, the
  relay's own address and the resolver (the network's last host) are
  never assigned, as today.
- **Capacity.** A /24 has 252 device addresses and a /16 has 65,532. A
  /30, which has no resolver address (private-dns.md), has one.

### 4.1 Renumbering

`arc-relay accounts renumber -network 10.88.0.1/16` is the only operation
that changes the network, and the only one that moves an assigned
address. It is an intentional change to routing and identity, not an
ordinary reconnect.

- **Offline.** Like the other `arc-relay accounts -store` commands, it
  takes the writer lease and fences with it. So it fails while a relay
  holds the lease.
- **Dry run by default.** Without `-confirm`, it changes nothing and
  prints the full plan:
  - each device's and each reservation's old and new address;
  - every offset that can't be kept, and why;
  - capacity before and after.
- **Offsets.** Each device and reservation keeps its host offset when
  that offset is a valid address in the new network. It isn't valid when
  it falls outside the network or lands on the new relay address, the
  resolver, or the network or broadcast address.
  - Entries that can't keep their offset are reassigned, in creation
    order, to the lowest address that no device or reservation holds
    after the move.
  - No entry ever takes another's former offset, whether that offset
    belongs to an active device or a reservation.
- **Capacity.** If the new network can't hold every device and
  reservation, the command fails and changes nothing.
- **Atomic.** With `-confirm`, it writes the new header network and
  every address in one commit, under the lease.
  - Relays still configured with the old network then refuse to serve it
    (mismatch, above).
  - The operator updates every relay's `network` before restarting it.
    The dry run says so.
- **The old network.** The old network stops existing. Nothing routes it,
  and no address in it identifies any device after the move, so stale
  references to old addresses reach nothing.
  - Names are unchanged, and resolve to the new addresses.
  - Rules and configurations that name addresses must be updated, as
    with any renumbering. The dry run says that too.

## 5. Assignment and upgrade

### 5.1 New devices

- **Every path that creates a device assigns it an address in the same
  commit:**
  - enrollment;
  - an operator's `accounts add-token`;
  - `restore` (§6.3).
- **Which address.** The lowest address that is neither assigned to a
  device, reserved, nor excluded by §4.
- **When there is none left:**
  - enrollment is refused with `CAPACITY`;
  - the CLI names the network's use: active, reserved and available.
- **Never from uncommitted state.** No address is given to a session
  until the commit that assigned it has been confirmed and applied to the
  gateway. That is how enrollment already works: `ENROLLED` waits for the
  commit.

### 5.2 Upgrading a store

Deployed stores are format v2 and have no addresses. The format becomes
v4; version 3 was the unreleased registry, so it stays refused and its
number isn't reused.

**When it happens.** The upgrade is part of the writer's acquisition
transaction, before the relay serves:

1. **Read.** The relay reads the v2 store and acquires the lease from it.
2. **Check capacity.** If the network can't hold every device, it fails
   with a configuration error naming the counts and writes nothing. There
   is no partial migration.
3. **Allocate.** It allocates deterministically, in order of `created`
   time with the device ID as tie-breaker. Each device gets the lowest
   free address.
4. **Commit.** It commits the upgraded state, header network and writer
   lease as the single acquisition write.
5. **Serve.** It applies the committed state to the gateway, then opens
   the serving gate. The writer already does this in this order, because
   `adoptLocked` calls `OnState` before setting `serveUntil`.

**If the write's outcome is indeterminate.** The relay admits no session
until the existing confirm path knows the outcome:

- **The write is in the store:** adopt and apply it, then serve.
- **It isn't:** retry the acquisition.
- **Another writer changed the store:** the lease is lost.

Meanwhile, sessions are refused with `CAPACITY`, as when the relay isn't
serving, and clients retry.

**After the upgrade.**

- **No dynamic fallback.** On an accounts store, every device credential
  has an address, and the gateway leases only that address. `Validate`
  rejects a v4 device without `addr`.
- **Clients.** The upgrade costs clients a reconnect, which a relay
  restart already does.

**Offline commands.** `arc-relay accounts -store` commands don't know a
relay's network, so they never upgrade:

- **On a v2 store,** they keep writing v2, and devices they create get
  addresses at the next relay's upgrade.
- **On a v4 store,** they assign from the header's network.

**Rollout.** Relays from before this change refuse a v4 store, so a mixed
deployment fails closed. The documented rollout is:

1. Back up the store.
2. Upgrade every relay binary.
3. Let the writer upgrade the store on its next acquisition.

There is no separate upgrade command.

## 6. Reservations and reclamation

### 6.1 Permanent by default

When a device leaves the store, its address and canonical name stay
reserved to its ID until an operator reclaims them. That applies however
it leaves: revocation by the operator or by a device, revocation with
descendants, rotation, or account removal.

- **Its credentials stay revoked.** A reservation authorizes nothing.
- **Old endpoints stay safe.** An old firewall rule, `known_hosts` entry
  or Caddy route reaches either the original device, if it is restored,
  or nothing.
- **Capacity.** A /16 holds 65,532 devices including reservations, which
  suits most deployments. `accounts list` reports active, reserved and
  available addresses. The store's size limits it sooner (§6.5).

### 6.2 Separate from credential tombstones

Credential tombstones are unchanged:

- They record revocation, restoration and request idempotency.
- They last `TombstoneLife` (7 days).
- Only a device's own revocation by a device stays restorable for that
  long.
- Operator revocations are final.

Reservations are separate records with no expiry:

- Pruning a tombstone never touches a reservation.
- A reservation doesn't extend or restore a credential.

### 6.3 Transitions

Each transition is one commit.

| Operation | Address and name |
| --- | --- |
| Enroll, `add-token` | Assigned (§5.1): lowest available address; a name that no active device or reservation holds (§8). |
| Revoke (operator or device; each device of a `-descendants` revocation) | Device record → `reserved why=revoked`. |
| Rotate | Each device → `reserved why=rotated`. Devices re-enrolled with the new invite are new identities, and get new addresses and names. |
| Remove account | Each device → `reserved why=account-removed`, with the account's ID and its name as of then in `host`. |
| Add an account with a removed account's name | A new account ID. Its devices avoid names reserved under that account name (§8). They gain no access to, or knowledge of, the old account beyond that. |
| Restore (eligible device revocation, within `TombstoneLife`) | The device's reservation turns back into its assignment, the same address and name, in the restoring commit. If the operator reclaimed either, restore refuses and names which. A device revoked before the upgrade has no reservation; it gets a fresh address and, as today, its name if no device holds it. |
| Tombstone pruned | No change. |

### 6.4 Reclamation

Reclamation is deliberate, separate for addresses and names, and
auditable:

```
arc-relay accounts reclaim -address 10.77.4.17 [-confirm]
arc-relay accounts reclaim -name desktop.alexei [-confirm]
```

- **Dry run.** Without `-confirm`, it shows the reservation: device ID,
  account, `why`, `since`, and the other half if it is still held.
- **What `-confirm` does.**
  - It removes that half of the reservation, and the whole record once
    both halves are gone.
  - It appends an audit record to the store, `reclaimed ID addr=…|host=…
    by=HOLDER at=…`. The store keeps the newest 256; the writer logs
    every one.
  - It makes the device's revocation final, if it was restorable, in the
    same commit. Its tombstone stays, so the revoking request's repeats
    are still answered, but a device whose endpoint was released is never
    restored, whether one half or both were reclaimed.
- **Ownership is explicit.** A reclaimed address or name becomes
  available like any other. Handing it to a particular device is
  deliberately a separate step: reclaim it, then enroll or restore.
- **It is an operator command.** It runs through the control socket or
  offline, like `revoke`. Devices can't reclaim, even with
  `FeatureDevices`.

### 6.5 Room in the store

The writer refuses to commit a store larger than its limit (1 MiB; the
S3 backend's is 4 MiB). Reservations are permanent, so the store's
history is no longer bounded by the device caps and `TombstoneLife`, and
a revocation that grew the store past the limit would fail. Revocation
must never fail for lack of room, so:

- **Revocation's cost is bounded.** Revoking a device adds at most a
  tombstone's fields (its record moves into the tombstone) and a
  reservation's line: about 400 bytes.
- **The store keeps room.** Besides its records, a store keeps room for:
  - revoking every enrolled device, by that bound;
  - its header, whose lease holder is at most 96 bytes;
  - its reclamation history, at most 256 records.
- **Additions must leave it.** Every commit is checked by the writer,
  whatever change made it: one that leaves less room than the store
  needs, and less than it had, is refused with `ErrStoreFull`. That
  refuses enrollment, `add-token`, restore, invites, accounts and the
  upgrade near the limit; the operations check it too, to refuse early.
- **Removals spend it.** Revocation, rotation and account removal never
  reduce the room, so they are never refused for it, even in a store
  already short of room.
- **Reclamation recovers it.** Reclaiming only shrinks the store, but
  for its record, which has room of its own; so it is never refused for
  room, and freeing reservations makes room to admit devices again.
- **Renewals** change nothing but the header, and are never refused for
  room.
- **Capacity is reported.** The effective capacity is the smaller of the
  network's free addresses and the devices the remaining room admits.

## 7. Sessions: one owner per address

### 7.1 Policy

- **One session per device.** A device owns at most one address, its
  own, so at most one session at a time.
- **Newer session wins.** A new session supersedes an older one from the
  same device. The old session is closed with `CLOSE(SESSION_EXPIRED)`,
  which existing clients already treat as "reconnect".
- **Path migration is unaffected.** Carriers that change address stay in
  one session.

### 7.2 Exact ownership

Today the gateway trusts the session's address:

- `AllowForward`, `AllowDial` and `Lookup` look a lease up by address.
- `Bind` binds whichever session presents the address.
- A refresh (`prior != nil`) checks only the account.
- `Release` checks `l.session == s` but can't release a lease that was
  never bound.

Only `AllowResolver` checks the exact session.

That invariant becomes general:

- **The admission is the owner.** Each admission is identified by the
  session it admits. `session.Authorizer` gains that session (or an
  admission generation the gateway issues for it). The lease records it
  as `owner` from the moment it is granted, before `Bind`.
- **Every ownership-sensitive decision checks `l.owner == s`** and
  `!l.revoked`, under `g.mu`:
  - `AllowForward`, `AllowDial` and `AllowResolver`;
  - `ResolveDevice`;
  - `MintInvite` and device operations;
  - refresh, which also checks that the credential's device is the
    lease's device;
  - `Bind` and `Release`;
  - `Lookup`, which returns a session only if it is the bound owner.
- **Checked when acting.** The checks run when the action happens, not
  only at admission:
  - when the event loop takes each IP packet from `PollIP`;
  - when it takes each TUN packet;
  - when a dial completes;
  - when a resolver reply is delivered;
  - when a bridge services a stream.
  Work queued by a session that no longer owns its address is discarded
  there.
- **`Bind`.** It succeeds only for the lease's own owner. A superseded
  or refused admission's `Bind` fails, and that session is closed; it
  can never bind its successor's lease.
- **`Release`.** It frees only the caller's own admission, bound or not:
  - A late close of a superseded session changes nothing.
  - A handshake that fails before `Bind` releases its own admission
    instead of leaking it.

### 7.3 Handoff

A new admission (S2) for a device whose address another session (S1)
owns is handled in `authorizeLocked`, under `g.mu`, in this order:

1. **Idempotent.** If S2 already owns the lease, S2's repeated `AUTH` (a
   retransmission, or a repeat while a commit is pending) returns the
   same result and supersedes nothing again.
2. **Contention.** If the device has been superseded more than N times
   within W, S2 is refused with `CAPACITY` before S1 is touched, and the
   device is logged as contended. Proposed values: N = 5, W = 30 s.
   - Two hosts sharing one profile would otherwise supersede each other
     in a loop. The backoff stops that without taking either down for
     long.
   - A device's key is its identity, so fixing a copied profile is up to
     the operator. The log line names the device.
3. **Invalidate S1.** S1's ownership ends first: the lease's `owner`
   becomes S2 (unbound). From this moment every check of §7.2 fails for
   S1.
4. **Close S1.** S1's closing is queued as a revocation with
   `SESSION_EXPIRED`, through the existing revocation channel. The relay
   event loop closes it, resets its streams, and finishes its bridges and
   resolver work, as at any session end. Correctness doesn't depend on
   when that happens: step 3 already made S1's work inert.
5. **Answer S2.** S2 is answered with the device's address.
   - Until S2's `Bind`, `Lookup` finds no bound owner, so packets for the
     address are dropped rather than delivered to S1.
   - If S2's handshake then fails, its `Release` frees the lease. The
     device simply has no session, and S1 isn't revived.

Apply, revocation and suspension keep their current behaviour:

- Revoking a device marks its lease revoked, whichever session owns it.
- Losing the writer lease suspends every lease.
- Writer fencing on failover is unchanged.

### 7.4 Name resolution

A device name resolves to at most one address: the device's own, while
its bound owner session is live. The "briefly two addresses" case in
private-dns.md §4 goes away.

## 8. Durable host names

- **Unique at enrollment.** Enrollment already makes a proposed name
  unique (`uniqueName`: `desktop`, then `desktop-2`, and so on) and tells
  the device its final name in `ENROLLED`. Today it compares names
  exactly, so `Desktop` and `desktop` can both be enrolled.
  - It will compare canonical host names (`accounts.DeviceHostName`)
    instead.
  - It will also avoid every reservation whose `host` is in the account's
    name space, whichever account ID made the reservation. That covers
    accounts removed and recreated under the same name.
  - The same rule applies to `add-token` and to restore.
- **Account isolation.** A reservation from a removed account affects
  only which names its successor can take. The successor learns, by a
  suffixed name, that the name was once used, and nothing else. The
  resolver answers only from live devices of the asking device's own
  account, as today.
- **Existing duplicates.** Stores that already have duplicates load and
  upgrade.
  - Each device gets an address, but the shared name stays suppressed in
    DNS, as today.
  - The gateway's `sharedNames` also counts reservations, so a name
    shared between a device and a reservation resolves to neither.
  - Once one of two duplicates is revoked, its reservation keeps the
    name suppressed. `reclaim -name` hands the name to the survivor
    explicitly.
  - The writer logs each shared name once after acquiring the lease.
- **Names that aren't host names.** A device name that isn't one DNS label
  is still allowed, but it has no host name and reserves none.
  `accounts list` marks it.
- **No rename.** There is no rename operation today. If one is added, it
  reserves the old name to the device's ID until it is reclaimed, and
  leaves the address unchanged.

## 9. Decisions

These are settled in review:

1. **Operator-pinned addresses:** deferred. Automatic persistent
   assignment suffices.
2. **Reuse:** reservations are permanent by default, with explicit
   operator reclamation (§6). Nothing is reused after a timer.
3. **Supersession:** the newer session wins, with exact-session
   ownership, an atomic handoff and contention backoff (§7).
4. **Store format:** v4. The writer upgrades deployed v2 stores
   automatically and transactionally before serving (§5.2). v3 stays
   refused, and there is no upgrade command.
5. **DNS-SD:** its design proceeds independently. Production discovery
   builds on these invariants: stable addresses, exact ownership and
   reserved names.

Open, for implementation review:

- **Contention values.** N and W in §7.3.
- **The admission identity's form.** The `*RelaySession` itself, or a
  generation the gateway issues. A generation also survives logging and
  tests without a session pointer.

## 10. Plan and tests

Each step is a PR.

### Step 1: Store

The v4 format:

- `addr=`;
- the `network` header field;
- `reserved` and `reclaimed` records;
- `Validate`: every device has an address in the network; no address or
  host is held twice; no address is excluded by §4.

Assignment on enroll, `add-token` and restore, and the §6.3 transitions.

Tests:

- **Formats:** parse and marshal round trips; v3 still refused.
- **Upgrade:** a v2 store upgrades deterministically. It fails at
  capacity on a /29 and leaves the store unchanged.
- **Transitions:** every row of §6.3, including descendants, rotation,
  account removal and recreation, and restore (with and without a
  reclaimed half).
- **Separation:** pruning tombstones leaves reservations.
- **Names:** existing canonical duplicates load and stay suppressed.

### Step 2: Writer

The upgrade runs within the acquisition commit, and the writer serves
only after `OnState`.

Tests:

- **Indeterminate outcomes:** an indeterminate acquisition write resolves
  by each confirm path, and nothing is admitted before that.
- **Restart and failover:** the same addresses hold after a restart and
  after a failover.
- **Repeated enrollment:** `ENROLLED` comes only after the commit, and
  the address is the committed one.

### Step 3: Gateway and the relay event loop

Exact-owner checks, owner-bound `Bind` and `Release`, the handoff and
contention backoff, and a persistent lease from the credential.

Deterministic tests that drive the relay event loop (the engine rig, not
gateway maps alone):

- AUTH and bind events race between two sessions of one device.
- A superseded session's queued IP packets are dropped, and its pending
  dial completes into nothing.
- Its resolver query is not answered to it.
- A stale refresh, and a stale release, from the superseded session leave
  the successor intact.
- A revoked session, and a session whose bind was refused, can't bind or
  release a successor.
- A repeated AUTH during a handoff is idempotent.
- Contention backoff refuses without disturbing the owner.
- A successful replacement session carries traffic and DNS.

### Step 4: Names

`uniqueName` compares canonical forms and avoids reservations, and
`sharedNames` counts reservations.

Tests:

- `Desktop` after `desktop` enrolls as `Desktop-2`.
- After the account is removed and re-added, `desktop` enrolls as
  `desktop-2`.

### Step 5: CLI

- `accounts list` shows addresses, reservations, and active, reserved and
  available capacity.
- `accounts reclaim`, with a dry run, `-confirm` and the audit record.
- `accounts renumber`:
  - offsets preserved, and the relay address and resolver avoided;
  - no entry takes a reserved offset;
  - fails at capacity;
  - fails while a relay holds the lease.

### Step 6: netns

- `store.sh`: an address survives a relay restart and a writer handover
  to the second relay. A v2 store upgrades on first start.
- `devices.sh`: a second session from the same device supersedes the
  first. A revoked device's address stays unassigned, and its name stays
  unresolvable, after another device enrolls.
