# ARC — Persistent device addresses and durable host names

**Status:** draft design for review; no implementation. Builds on
[private-dns.md](private-dns.md). It changes no wire format.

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

So `desktop.alexei.arc.internal` resolves to whatever the desktop holds
right now. Anything that outlives a session can go stale or point at the
wrong device: a firewall rule, an SSH `known_hosts` entry, a peer's
config, a DNS cache, or a future DNS-SD record. A name then identifies a
device only as well as availability allows.

## 2. Goals

1. **Stable address.** Each device enrolled in an accounts store has one
   tunnel address for its whole enrolled life. That holds across
   reconnects, relay restarts and writer failover.
2. **One device per name.** A device's host name belongs to it alone and is
   enforced when the device is enrolled, not only suppressed when
   resolving.
3. **No reuse for a while.** An address or name is not given to another
   device until a quarantine has passed, so stale references fail rather
   than reach a stranger.
4. **No change for clients.** `AUTH_RESULT` already carries the address,
   so existing clients just keep getting the same one.

Not goals: IPv6, addresses chosen by the operator (§9), and `tokens-file`
relays, which keep dynamic leasing because they have no durable store.

## 3. Where addresses live

The address is a field of the device's record in the accounts store:

```
device ID ACCOUNT NAME token=… front=… addr=10.77.4.17 … created=…
```

The store is already the one durable, shared state that every relay
serving the deployment reads. The writer that holds the lease assigns
addresses and commits them like any other change, so a successor relay
sees the same addresses.

Alternatives considered:

- **Derive the address from the device ID** (a hash into the network).
  This needs no store change, but collisions need probing whose outcome
  depends on order. A /24 makes collisions certain, and resizing the
  network moves every device. Rejected.
- **Keep addresses in relay-local state.** This doesn't survive failover
  or a new host. Rejected.

## 4. Network binding

An address means something only within a network. The store header
records the tunnel network the addresses belong to (`network=10.77.0.0/16`):

- **First writer.** The first writer to assign addresses writes its
  configured `network` there.
- **Mismatch.** A relay whose `network` differs refuses to serve the
  store. That is a configuration error naming both networks, reported
  before it takes the lease, as other settings that can't work together
  are.
- **Renumbering.** An explicit offline operation,
  `arc-relay accounts renumber -network NEW`, keeps each device's host
  offset when the new network is at least as large. Otherwise it
  reassigns in order and says so. It is the only way addresses change.

The relay's own address, the resolver (the last host), the network and
broadcast addresses are never assigned, as today.

## 5. Assignment

- **On enrollment.** The enrollment commit assigns the lowest free
  address outside quarantine (§6). An enrollment that would exhaust the
  network is refused with `CAPACITY`, and the CLI reports the network's
  use.
- **Other new devices.** Every other path that creates a device (an
  operator's `accounts add-token`, for example) assigns one the same
  way.
- **Backfill.** Devices in a store from before this change have no
  `addr=`. After taking the lease, the writer assigns them all in one
  commit, in creation order. Until that commit is confirmed, those devices
  are leased dynamically from addresses no record holds. A device without
  an address is still admitted while the commit is pending, so an upgrade
  disconnects nobody for longer than a reconnect.
- **Legacy devices.** Devices without a bound key (`key` unset) get
  addresses too; their name and token already identify them.

## 6. Quarantine and revocation

- **Revoked or removed devices.** The address and canonical name of a
  revoked or removed device go into a tombstone (`released addr=… name=…
  until=…`). For `AddressQuarantine` (proposed 30 days, longer than
  `TombstoneLife`'s 7), neither is reassigned.
- **Restored devices.** A device restored within the quarantine gets its
  address and name back.
- **Pruning.** Tombstones past their quarantine are pruned like other
  tombstones.
- **Capacity.** A /24 holds 253 devices, fewer while some are in
  quarantine. The design accepts that; `accounts list` shows the
  network's use.

## 7. Sessions

- **One address per device.** A device holds at most one address, its
  own, so at most one session at a time.
- **Newer session wins.** A new session supersedes an older one from the
  same device. The relay closes the older session with
  `CLOSE(SESSION_EXPIRED)`, which existing clients already treat as "reconnect", and
  moves the lease to the new session before answering `AUTH_RESULT`.
  - The old session's queued packets are dropped. Its streams are reset.
    Resolver work it started is cancelled, as at any session end.
  - Path migration within a session is unaffected: carriers that change
    address stay in one session.
- **Copied profiles.** Two hosts sharing one profile would supersede each
  other in turn. The relay keeps a per-device count of supersessions in a
  short window. Past a threshold it logs the device as contended and
  backs off by refusing the newer session with `CAPACITY` for a few
  seconds, so the hosts don't take the link down in a loop. A device's
  key, not its host, is the identity, so a copied profile is the
  operator's problem to fix. The log line names it.
- **Name resolution.** A device name resolves to at most one address: the
  device's own, while it has a live session (as today). The "briefly two
  addresses" case in private-dns.md §4 goes away.

## 8. Durable host names

- **Unique at enrollment.** Enrollment already makes a proposed name
  unique (`uniqueName`: `desktop`, then `desktop-2`, and so on) and tells
  the device its final name in `ENROLLED`. Today it compares names
  exactly, so `Desktop` and `desktop` can both be enrolled. It will
  compare canonical forms (`accounts.DeviceHostName`) instead, and also
  avoid names in a tombstone within quarantine. The same rule applies to
  devices an operator adds.
- **Existing duplicates.** Stores that already have duplicates keep
  loading. The pair stays suppressed in DNS, as today, until one is
  renamed. The writer logs each pair once at startup.
- **Names that aren't host names.** A device name that isn't one DNS label
  is still allowed, but it has no host name. `accounts list` marks it.
- **Ownership.** A name's owner is the device, not the address. There is
  no rename operation today. If one is added, it moves the name, puts the
  old one in quarantine, and leaves the address unchanged.

## 9. Open questions

1. **Operator-chosen addresses.** Should operators be able to pin an
   address (`accounts set-address`)? Useful for infrastructure devices,
   but it adds a conflict path. The proposal is to defer it.
2. **Quarantine length.** 30 days is a guess, chosen against stale
   `known_hosts` entries and firewall rules. Should it be configurable per
   deployment?
3. **Supersession policy.** Is "newer wins" right, or should an
   established session that is still active (recent traffic) win for a
   grace period? "Newer wins" matches a device that roams and reconnects,
   which is the common case.
4. **Store format version.** The format version moves to 4. Version 3 was
   the unreleased registry and is refused, so its number isn't reused.
   - Relays from before this change refuse a version-4 store, so a mixed
     deployment fails closed. The rollout is to upgrade every relay
     before the first writer writes version 4.
   - Should the writer delay the upgrade until an operator runs
     `arc-relay accounts upgrade`?
5. **DNS-SD.** It will publish records naming these addresses. Should
   DNS-SD wait for this design to land? The proposal is yes, since
   discovery records are exactly what goes stale today.

## 10. Plan and tests

1. **Store.** Format version 4: the `addr=` field and the `network`
   header field, `released` tombstones, assignment, quarantine and
   backfill. Includes parse and marshal round trips and a capacity test
   on a /29.
2. **Gateway.**
   - Lease a device's own address.
   - Supersession, with the contention backoff.
   - Dynamic fallback while backfill is pending.
   - Tests: reconnect, restart and failover keep the address; a revoked
     device's address stays unassigned through quarantine; supersession
     closes the old session.
3. **Name uniqueness.**
   - `uniqueName` compares canonical forms and avoids quarantined names.
   - Tests: `Desktop` after `desktop` enrolls as `Desktop-2`; existing
     duplicates still load and stay suppressed.
4. **CLI.** `accounts list` shows addresses and network use; `accounts
   renumber`.
5. **netns.**
   - `store.sh`: an address survives a relay restart and a writer
     handover to the second relay.
   - `devices.sh`: a second session from the same device supersedes the
     first.
