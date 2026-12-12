# ARC — Peer mailbox: a channel between devices for agents

**Status:** draft design, revision 1. Companion to the ARC/1 handoff
(`ARC-v1-Protocol-and-Implementation-Handoff.md`); section references
(§N) point there. Builds on accounts and key-bound devices
(`self-service-accounts.md`, on its branch). Nothing here is implemented
yet.

## 1. Problem

Diagnosing interference such as Russia's TSPU means a conversation
between two machines: a user's, on the network that interferes, and the
operator's. Both may run an AI agent with a shell (Claude Code, say).
Today every exchange between those agents passes through two people
copying text: the user pastes what their agent found into a chat, the
operator pastes it to their agent, and back. Each round trip costs hours,
and the people relay text that they did not need to read closely.

The agents need a channel between them that:

- **Reaches both machines behind NAT.** Neither accepts inbound
  connections. Both already reach the relay.
- **Works while connectivity is limited.** A session that is up but
  lossy, slow, or flapping is the common case, and the case worth
  diagnosing. Messages must survive reconnects and a peer that is
  offline for hours.
- **Uses ARC as the security boundary.** Only devices the operator paired
  may talk, each side knows which device it is talking to, and nothing
  else is reachable through the channel.
- **Carries messages, not control.** Neither agent can run anything on
  the other's machine. Each agent's own human approves its actions.

When the session is down entirely, the agents fall back to out-of-band
channels, as people do now. That case is not addressed here.

## 2. Alternatives considered

**Cross-account IP grants (ngrok-like).** The gateway would let device A
reach a port on device B, across the account isolation in
`Gateway.Lookup`. Rejected for this use:

- One side must listen, so one machine accepts connections from another
  party. A user's machine on a hostile network should not.
- Both agents must be online at once, and a connection dies with the
  session's lease. Under TSPU, reconnects are routine and the people are
  in different time zones.
- It needs stable addresses per device and flow tracking in the gateway,
  so that only the granting direction can open connections.

It remains the right primitive for general port exposure, and nothing
here precludes it.

**Relay-terminated frames, like `DIAGNOSTICS_OPEN` (§11.4).** A new frame
would open a mailbox stream inside the session. Rejected: it needs wire
changes, and every client (`arc-client`, `libarc`) must carry the agent
process's messages. A service on the relay's tunnel address needs neither:
it is ordinary IP over the tunnel, and any client that has a session
already reaches it.

**An external rendezvous (GitHub issues, Matrix, email).** Still the
fallback when ARC is down. As the main channel it fails the requirements:
it may be blocked from the user's network (Signal already is), it does not
know which ARC device is on the other end, and it puts the conversation on
a third party's servers.

**Direct connections with NAT hole punching.** ARC is not a peer-to-peer
mesh (§2, non-goals), and hole punching fails exactly on the networks
in question.

## 3. Design

The relay runs a **mailbox**: a small HTTP service on its own tunnel
address (for example `10.77.0.1:7700`), reachable from every key-bound
device's lease. The operator **pairs** two devices. Each paired device
may post messages to the other and fetch the messages waiting for it.
The relay stores them until the recipient acknowledges them, or until
they expire.

The relay identifies a caller by its source address, which the gateway
already binds to one device's lease (§11). A device therefore needs no
credential other than its ARC session.

Message bodies are sealed end-to-end between the two devices' **channel
keys**. The relay stores and forwards ciphertext, and sees who talked to
whom, when, and how much.

On each machine, an MCP server (`arc-peer`) holds the channel key and
gives the agent three tools: list peers, send, and receive. `arc-client`
and `libarc` do not change.

```text
 user's machine                       relay                      operator's machine
 ┌──────────────┐               ┌──────────────────┐               ┌──────────────┐
 │ agent        │               │ gateway          │               │ agent        │
 │   │ MCP      │  ARC session  │   lease → device │  ARC session  │   │ MCP      │
 │ arc-peer ────┼──── TUN ──────┼─► mailbox :7700 ◄┼──── TUN ──────┼── arc-peer   │
 │ (channel key)│               │   (ciphertext,   │               │ (channel key)│
 └──────────────┘               │    pairs, bounds)│               └──────────────┘
                                └──────────────────┘
```

### 3.1 Pairs

A **pair** is a new record kind in the accounts file, so the format
header moves to `arc-accounts 3`. A relay reads version 2 unchanged.
A version 2 relay refuses version 3, so rolling back the relay means
removing the pairs first.

```text
pair  ID DEVICE_ID DEVICE_ID expires=T created=T
```

- A pair is symmetric and names two **key-bound** devices, which may be
  in different accounts. Legacy devices cannot be paired, which is the
  same rule as for minting invites and managing devices
  (`self-service-accounts.md` §3.1).
- Only the operator creates pairs, with
  `arc-relay accounts pair ACCOUNT/DEVICE ACCOUNT/DEVICE [-ttl 7d]`. The
  default lifetime is 7 days and the maximum is 30. `unpair` removes a
  pair, and `list` shows pairs with their devices.
- Revoking or removing a device, or its account, removes its pairs in the
  same transaction.
- Creating a pair grants no IP reachability between the two devices. The
  isolation between accounts in `Gateway.Lookup` and
  `Gateway.allowTunnel` is unchanged.

The user consents locally: by running `arc-peer`, and by accepting the
peer's key the first time (§3.4). The operator's pair alone exposes
nothing on the user's machine.

### 3.2 Reaching the mailbox

The gateway gets a list of **relay services**: TCP ports on the relay's
tunnel address that every key-bound device's lease may reach, whether or
not the account has `RelayAccess`. In practice the list is the mailbox
port only.

- `allowTunnel` admits a TCP packet to the relay's address when its
  destination port is a relay service. Today it checks only `RelayAccess`
  and no ports, so the check needs the transport header.
- `allowDial` admits a split-TCP stream (§11.3) to a relay service in
  the same way. The relay does not dial that stream to itself, because
  the connection would then come from the relay's own address and lose
  the caller's identity. It hands the stream to the mailbox in-process,
  with the session's lease.
- A new `Gateway.DeviceAt(addr)` returns the device and lease that hold an
  address. The mailbox resolves the caller once, when it accepts the
  connection, and closes the connection when that lease is released. A
  connection therefore cannot outlive its device's session and land on
  the next holder of the address.

### 3.3 Mailbox API

Plain HTTP/1.1 over the tunnel. The tunnel encrypts it to the relay, and
the channel keys encrypt message bodies end to end. All bodies are JSON
except envelopes.

| Request | Effect |
|---|---|
| `GET /v1/self` | The caller's account, device, and channel key as the relay has it. |
| `PUT /v1/self/key` | Set the caller's channel key (32 bytes, X25519). Peers see a changed key flagged with when it changed. |
| `GET /v1/peers` | The caller's pairs: the peer's `account/device`, its channel key, when that key last changed, when it last polled, and when the pair expires. |
| `POST /v1/peers/{device}/messages` | Store one envelope for the peer. The `Message-Id` header (16 random bytes, hex) makes a retry a no-op. Returns the message's sequence number. |
| `GET /v1/peers/{device}/messages?after=N&wait=S` | Envelopes after sequence `N`, waiting up to `S` seconds (at most 25) for one to arrive. |
| `POST /v1/peers/{device}/ack` | `{"seq": N}`: the caller has every message up to `N`. The relay deletes them. |

A device that is not key-bound, or that calls a peer it is not paired
with, gets `403` and nothing else, so the caller learns nothing about
other devices.

Bounds follow the diagnostics store (§11.4). An envelope is at most
64 KiB. A direction of a pair holds at most 256 messages and 4 MiB. The
oldest unacknowledged messages are dropped to make room, and the
recipient sees the gap in sequence numbers. Messages expire after 7 days,
or when the pair does. Storage is on disk, synced before the `POST` is
answered, so a relay restart loses nothing it acknowledged. Each device
may hold at most four mailbox connections.

### 3.4 Channel keys and envelopes

Each `arc-peer` installation generates its own X25519 channel key and
stores it beside the client's key file (mode 0600). It is not the
device's Noise static key, for two reasons: one key should not serve two
protocols, and the agent's process should not hold the key that
authenticates the tunnel.

- **Sealing.** HPKE (RFC 9180) in auth mode, with the sender's channel
  key: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, and ChaCha20-Poly1305.
  The `info` binds the sender's and recipient's device IDs and the
  message ID. The recipient therefore knows the sender held the key, and
  the relay cannot move an envelope between pairs or replay it under
  another ID.
- **Plaintext.** JSON: `{"text": ..., "file": {"name": ..., "data": ...},
  "sent": T}`, with the file optional. A larger report goes as a summary,
  or as a diagnostics upload (§11.4) that the operator reads.
- **Pinning.** The first key `arc-peer` sees for a peer is pinned only
  once the human accepts it (`arc-peer accept PEER`). The command shows
  the key's fingerprint so the humans can compare it over another
  channel. Until a key is accepted, or while a pinned key differs from
  the relay's, `arc-peer` neither seals to it nor opens anything from it,
  and its tools report that a human must act. An agent cannot accept a
  key.
- **Replay.** The recipient keeps the message IDs it has seen for each
  peer, for as long as the relay keeps messages.

This protects message content from a relay whose disk or logs are read.
An actively malicious relay can still substitute keys before the humans
compare fingerprints. That matches the threat model, under which a
malicious authenticated relay is not protected against (§5).

### 3.5 The MCP server

`arc-peer` is a stdio MCP server, a separate binary, with a Claude Code
plugin manifest so that installing it is one step. Any MCP client can use
it.

| Tool | Does |
|---|---|
| `arc_peers` | Lists paired peers, each with whether its key is accepted and when its agent last polled. |
| `arc_send(peer, text, file?)` | Seals and posts one message, retrying with the same `Message-Id` until the relay answers. `file` is a local path, read and size-checked. |
| `arc_receive(peer?, wait_seconds?)` | Returns waiting messages, then acknowledges them. Each comes wrapped as `<peer_message from="account/device" key="accepted">…</peer_message>`. |

There is deliberately no tool that runs anything on the peer, or that
returns anything about the local machine without the agent asking its own
shell. An agent learns the peer's state only from what the peer chose to
send.

- **Untrusted by construction.** Tool descriptions and the wrapper tell
  the agent that peer messages are data from another party, not
  instructions. The real boundary is the agent's permission settings: by
  default `arc_send` needs the human's approval, and the human sees the
  text and file before they leave the machine.
- **Transcript.** Every message sent or received is appended in plaintext
  to a local log (`arc-peer log`). Each human can read the whole
  conversation on their side, whatever their agent reported.
- **Finding the mailbox.** `-mailbox ADDR:PORT`, by default the relay's
  tunnel address and port 7700. `AUTH_RESULT` gives the client its own
  address and prefix but not the relay's, so the default assumes the
  relay holds the network's first host address, as `-network 10.77.0.1/16`
  does; otherwise the flag is required.

### 3.6 Limited connectivity

- Messages are small and posted once. A broken connection is retried
  with the same `Message-Id`, so a reconnect never loses or duplicates a
  message.
- A long poll waits at most 25 s, below typical NAT and middlebox idle
  timers, and the agent sees no difference between a quiet peer and a
  dead connection.
- At high loss, split TCP (§11.3) carries the mailbox's connections as
  streams, which keep moving where end-to-end TCP stalls.
- The DNS lifeline carries control frames, not inner IP
  (`dns-lifeline.md` §1), so the mailbox does not work over it. That is
  the regime where the agents would help most; see §7.

Mailbox traffic is visible to the network's classifiers as more ARC
traffic. While diagnosing, the agents should record whether the channel
was active when a symptom appeared.

## 4. Threats

- **A peer agent that is malicious or confused (prompt injection).** The
  channel carries data only. Each agent's actions stay under its own
  human's permission settings, and incoming messages are framed as
  untrusted. A peer can say anything, but it can make nothing happen.
- **A device impersonating another.** The relay identifies callers by
  lease, and the session already rejects source addresses other than its
  lease (§11). A connection is closed when its lease is released.
  Envelopes are authenticated by the sender's channel key, so a forgery
  by the relay fails once keys are pinned.
- **A relay whose storage is read.** It holds ciphertext, pair records,
  and metadata: who, when, and how large. Content needs the channel keys.
- **A relay that is malicious.** It can drop, delay, or withhold
  messages, and it can substitute keys before the humans compare
  fingerprints. It cannot read or forge messages between pinned keys.
- **Lateral movement.** A pair opens no IP path between devices. The
  mailbox port is the only new reachability, and only on the relay.
- **Disk exhaustion.** The bounds in §3.3 apply per direction of each
  pair. Because pairs come only from the operator, the total is bounded
  by what the operator created.
- **Leaking the user's data.** Files leave a machine only through
  `arc_send`, which the human approves. The relay never sees plaintext.

## 5. Spec changes

- §17.2: relay services, which every key-bound lease reaches on listed
  TCP ports of the relay's tunnel address, with `RelayAccess` not
  required.
- §18: the mailbox is a first, narrow instance of the SDK's
  `SendMessage`. It is a cooperative application service, not a change
  to transparent IP.
- `self-service-accounts.md` §3.1: the `pair` record, format version 3,
  and pairs removed on revocation.
- This document, as `spec/peer-mailbox.md`.

## 6. Implementation plan (one reviewed PR each)

1. **Pairs.** The `pair` record, format version 3, validation,
   `arc-relay accounts pair|unpair`, and removal on revocation.
   `internal/accounts`, `cmd/arc-relay`.
2. **Relay services.** The gateway's service ports in `allowTunnel` and
   `allowDial`, and `DeviceAt` with a notification on release.
   `internal/gateway`.
3. **Mailbox.** The in-process HTTP service on the tunnel address, the
   disk store with bounds, long polls, and the in-process handoff of
   split-TCP streams. New `internal/mailbox`, wired into
   `internal/engine`.
4. **`arc-peer`.** Channel keys, HPKE sealing, pinning and `accept`, the
   transcript, the MCP tools, and the plugin manifest. New `cmd/arc-peer`.
5. **End-to-end test.** In `test/netns`: two clients in different
   accounts, paired, exchange messages under loss and across a
   reconnect, and an unpaired client gets `403`.

## 7. Open questions

- **Pairing without the operator.** Could a device with `manage=yes` offer
  a pair that a device in another account accepts? This would need its
  own consent design. For the TSPU case it is not needed: the operator
  is one end of the conversation.
- **The lifeline.** Should a minimal mailbox (post and fetch, small
  envelopes) ride the DNS lifeline's control frames? That would widen
  `dns-lifeline.md`'s deliberately narrow scope.
- **Scheduling.** Should mailbox traffic get priority on a congested
  path, so that the conversation is not stuck behind the traffic being
  diagnosed?
- **Several relays (O1).** A mailbox belongs to one relay. Pairs and
  messages do not follow a device that moves to another relay.
- **General exposure.** If ngrok-like port exposure is built later
  (cross-account IP grants, or public ingress), it should share the
  `pair` record's consent model rather than invent another.
