# ARC — A pre-shared key in the handshake

**Status:** draft design. Changes the handshake of
`ARC-v1-Protocol-and-Implementation-Handoff.md` §7, §8.1 and §9, and the
enrollment of `self-service-accounts.md` §3.3–§3.6. It is step 1 of 3
toward a handshake that does not depend on elliptic curves; §8 lists the
other two.

## 1. Problem

On 2 December 2026 NSA advised an immediate move to post-quantum
cryptography, citing discoveries that frontier AI labs disclosed to the
government and that weaken "some cryptographic systems currently in
use". The release names no algorithm. Reporting on the accompanying
advisory says it singles out every elliptic curve except P-384 and P-521,
and at least one cryptographer reads that as X25519 and P-256 being
broken or much weaker than assumed. None of this is public or confirmed.

ARC/1's only key agreement is X25519 (`Noise_IK_25519_ChaChaPoly_SHA256`,
§9.1). Everything else in a session is symmetric and stays sound. If
X25519 falls, though, ARC loses more than confidentiality:

- **Recorded sessions** can be decrypted. A censor records traffic, and
  ARC's users are exactly whose traffic it keeps.
- **The relay can be impersonated.** The pinned relay key is public; an
  attacker who can recover its private key answers handshakes as the
  relay, invisibly, and reads and steers everything the client sends.
- **Enrollment is exposed with it.** An invite is redeemed inside an
  X25519-only session (`self-service-accounts.md` §3.4), so its secret and
  the device's new token are readable by whoever broke that session.

This holds whether the weakness is classical and usable now, or quantum
and usable later against recordings. The design below assumes the worse
case: an attacker who can compute X25519 discrete logarithms today.

## 2. Goal and non-goals

**Goal.** A session's confidentiality, and the mutual authentication of
client and relay, hold **even if X25519 provides no security at all**,
provided these stay secret: the device's pre-shared key (PSK), the
relay's PSK key (§4.1), and **the invite the device enrolled with, for as
long as the device is in use** (§5.1).

The last condition is the price of this step. The device PSK is delivered
inside the enrollment session, which only the invite's PSK protects. That
key is static, so an attacker who records the enrollment and later
obtains the invite (at any time: after it expired, after it was
redeemed) and can break X25519 recovers the device PSK and token from
the recording. Expiry and redemption limit who can *redeem* an invite,
not who can *read* a recorded enrollment. Whoever issued the invite (an
operator, or the device that minted it) and every retained copy of it
stay inside the device's trust boundary. Step 2 (§8) removes this with a
forward-secret hybrid enrollment, which is to come first in that step.

It must cost nothing in the places ARC is tuned for: no extra round trip,
no extra bytes in `HANDSHAKE_RESP`, and a `HANDSHAKE_INIT` that still fits
two DNS cells (`dns-lifeline.md` §2.5).

This is interim, symmetric protection. It is not post-quantum
authentication, nor forward secrecy; those need step 2.

**Not in this step:**

- **Forward secrecy against a stolen PSK or invite.** An attacker who has
  a device's PSK, or the invite it enrolled with, and can break X25519,
  reads that device's recorded sessions. Step 2 (§8) adds ML-KEM, which
  closes this.
- **Beacon signatures** (Ed25519) and **the TLS carrier's certificate**
  (P-256). Step 3 covers beacons. The certificate is camouflage only: the
  packets inside it are protected by Noise, which is what this changes.
- **Devices that do not re-enroll** (§6). A PSK delivered over an
  X25519-only session protects nothing against an attacker who recorded
  that session, so there is no in-band upgrade.

## 3. Alternatives considered

- **Hybrid ML-KEM now, instead of a PSK.** It is the complete answer and
  is step 2, but it adds about 1.5 KB to each handshake direction (an
  ML-KEM-1024 encapsulation key and ciphertext), which costs many DNS
  cells and a new size fingerprint, and it needs a post-quantum way to
  authenticate the relay as well. A PSK adds no bytes to
  `HANDSHAKE_RESP`, needs no new primitive, and authenticates both sides
  at once. It goes first because it is small and covers the worst case.
- **Hand existing devices a PSK in-band.** Rejected (§2): the PSK would
  cross an X25519-only session, so a recording of that session yields it.
- **Store each device's PSK in the accounts file.** Rejected: the file
  lives in an object store, and today a copy of it authenticates no one
  (`self-service-accounts.md` §4). With PSKs in it, a copy plus an
  X25519 break would read every session. Device PSKs are instead derived
  from a relay secret kept with the relay's identity, as `invite_key` is.
- **Derive operator invite secrets from the relay secret,** so the relay
  can recompute an invite's PSK without storing anything. Rejected: a
  leak of that secret would then redeem every outstanding invite, which
  is network access with no X25519 break needed. A wrapped value in the
  invite record (§4.3) keeps invite secrets random.
- **Keep 16-byte invite secrets.** Rejected for version 2. The enroll PSK
  can have no more entropy than the secret it is derived from: 128 bits,
  about 64 against an idealized quantum search, where every other key
  here has 256. 32 bytes cost 22 more characters in the invite string
  and 16 more bytes in two frames; the handshake is unchanged.
- **`psk0`/`psk1` placement.** They need the PSK before the relay has read
  message 1, so before it knows which device is connecting. `psk2` mixes
  the PSK into message 2, after the relay has learned the client's static
  key and the PSK identifier (§4.2).

## 4. Design

### 4.1 Keys

The relay gets one new secret, **`psk_key`**: 32 random bytes kept with
its identity, beside `invite_key` and the reset secret (SSM in the
deployed setup), never in the accounts file. Every relay that serves the
same accounts store has the same `psk_key`.

`psk_key` is made once, by `arc-relay gensecret FILE`, and copied to every
relay. Unlike the reset secret, a relay never creates it on start: a
missing mount or a fresh host would otherwise come up with another key
and silently strand every version 2 device. The accounts store records
which key it is used with (§4.3), and a relay or offline tool whose key
does not match refuses to use it.

From it:

```text
device_psk = HMAC-SHA256(psk_key, "ARC/1 device psk" || device_id)
wrap(id)   = HMAC-SHA256(psk_key, "ARC/1 invite psk wrap" || invite_id)
key_id     = HMAC-SHA256(psk_key, "ARC/1 psk key id")[0:8]
```

A version 2 invite's secret is **32 bytes** (version 1's stay 16). From
it, on both sides:

```text
enroll_psk = HMAC-SHA256(secret, "ARC/1 enroll psk")
```

A minted version 2 invite's secret is derived from `psk_key`, where a
version 1 invite's is derived from `invite_key`
(`self-service-accounts.md` §3.6):

```text
secret = HMAC-SHA256(psk_key, "ARC/1 minted invite secret" || device_id || request_id || u64 gen)
```

so `psk_key`, which already yields every device PSK, is the only relay
secret a version 2 device depends on. The invite's ID is still derived
from `invite_key`.

`device_psk`, `wrap` and `enroll_psk` are 32 bytes. A device's PSK
depends only on its immutable ID, so a repeated enrollment, a lost
answer, and a `restore` (`self-service-accounts.md` §3.7) all yield the
same PSK, and nothing per device is stored. A revoked device's PSK stops
working because its record is gone, not because the PSK changed.

### 4.2 The version 2 handshake

`HANDSHAKE_INIT.version = 0x02` selects:

```text
Noise_IKpsk2_25519_ChaChaPoly_SHA256
```

with the same prologue as version 1 (`"ARC/1" || version || sender_cid`),
which binds the version and so the pattern: a version 2 INIT cannot be
answered as version 1. Message 1 carries an 8-byte payload, the
**`psk_id`**, which names the PSK and so **the session's owner**:

| `psk_id` | PSK the relay uses | Owner |
|---|---|---|
| all zero | `device_psk` of the `psk` device (§4.3) whose `key` is the client's static key | that device |
| nonzero | `enroll_psk` of the version 2 invite with this ID (§4.4) | that invite |

Message 2's payload is unchanged (`relay_cid || reset_token`), and so are
`Split()` and everything after it.

| Packet | Version 1 | Version 2 |
|---|---|---|
| `HANDSHAKE_INIT` | 122 B (`noise_msg1[96]`) | **130 B** (`noise_msg1[104]`: e 32, encrypted s 48, encrypted `psk_id` 8 + 16) |
| `HANDSHAKE_RESP` | 81 B | 81 B |

A packet's size is checked against its version: an INIT is 122 bytes with
version 1, 130 with version 2, and dropped otherwise. 130 bytes is still
two DNS cells at every zone suffix of `dns-lifeline.md` §2.1, which carry
up to 115 bytes each, and still larger than `HANDSHAKE_RESP`, so
anti-amplification (§9.3) holds.

The relay, having read message 1:

1. Looks the PSK up by `psk_id` as in the table, by index (static key to
   `psk` device, ID to invite), not by scanning records. The invite must
   carry a wrapped PSK (§4.3) and be unexpired and unredeemed, or
   redeemed by the device bound to this static key.
2. Sets it with `SetPresharedKey` and writes message 2. The session
   carries its owner, device or invite, to authorization (§4.5).
3. **If there is no such device or invite**, it writes message 2 under a
   fresh random PSK instead of dropping, and the session has no owner.
   No client can complete that handshake. The cached response (§9.2)
   keeps repeats byte-identical. It logs `handshake rejected: unknown
   psk`, rate-limited.

**What the decoy hides, and what it does not.** It removes one oracle:
whether, and how, the relay answers. A prober cannot tell an enrolled
static key or a live invite ID from an unknown one by the response, its
size, or its repeats. It does not promise constant time. The relay keeps
the two paths close (an indexed lookup and one HMAC either way, then the
same Noise work), but a hit and a miss are not shown to be
indistinguishable by timing over the network. No practical timing attack
is known; what is guaranteed is the response, not the clock.

**What an attacker who breaks X25519 gets.** Message 1's `psk_id` and the
client's static key, which name a device or an invite but authenticate
nothing. Without the PSK they cannot derive the session keys, cannot
produce a message 2 the client accepts (so cannot pose as the relay),
and cannot use one the relay sent (so cannot pose as the client). The
token in `AUTH` stays required as before; the PSK adds to it and does not
replace it.

### 4.3 The relay's records

The accounts file's header records the `psk_key` the store is used with,
once anything in it depends on one:

```text
# arc-accounts 2 generation=N lease=... psk_key=KEY_ID
```

`KEY_ID` is `key_id` (§4.1) in hex: it identifies the key and reveals
nothing of it. The first relay or offline tool that writes a version 2
invite sets it. From then on:

- A writer whose `psk_key` has another `key_id` refuses to write a
  version 2 invite.
- A relay whose key does not match, or that has none, answers no
  version 2 handshake (every lookup misses) and logs an error. Devices
  with the `psk` flag then cannot connect at all, since §4.5 refuses them
  version 1: the failure is closed and loud, not a silent mismatch.
- A relay older than this design cannot parse the header or the records
  below, so every relay that serves a store is upgraded before any of
  them gets `-psk-key-file` (§6).

An invite created with `psk_key` stores its PSK, wrapped:

```text
invite   ID ACCOUNT_ID HASH front=F psk=HEX64 expires=T [...]
```

`psk = enroll_psk XOR wrap(invite_id)`. Invite IDs are random and never
reused, so each wrap is used once. A copy of the file still yields no
secret: unwrapping needs `psk_key`. A wrapped value that was tampered with
only makes that enrollment fail. `psk=` is kept as long as the record is,
so a repeated enrollment (§4.4) can still complete after the invite
expires. `HASH` and `F` are computed from a 32-byte secret as from a
16-byte one.

Operator invites made with no relay running (`accounts invite` on the
store directly) need `psk_key` too: the command takes `-psk-key-file`, and
without it writes a version 1 invite (no `psk=`).

A device enrolled through a version 2 invite gets a bare `psk` flag on its
record: a **`psk` device**. It stores no secret: the PSK is derived from
the device ID. The flag says the device holds a PSK, which `accounts
list` shows and §4.5 relies on.

**Static keys of `psk` devices are unique.** The device lookup is by
static key, so two `psk` devices with one key would make it ambiguous.
The store refuses that state in validation, which every path that writes
the store goes through, `restore` included, and redeeming a version 2
invite with a key a `psk` device already has is refused as `AUTH_FAILED`
unless it repeats the enrollment that made that device. A version 1
device may share its key with a `psk` device: that is how a device
re-enrolls (§6).

### 4.4 Enrollment

The invite string's **version** field (`self-service-accounts.md` §3.3)
is 2 for invites whose record carries `psk=`, and its `secret` field is
then 32 bytes; the rest of the layout is unchanged. A version 2 invite
tells the client the relay speaks version 2 and holds this invite's PSK.

The enrollment credential for a version 2 invite has its own magic, since
the secret is longer:

```text
"\x00ARC-ENROLL2" || invite_id[8] || secret[32] || u8 len || token || u8 len || device_name
```

`arc-client enroll` with a version 2 invite:

1. As today, generates and persists its static key and token first.
2. Handshakes with version 2, `psk_id = invite_id`, PSK `enroll_psk`. An
   attacker who breaks X25519 but lacks the invite can neither read the
   enrollment credential nor pose as the relay to capture it.
3. Sends the version 2 enrollment credential in `AUTH`. The relay
   redeems a version 2 invite only in the session that invite owns
   (§4.5).
4. In that session, `ENROLLED` carries the device's PSK:

   ```text
   ENROLLED = device_id[8] || u8 len || name || device_psk[32]
   ```

   (42–73 bytes; 10–41 in version 1 sessions, as today.) The client
   writes `device_psk` to its profile, 0600 beside its key, before
   acknowledging the frame.
5. Closes the enrollment session and opens one with version 2,
   `psk_id = 0`, before carrying any traffic, and connects that way from
   then on. The enrollment session is keyed by the invite, which its
   issuer knows (§2); the device's own sessions are keyed by its PSK,
   which only it and the relay hold.

**A lost answer.** `self-service-accounts.md` §3.4 lets a client that may
have enrolled retry once with its token. In version 2 the client cannot
do that, since it has no device PSK yet and must not fall back to
version 1 (§4.5). It repeats the enrollment instead: same invite, token
and key. The relay already answers that with success, even after the
invite expires, and the repeat's `ENROLLED` carries the same PSK, since
it is derived from the device ID. This is the only use of an invite's PSK
after redemption, and only from the static key it enrolled.

**Minted invites.** A device's `INVITE_REQUEST` is answered inside its
own session. In a session a `psk` device owns, the relay mints a
version 2 invite (§4.1's secret, `psk=` on its record); in a version 1
session, a version 1 invite: a secret that crossed X25519 alone must not
seed a PSK. A device's version is fixed by its `psk` flag (§4.5), so a
repeated request is always answered in the kind of session that minted
it; the relay checks this anyway and refuses a mismatch as
`UNAUTHORIZED`. Sessions an invite owns mint nothing.

The `INVITE` frame says which kind it carries, by its size:

```text
INVITE = request_id[8] || status || invite_id[8] || secret[16 or 32] || expires u32
```

37 bytes with a 16-byte secret (version 1), 53 with a 32-byte one
(version 2). A refusal is always 37 bytes. The client sets the invite
string's version from the secret's length, not from its own session.

### 4.5 What a session authorizes

A version 2 session is owned by exactly one thing, fixed by the PSK that
keyed it (§4.2), and authorizes only what that owner may do:

| Session | `AUTH` with a token | `AUTH` with an enrollment credential | Minting |
|---|---|---|---|
| version 1 | devices without the `psk` flag | version 1 invites | version 1 invites |
| version 2, owned by device D | D's token only | refused | version 2 invites |
| version 2, owned by invite I | refused | I's credential only, and its repeat | refused |
| no owner (decoy) | never reaches `AUTH` | never reaches `AUTH` | — |

Every refusal is `AUTH_FAILED`, as an unknown credential, and is logged.
The version alone authorizes nothing: a token whose device is not the
owner, or an invite that is not, is refused although the session was
keyed by some valid PSK. So:

- A device's PSK authenticates only that device. Someone who holds an
  invite (its issuer, say) and breaks X25519 cannot use its PSK to
  present another device's stolen token, nor to redeem another invite.
- An invite's PSK authenticates only its own enrollment.

**No downgrade:**

- **The client** with a device PSK in its profile sends only version 2
  INITs, on every carrier, for good. Nothing an attacker does on the
  network (dropped version 2 INITs, forged errors) makes it send
  version 1. A relay that never answers is a relay that is down.
- **The relay** refuses the token of a `psk` device in a version 1
  session, and logs it as a warning. That session is from a client that
  lost its PSK, or from someone who recovered the device's static key by
  breaking X25519 and is replaying its token.
- **The relay** refuses a version 2 invite's credential in a version 1
  session: its secret crossed a session its PSK did not key.
- **The relay** accepts version 1 from other devices by default, so
  existing devices keep working during the transition. `-require-psk`
  makes it drop version 1 INITs silently, as for an unknown version (§7).
  Operators turn it on once every device they care about has re-enrolled;
  `accounts list` shows which have.
- Version 2 needs the accounts store, since device PSKs are keyed by
  device ID. A relay with a plain token file speaks version 1 only.

## 5. Threats

With an attacker who can compute X25519 discrete logarithms:

| Asset | Version 1 | Version 2 |
|---|---|---|
| Recorded session contents | read | safe, unless the device's PSK, or the invite it enrolled with, is also obtained (then read: no forward secrecy until step 2) |
| Relay impersonation | yes | no, without the device PSK or the invite |
| Client impersonation | needs the token too | needs the token and that device's PSK |
| Enrollment (invite secret, token, device PSK) | read from the recording | safe, unless the invite is obtained, at any time (§5.1) |

### 5.1 What the PSK moves the trust onto

- **`psk_key`.** Stolen, it yields every device's PSK and every minted
  version 2 invite's secret. That alone gives no access: the attacker
  still needs to break X25519 and to hold a token for access, or to break
  X25519 to read traffic. It is as sensitive as the relay's static key
  and is stored the same way. Replacing it invalidates every device PSK,
  so every device re-enrolls; there is no rotation in this step.
- **The invite, for the device's whole life.** Whoever holds the invite,
  then or later, with a recording of the enrollment and an X25519 break,
  recovers the device's PSK and token. That includes:
  - **Its issuer.** The operator who made the invite, or the device that
    minted it, knew the secret. An issuer is already trusted with the
    account, so this matters most once an issuer is compromised.
  - **Every retained copy:** a chat history, a screenshot, a pasted note.
  - **Descendants.** A device that minted an invite and kept it exposes,
    once compromised, the device that enrolled with it. That device may
    have minted invites of its own, so a compromised device's
    descendants should be treated as exposed too, and re-enrolled from
    invites whose holders are trusted.

  Invites should travel over a channel that is itself post-quantum or out
  of band (Signal's PQXDH, a QR code shown in person), and be deleted
  once redeemed. Today the same holder can redeem an unredeemed invite
  outright; the new exposure is the long tail, an invite read after it
  was redeemed. Step 2's forward-secret enrollment removes it.
- **A stolen accounts file**, plus an X25519 break: wrapped PSKs, token and
  secret hashes, front verifiers and `key_id`. Unwrapping needs
  `psk_key`.
- **A stolen device profile:** as today, plus its PSK; revoke the device.

## 6. Rollout

1. Every relay that serves a store is upgraded first, without
   `-psk-key-file`; nothing changes.
2. `arc-relay gensecret psk.key`, once; the file goes to every relay with
   its identity, and the relays restart with `-psk-key-file`. Version 1
   keeps working.
3. New invites are version 2. New devices are version 2 from their first
   packet.
4. Existing devices, key-bound or legacy, re-enroll through an invite,
   minted by the operator or (for key-bound devices) by another device
   that is already on version 2, and the old device record is revoked.
   This is the only route to a PSK by design (§2).
5. Once `accounts list` shows no version 1 device the operator needs, the
   relay runs with `-require-psk`.

An old client given a version 2 invite rejects it as an unknown invite
version and says so, which is the correct failure. An old relay never
issues one.

## 7. Spec changes

- §5: the threat model gains an attacker who can break X25519, with what
  version 2 protects (§5 here).
- §7: version `0x02`; `HANDSHAKE_INIT` is 122 bytes for version 1 and 130
  for version 2.
- §8.1: the version 2 layout.
- §9.1: `Noise_IKpsk2_25519_ChaChaPoly_SHA256` for version 2, the `psk_id`
  payload, and §4.1's derivations.
- §9.2: the relay's PSK lookup and decoy answer (§4.2); the version 2
  enrollment credential and its fallback (§4.4); what a session
  authorizes, and no downgrade (§4.5).
- `self-service-accounts.md`: invite string version 2 with a 32-byte
  secret; `psk=` on invite records and `psk_key=` in the header; the
  `psk` device flag and unique keys among `psk` devices; `ENROLLED`'s PSK
  and `INVITE`'s 32-byte secret; minting on version 1 sessions.
- `dns-lifeline.md` §2.5: `HANDSHAKE_INIT` is 130 B, still two cells.
- `wire-registry.md` and the wire fixtures: a version 2 handshake vector,
  `ENROLLED`'s and `INVITE`'s version 2 forms.

## 8. Implementation plan (one reviewed PR each)

1. **Crypto and wire.** `internal/crypto`: the version 2 handshake, with
   `psk_id` and a PSK chosen by the responder after message 1, which
   reports the PSK's owner (device or invite) with the result; §4.1's
   derivations. `internal/wire`: per-version INIT sizes. Fixtures, and
   tests that a version 1 INIT cannot complete as version 2 or the
   reverse, and that a wrong PSK fails on both sides.
2. **Relay.** `gensecret`; `-psk-key-file`, never created on start;
   `-require-psk`; `psk_key=` in the store; indexed PSK lookup and the
   decoy answer; §4.5's authorization by owner; unique keys among `psk`
   devices; 32-byte version 2 invite secrets, `psk=` on invite records
   (relay and offline) and the version 2 credential; version 2 minting
   and `INVITE`'s long form; `ENROLLED`'s PSK; `accounts list` shows each
   device's version.
3. **Client.** Profile PSK; version 2 handshake on every carrier; version 2
   invites and enrollment, a new session after `ENROLLED`, and the
   enrollment fallback; never downgrade.
4. **arc-apple.** Pass the profile's PSK through `libarc`.
5. **Netns compatibility** (#73): old client ↔ new relay on version 1,
   new client ↔ new relay on version 2, version 2 enrollment on every
   carrier, and an old relay given a version 2 INIT drops it.

Steps 2 and 3 of the larger plan, for later:

- **Step 2: hybrid ML-KEM-1024** (CNSA 2.0's level) in the handshake, for
  forward secrecy that survives a stolen PSK, and a post-quantum
  authentication of the relay. **Forward-secret enrollment comes first
  in it**, since that is what ends an invite's lifelong sensitivity (§2,
  §5.1).
- **Step 3: hybrid beacon signatures,** Ed25519 with ML-DSA-44, once their
  size (a 2,420-byte ML-DSA-44 signature) has a design that fits DNS.

## 9. Open questions

- Should `-require-psk` become the default in a later release, once
  `accounts list` and the client make version 1 devices easy to find?
- `psk_key` rotation: an overlap window in which the relay accepts device
  PSKs under the old and new key, so that a rotation re-delivers PSKs in
  version 2 sessions instead of requiring re-enrollment.
