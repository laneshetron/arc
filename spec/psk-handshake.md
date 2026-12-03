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
provided three things stay secret: the device's pre-shared key (PSK), the
relay's PSK key (§4.1), and the invite the device enrolled with, until it
is redeemed.

It must cost nothing in the places ARC is tuned for: no extra round trip,
no extra bytes in `HANDSHAKE_RESP`, and a `HANDSHAKE_INIT` that still fits
two DNS cells (`dns-lifeline.md` §2.5).

**Not in this step:**

- **Forward secrecy against a stolen PSK.** An attacker who has both a
  device's PSK and the ability to break X25519 reads that device's
  recorded sessions. Step 2 (§8) adds ML-KEM, which closes this.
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

From it:

```text
device_psk = HMAC-SHA256(psk_key, "ARC/1 device psk" || device_id)
wrap(id)   = HMAC-SHA256(psk_key, "ARC/1 invite psk wrap" || invite_id)
```

And from an invite's 16-byte secret, on both sides:

```text
enroll_psk = HMAC-SHA256(secret, "ARC/1 enroll psk")
```

All three are 32 bytes. A device's PSK depends only on its immutable ID,
so a repeated enrollment, a lost answer, and a `restore`
(`self-service-accounts.md` §3.7) all yield the same PSK, and nothing per
device is stored. A revoked device's PSK stops working because its
record is gone, not because the PSK changed.

### 4.2 The version 2 handshake

`HANDSHAKE_INIT.version = 0x02` selects:

```text
Noise_IKpsk2_25519_ChaChaPoly_SHA256
```

with the same prologue as version 1 (`"ARC/1" || version || sender_cid`),
which binds the version and so the pattern: a version 2 INIT cannot be
answered as version 1. Message 1 carries an 8-byte payload, the
**`psk_id`**:

| `psk_id` | PSK the relay uses |
|---|---|
| all zero | `device_psk` of the device whose `key` is the client's static key |
| nonzero | `enroll_psk` of the invite with this ID (§4.4) |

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

1. Looks the PSK up by `psk_id` as in the table. The device must exist
   and be key-bound; the invite must exist, be unexpired or redeemed by
   this static key, and carry a wrapped PSK (§4.3).
2. Sets it with `SetPresharedKey` and writes message 2.
3. **If there is no such device or invite**, it writes message 2 under a
   fresh random PSK instead of dropping. No client can complete that
   handshake, and an unauthenticated prober cannot tell an enrolled
   static key or a live invite ID from an unknown one by whether the relay
   answers. The cached response (§9.2) keeps repeats byte-identical. It
   logs `handshake rejected: unknown psk`, rate-limited.

**What an attacker who breaks X25519 gets.** Message 1's `psk_id` and the
client's static key, which name a device or an invite but authenticate
nothing. Without the PSK they cannot derive the session keys, cannot
produce a message 2 the client accepts (so cannot pose as the relay),
and cannot use one the relay sent (so cannot pose as the client). The
token in `AUTH` stays required as before; the PSK adds to it and does not
replace it.

### 4.3 The relay's records

An invite created on a relay with `psk_key` stores its PSK, wrapped:

```text
invite   ID ACCOUNT_ID HASH front=F psk=HEX64 expires=T [...]
```

`psk = enroll_psk XOR wrap(invite_id)`. Invite IDs are random and never
reused, so each wrap is used once. A copy of the file still yields no
secret: unwrapping needs `psk_key`. A wrapped value that was tampered with
only makes that enrollment fail. `psk=` is kept as long as the record is,
so a repeated enrollment (§4.4) can still complete after the invite
expires.

Operator invites made with no relay running (`accounts invite` on the
store directly) need `psk_key` too: the command takes `-psk-key-file`, and
without it writes a version 1 invite (no `psk=`). Device records do not
change.

### 4.4 Enrollment

The invite string's **version** field (`self-service-accounts.md` §3.3)
becomes 2 for invites whose record carries `psk=`; the layout is
unchanged. A version 2 invite tells the client the relay speaks version 2
and holds this invite's PSK.

`arc-client enroll` with a version 2 invite:

1. As today, generates and persists its static key and token first.
2. Handshakes with version 2, `psk_id = invite_id`, PSK `enroll_psk`. An
   attacker who breaks X25519 but lacks the invite can neither read the
   enrollment credential nor pose as the relay to capture it.
3. Sends the enrollment credential in `AUTH`, unchanged.
4. In a version 2 session, `ENROLLED` carries the device's PSK:

   ```text
   ENROLLED = device_id[8] || u8 len || name || device_psk[32]
   ```

   (42–73 bytes; 10–41 in version 1 sessions, as today.) The client
   writes `device_psk` to its profile, 0600 beside its key, before
   acknowledging the frame, and from then on connects with version 2,
   `psk_id = 0`.

**A lost answer.** `self-service-accounts.md` §3.4 lets a client that may
have enrolled retry once with its token. In version 2 the client cannot
do that, since it has no device PSK yet and must not fall back to
version 1 (§4.5). It repeats the enrollment instead: same invite, token
and key. The relay already answers that with success, even after the
invite expires, and the repeat's `ENROLLED` carries the same PSK, since
it is derived from the device ID.

**Minted invites.** A device's `INVITE_REQUEST` is answered inside its
own session, so on a version 2 session the minted invite is a version 2
invite and its record carries `psk=`, computed from the derived secret
when minted. On a version 1 session the relay mints version 1 invites: a
secret that crossed X25519 alone must not seed a PSK.

### 4.5 No downgrade

- **The client** with a device PSK in its profile sends only version 2
  INITs, on every carrier, for good. Nothing an attacker does on the
  network (dropped version 2 INITs, forged errors) makes it send
  version 1. A relay that never answers is a relay that is down.
- **The relay** accepts version 1 by default, so existing devices keep
  working during the transition. `-require-psk` makes it drop version 1
  INITs silently, as for an unknown version (§7). Operators turn it on
  once every device they care about has re-enrolled; `accounts list`
  shows which have.
- Version 2 needs the accounts store, since device PSKs are keyed by
  device ID. A relay with a plain token file speaks version 1 only.

## 5. Threats

With an attacker who can compute X25519 discrete logarithms:

| Asset | Version 1 | Version 2 |
|---|---|---|
| Recorded session contents | read | safe, unless the device PSK is also stolen (then read: no forward secrecy until step 2) |
| Relay impersonation | yes | no, without the device PSK or the invite |
| Client impersonation | needs the token too | needs the token and the device PSK |
| Enrollment (invite secret, token) | read from the recording | safe, unless the invite itself was intercepted before redemption |
| Device PSK delivery | — | inside the enrollment session, under `enroll_psk` |

What the PSK moves the trust onto:

- **`psk_key`.** Stolen, it yields every device's PSK. That alone gives no
  access: the attacker still needs to break X25519 and to hold a token for
  access, or to break X25519 to read traffic. It is as sensitive as the
  relay's static key and is stored the same way. Replacing it invalidates
  every device PSK, so every device re-enrolls; there is no rotation in
  this step.
- **The channel the invite travels over.** An invite intercepted before
  redemption yields its `enroll_psk`, and an attacker who also breaks
  X25519 can then pose as the relay to the enrolling device. Invites
  should travel over a channel that is itself post-quantum or out of band
  (Signal's PQXDH, a QR code shown in person). Today the same interception
  redeems the invite outright, so this adds no new exposure.
- **A stolen accounts file**, plus an X25519 break: wrapped PSKs, token and
  secret hashes and front verifiers. Unwrapping needs `psk_key`.
- **A stolen device profile:** as today, plus its PSK; revoke the device.

## 6. Rollout

1. Relays deploy with `-psk-key-file`. Version 1 keeps working.
2. New invites are version 2. New devices are version 2 from their first
   packet.
3. Existing devices, key-bound or legacy, re-enroll through an invite,
   minted by the operator or (for key-bound devices) by another device
   that is already on version 2, and the old device record is revoked.
   This is the only route to a PSK by design (§2).
4. Once `accounts list` shows no version 1 device the operator needs, the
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
- §9.2: the relay's PSK lookup and decoy answer (§4.2); the enrollment
  fallback in version 2 (§4.4); no downgrade (§4.5).
- `self-service-accounts.md`: invite string version 2; `psk=` on invite
  records; `ENROLLED`'s PSK in version 2 sessions; minting on version 1
  sessions.
- `dns-lifeline.md` §2.5: `HANDSHAKE_INIT` is 130 B, still two cells.
- `wire-registry.md` and the wire fixtures: a version 2 handshake vector,
  `ENROLLED`'s version 2 form.

## 8. Implementation plan (one reviewed PR each)

1. **Crypto and wire.** `internal/crypto`: the version 2 handshake, with
   `psk_id` and a PSK chosen by the responder after message 1; §4.1's
   derivations. `internal/wire`: per-version INIT sizes. Fixtures, and
   tests that a version 1 INIT cannot complete as version 2 or the
   reverse, and that a wrong PSK fails on both sides.
2. **Relay.** `-psk-key-file`, `-require-psk`; PSK lookup and the decoy
   answer; `psk=` on invite records (relay and offline); version 2
   minting; `ENROLLED`'s PSK; `accounts list` shows each device's version.
3. **Client.** Profile PSK; version 2 handshake on every carrier; version 2
   enrollment and its fallback; never downgrade.
4. **arc-apple.** Pass the profile's PSK through `libarc`.
5. **Netns compatibility** (#73): old client ↔ new relay on version 1,
   new client ↔ new relay on version 2, and an old relay given a version 2
   INIT drops it.

Steps 2 and 3 of the larger plan, for later:

- **Step 2: hybrid ML-KEM-1024** (CNSA 2.0's level) in the handshake, for
  forward secrecy that survives a stolen PSK, and a post-quantum
  authentication of the relay.
- **Step 3: hybrid beacon signatures,** Ed25519 with ML-DSA-44, once their
  size (a 2,420-byte ML-DSA-44 signature) has a design that fits DNS.

## 9. Open questions

- Should `-require-psk` become the default in a later release, once
  `accounts list` and the client make version 1 devices easy to find?
- `psk_key` rotation: an overlap window in which the relay accepts device
  PSKs under the old and new key, so that a rotation re-delivers PSKs in
  version 2 sessions instead of requiring re-enrollment.
