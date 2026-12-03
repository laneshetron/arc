// Package crypto implements ARC/1 session cryptography (spec §8.6, §9,
// §13, §14.7): the Noise IK handshake and its version 2 form with a
// pre-shared key (spec/psk-handshake.md), DATA packet protection with
// explicit per-path nonces, epoch rekeying, replay windows, cookies, and
// stateless reset tokens.
package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"

	"github.com/flynn/noise"

	"github.com/laneshetron/arc/internal/wire"
)

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashSHA256)

// StaticKey is an X25519 static key pair.
type StaticKey = noise.DHKey

// GenerateStaticKey creates a static key pair. A nil reader uses crypto/rand.
func GenerateStaticKey(r io.Reader) (StaticKey, error) {
	if r == nil {
		r = rand.Reader
	}
	return cipherSuite.GenerateKeypair(r)
}

// TrafficKeys are the epoch-0 directional keys from Noise Split().
type TrafficKeys struct {
	Send, Recv [32]byte
}

const msg2PayloadLen = 8 + 16 // relay_cid || reset_token

var (
	ErrHandshake = errors.New("crypto: handshake failed")
	errPayload   = errors.New("crypto: unexpected handshake payload")
)

// PSK is a version 2 pre-shared key (spec/psk-handshake.md §4.1).
type PSK = [32]byte

// PSKID names the PSK a version 2 handshake uses: zero for the device's
// own, or an invite ID for an enrollment (spec/psk-handshake.md §4.2).
type PSKID = [wire.PSKIDLen]byte

// DevicePSK derives a device's PSK from the relay's psk_key (§4.1).
func DevicePSK(pskKey []byte, deviceID [8]byte) PSK {
	return hmacSum(pskKey, []byte("ARC/1 device psk"), deviceID[:])
}

// EnrollPSK derives the PSK of the enrollment handshake from an invite's
// secret (§4.1).
func EnrollPSK(inviteSecret []byte) PSK {
	return hmacSum(inviteSecret, []byte("ARC/1 enroll psk"))
}

// InvitePSKWrap is the pad the relay XORs an invite's enroll PSK with to
// store it in the invite's record (§4.3).
func InvitePSKWrap(pskKey []byte, inviteID [8]byte) [32]byte {
	return hmacSum(pskKey, []byte("ARC/1 invite psk wrap"), inviteID[:])
}

// PSKKeyID identifies a psk_key without revealing it: the accounts store
// records it, so a relay with another key refuses the store's version 2
// records instead of silently failing them (§4.3).
func PSKKeyID(pskKey []byte) [8]byte {
	h := hmacSum(pskKey, []byte("ARC/1 psk key id"))
	return [8]byte(h[:8])
}

// MintedInviteSecret is the 32-byte secret of a version 2 invite a device
// minted, derived from psk_key so that a repeat of the request recomputes
// it (§4.1).
func MintedInviteSecret(pskKey []byte, deviceID, requestID [8]byte, gen uint64) [32]byte {
	return hmacSum(pskKey, []byte("ARC/1 minted invite secret"), deviceID[:], requestID[:], binary.BigEndian.AppendUint64(nil, gen))
}

// PSKKind says what a version 2 session's PSK belongs to.
type PSKKind uint8

const (
	NoOwner     PSKKind = iota // version 1, or a decoy
	DeviceOwner                // a device's PSK: psk_id zero
	InviteOwner                // an invite's enroll PSK: psk_id the invite's ID
)

// A PSKOwner is the one device or invite whose PSK keyed a version 2
// session. The session authorizes only what that owner may do
// (spec/psk-handshake.md §4.5); its version alone authorizes nothing.
type PSKOwner struct {
	Kind PSKKind
	ID   [8]byte // the device's ID, or the invite's
}

func hmacSum(key []byte, parts ...[]byte) (out [32]byte) {
	m := hmac.New(sha256.New, key)
	for _, p := range parts {
		m.Write(p)
	}
	m.Sum(out[:0])
	return out
}

// ClientConfig configures the initiator side of a handshake.
type ClientConfig struct {
	Static      StaticKey
	RelayPublic []byte // pinned relay static public key
	SenderCID   wire.CID
	Rand        io.Reader // ephemeral key source; nil uses crypto/rand
	// PSK, when set, makes this a version 2 handshake under it, naming it
	// to the relay by PSKID. A client with a PSK never handshakes without
	// it (spec/psk-handshake.md §4.5).
	PSK   *PSK
	PSKID PSKID
}

func (c *ClientConfig) version() uint8 {
	if c.PSK != nil {
		return wire.Version2
	}
	return wire.Version1
}

// noiseConfig returns the Noise configuration shared by both sides of a
// handshake of the given version. For version 2 the PSK is set later: the
// relay learns which one only from message 1 (psk2 placement).
func noiseConfig(version uint8, initiator bool, prologue []byte, static StaticKey) noise.Config {
	c := noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeIK,
		Initiator:     initiator,
		Prologue:      prologue,
		StaticKeypair: static,
	}
	if version == wire.Version2 {
		c.PresharedKeyPlacement = 2
	}
	return c
}

// ClientHandshake is one handshake attempt. Its HANDSHAKE_INIT bytes are
// fixed, so retransmissions are byte-identical (§9.2).
type ClientHandshake struct {
	cfg          ClientConfig
	ephemeralKey [32]byte // X25519 private key, replayed into each rebuilt state
	init         wire.HandshakeInit
}

// ClientResult is what the client learns from a completed handshake.
type ClientResult struct {
	Keys       TrafficKeys
	RelayCID   wire.CID
	ResetToken wire.Token
}

func NewClientHandshake(cfg ClientConfig) (*ClientHandshake, error) {
	r := cfg.Rand
	if r == nil {
		r = rand.Reader
	}
	h := &ClientHandshake{cfg: cfg}
	if _, err := io.ReadFull(r, h.ephemeralKey[:]); err != nil {
		return nil, err
	}
	h.init.Version = cfg.version()
	h.init.SenderCID = cfg.SenderCID
	_, msg1, err := h.start()
	if err != nil {
		return nil, err
	}
	copy(h.init.NoiseMsg1[:], msg1)
	return h, nil
}

// start builds a handshake state that has written message 1. It is rebuilt
// for every response, so a forged HANDSHAKE_RESP cannot corrupt the state
// used to process the genuine one.
func (h *ClientHandshake) start() (*noise.HandshakeState, []byte, error) {
	v := h.cfg.version()
	nc := noiseConfig(v, true, h.init.Prologue(), h.cfg.Static)
	nc.Random = bytes.NewReader(h.ephemeralKey[:]) // flynn/noise draws e from Random
	nc.PeerStatic = h.cfg.RelayPublic
	var payload []byte
	if v == wire.Version2 {
		nc.PresharedKey = h.cfg.PSK[:]
		payload = h.cfg.PSKID[:]
	}
	hs, err := noise.NewHandshakeState(nc)
	if err != nil {
		return nil, nil, err
	}
	msg1, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		return nil, nil, err
	}
	if len(msg1) != len(h.init.Msg1()) {
		return nil, nil, ErrHandshake
	}
	return hs, msg1, nil
}

// Init returns the HANDSHAKE_INIT packet, with a cookie if one was supplied.
func (h *ClientHandshake) Init(cookie *[wire.CookieLen]byte) wire.HandshakeInit {
	p := h.init
	if cookie != nil {
		p.Cookie = *cookie
	}
	return p
}

// Finish processes a HANDSHAKE_RESP. A failure leaves the handshake usable
// for a later, genuine response.
func (h *ClientHandshake) Finish(resp *wire.HandshakeResp) (ClientResult, error) {
	var res ClientResult
	if resp.DestCID != h.cfg.SenderCID {
		return res, ErrHandshake
	}
	hs, _, err := h.start()
	if err != nil {
		return res, err
	}
	payload, c2r, r2c, err := hs.ReadMessage(nil, resp.NoiseMsg2[:])
	if err != nil || c2r == nil || r2c == nil {
		return res, ErrHandshake
	}
	if len(payload) != msg2PayloadLen {
		return res, errPayload
	}
	copy(res.RelayCID[:], payload[:8])
	copy(res.ResetToken[:], payload[8:])
	res.Keys = TrafficKeys{Send: c2r.UnsafeKey(), Recv: r2c.UnsafeKey()}
	return res, nil
}

// RelayConfig configures the responder side of a handshake.
type RelayConfig struct {
	Static StaticKey
	Rand   io.Reader // ephemeral key source; nil uses crypto/rand
	// LookupPSK finds the PSK a version 2 handshake names, once message 1
	// has given the client's static key and the PSK ID. Without it the
	// relay refuses version 2 (ErrVersion), as a relay that predates it
	// would. With the PSK it returns its owner: for a zero ID a device,
	// otherwise the invite the ID names.
	LookupPSK func(clientStatic []byte, id PSKID) (PSK, PSKOwner, bool)
}

// ErrVersion is returned for an unknown version, or for version 2 at a
// relay that has no PSKs (no RelayConfig.LookupPSK). The caller drops the
// INIT silently.
var ErrVersion = errors.New("crypto: handshake version not enabled")

// errOwner: LookupPSK named an owner the PSK ID cannot have.
var errOwner = errors.New("crypto: PSK owner does not match its PSK ID")

// RelayResult is the outcome of answering a HANDSHAKE_INIT.
type RelayResult struct {
	Keys         TrafficKeys
	ClientStatic []byte
	Resp         wire.HandshakeResp
	// Version is the handshake's version. For version 2, PSKID is the ID
	// message 1 named, and Decoy reports that LookupPSK found no PSK for
	// it: the response was made under a random PSK instead, so that no
	// one can complete the session, and an unauthenticated prober cannot
	// tell an unknown device or invite from a known one by whether the
	// relay answers (spec/psk-handshake.md §4.2). Owner is whose PSK
	// keyed the session; it is NoOwner for version 1 and for a decoy.
	Version uint8
	PSKID   PSKID
	Decoy   bool
	Owner   PSKOwner
}

// RespondHandshake processes a HANDSHAKE_INIT and produces the
// HANDSHAKE_RESP carrying the relay's CID and reset token for path 0.
// Callers must check the cookie (§9.3) before calling this, because it
// performs Diffie-Hellman operations.
func RespondHandshake(cfg RelayConfig, init *wire.HandshakeInit, relayCID wire.CID, resetToken wire.Token) (RelayResult, error) {
	var res RelayResult
	r := cfg.Rand
	if r == nil {
		r = rand.Reader
	}
	v := init.Version
	if v != wire.Version1 && (v != wire.Version2 || cfg.LookupPSK == nil) {
		return res, ErrVersion
	}
	nc := noiseConfig(v, false, init.Prologue(), cfg.Static)
	nc.Random = r
	hs, err := noise.NewHandshakeState(nc)
	if err != nil {
		return res, err
	}
	payload, _, _, err := hs.ReadMessage(nil, init.Msg1())
	if err != nil {
		return res, ErrHandshake
	}
	res.Version = v
	switch v {
	case wire.Version1:
		if len(payload) != 0 {
			return res, errPayload
		}
	case wire.Version2:
		if len(payload) != wire.PSKIDLen {
			return res, errPayload
		}
		res.PSKID = PSKID(payload)
		psk, owner, ok := cfg.LookupPSK(hs.PeerStatic(), res.PSKID)
		switch {
		case !ok:
			res.Decoy = true
			if _, err := io.ReadFull(r, psk[:]); err != nil {
				return res, err
			}
		case res.PSKID == PSKID{} && owner.Kind == DeviceOwner,
			res.PSKID != PSKID{} && owner.Kind == InviteOwner && owner.ID == res.PSKID:
			res.Owner = owner
		default:
			clear(psk[:])
			return res, errOwner
		}
		err := hs.SetPresharedKey(psk[:])
		clear(psk[:])
		if err != nil {
			return res, err
		}
	}
	msg2Payload := append(relayCID[:], resetToken[:]...)
	msg2, c2r, r2c, err := hs.WriteMessage(nil, msg2Payload)
	if err != nil {
		return res, err
	}
	if len(msg2) != wire.NoiseMsg2Len || c2r == nil || r2c == nil {
		return res, ErrHandshake
	}
	res.Resp.DestCID = init.SenderCID
	copy(res.Resp.NoiseMsg2[:], msg2)
	res.Keys = TrafficKeys{Send: r2c.UnsafeKey(), Recv: c2r.UnsafeKey()}
	res.ClientStatic = hs.PeerStatic()
	return res, nil
}
