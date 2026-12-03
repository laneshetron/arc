package accounts

import (
	"bytes"
	"errors"
	"time"

	"github.com/laneshetron/arc/internal/crypto"
)

// Version 2 records (spec/psk-handshake.md §4.3).
var (
	// ErrPSKKeyMismatch: the store's version 2 records belong to another
	// psk_key than the one given. Nothing version 2 is written or served
	// under it.
	ErrPSKKeyMismatch = errors.New("accounts: the store's version 2 records belong to another psk_key")
	// ErrKeyInUse: a version 2 invite redeemed with the static key of a
	// device that already has a PSK. Devices with PSKs are found by key,
	// so their keys are unique.
	ErrKeyInUse = errors.New("accounts: a device with a PSK already has this key")
)

// CheckPSKKey reports whether pskKey is the key the store's version 2
// records belong to. A store with none yet takes any key.
func (s *State) CheckPSKKey(pskKey []byte) error {
	if s.PSKKeyID != ([8]byte{}) && s.PSKKeyID != crypto.PSKKeyID(pskKey) {
		return ErrPSKKeyMismatch
	}
	return nil
}

// setPSK makes i, whose secret is secret, a version 2 invite: it stores
// the enroll PSK, wrapped under pskKey, and records pskKey's ID in the
// store, unless the store already belongs to another key.
func (s *State) setPSK(i *Invite, secret, pskKey []byte) error {
	if err := s.CheckPSKKey(pskKey); err != nil {
		return err
	}
	s.PSKKeyID = crypto.PSKKeyID(pskKey)
	psk, wrap := crypto.EnrollPSK(secret), crypto.InvitePSKWrap(pskKey, i.ID)
	for j := range psk {
		i.WrappedPSK[j] = psk[j] ^ wrap[j]
	}
	i.HasPSK = true
	return nil
}

// PSK unwraps a version 2 invite's enroll PSK.
func (i *Invite) PSK(pskKey []byte) crypto.PSK {
	var psk crypto.PSK
	wrap := crypto.InvitePSKWrap(pskKey, i.ID)
	for j := range psk {
		psk[j] = i.WrappedPSK[j] ^ wrap[j]
	}
	return psk
}

// A PSKIndex answers the PSK lookups of version 2 handshakes
// (spec/psk-handshake.md §4.2) from one State, by map rather than by
// scanning its records, doing about the same work for a hit as for a
// miss: one map lookup and one HMAC.
type PSKIndex struct {
	key     []byte               // nil: every lookup misses
	devices map[[32]byte]*Device // the devices with PSKs, by static key
	byID    map[ID]*Device
	invites map[ID]*Invite // version 2 invites
}

// NewPSKIndex indexes st for lookups under pskKey. If st's version 2
// records belong to another key it returns ErrPSKKeyMismatch with an
// index whose every lookup misses: the relay serves none of them rather
// than serving them wrong.
func NewPSKIndex(st *State, pskKey []byte) (*PSKIndex, error) {
	x := &PSKIndex{devices: map[[32]byte]*Device{}, byID: map[ID]*Device{}, invites: map[ID]*Invite{}}
	if pskKey == nil {
		return x, nil
	}
	if err := st.CheckPSKKey(pskKey); err != nil {
		return x, err
	}
	x.key = pskKey
	for _, d := range st.Devices {
		x.byID[d.ID] = d
		if d.PSK && len(d.Key) == 32 {
			x.devices[[32]byte(d.Key)] = d
		}
	}
	for _, i := range st.Invites {
		if i.HasPSK {
			x.invites[i.ID] = i
		}
	}
	return x, nil
}

// Lookup is the PSK a version 2 handshake from the Noise static key
// static names by id, and its owner: with a zero id, the device PSK of
// the device with a PSK bound to that key; otherwise the enroll PSK of
// version 2 invite id, while it can still be redeemed, or, once
// redeemed, only from the key of the device it enrolled, so that a
// repeated enrollment completes (§4.4).
func (x *PSKIndex) Lookup(static []byte, id ID, now time.Time) (crypto.PSK, crypto.PSKOwner, bool) {
	miss := func() (crypto.PSK, crypto.PSKOwner, bool) {
		// The work of a hit, so a miss does not answer sooner.
		crypto.DevicePSK(x.key, ID{})
		return crypto.PSK{}, crypto.PSKOwner{}, false
	}
	if x == nil || x.key == nil || len(static) != 32 {
		return crypto.PSK{}, crypto.PSKOwner{}, false
	}
	if id.IsZero() {
		d := x.devices[[32]byte(static)]
		if d == nil {
			return miss()
		}
		return crypto.DevicePSK(x.key, d.ID), crypto.PSKOwner{Kind: crypto.DeviceOwner, ID: d.ID}, true
	}
	i := x.invites[id]
	switch {
	case i == nil:
		return miss()
	case i.Redeemed.IsZero():
		if !now.Before(i.Expires) {
			return miss()
		}
	default:
		if d := x.byID[i.Redeemed]; d == nil || !bytes.Equal(d.Key, static) {
			return miss()
		}
	}
	return i.PSK(x.key), crypto.PSKOwner{Kind: crypto.InviteOwner, ID: i.ID}, true
}
