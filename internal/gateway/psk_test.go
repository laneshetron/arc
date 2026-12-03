package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/invite"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

var testPSKKey = bytes.Repeat([]byte{0x77}, 32)

// pskFixture is an enrollFixture whose gateway has a psk_key and an
// invite key, with version 2 invites made on demand.
type pskFixture struct{ *enrollFixture }

func newPSKFixture(t *testing.T) *pskFixture {
	f := &pskFixture{newEnrollFixture(t)}
	f.g.cfg.PSKKey, f.g.cfg.InviteKey = testPSKKey, mintKey
	f.g.Apply(f.w.State())
	return f
}

// invite2 adds a version 2 operator invite.
func (f *pskFixture) invite2() (*accounts.Invite, []byte) {
	f.t.Helper()
	var i *accounts.Invite
	var secret []byte
	if err := f.w.Commit(context.Background(), func(st *accounts.State) (err error) {
		i, secret, err = accounts.AddInvite(st, "alexei", time.Hour, f.now, testPSKKey)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return i, secret
}

// inviteSession is the Peer of a session invite i's PSK keyed, and
// deviceSession one device d's did: what LookupPSK reports for them.
func inviteSession(key []byte, i accounts.ID) session.Peer {
	return session.Peer{Static: key, Version: wire.Version2, PSKID: crypto.PSKID(i), Owner: crypto.PSKOwner{Kind: crypto.InviteOwner, ID: i}}
}

func deviceSession(key []byte, d accounts.ID) session.Peer {
	return session.Peer{Static: key, Version: wire.Version2, Owner: crypto.PSKOwner{Kind: crypto.DeviceOwner, ID: d}}
}

// enrollPSK enrolls a device with key through a fresh version 2 invite,
// in that invite's session, and returns it with its token.
func (f *pskFixture) enrollPSK(key []byte, name string) (*accounts.Device, []byte, session.Authorization) {
	f.t.Helper()
	i, secret := f.invite2()
	token := invite.NewToken()
	e := &invite.Enrollment{ID: i.ID, Secret: secret, Token: token, Name: name}
	a, err := f.enrollAs(e.Credential(), inviteSession(key, i.ID))
	if err != nil {
		f.t.Fatalf("enrolling %s: %v", name, err)
	}
	return f.w.State().DeviceByID(accounts.ID(a.Enrolled.DeviceID)), token, a
}

// enrollAs is enroll for a given Peer.
func (f *enrollFixture) enrollAs(cred []byte, p session.Peer) (session.Authorization, error) {
	f.t.Helper()
	for range 500 {
		a, err := f.g.AuthorizeSession(cred, p, nil)
		if !errors.Is(err, session.ErrAuthPending) {
			return a, err
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatal("enrollment never answered")
	return session.Authorization{}, nil
}

// TestPSKEnrollment: a version 2 invite enrolls only in the session its
// own PSK keyed; ENROLLED carries the device PSK, the same on a repeat;
// the enrollment session offers nothing but the enrollment; and LookupPSK
// then names the device as the owner of its key's PSK
// (spec/psk-handshake.md §4.4–4.5).
func TestPSKEnrollment(t *testing.T) {
	f := newPSKFixture(t)
	i, secret := f.invite2()
	other, _ := f.invite2()
	key := bytes.Repeat([]byte{7}, 32)
	token := invite.NewToken()
	cred := (&invite.Enrollment{ID: i.ID, Secret: secret, Token: token, Name: "laptop"}).Credential()

	for _, tc := range []struct {
		name string
		peer session.Peer
		want error
	}{
		{"version 1", v1(key), ErrInvitePSK},
		{"another invite's session", inviteSession(key, other.ID), ErrPSKOwner},
		{"a device's session", deviceSession(key, accounts.NewID()), ErrPSKOwner},
	} {
		if _, err := f.g.AuthorizeSession(cred, tc.peer, nil); !errors.Is(err, tc.want) || !errors.Is(err, ErrBadCredential) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	own := inviteSession(key, i.ID)
	a, err := f.enrollAs(cred, own)
	if err != nil {
		t.Fatal(err)
	}
	d := f.w.State().DeviceByID(accounts.ID(a.Enrolled.DeviceID))
	want := crypto.DevicePSK(testPSKKey, d.ID)
	if a.Enrolled.PSK == nil || *a.Enrolled.PSK != want || !d.PSK {
		t.Fatalf("ENROLLED %+v, device %+v", a.Enrolled, d)
	}
	if a.Result.Features&(wire.FeatureInvites|wire.FeatureDevices) != 0 {
		t.Errorf("the enrollment session offers features %#x", a.Result.Features)
	}
	// Repeated, as after a lost answer, even past expiry: the same device
	// and PSK.
	f.advance(2 * time.Hour)
	if a2, err := f.enrollAs(cred, own); err != nil || a2.Enrolled.DeviceID != a.Enrolled.DeviceID || *a2.Enrolled.PSK != want {
		t.Fatalf("repeat: %+v %v", a2, err)
	}

	psk, owner, ok := f.g.LookupPSK(key, crypto.PSKID{})
	if !ok || psk != want || owner != (crypto.PSKOwner{Kind: crypto.DeviceOwner, ID: d.ID}) {
		t.Errorf("LookupPSK: %v, owner %+v", ok, owner)
	}
	r, err := f.g.AuthorizeSession(token, deviceSession(key, d.ID), nil)
	if err != nil || r.Result.Features&wire.FeatureInvites == 0 {
		t.Errorf("own session: %+v %v", r.Result, err)
	}
	if _, err := f.g.Authorize(token, key, nil); !errors.Is(err, ErrNeedsPSK) {
		t.Errorf("version 1 session: %v, want ErrNeedsPSK", err)
	}

	// While the relay is not serving accounts, it finds no PSK: the
	// handshake gets a decoy, and the client retries.
	f.g.cfg.Gate = func() bool { return false }
	if _, _, ok := f.g.LookupPSK(key, crypto.PSKID{}); ok {
		t.Error("LookupPSK while not serving")
	}
}

// TestPSKTokenBoundToOwner: a version 2 session authorizes only the
// token of the device whose PSK keyed it. Someone who broke X25519, and
// so has a device's static key and token from a recording, and holds
// some other PSK (an invite they issued, another device's) still cannot
// use that token.
func TestPSKTokenBoundToOwner(t *testing.T) {
	f := newPSKFixture(t)
	keyA, keyB := bytes.Repeat([]byte{0xa}, 32), bytes.Repeat([]byte{0xb}, 32)
	a, _, _ := f.enrollPSK(keyA, "a")
	b, tokenB, _ := f.enrollPSK(keyB, "b")
	unrelated, _ := f.invite2()
	for _, tc := range []struct {
		name string
		peer session.Peer
	}{
		{"an unrelated invite's PSK", inviteSession(keyB, unrelated.ID)},
		{"another device's PSK", deviceSession(keyB, a.ID)},
		{"the invite that enrolled it, again", inviteSession(keyB, b.Via)},
	} {
		if _, err := f.g.AuthorizeSession(tokenB, tc.peer, nil); !errors.Is(err, ErrPSKOwner) {
			t.Errorf("%s: %v, want ErrPSKOwner", tc.name, err)
		}
	}
	if _, err := f.g.AuthorizeSession(tokenB, deviceSession(keyB, b.ID), nil); err != nil {
		t.Errorf("its own: %v", err)
	}
}

// TestPSKDeviceKeyUnique: a version 2 invite redeemed with the key of a
// device that already has a PSK is refused as AUTH_FAILED (§4.3).
func TestPSKDeviceKeyUnique(t *testing.T) {
	f := newPSKFixture(t)
	key := bytes.Repeat([]byte{0xa}, 32)
	f.enrollPSK(key, "a")
	i, secret := f.invite2()
	cred := (&invite.Enrollment{ID: i.ID, Secret: secret, Token: invite.NewToken(), Name: "again"}).Credential()
	if _, err := f.enrollAs(cred, inviteSession(key, i.ID)); !errors.Is(err, ErrKeyInUse) || !errors.Is(err, ErrBadCredential) {
		t.Fatalf("second device with the key: %v", err)
	}
	if n := len(f.w.State().Devices); n != 1 {
		t.Errorf("%d devices", n)
	}
}

// TestPSKMint: a device with a PSK mints version 2 invites in its own
// session, whose INVITE carries the 32-byte secret, and a client builds
// a version 2 invite from it that enrolls. A session an invite keyed, or
// another device's, mints nothing; a version 1 device mints version 1
// invites even on a relay with a psk_key.
func TestPSKMint(t *testing.T) {
	f := newPSKFixture(t)
	key := bytes.Repeat([]byte{0xa}, 32)
	d, token, _ := f.enrollPSK(key, "a")
	r, err := f.g.AuthorizeSession(token, deviceSession(key, d.ID), nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.AddrFrom4(r.Result.IPv4)
	ask := func(p session.Peer, req [8]byte) wire.Invite {
		t.Helper()
		for range 500 {
			if a, ok := f.g.mint(addr, nil, p, wire.InviteRequest{RequestID: req}); ok {
				return a
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("request unanswered")
		return wire.Invite{}
	}
	if a := ask(inviteSession(key, d.Via), [8]byte{1}); a.Status != wire.CodeUnauthorized {
		t.Errorf("in the enrollment's session: %+v", a)
	}
	if a := ask(deviceSession(key, accounts.NewID()), [8]byte{2}); a.Status != wire.CodeUnauthorized {
		t.Errorf("in another device's session: %+v", a)
	}
	a := ask(deviceSession(key, d.ID), [8]byte{3})
	if a.Status != 0 || len(a.Secret) != 32 {
		t.Fatalf("own session: %+v", a)
	}
	// The client's invite, from the frame alone, is version 2 ...
	v := &invite.Invite{ID: a.ID}
	v.SetSecret(a.Secret)
	if !v.PSK {
		t.Fatal("a 32-byte secret did not make a version 2 invite")
	}
	// ... and it enrolls, in its own session.
	cred := (&invite.Enrollment{ID: v.ID, Secret: v.Secret, Token: invite.NewToken(), Name: "b"}).Credential()
	if e, err := f.enrollAs(cred, inviteSession(bytes.Repeat([]byte{0xb}, 32), accounts.ID(v.ID))); err != nil || e.Enrolled.PSK == nil {
		t.Fatalf("enrolling with the minted invite: %+v %v", e, err)
	}
}

// TestPSKMintVersion1Device: a device without a PSK, on a relay with a
// psk_key, mints version 1 invites: their secrets crossed X25519 alone.
func TestPSKMintVersion1Device(t *testing.T) {
	f := newMintFixture(t)
	f.g.cfg.PSKKey = testPSKKey
	a := f.ask([8]byte{1})
	if i := f.w.State().InviteByID(accounts.ID(a.ID)); a.Status != 0 || len(a.Secret) != 16 || i == nil || i.HasPSK {
		t.Errorf("invite %+v, record %+v; want version 1", a, i)
	}
}

// TestPSKKeyMismatchFailsClosed: a relay whose psk_key is not the one the
// store's version 2 records belong to answers none of them, and logs it;
// its version 2 devices cannot connect at all, since version 1 refuses
// them too.
func TestPSKKeyMismatchFailsClosed(t *testing.T) {
	f := newPSKFixture(t)
	key := bytes.Repeat([]byte{0xa}, 32)
	_, token, _ := f.enrollPSK(key, "a")
	for _, k := range [][]byte{bytes.Repeat([]byte{0x78}, 32), nil} {
		f.g.cfg.PSKKey = k
		f.g.Apply(f.w.State())
		if f.g.pskProblem == "" {
			t.Errorf("psk_key %x: no problem logged", k)
		}
		if _, _, ok := f.g.LookupPSK(key, crypto.PSKID{}); ok {
			t.Errorf("psk_key %x: found the device's PSK", k)
		}
		if _, err := f.g.Authorize(token, key, nil); !errors.Is(err, ErrNeedsPSK) {
			t.Errorf("psk_key %x: version 1: %v", k, err)
		}
	}
}
