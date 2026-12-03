package gateway

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/session"
	"github.com/laneshetron/arc/internal/wire"
)

var testPSKKey = bytes.Repeat([]byte{0x77}, 32)

// TestPSKEnrollment: a version 2 invite enrolls only in a session its own
// PSK keyed; ENROLLED carries the device PSK, the same on a repeat; and
// the device's token then authenticates only in version 2 sessions
// (spec/psk-handshake.md §4.4–4.5).
func TestPSKEnrollment(t *testing.T) {
	f := newEnrollFixture(t)
	f.g.cfg.PSKKey = testPSKKey
	if err := f.w.Commit(context.Background(), func(st *accounts.State) error {
		st.InviteByID(f.invite.ID).SetPSK(f.secret, testPSKKey)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	token := []byte("tttttttttttttttttttttttttttttttttttttttttt1")
	cred := f.credential(token, "laptop")
	own := session.Peer{Static: key, Version: wire.Version2, PSKID: crypto.PSKID(f.invite.ID)}

	for _, p := range []session.Peer{v1(key), {Static: key, Version: wire.Version2}} {
		if _, err := f.g.AuthorizeSession(cred, p, nil); err != ErrInvitePSK {
			t.Errorf("peer %+v: %v, want ErrInvitePSK", p, err)
		}
	}
	a, err := f.enroll2(cred, own)
	if err != nil {
		t.Fatal(err)
	}
	d := f.w.State().DeviceByID(accounts.ID(a.Enrolled.DeviceID))
	want := crypto.DevicePSK(testPSKKey, d.ID)
	if a.Enrolled.PSK == nil || *a.Enrolled.PSK != want || !d.PSK {
		t.Fatalf("ENROLLED %+v, device %+v", a.Enrolled, d)
	}

	// The device's PSK, by its key; and its token only under it.
	if psk, ok := f.g.LookupPSK(key, crypto.PSKID{}); !ok || psk != want {
		t.Error("LookupPSK: not the device's PSK")
	}
	if _, err := f.g.Authorize(token, key, nil); err != ErrNeedsPSK {
		t.Errorf("version 1 session: %v, want ErrNeedsPSK", err)
	}
	if _, err := f.g.AuthorizeSession(token, session.Peer{Static: key, Version: wire.Version2}, nil); err != nil {
		t.Errorf("version 2 session: %v", err)
	}

	// While the relay is not serving accounts, it finds no PSK: the
	// handshake gets a decoy, and the client retries.
	f.g.cfg.Gate = func() bool { return false }
	if _, ok := f.g.LookupPSK(key, crypto.PSKID{}); ok {
		t.Error("LookupPSK while not serving")
	}
}

// enroll2 is enroll for a given Peer.
func (f *enrollFixture) enroll2(cred []byte, p session.Peer) (session.Authorization, error) {
	f.t.Helper()
	for range 500 {
		a, err := f.g.AuthorizeSession(cred, p, nil)
		if err != session.ErrAuthPending {
			return a, err
		}
		time.Sleep(10 * time.Millisecond)
	}
	f.t.Fatal("enrollment never answered")
	return session.Authorization{}, nil
}

// TestPSKMintFollowsSession: an invite minted in a version 1 session is
// version 1 even on a relay with a psk_key; in a version 2 session it is
// version 2.
func TestPSKMintFollowsSession(t *testing.T) {
	f := newMintFixture(t)
	f.g.cfg.PSKKey = testPSKKey
	for _, tc := range []struct {
		peer session.Peer
		id   [8]byte
		want bool
	}{{session.Peer{}, [8]byte{1}, false}, {session.Peer{Version: wire.Version2}, [8]byte{2}, true}} {
		var a wire.Invite
		for range 500 {
			var ok bool
			if a, ok = f.g.mint(f.addr, nil, tc.peer, wire.InviteRequest{RequestID: tc.id}); ok {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if i := f.w.State().InviteByID(accounts.ID(a.ID)); a.Status != 0 || i == nil || i.HasPSK != tc.want {
			t.Errorf("version %d: invite %+v, record %+v; want version 2 %v", tc.peer.Version, a, i, tc.want)
		}
	}
}
