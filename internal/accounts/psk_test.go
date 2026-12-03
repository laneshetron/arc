package accounts

import (
	"bytes"
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/invite"
)

var testPSKKey = bytes.Repeat([]byte{0x77}, 32)

// pskState is an account with one version 2 invite.
func pskState(t *testing.T) (*State, *Invite, [16]byte) {
	t.Helper()
	st := &State{}
	if _, err := AddAccount(st, "alexei", false, 0); err != nil {
		t.Fatal(err)
	}
	i, secret, err := AddInvite(st, "alexei", time.Hour, t0)
	if err != nil {
		t.Fatal(err)
	}
	i.SetPSK(secret, testPSKKey)
	return st, i, secret
}

// TestPSKRecords: the wrapped PSK and the device flag survive the file,
// and the file alone does not give the PSK (spec/psk-handshake.md §4.3).
func TestPSKRecords(t *testing.T) {
	st, i, secret := pskState(t)
	key := bytes.Repeat([]byte{1}, 32)
	d, err := Redeem(st, i.ID, secret[:], newTestToken(), key, "laptop", t0)
	if err != nil || !d.PSK {
		t.Fatalf("redeemed %+v, %v; want a device with a PSK", d, err)
	}
	data := st.Marshal()
	want := crypto.EnrollPSK(secret[:])
	if bytes.Contains(data, []byte(hexString(want[:]))) {
		t.Error("the file holds the enroll PSK in the clear")
	}
	back, err := Parse(data, t0)
	if err != nil {
		t.Fatal(err)
	}
	bi, bd := back.InviteByID(i.ID), back.DeviceByID(d.ID)
	if psk, ok := bi.PSK(testPSKKey); !ok || psk != want {
		t.Errorf("unwrapped %x, want %x", psk, want)
	}
	if psk, _ := bi.PSK(bytes.Repeat([]byte{9}, 32)); psk == want {
		t.Error("another psk_key unwraps it")
	}
	if !bd.PSK || !bytes.Equal(back.Marshal(), data) {
		t.Errorf("device %+v; file changed on a round trip", bd)
	}
}

func hexString(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, 0, 2*len(b))
	for _, c := range b {
		out = append(out, digits[c>>4], digits[c&15])
	}
	return string(out)
}

// TestPSKFor is which PSK a version 2 handshake gets (§4.2).
func TestPSKFor(t *testing.T) {
	st, i, secret := pskState(t)
	key, other := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	enroll := crypto.EnrollPSK(secret[:])

	// An unredeemed invite, until it expires, for any key.
	if psk, ok := st.PSKFor(testPSKKey, other, i.ID, t0); !ok || psk != enroll {
		t.Error("unredeemed invite: no PSK")
	}
	if _, ok := st.PSKFor(testPSKKey, key, i.ID, i.Expires); ok {
		t.Error("expired invite: PSK")
	}
	if _, ok := st.PSKFor(nil, key, i.ID, t0); ok {
		t.Error("no psk_key: PSK")
	}

	d, err := Redeem(st, i.ID, secret[:], newTestToken(), key, "laptop", t0)
	if err != nil {
		t.Fatal(err)
	}
	// Redeemed: only for the device's key, even past expiry, so that a
	// repeated enrollment completes.
	if psk, ok := st.PSKFor(testPSKKey, key, i.ID, i.Expires.Add(time.Hour)); !ok || psk != enroll {
		t.Error("repeat enrollment: no PSK")
	}
	if _, ok := st.PSKFor(testPSKKey, other, i.ID, t0); ok {
		t.Error("redeemed invite: PSK for another key")
	}

	// The device's own PSK, by its key, with a zero ID.
	if psk, ok := st.PSKFor(testPSKKey, key, ID{}, t0); !ok || psk != crypto.DevicePSK(testPSKKey, d.ID) {
		t.Error("device: no PSK")
	}
	if _, ok := st.PSKFor(testPSKKey, other, ID{}, t0); ok {
		t.Error("unknown key: PSK")
	}

	// A device enrolled through a version 1 invite has none.
	i1, s1, _ := AddInvite(st, "alexei", time.Hour, t0)
	v1key := bytes.Repeat([]byte{3}, 32)
	if _, err := Redeem(st, i1.ID, s1[:], newTestToken(), v1key, "phone", t0); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.PSKFor(testPSKKey, v1key, ID{}, t0); ok {
		t.Error("version 1 device: PSK")
	}
	if _, ok := st.PSKFor(testPSKKey, v1key, i1.ID, t0); ok {
		t.Error("version 1 invite: PSK")
	}
}

// TestControlInvitePSK: with the relay's psk_key the control path prints
// a version 2 invite and records its PSK; without it, version 1.
func TestControlInvitePSK(t *testing.T) {
	for _, pskKey := range [][]byte{testPSKKey, nil} {
		w, ctx := testWriter(t)
		if r := Do(ctx, w, Request{Op: "add", Args: []string{"alexei"}}, t0); r.Error != "" {
			t.Fatal(r.Error)
		}
		r := Do(ctx, w, Request{Op: "invite", Args: []string{"alexei"}, RelayKey: bytes.Repeat([]byte{5}, 32), PSKKey: pskKey,
			Invite: &InviteRequest{Address: "203.0.113.7", UDPPort: 4433}}, t0)
		if r.Error != "" {
			t.Fatal(r.Error)
		}
		v, err := invite.Parse(r.Invite)
		if err != nil {
			t.Fatal(err)
		}
		rec := w.State().InviteByID(ID(v.ID))
		if want := pskKey != nil; v.PSK != want || rec.HasPSK != want {
			t.Errorf("psk_key %v: invite version 2 %v, record %v", pskKey != nil, v.PSK, rec.HasPSK)
		}
		if pskKey != nil {
			if psk, _ := rec.PSK(pskKey); psk != crypto.EnrollPSK(v.Secret[:]) {
				t.Error("recorded PSK is not the invite's")
			}
		}
	}
}

func testWriter(t *testing.T) (*Writer, context.Context) {
	t.Helper()
	ctx := context.Background()
	w := newWriter(t, FileStore{Path: filepath.Join(t.TempDir(), "accounts")}, "a", &clock{t: t0})
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	return w, ctx
}
