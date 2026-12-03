package accounts

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/invite"
)

var testPSKKey = bytes.Repeat([]byte{0x77}, 32)

// pskState is an account with one version 2 invite.
func pskState(t *testing.T) (*State, *Invite, []byte) {
	t.Helper()
	st := &State{}
	if _, err := AddAccount(st, "alexei", false, 0); err != nil {
		t.Fatal(err)
	}
	i, secret, err := AddInvite(st, "alexei", time.Hour, t0, testPSKKey)
	if err != nil {
		t.Fatal(err)
	}
	return st, i, secret
}

// TestPSKRecords: a version 2 invite has a 32-byte secret; the wrapped
// PSK, the device flag and the store's psk_key ID survive the file, and
// the file alone does not give the PSK (spec/psk-handshake.md §4.3).
func TestPSKRecords(t *testing.T) {
	st, i, secret := pskState(t)
	if len(secret) != 32 || st.PSKKeyID != crypto.PSKKeyID(testPSKKey) {
		t.Fatalf("secret of %d bytes; key ID %x", len(secret), st.PSKKeyID)
	}
	key := bytes.Repeat([]byte{1}, 32)
	d, err := Redeem(st, i.ID, secret, newTestToken(), key, "laptop", t0)
	if err != nil || !d.PSK {
		t.Fatalf("redeemed %+v, %v; want a device with a PSK", d, err)
	}
	data := st.Marshal()
	want := crypto.EnrollPSK(secret)
	if bytes.Contains(data, []byte(hexString(want[:]))) {
		t.Error("the file holds the enroll PSK in the clear")
	}
	if !strings.Contains(strings.SplitN(string(data), "\n", 2)[0], "psk_key="+hexString(st.PSKKeyID[:])) {
		t.Errorf("header: %q", strings.SplitN(string(data), "\n", 2)[0])
	}
	back, err := Parse(data, t0)
	if err != nil {
		t.Fatal(err)
	}
	bi, bd := back.InviteByID(i.ID), back.DeviceByID(d.ID)
	if psk := bi.PSK(testPSKKey); psk != want {
		t.Errorf("unwrapped %x, want %x", psk, want)
	}
	if psk := bi.PSK(bytes.Repeat([]byte{9}, 32)); psk == want {
		t.Error("another psk_key unwraps it")
	}
	if !bd.PSK || back.PSKKeyID != st.PSKKeyID || !bytes.Equal(back.Marshal(), data) {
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

// TestPSKKeyMismatch: once the store belongs to one psk_key, another
// writes no version 2 invite, and an index under it finds nothing.
func TestPSKKeyMismatch(t *testing.T) {
	st, i, secret := pskState(t)
	key := bytes.Repeat([]byte{1}, 32)
	if _, err := Redeem(st, i.ID, secret, newTestToken(), key, "laptop", t0); err != nil {
		t.Fatal(err)
	}
	other := bytes.Repeat([]byte{0x78}, 32)
	if _, _, err := AddInvite(st, "alexei", time.Hour, t0, other); !errors.Is(err, ErrPSKKeyMismatch) {
		t.Errorf("invite under another key: %v", err)
	}
	x, err := NewPSKIndex(st, other)
	if !errors.Is(err, ErrPSKKeyMismatch) {
		t.Errorf("index under another key: %v", err)
	}
	if _, _, ok := x.Lookup(key, ID{}, t0); ok {
		t.Error("a mismatched index found the device")
	}
	// A version 1 invite is still made, and a store with no version 2
	// records takes any key.
	if _, _, err := AddInvite(st, "alexei", time.Hour, t0, nil); err != nil {
		t.Error(err)
	}
	if err := (&State{}).CheckPSKKey(other); err != nil {
		t.Error(err)
	}
}

// TestPSKKeysUnique: two devices with PSKs cannot share a static key,
// which the lookup is by (§4.3); a version 1 device may share one, as it
// does while re-enrolling.
func TestPSKKeysUnique(t *testing.T) {
	st, i, secret := pskState(t)
	key := bytes.Repeat([]byte{1}, 32)
	token := newTestToken()
	d, err := Redeem(st, i.ID, secret, token, key, "laptop", t0)
	if err != nil {
		t.Fatal(err)
	}
	// The repeat of that enrollment is still the same device.
	if again, err := Redeem(st, i.ID, secret, token, key, "laptop", t0); err != nil || again != d {
		t.Fatalf("repeat: %+v %v", again, err)
	}
	i2, s2, _ := AddInvite(st, "alexei", time.Hour, t0, testPSKKey)
	if _, err := Redeem(st, i2.ID, s2, newTestToken(), key, "laptop-2", t0); !errors.Is(err, ErrKeyInUse) {
		t.Errorf("second PSK device with the key: %v", err)
	}
	// Validation refuses it too, so no path that writes the store can.
	bad := st.Clone()
	twin := *bad.Devices[0]
	twin.ID, twin.Name, twin.TokenHash = NewID(), "twin", TokenHash(newTestToken())
	bad.Devices = append(bad.Devices, &twin)
	if err := bad.Validate(); err == nil || !strings.Contains(err.Error(), "share a key") {
		t.Errorf("validate twin keys: %v", err)
	}
	i1, s1, _ := AddInvite(st, "alexei", time.Hour, t0, nil)
	if _, err := Redeem(st, i1.ID, s1, newTestToken(), key, "laptop-v1", t0); err != nil {
		t.Errorf("version 1 device with the same key: %v", err)
	}
}

// TestPSKIndex is which PSK, and owner, a version 2 handshake gets (§4.2).
func TestPSKIndex(t *testing.T) {
	st, i, secret := pskState(t)
	key, other := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32)
	enroll := crypto.EnrollPSK(secret)
	inviteOwner := crypto.PSKOwner{Kind: crypto.InviteOwner, ID: i.ID}
	lookup := func(static []byte, id ID, now time.Time) (crypto.PSK, crypto.PSKOwner, bool) {
		x, err := NewPSKIndex(st, testPSKKey)
		if err != nil {
			t.Fatal(err)
		}
		return x.Lookup(static, id, now)
	}

	// An unredeemed invite, until it expires, for any key.
	if psk, owner, ok := lookup(other, i.ID, t0); !ok || psk != enroll || owner != inviteOwner {
		t.Error("unredeemed invite: no PSK")
	}
	if _, _, ok := lookup(key, i.ID, i.Expires); ok {
		t.Error("expired invite: PSK")
	}
	if x, _ := NewPSKIndex(st, nil); x != nil {
		if _, _, ok := x.Lookup(key, i.ID, t0); ok {
			t.Error("no psk_key: PSK")
		}
	}

	d, err := Redeem(st, i.ID, secret, newTestToken(), key, "laptop", t0)
	if err != nil {
		t.Fatal(err)
	}
	// Redeemed: only for the device's key, even past expiry, so that a
	// repeated enrollment completes.
	if psk, owner, ok := lookup(key, i.ID, i.Expires.Add(time.Hour)); !ok || psk != enroll || owner != inviteOwner {
		t.Error("repeat enrollment: no PSK")
	}
	if _, _, ok := lookup(other, i.ID, t0); ok {
		t.Error("redeemed invite: PSK for another key")
	}

	// The device's own PSK, by its key, with a zero ID.
	psk, owner, ok := lookup(key, ID{}, t0)
	if !ok || psk != crypto.DevicePSK(testPSKKey, d.ID) || owner != (crypto.PSKOwner{Kind: crypto.DeviceOwner, ID: d.ID}) {
		t.Errorf("device: %v %+v", ok, owner)
	}
	if _, _, ok := lookup(other, ID{}, t0); ok {
		t.Error("unknown key: PSK")
	}

	// A device enrolled through a version 1 invite has none, nor has the
	// invite.
	i1, s1, _ := AddInvite(st, "alexei", time.Hour, t0, nil)
	v1key := bytes.Repeat([]byte{3}, 32)
	if _, err := Redeem(st, i1.ID, s1, newTestToken(), v1key, "phone", t0); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := lookup(v1key, ID{}, t0); ok {
		t.Error("version 1 device: PSK")
	}
	if _, _, ok := lookup(v1key, i1.ID, t0); ok {
		t.Error("version 1 invite: PSK")
	}
}

// TestMintPSK: a device with a PSK mints version 2 invites, with 32-byte
// secrets derived from psk_key, and a repeat recomputes them; a session
// of the other kind than the device's, or a repeat whose invite is of
// the other version, is refused.
func TestMintPSK(t *testing.T) {
	st, i, secret := pskState(t)
	st.Accounts[0].Invites = true
	d, err := Redeem(st, i.ID, secret, newTestToken(), bytes.Repeat([]byte{1}, 32), "laptop", t0)
	if err != nil {
		t.Fatal(err)
	}
	req := NewID()
	m, ms, minted, err := MintInvite(st, testInviteKey, testPSKKey, d.ID, req, t0)
	if err != nil || !minted || !m.HasPSK || len(ms) != 32 {
		t.Fatalf("mint: %+v %d %v %v", m, len(ms), minted, err)
	}
	if want := crypto.MintedInviteSecret(testPSKKey, d.ID, req, m.Gen); !bytes.Equal(ms, want[:]) {
		t.Error("minted secret is not derived from psk_key")
	}
	if psk := m.PSK(testPSKKey); psk != crypto.EnrollPSK(ms) {
		t.Error("minted invite's PSK is not its secret's")
	}
	again, as, minted, err := MintInvite(st, testInviteKey, testPSKKey, d.ID, req, t0)
	if err != nil || minted || again != m || !bytes.Equal(as, ms) {
		t.Fatalf("repeat: %v %v", minted, err)
	}
	if _, _, _, err := MintInvite(st, testInviteKey, nil, d.ID, req, t0); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("repeat outside the device's PSK: %v", err)
	}
	if _, _, _, err := MintInvite(st, testInviteKey, nil, d.ID, NewID(), t0); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a PSK device minting version 1: %v", err)
	}
	v1 := &State{}
	r := enrollRoot(t, v1, 5)
	if _, _, _, err := MintInvite(v1, testInviteKey, testPSKKey, r.ID, NewID(), t0); !errors.Is(err, ErrNotPermitted) {
		t.Errorf("a version 1 device minting version 2: %v", err)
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
		if pskKey != nil && rec.PSK(pskKey) != crypto.EnrollPSK(v.Secret) {
			t.Error("recorded PSK is not the invite's")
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
