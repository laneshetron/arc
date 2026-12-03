package engine

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/carrier/udp"
	"github.com/laneshetron/arc/internal/crypto"
	"github.com/laneshetron/arc/internal/gateway"
	"github.com/laneshetron/arc/internal/invite"
	"github.com/laneshetron/arc/internal/session"
)

var testPSKKey = bytes.Repeat([]byte{0x77}, 32)

// pskRelay is mintRelay with a psk_key: it answers version 2 handshakes
// (spec/psk-handshake.md).
func pskRelay(t *testing.T, ctx context.Context, w *accounts.Writer, relayKey crypto.StaticKey) (*udp.Conn, *logLines) {
	t.Helper()
	gw, err := gateway.New(gateway.Config{Network: netip.MustParsePrefix("10.77.0.1/24"), TunMTU: 1280,
		Gate: w.Serving, Commit: w.Commit, InviteKey: mintKey, PSKKey: testPSKKey})
	if err != nil {
		t.Fatal(err)
	}
	w.OnState, w.OnLost = gw.Apply, gw.Suspend
	if st := w.State(); st != nil {
		gw.Apply(st)
	}
	relayConn, err := udp.Listen(netip.MustParseAddrPort("127.0.0.1:0"), udp.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { relayConn.Close() })
	relayTUN := newMemTUN()
	t.Cleanup(func() { relayTUN.Close() })
	attempts, lines := newTestAttemptLog()
	go RunRelay(ctx, RelayConfig{
		Session: session.RelayConfig{Static: relayKey, ResetSecret: [32]byte{1}, NoStreams: true},
		Conn:    relayConn, TUN: relayTUN, Gateway: gw, Logger: slog.New(slog.NewJSONHandler(lines, nil)), Attempts: attempts,
	})
	return relayConn, lines
}

// runPSKClient runs a client until cfg's hooks stop it or ctx ends. It
// may run in its own goroutine, so it reports a setup failure rather than
// failing the test.
func runPSKClient(ctx context.Context, t *testing.T, relay *udp.Conn, sc session.ClientConfig, cfg ClientConfig) error {
	conn, err := udp.Listen(netip.MustParseAddrPort("127.0.0.1:0"), udp.Options{})
	if err != nil {
		return err
	}
	defer conn.Close()
	tun := newMemTUN()
	defer tun.Close()
	cfg.Session, cfg.Relay, cfg.TUN = sc, relay.LocalAddr(), tun
	cfg.Carriers = []Carrier{{Name: "lo", Conn: conn}}
	cfg.ReconnectDelay = 50 * time.Millisecond
	return RunClient(ctx, cfg)
}

// TestPSKEnrollmentEndToEnd: a device enrolls with a version 2 invite in
// the handshake its PSK keys, then connects under its device PSK, and
// what it mints is version 2. Its token and key alone, in a version 1
// session, as someone who broke X25519 would present them, are refused.
func TestPSKEnrollmentEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &accounts.Writer{Store: accounts.FileStore{Path: filepath.Join(t.TempDir(), "accounts")}, Holder: "relay"}
	relayKey, _ := crypto.GenerateStaticKey(nil)
	relay, lines := pskRelay(t, ctx, w, relayKey)
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	var inv *accounts.Invite
	var secret [16]byte
	if err := w.Commit(ctx, func(st *accounts.State) (err error) {
		if _, err = accounts.AddAccount(st, "alexei", false, 0); err != nil {
			return err
		}
		inv, secret, err = accounts.AddInvite(st, "alexei", time.Hour, time.Now())
		if err == nil {
			inv.SetPSK(secret, testPSKKey)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Enroll: version 2, psk_id the invite's ID, under its enroll PSK.
	key, _ := crypto.GenerateStaticKey(nil)
	token := accounts.NewToken()
	e := &invite.Enrollment{ID: inv.ID, Secret: secret, Token: token, Name: "laptop"}
	enrollPSK := crypto.EnrollPSK(secret[:])
	err := runPSKClient(ctx, t, relay,
		session.ClientConfig{Static: key, RelayPublic: relayKey.Public, Credential: e.Credential(), PSK: &enrollPSK, PSKID: crypto.PSKID(inv.ID)},
		ClientConfig{OnEnrolled: func(session.Enrolled) error { return errStop }})
	if !errors.Is(err, errStop) {
		t.Fatalf("enrolling: %v", err)
	}
	var d *accounts.Device
	for _, x := range w.State().Devices {
		if x.Name == "laptop" {
			d = x
		}
	}
	if d == nil || !d.PSK {
		t.Fatalf("device %+v, want one with a PSK", d)
	}

	// Connect under the device PSK, and mint: the invite is version 2.
	devicePSK := crypto.DevicePSK(testPSKKey, d.ID)
	answers := make(chan session.InviteAnswer, 1)
	req := InviteRequest([8]byte{4}, func(a session.InviteAnswer) error { answers <- a; return errStop })
	req.Repeat = 100 * time.Millisecond
	err = runPSKClient(ctx, t, relay,
		session.ClientConfig{Static: key, RelayPublic: relayKey.Public, Credential: token, PSK: &devicePSK},
		ClientConfig{Request: req})
	if !errors.Is(err, errStop) {
		t.Fatalf("version 2 session: %v", err)
	}
	a := <-answers
	if minted := w.State().InviteByID(accounts.ID(a.ID)); a.Status != 0 || minted == nil || !minted.HasPSK {
		t.Fatalf("minted %+v, record %+v; want a version 2 invite", a.Invite, minted)
	}

	// The same token and key in a version 1 session are refused, and the
	// relay says why.
	ctx1, cancel1 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel1()
	go runPSKClient(ctx1, t, relay, session.ClientConfig{Static: key, RelayPublic: relayKey.Public, Credential: token}, ClientConfig{})
	lines.await(t, "handshake rejected: device has a psk, session is version 1")
}

// TestPSKInviteNeedsItsOwnSession: a version 2 invite's secret is refused
// in a version 1 session, since there it crossed X25519 alone.
func TestPSKInviteNeedsItsOwnSession(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w := &accounts.Writer{Store: accounts.FileStore{Path: filepath.Join(t.TempDir(), "accounts")}, Holder: "relay"}
	relayKey, _ := crypto.GenerateStaticKey(nil)
	relay, lines := pskRelay(t, ctx, w, relayKey)
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	var inv *accounts.Invite
	var secret [16]byte
	if err := w.Commit(ctx, func(st *accounts.State) (err error) {
		if _, err = accounts.AddAccount(st, "alexei", false, 0); err != nil {
			return err
		}
		inv, secret, err = accounts.AddInvite(st, "alexei", time.Hour, time.Now())
		inv.SetPSK(secret, testPSKKey)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	key, _ := crypto.GenerateStaticKey(nil)
	e := &invite.Enrollment{ID: inv.ID, Secret: secret, Token: accounts.NewToken(), Name: "laptop"}
	ctx1, cancel1 := context.WithTimeout(ctx, 5*time.Second)
	defer cancel1()
	go runPSKClient(ctx1, t, relay, session.ClientConfig{Static: key, RelayPublic: relayKey.Public, Credential: e.Credential()}, ClientConfig{})
	lines.await(t, "handshake rejected: version 2 invite outside its own psk")
	if n := len(w.State().Devices); n != 0 {
		t.Errorf("%d devices enrolled", n)
	}
}
