package gateway

import (
	"net/netip"
	"slices"
	"testing"

	"github.com/laneshetron/arc/internal/accounts"
	"github.com/laneshetron/arc/internal/session"
)

// TestAllowResolver: a session uses its resolver only while its lease is
// live and bound to it: not before Bind (or after a refused one), not
// for another session at the address, not once revoked or released, and
// regardless of the gate.
func TestAllowResolver(t *testing.T) {
	closed := false
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280, Gate: func() bool { return !closed }})
	if err != nil {
		t.Fatal(err)
	}
	s := &session.RelaySession{} // its lease is the zero address
	addr := netip.AddrFrom4(s.Config().IPv4)
	g.leased[addr] = lease{}
	if g.AllowResolver(s) {
		t.Error("admitted before Bind")
	}
	if !g.Bind(s) || !g.AllowResolver(s) {
		t.Fatal("bound session refused")
	}
	if g.AllowResolver(&session.RelaySession{}) {
		t.Error("admitted a session the lease is not bound to")
	}
	closed = true
	if !g.AllowResolver(s) {
		t.Error("a closed gate refused an admitted session's resolver")
	}
	l := g.leased[addr]
	l.revoked = true
	g.leased[addr] = l
	if g.AllowResolver(s) {
		t.Error("admitted on a revoked lease")
	}
	if g.Bind(s) {
		t.Error("bound a revoked lease")
	}
	l.revoked = false
	g.leased[addr] = l
	g.Release(s)
	if g.AllowResolver(s) {
		t.Error("admitted after release")
	}
}

// TestResolveDevice: a device's host name resolves, for devices of its
// account alone, to the addresses of its live sessions; never to a
// revoked or unbound lease, a name two devices share, or a service's name.
func TestResolveDevice(t *testing.T) {
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	ops := &Account{Name: "Ops"}
	other := &Account{Name: "other"}
	dev := func(b byte) accounts.ID { return accounts.ID{b} }
	s := &session.RelaySession{}
	asker := netip.AddrFrom4(s.Config().IPv4)
	g.leased[asker] = lease{account: ops, device: dev(1), name: "laptop", session: s}
	at := func(i byte) netip.Addr { return netip.AddrFrom4([4]byte{10, 77, 0, i}) }
	g.leased[at(2)] = lease{account: ops, device: dev(2), name: "Desktop", session: &session.RelaySession{}}
	g.leased[at(3)] = lease{account: ops, device: dev(2), name: "Desktop", session: &session.RelaySession{}} // a second session
	g.leased[at(4)] = lease{account: other, device: dev(4), name: "box", session: &session.RelaySession{}}
	g.leased[at(5)] = lease{account: ops, device: dev(5), name: "idle"} // not yet bound
	g.leased[at(6)] = lease{account: ops, device: dev(6), name: "gone", session: &session.RelaySession{}, revoked: true}
	g.leased[at(7)] = lease{account: ops, device: dev(7), name: "twin", session: &session.RelaySession{}}
	g.leased[at(8)] = lease{account: ops, device: dev(8), name: "TWIN", session: &session.RelaySession{}}
	g.leased[at(9)] = lease{account: ops, device: dev(9), name: "web", session: &session.RelaySession{}}
	g.leased[at(10)] = lease{account: ops, device: dev(10), name: "under_score", session: &session.RelaySession{}}
	g.st = &accounts.State{RetiredServices: []*accounts.Retired{{Name: "web.ops"}}}

	for name, want := range map[string][]netip.Addr{
		"desktop.ops":     {at(2), at(3)},
		"laptop.ops":      {asker},
		"box.other":       nil, // another account
		"idle.ops":        nil,
		"gone.ops":        nil,
		"twin.ops":        nil,
		"web.ops":         nil, // a service's name
		"under_score.ops": nil,
		"desktop.other":   nil,
	} {
		if got := g.resolveDevice(asker, s, name); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", name, got, want)
		}
	}
	if got := g.resolveDevice(asker, &session.RelaySession{}, "desktop.ops"); got != nil {
		t.Errorf("a session the lease is not bound to: %v", got)
	}
	l := g.leased[asker]
	l.revoked = true
	g.leased[asker] = l
	if got := g.resolveDevice(asker, s, "desktop.ops"); got != nil {
		t.Errorf("a revoked asker: %v", got)
	}
}

// TestResolveSharedName: a host name two enrolled devices of an account
// share (Desktop and desktop) resolves to neither, whether one, the
// other or both are connected; it does not follow whichever is online.
func TestResolveSharedName(t *testing.T) {
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	acct := accounts.ID{1}
	dev := func(b byte, name string) *accounts.Device {
		return &accounts.Device{ID: accounts.ID{b}, Account: acct, Name: name, TokenHash: [32]byte{b}}
	}
	g.Apply(&accounts.State{
		Accounts: []*accounts.Account{{ID: acct, Name: "ops"}},
		Devices:  []*accounts.Device{dev(1, "laptop"), dev(2, "Desktop"), dev(3, "desktop"), dev(4, "phone")},
	})
	ops := g.accounts[acct]
	s := &session.RelaySession{}
	asker := netip.AddrFrom4(s.Config().IPv4)
	g.leased[asker] = lease{account: ops, device: accounts.ID{1}, name: "laptop", session: s}
	a, b, p := netip.MustParseAddr("10.77.0.2"), netip.MustParseAddr("10.77.0.3"), netip.MustParseAddr("10.77.0.4")
	g.leased[p] = lease{account: ops, device: accounts.ID{4}, name: "phone", session: &session.RelaySession{}}
	if got := g.resolveDevice(asker, s, "phone.ops"); !slices.Equal(got, []netip.Addr{p}) {
		t.Fatalf("an unshared name: %v", got)
	}
	for _, step := range []struct {
		what   string
		online []netip.Addr
	}{
		{"Desktop alone", []netip.Addr{a}},
		{"both", []netip.Addr{a, b}},
		{"desktop alone", []netip.Addr{b}},
		{"neither", nil},
	} {
		delete(g.leased, a)
		delete(g.leased, b)
		for _, addr := range step.online {
			id, name := byte(2), "Desktop"
			if addr == b {
				id, name = 3, "desktop"
			}
			g.leased[addr] = lease{account: ops, device: accounts.ID{id}, name: name, session: &session.RelaySession{}}
		}
		if got := g.resolveDevice(asker, s, "desktop.ops"); got != nil {
			t.Errorf("%s connected: desktop.ops resolved to %v", step.what, got)
		}
	}
}
