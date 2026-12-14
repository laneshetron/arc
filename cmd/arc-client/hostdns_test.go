package main

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/laneshetron/arc/internal/tun"
)

// fakeHost is one DNS setting of a host's resolver manager: what is
// installed, and failures to inject into installing and removing it.
// With rollback, a failed install restores what was there (as Linux's
// does between default resolvers); without, it removes it.
type fakeHost struct {
	installed   netip.Addr
	rollback    bool
	failInstall bool
	failRemove  bool
	removals    int
}

func (f *fakeHost) configure(addr netip.Addr) (func() error, error) {
	remove := func() error {
		f.removals++
		if f.failRemove {
			return errors.New("remove failed")
		}
		f.installed = netip.Addr{}
		return nil
	}
	if f.failInstall {
		if f.rollback && f.installed.IsValid() {
			return nil, errors.New("install failed; rolled back")
		}
		if err := remove(); err != nil {
			return remove, fmt.Errorf("install failed: %w: %w", tun.ErrDNSUnremoved, err)
		}
		return nil, errors.New("install failed")
	}
	f.installed = addr
	return remove, nil
}

var (
	subnetA, subnetB = netip.MustParsePrefix("10.77.0.0/16"), netip.MustParsePrefix("10.79.0.0/16")
	privA, privB     = netip.MustParseAddr("10.77.255.254"), netip.MustParseAddr("10.79.255.254")
	public           = netip.MustParseAddr("192.168.20.2")
)

// TestHostDNSZone: the zone's resolver follows the tunnel network's
// route through reconnects; a failed install that removed everything leaves nothing
// owned, and anything that may have left a resolver behind keeps its
// removal for a retry.
func TestHostDNSZone(t *testing.T) {
	f := &fakeHost{}
	z := &hostDNS{configure: f.configure}

	if err := z.install(privA, subnetA); err != nil || f.installed != privA {
		t.Fatalf("install: %v %v", err, f.installed)
	}
	// A reconnect with the same subnet and resolver keeps it.
	if err := z.withdrawStale(subnetA, privA); err != nil || f.installed != privA || f.removals != 0 {
		t.Fatalf("same resolver withdrawn: %v", err)
	}
	// A new subnet: the old resolver goes before the route changes.
	if err := z.withdrawStale(subnetB, privB); err != nil || f.installed.IsValid() {
		t.Fatalf("old resolver kept across a subnet change: %v", err)
	}
	if err := z.install(privB, subnetB); err != nil {
		t.Fatal(err)
	}
	// The same resolver under another prefix is another route.
	if err := z.withdrawStale(netip.MustParsePrefix("10.79.0.0/24"), privB); err != nil || f.installed.IsValid() {
		t.Fatalf("kept across a prefix change: %v", err)
	}

	// A failed install that removed what was there: nothing owned.
	z.install(privA, subnetA)
	f.failInstall = true
	if err := z.install(privB, subnetB); err == nil || errors.Is(err, tun.ErrDNSUnremoved) || z.remove != nil {
		t.Fatalf("failed install: %v", err)
	}
	f.failInstall = false

	// One whose removal failed too: the removal is kept, and even a
	// reconnect to the same resolver withdraws it, since what is
	// installed is unknown.
	z.install(privA, subnetA)
	f.failInstall, f.failRemove = true, true
	if err := z.install(privB, subnetB); !errors.Is(err, tun.ErrDNSUnremoved) || z.remove == nil {
		t.Fatalf("unremoved: %v", err)
	}
	f.failInstall = false
	if err := z.withdrawStale(subnetB, privB); err == nil || z.remove == nil {
		t.Fatalf("failed removal reported done, or ownership lost: %v", err)
	}
	f.failRemove = false
	if err := z.withdrawStale(subnetB, privB); err != nil || f.installed.IsValid() || z.remove != nil {
		t.Fatalf("retry: %v", err)
	}

	// Private DNS turned off: withdraw everything; a failure keeps
	// ownership.
	z.install(privA, subnetA)
	f.failRemove = true
	if err := z.withdraw(); err == nil || z.remove == nil || !f.installed.IsValid() {
		t.Fatalf("failed withdrawal: %v", err)
	}
	f.failRemove = false
	if err := z.withdraw(); err != nil || f.installed.IsValid() || z.remove != nil {
		t.Fatalf("withdrawal retry: %v", err)
	}
}

// TestHostDNSDefault: a full tunnel's default resolver, when it is the
// private one, depends on the tunnel network's route as the zone's
// does: it is withdrawn when the network changes, or the relay stops
// offering it, before anything else is installed, so a failed change
// cannot roll back to it. A public resolver is not tied to the route,
// and a failed change keeps (rolls back to) it.
func TestHostDNSDefault(t *testing.T) {
	f := &fakeHost{rollback: true}
	d := &hostDNS{configure: f.configure, restores: true}

	// The private resolver as the only one, over subnet A.
	if err := d.install(privA, subnetA); err != nil {
		t.Fatal(err)
	}
	// Reconnect to subnet B: withdrawn before the route changes; then
	// B's installs. If B's install fails, nothing stale comes back.
	if err := d.withdrawStale(subnetB, privB); err != nil || f.installed.IsValid() {
		t.Fatalf("subnet change kept %v: %v", f.installed, err)
	}
	f.failInstall = true
	if err := d.install(privB, subnetB); err == nil || f.installed.IsValid() {
		t.Fatalf("failed replacement left %v", f.installed)
	}
	f.failInstall = false
	if err := d.install(privB, subnetB); err != nil {
		t.Fatal(err)
	}

	// Private DNS off, or the relay no longer offering it: the
	// session now uses the public resolver; the private one goes first.
	if err := d.withdrawStale(subnetB, privB); err != nil || f.installed != privB {
		t.Fatal("kept route withdrew its resolver", err)
	}
	if err := d.withdrawStale(netip.Prefix{}, public); err != nil || f.installed.IsValid() {
		t.Fatalf("withdrawn resolver kept %v: %v", f.installed, err)
	}
	if err := d.install(public, netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	// A public resolver is not withdrawn by route changes...
	if err := d.withdrawStale(subnetA, privA); err != nil || f.installed != public {
		t.Fatalf("public resolver withdrawn by a route change: %v", err)
	}
	// ...and a failed change to the private one rolls back to it, still
	// owned for the exit path.
	f.failInstall = true
	if err := d.install(privA, subnetA); err == nil || f.installed != public || d.remove == nil || d.at != public {
		t.Fatalf("failed change from public: installed %v owned %v at %v", f.installed, d.remove != nil, d.at)
	}
	f.failInstall = false

	// A private resolver that cannot be withdrawn: an error, ownership
	// kept, and the retry succeeds.
	d.install(privA, subnetA)
	f.failRemove = true
	if err := d.withdrawStale(netip.Prefix{}, public); err == nil || d.remove == nil {
		t.Fatalf("failed withdrawal: %v", err)
	}
	f.failRemove = false
	if err := d.withdraw(); err != nil || f.installed.IsValid() {
		t.Fatalf("retry at exit: %v", err)
	}

	// A first install whose removal fails keeps the removal.
	f.failInstall, f.failRemove = true, true
	if err := d.install(privA, subnetA); !errors.Is(err, tun.ErrDNSUnremoved) || d.remove == nil {
		t.Fatalf("first install unremoved: %v", err)
	}
}
