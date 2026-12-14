package main

import (
	"errors"
	"fmt"
	"net/netip"
	"testing"

	"github.com/laneshetron/arc/internal/tun"
)

// fakeZones is a host's zone resolver: what is installed, and failures
// to inject into installing and removing it.
type fakeZones struct {
	installed    netip.Addr
	failInstall  bool // an install fails, removing what was there
	failRemove   bool // removal fails, leaving what is there
	removals     int
	installCalls int
}

func (f *fakeZones) configure(zone string, addr netip.Addr) (func() error, error) {
	f.installCalls++
	remove := func() error {
		f.removals++
		if f.failRemove {
			return errors.New("remove failed")
		}
		f.installed = netip.Addr{}
		return nil
	}
	if f.failInstall {
		if err := remove(); err != nil {
			return remove, fmt.Errorf("install failed: %w: %w", tun.ErrDNSUnremoved, err)
		}
		return nil, errors.New("install failed")
	}
	f.installed = addr
	return remove, nil
}

// TestZoneDNS: the zone's resolver follows the service route through
// reconnects, a failed install that removed everything is a warning, and
// anything that may have left a resolver behind is fatal and keeps its
// removal for a retry.
func TestZoneDNS(t *testing.T) {
	a, b := netip.MustParseAddr("10.78.0.1"), netip.MustParseAddr("10.79.0.1")
	f := &fakeZones{}
	z := &zoneDNS{configure: f.configure}

	if warn, fatal := z.install(a); warn != nil || fatal != nil || f.installed != a {
		t.Fatalf("install: %v %v %v", warn, fatal, f.installed)
	}
	// A reconnect with the same resolver keeps it.
	if err := z.withdraw(a); err != nil || f.installed != a || f.removals != 0 {
		t.Fatalf("same resolver withdrawn: %v %v", err, f.installed)
	}
	// A new subnet's resolver: the old one goes before the route changes.
	if err := z.withdraw(b); err != nil || f.installed.IsValid() {
		t.Fatalf("old resolver kept across a subnet change: %v %v", err, f.installed)
	}
	if warn, fatal := z.install(b); warn != nil || fatal != nil || f.installed != b {
		t.Fatal("reinstall", warn, fatal)
	}

	// A failed install that removed what was there: a warning, nothing
	// installed, nothing owned.
	f.failInstall = true
	if warn, fatal := z.install(a); warn == nil || fatal != nil || f.installed.IsValid() || z.remove != nil {
		t.Fatalf("failed install: warn %v fatal %v installed %v", warn, fatal, f.installed)
	}
	f.failInstall = false

	// A failed install whose removal failed too: fatal, and the removal
	// is kept to retry.
	if _, fatal := z.install(b); fatal != nil {
		t.Fatal(fatal)
	}
	f.failInstall, f.failRemove = true, true
	if warn, fatal := z.install(a); fatal == nil || warn != nil || !errors.Is(fatal, tun.ErrDNSUnremoved) || z.remove == nil {
		t.Fatalf("unremoved: warn %v fatal %v", warn, fatal)
	}
	f.failInstall = false
	// Even a reconnect to the same address withdraws it: what is
	// installed is unknown.
	if err := z.withdraw(a); err == nil || z.remove == nil {
		t.Fatalf("failed removal reported done, or ownership lost: %v", err)
	}
	f.failRemove = false
	if err := z.withdraw(a); err != nil || f.installed.IsValid() || z.remove != nil {
		t.Fatalf("retry: %v %v", err, f.installed)
	}

	// Services turned off or refused: withdraw everything; a failure
	// keeps ownership and is returned.
	if _, fatal := z.install(a); fatal != nil {
		t.Fatal(fatal)
	}
	f.failRemove = true
	if err := z.withdraw(netip.Addr{}); err == nil || z.remove == nil || !f.installed.IsValid() {
		t.Fatalf("failed withdrawal: %v", err)
	}
	f.failRemove = false
	if err := z.withdraw(netip.Addr{}); err != nil || f.installed.IsValid() {
		t.Fatalf("withdrawal retry: %v", err)
	}
	if err := z.withdraw(netip.Addr{}); err != nil || f.removals != 7 {
		t.Fatalf("nothing to withdraw: %v, %d removals", err, f.removals)
	}
}
