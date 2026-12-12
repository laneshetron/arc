package gateway

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/accounts"
)

// serviceState is an account with a key-bound device and a relay
// service it is granted, in the service subnet subnet.
func serviceState(t *testing.T, subnet string) (*accounts.State, []byte, []byte, netip.AddrPort) {
	t.Helper()
	st := &accounts.State{}
	if _, err := accounts.AddAccount(st, "ops", false, 0); err != nil {
		t.Fatal(err)
	}
	_, token, err := accounts.AddToken(st, "ops", "laptop", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	st.Devices[0].Key = key
	// As an offline change would: no relay's networks to check against.
	if _, err := accounts.SetServiceSubnet(st, subnet); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.AddService(st, "ops/web", &accounts.ServiceRequest{Port: 443, Provider: "relay", Target: "tcp:127.0.0.1:8443"}, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := accounts.GrantService(st, "ops/web", "ops/laptop", nil, time.Now()); err != nil {
		t.Fatal(err)
	}
	return st, token, key, netip.AddrPortFrom(st.Services[0].Addr, 443)
}

// TestAuthorizeServiceFailsClosed: a service subnet that overlaps the
// relay's networks, as one set while the relay was not running may,
// admits no service connection until the conflict is gone.
func TestAuthorizeServiceFailsClosed(t *testing.T) {
	// 10.77.0.0/24 lies inside the relay's tunnel network 10.77.0.0/16.
	st, token, key, dst := serviceState(t, "10.77.0.0/24")
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	g.Apply(st)
	r, err := g.Authorize(token, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.AddrFrom4(r.IPv4)
	if g.ServiceStatus() == nil {
		t.Fatal("conflicting subnet reported active")
	}
	if x, err := g.authorizeService(addr, nil, dst); x != nil || !errors.Is(err, accounts.ErrNoService) {
		t.Fatalf("admitted through a conflicting subnet: %v %v", x, err)
	}

	// Recovery: the relay's own networks change (a restart, or another
	// relay taking the lease over), and the same registry is active.
	g, err = New(Config{Network: netip.MustParsePrefix("10.99.0.1/16"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	g.Apply(st)
	if err := g.ServiceStatus(); err != nil {
		t.Fatalf("after recovery: %v", err)
	}
	if r, err = g.Authorize(token, key, nil); err != nil {
		t.Fatal(err)
	}
	addr = netip.AddrFrom4(r.IPv4)
	if x, err := g.authorizeService(addr, nil, dst); err != nil || x == nil {
		t.Fatalf("after recovery: %v %v", x, err)
	}
	okDst := dst
	ok := st
	// Another session's lease, or none, is refused.
	if _, err := g.authorizeService(netip.MustParseAddr("10.77.0.200"), nil, okDst); !errors.Is(err, accounts.ErrNoService) {
		t.Errorf("unleased address: %v", err)
	}
	// A revoked device's lease is refused before its session closes.
	gone := ok.Clone()
	gone.Devices = nil
	gone.Grants = nil
	g.Apply(gone)
	if _, err := g.authorizeService(addr, nil, okDst); !errors.Is(err, accounts.ErrNoService) {
		t.Errorf("revoked lease: %v", err)
	}
}

// TestAuthorizeServiceDenyAndHost: denied networks and the host's own
// addresses also disable a subnet that overlaps them.
func TestAuthorizeServiceDenyAndHost(t *testing.T) {
	for name, cfg := range map[string]Config{
		"deny": {Deny: []netip.Prefix{netip.MustParsePrefix("10.78.0.0/16")}},
		"host": {HostAddrs: []netip.Addr{netip.MustParseAddr("10.78.0.9")}},
	} {
		st, _, _, _ := serviceState(t, "10.78.0.0/24")
		cfg.Network, cfg.TunMTU = netip.MustParsePrefix("10.77.0.1/16"), 1280
		g, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		g.Apply(st)
		if g.ServiceStatus() == nil {
			t.Errorf("%s: conflicting subnet reported active", name)
		}
	}
}
