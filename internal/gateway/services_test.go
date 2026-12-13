package gateway

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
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

// TestAuthorizeServiceGate: service admission follows the writer's
// serving gate, like session authorization. While a change is
// unresolved (here an ungrant the store took without confirming, so the
// applied state still has the grant) or after the lease is lost, an
// otherwise authorized open is refused.
func TestAuthorizeServiceGate(t *testing.T) {
	ctx := context.Background()
	store := &lossyStore{Store: accounts.FileStore{Path: filepath.Join(t.TempDir(), "accounts")}}
	st, token, key, dst := serviceState(t, "10.78.0.0/24")
	w := &accounts.Writer{Store: store, Holder: "a", Seed: func() (*accounts.State, error) { return st, nil }}
	if err := w.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	g := storeGateway(t, w.State(), w.Serving)
	w.OnState = g.Apply
	r, err := g.Authorize(token, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	addr := netip.AddrFrom4(r.IPv4)
	open := func() error { _, err := g.authorizeService(addr, nil, dst); return err }
	if err := open(); err != nil {
		t.Fatalf("serving: %v", err)
	}

	// An unresolved ungrant: the gateway's snapshot still has the grant.
	store.lossy, store.blind = true, true
	err = w.Commit(ctx, func(s *accounts.State) error {
		_, err := accounts.UngrantService(s, "ops/web", "ops/laptop")
		return err
	})
	if !errors.Is(err, accounts.ErrIndeterminate) {
		t.Fatalf("ungrant: %v", err)
	}
	var why *accounts.ServiceDenied
	if err := open(); !errors.Is(err, accounts.ErrNoService) || !errors.As(err, &why) || !strings.Contains(why.Reason, "not serving") {
		t.Errorf("open during an unresolved ungrant: %v", err)
	}
	// Resolved, the ungrant is found made and the open stays refused,
	// now by policy.
	store.lossy, store.blind = false, false
	if err := w.Commit(ctx, func(*accounts.State) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := open(); !errors.Is(err, accounts.ErrNoService) || !errors.As(err, &why) || strings.Contains(why.Reason, "not serving") {
		t.Errorf("open after the ungrant resolved: %v", err)
	}
	// Granted again, the gate open, it is admitted.
	if err := w.Commit(ctx, func(s *accounts.State) error {
		_, err := accounts.GrantService(s, "ops/web", "ops/laptop", nil, time.Now())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if err := open(); err != nil {
		t.Fatalf("after the gate reopened: %v", err)
	}
	// Lease lost: nothing is admitted, though the snapshot is unchanged.
	if err := w.Release(ctx); err != nil {
		t.Fatal(err)
	}
	if err := open(); !errors.Is(err, accounts.ErrNoService) {
		t.Errorf("open after the lease was lost: %v", err)
	}
}

// TestServiceSubnetIsStreamsOnly: raw IP to any address in the service
// subnet, of any protocol, and ordinary streams to it are refused, for
// every account, RelayAccess included (service-publication.md §5.2).
func TestServiceSubnetIsStreamsOnly(t *testing.T) {
	st, token, key, dst := serviceState(t, "10.78.0.0/24")
	st.Accounts[0].RelayAccess = true
	g, err := New(Config{Network: netip.MustParsePrefix("10.77.0.1/16"), TunMTU: 1280})
	if err != nil {
		t.Fatal(err)
	}
	if g.IsService(dst.Addr()) {
		t.Error("a service address before any state is applied")
	}
	g.Apply(st)
	r, err := g.Authorize(token, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	from := netip.AddrFrom4(r.IPv4)
	for _, a := range []string{"10.78.0.0", "10.78.0.1", dst.Addr().String(), "10.78.0.200", "10.78.0.255"} {
		to := netip.MustParseAddr(a)
		if !g.IsService(to) {
			t.Errorf("%s not in the service subnet", a)
		}
		for _, proto := range []byte{1, 6, 17} {
			p := packet(from, to)
			p[9] = proto
			if g.allowForward(from, p) {
				t.Errorf("raw IP protocol %d to %s forwarded", proto, a)
			}
		}
		if g.allowDial(from, netip.AddrPortFrom(to, 443)) {
			t.Errorf("ordinary stream to %s allowed", a)
		}
	}
	if !g.allowForward(from, packet(from, netip.MustParseAddr("198.51.100.7"))) {
		t.Error("ordinary raw IP refused")
	}
	// Without a subnet in the applied state, nothing is a service.
	none := st.Clone()
	none.ServiceNet, none.Services, none.Grants = accounts.ServiceSubnet{}, nil, nil
	g.Apply(none)
	if g.IsService(dst.Addr()) || !g.allowForward(from, packet(from, dst.Addr())) {
		t.Error("the service subnet outlived its state")
	}
}
