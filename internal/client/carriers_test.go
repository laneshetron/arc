package client

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"
)

// TestCensorshipHoldsUDPBack: under the censorship posture, no UDP
// carrier goes to an address a stream carrier uses, while UDP to another
// address, or with no stream carrier to protect, is kept.
func TestCensorshipHoldsUDPBack(t *testing.T) {
	relay := netip.MustParseAddrPort("203.0.113.7:4433")
	for _, tc := range []struct {
		name    string
		o       CarrierOptions
		wantUDP bool
	}{
		{"front on the relay's address", CarrierOptions{Censorship: true, Front: "203.0.113.7:443"}, false},
		{"tls on the relay's address", CarrierOptions{Censorship: true, TLS: "203.0.113.7:443"}, false},
		{"front elsewhere", CarrierOptions{Censorship: true, Front: "198.51.100.9:443"}, true},
		{"no stream carrier", CarrierOptions{Censorship: true}, true},
		{"no posture", CarrierOptions{Front: "203.0.113.7:443"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.o.Relay = relay
			carriers, closeAll, err := OpenCarriers(context.Background(), slog.New(slog.DiscardHandler), tc.o)
			if err != nil {
				t.Fatal(err)
			}
			defer closeAll()
			udp := false
			for _, c := range carriers {
				udp = udp || !c.Fallback
			}
			if udp != tc.wantUDP {
				t.Errorf("UDP carrier opened: %v, want %v (carriers %+v)", udp, tc.wantUDP, carriers)
			}
		})
	}
}

// TestCensorshipUsesOneResolution: the hold-back decision and the stream
// carrier share one lookup of the stream endpoint, so a resolver whose
// answers change between lookups cannot open UDP to the address the
// stream carrier then dials. A failed lookup holds UDP back.
func TestCensorshipUsesOneResolution(t *testing.T) {
	relay := netip.MustParseAddrPort("203.0.113.7:4433")
	answers := []netip.AddrPort{ // first a distinct address, then the relay's
		netip.MustParseAddrPort("198.51.100.9:443"), netip.MustParseAddrPort("203.0.113.7:443"),
	}
	var calls int
	old := resolveEndpoints
	t.Cleanup(func() { resolveEndpoints = old })
	resolveEndpoints = func(context.Context, string) ([]netip.AddrPort, error) {
		a := answers[min(calls, len(answers)-1)]
		calls++
		return []netip.AddrPort{a}, nil
	}
	carriers, closeAll, err := OpenCarriers(context.Background(), slog.New(slog.DiscardHandler), CarrierOptions{
		Relay: relay, Censorship: true, Front: "relay.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	closeAll()
	if calls != 1 {
		t.Errorf("stream endpoint resolved %d times, want once", calls)
	}
	if len(carriers) != 2 { // UDP (the answer was distinct) and the front
		t.Errorf("carriers %+v, want UDP and the front", carriers)
	}

	resolveEndpoints = func(context.Context, string) ([]netip.AddrPort, error) {
		return nil, errors.New("no DNS")
	}
	carriers, closeAll, err = OpenCarriers(context.Background(), slog.New(slog.DiscardHandler), CarrierOptions{
		Relay: relay, Censorship: true, Front: "relay.example:443"})
	if err != nil {
		t.Fatal(err)
	}
	closeAll()
	for _, c := range carriers {
		if !c.Fallback {
			t.Errorf("UDP carrier opened though the stream endpoint did not resolve")
		}
	}
}

// TestOpenCarriersStopsWhenCanceled: ending the context stops a stream
// endpoint lookup at once, rather than after its own timeout, and setup
// returns the context's error instead of opening the remaining carriers.
func TestOpenCarriersStopsWhenCanceled(t *testing.T) {
	old := resolveEndpoints
	t.Cleanup(func() { resolveEndpoints = old })
	started := make(chan struct{}, 2)
	resolveEndpoints = func(ctx context.Context, _ string) ([]netip.AddrPort, error) {
		started <- struct{}{}
		<-ctx.Done()
		return nil, ctx.Err()
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, _, err := OpenCarriers(ctx, slog.New(slog.DiscardHandler), CarrierOptions{
			Relay: netip.MustParseAddrPort("203.0.113.7:4433"), NoUDP: true,
			TLS: "a.example:443", Front: "b.example:443"})
		done <- err
	}()
	<-started
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("OpenCarriers = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("OpenCarriers kept resolving after its context ended")
	}
	if len(started) != 0 {
		t.Error("a second endpoint lookup started after the context ended")
	}
}

// TestServiceGuard: the stream endpoints OpenCarriers resolves are
// learned, and a service subnet holding one is refused (routing it into
// the tunnel would route the carrier through itself); stream carriers
// avoid the subnet accepted now.
func TestServiceGuard(t *testing.T) {
	relay := netip.MustParseAddrPort("203.0.113.7:4433")
	old := resolveEndpoints
	t.Cleanup(func() { resolveEndpoints = old })
	resolveEndpoints = func(context.Context, string) ([]netip.AddrPort, error) {
		return []netip.AddrPort{netip.MustParseAddrPort("10.78.0.9:443"), netip.MustParseAddrPort("198.51.100.9:443")}, nil
	}
	g := &serviceGuard{}
	_, closeAll, err := OpenCarriers(context.Background(), slog.New(slog.DiscardHandler), CarrierOptions{
		Relay: relay, Front: "relay.example:443", guard: g})
	if err != nil {
		t.Fatal(err)
	}
	closeAll()
	if err := g.accept(netip.MustParsePrefix("10.78.0.0/16")); err == nil {
		t.Error("a subnet holding a stream endpoint was accepted")
	}
	if g.routed().IsValid() {
		t.Errorf("routed %v after a refusal", g.routed())
	}
	if err := g.accept(netip.MustParsePrefix("10.79.0.0/16")); err != nil || g.routed() != netip.MustParsePrefix("10.79.0.0/16") {
		t.Errorf("accept: %v, routed %v", err, g.routed())
	}
	if err := g.accept(netip.Prefix{}); err != nil || g.routed().IsValid() {
		t.Errorf("no subnet: %v, routed %v", err, g.routed())
	}
	if (*serviceGuard)(nil).routed().IsValid() || (*serviceGuard)(nil).claimer() != nil {
		t.Error("a nil guard routes a subnet")
	}
}

// TestServiceGuardLateEndpoint: a stream endpoint resolved only when the
// carrier connects (the startup lookup failed) is claimed before it is
// dialed, so a subnet announced afterwards that holds it is refused; and
// once a subnet is accepted, an endpoint in it is refused instead.
func TestServiceGuardLateEndpoint(t *testing.T) {
	g := &serviceGuard{}
	if err := g.claim(netip.MustParseAddr("10.78.0.9")); err != nil {
		t.Fatal(err)
	}
	if err := g.accept(netip.MustParsePrefix("10.78.0.0/16")); err == nil {
		t.Fatal("accepted a subnet holding an endpoint claimed later")
	}
	if err := g.accept(netip.MustParsePrefix("10.79.0.0/16")); err != nil {
		t.Fatal(err)
	}
	if err := g.claim(netip.MustParseAddr("::ffff:10.79.1.2")); err == nil {
		t.Fatal("claimed an endpoint in the accepted subnet")
	}
	if err := g.accept(netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	if err := g.claim(netip.MustParseAddr("10.79.1.2")); err != nil {
		t.Fatalf("no subnet: %v", err)
	}
}

// TestServiceGuardRace: claims and acceptances racing never leave an
// accepted subnet holding a claimed endpoint.
func TestServiceGuardRace(t *testing.T) {
	subnet := netip.MustParsePrefix("10.78.0.0/16")
	for i := range 200 {
		g := &serviceGuard{}
		ep := netip.AddrFrom4([4]byte{10, 78, byte(i), 9})
		var claimErr, acceptErr error
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); claimErr = g.claim(ep) }()
		go func() { defer wg.Done(); acceptErr = g.accept(subnet) }()
		wg.Wait()
		if (claimErr == nil) == (acceptErr == nil) {
			t.Fatalf("claim %v, accept %v: exactly one must win", claimErr, acceptErr)
		}
	}
}

// TestServiceGuardTransition: while the host still routes the previous
// session's subnet (OnNetwork has not yet replaced or removed its
// route), endpoints in both it and the newly accepted subnet are
// refused; the old exclusion lasts until the host confirms, and on a
// refusal the new one goes once the subnet is withdrawn.
func TestServiceGuardTransition(t *testing.T) {
	old, next := netip.MustParsePrefix("10.78.0.0/16"), netip.MustParsePrefix("10.79.0.0/16")
	inOld, inNext := netip.MustParseAddr("10.78.0.9"), netip.MustParseAddr("10.79.0.9")
	refused := func(g *serviceGuard, a netip.Addr) bool {
		t.Helper()
		return g.claim(a) != nil
	}
	g := &serviceGuard{}
	if err := g.accept(old); err != nil {
		t.Fatal(err)
	}
	g.settle(old) // the first session's route is installed

	// A reconnect announces another subnet; its route is not yet set.
	if err := g.accept(next); err != nil {
		t.Fatal(err)
	}
	if !refused(g, inOld) || !refused(g, inNext) {
		t.Fatal("an endpoint in the old or the new subnet was claimed while both are routed")
	}
	g.settle(next) // the host replaced the old route
	if refused(g, inOld) || !refused(g, inNext) {
		t.Fatal("after the replacement: the old subnet still excluded, or the new one not")
	}

	// A session announcing none: the old route stays until removed.
	g = &serviceGuard{}
	g.accept(old)
	g.settle(old)
	if err := g.accept(netip.Prefix{}); err != nil {
		t.Fatal(err)
	}
	if !refused(g, inOld) {
		t.Fatal("claimed into a subnet whose route is not yet removed")
	}
	g.settle(netip.Prefix{})
	if refused(g, inOld) {
		t.Fatal("still excluded after the route was removed")
	}

	// The host refuses the new subnet: it removed both routes, and the
	// new exclusion lasts until the engine withdraws the subnet.
	g = &serviceGuard{}
	g.accept(old)
	g.settle(old)
	g.accept(next)
	g.settle(netip.Prefix{})
	if refused(g, inOld) || !refused(g, inNext) {
		t.Fatal("after a refusal: the old subnet still excluded, or the new one released early")
	}
	g.accept(netip.Prefix{})
	if refused(g, inNext) {
		t.Fatal("still excluded after the subnet was withdrawn")
	}
}
