package session

import (
	"net/netip"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/wire"
)

// TestTunnelResolverOffered: a relay running the private resolver offers
// FeatureTunnelDNS, with or without streams, but only at its tunnel
// network's resolver address, and the session answers there alone.
func TestTunnelResolverOffered(t *testing.T) {
	res := wire.TunnelResolver(lease, 16) // 10.77.255.254
	for _, tc := range []struct {
		name       string
		resolver   netip.Addr
		noStreams  bool
		privateDNS bool
		tunnel     bool
	}{
		{"resolver", res, false, true, true},
		{"without streams", res, true, true, true},
		{"another address", netip.MustParseAddr("10.77.0.9"), false, true, false},
		{"none", netip.Addr{}, false, true, false},
		{"private DNS off", res, false, false, false},
	} {
		rc := defaultRelayConfig()
		rc.PrivateDNS, rc.NoStreams = tc.privateDNS, tc.noStreams
		rc.Authorize = func(c, k []byte, prior *wire.AuthResult) (Authorization, error) {
			a, err := testAuthorizer(c, k, prior)
			a.Resolver = tc.resolver
			return a, err
		}
		n := newNetwork(t, 1, rc, ClientConfig{})
		s := n.establish()
		f := s.Config().Features
		if got := f&wire.FeatureTunnelDNS != 0; got != tc.tunnel {
			t.Errorf("%s: FeatureTunnelDNS %v, want %v", tc.name, got, tc.tunnel)
		}
		if f&wire.RetiredFeatures != 0 {
			t.Errorf("%s: retired features offered: %#x", tc.name, f)
		}
		if got := s.IsResolver(res); got != tc.tunnel {
			t.Errorf("%s: answers at %v: %v, want %v", tc.name, res, got, tc.tunnel)
		}
		if s.IsResolver(netip.Addr{}) || s.IsResolver(netip.MustParseAddr("10.78.0.1")) {
			t.Errorf("%s: answers elsewhere", tc.name)
		}
	}
}

// TestRetiredFeaturesIgnored: a relay from before the service data
// plane's retirement offers its bits, and sends SERVICE_SUBNET after
// AUTH_RESULT: the client becomes active on AUTH_RESULT alone, without
// waiting for the frame, and keeps neither bit.
func TestRetiredFeaturesIgnored(t *testing.T) {
	rc := defaultRelayConfig()
	rc.Authorize = func([]byte, []byte, *wire.AuthResult) (Authorization, error) { return Authorization{}, ErrAuthPending }
	n := newNetwork(t, 520, rc, ClientConfig{})
	if !n.runUntil(10*time.Second, func() bool { return n.client.State() == StateAuthenticating }) {
		t.Fatal("client not authenticating")
	}
	c := n.client
	c.onAuthResult(n.now, wire.AuthResult{IPv4: lease, Prefix4: 16, TunMTU: 1280,
		Features: wire.FeatureStreams | wire.RetiredFeatures})
	if c.State() != StateActive {
		t.Fatal("not active on AUTH_RESULT")
	}
	var es []Established
	for e, ok := c.PollEvent(); ok; e, ok = c.PollEvent() {
		if e, ok := e.(Established); ok {
			es = append(es, e)
		}
	}
	if len(es) != 1 {
		t.Fatalf("%d Established events", len(es))
	}
	if f := es[0].Config.Features; f&wire.RetiredFeatures != 0 || f&wire.FeatureStreams == 0 {
		t.Errorf("features %#x", f)
	}
	// SERVICE_SUBNET's type now parses as an extension, to be ignored.
	f, _, err := wire.ParseFrame(append([]byte{byte(wire.FrameServiceSubnet), 0, 5}, 10, 78, 0, 0, 16))
	if _, ok := f.(wire.Unknown); err != nil || !ok {
		t.Errorf("SERVICE_SUBNET parsed as %T, %v", f, err)
	}
}
