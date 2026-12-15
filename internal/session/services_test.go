package session

import (
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/laneshetron/arc/internal/wire"
)

var testServiceNet = netip.MustParsePrefix("10.78.0.0/16")

func serviceAuthorizer(c, k []byte, prior *wire.AuthResult) (Authorization, error) {
	a, err := testAuthorizer(c, k, prior)
	a.ServiceSubnet = testServiceNet
	return a, err
}

func established(events []ClientEvent) []Established {
	var es []Established
	for _, e := range events {
		if e, ok := e.(Established); ok {
			es = append(es, e)
		}
	}
	return es
}

// TestServiceSubnetAnnounced: a relay with a service subnet announces it
// with FeatureServices, and the client reports it once established, under
// heavy loss both ways (AUTH_RESULT and SERVICE_SUBNET lost, repeated and
// separated by the client's repeated AUTH and retransmission).
func TestServiceSubnetAnnounced(t *testing.T) {
	for seed := uint64(0); seed < 8; seed++ {
		rc := defaultRelayConfig()
		rc.Authorize = serviceAuthorizer
		n := newNetwork(t, 500+seed, rc, ClientConfig{})
		n.up.loss, n.down.loss, n.down.jitter = 0.4, 0.4, 30*time.Millisecond
		s := n.establish()
		es := established(n.clientEvents)
		if len(es) != 1 {
			t.Fatalf("seed %d: %d Established events", seed, len(es))
		}
		if es[0].ServiceSubnet != testServiceNet || es[0].Config.Features&wire.FeatureServices == 0 {
			t.Errorf("seed %d: established with %v, features %#x", seed, es[0].ServiceSubnet, es[0].Config.Features)
		}
		if s.ServiceSubnet() != testServiceNet {
			t.Errorf("seed %d: relay session announced %v", seed, s.ServiceSubnet())
		}
	}
}

// TestServiceSubnetEitherOrder: the client becomes active only once it
// has both AUTH_RESULT with FeatureServices and SERVICE_SUBNET, whichever
// comes first; a repeat changes nothing.
func TestServiceSubnetEitherOrder(t *testing.T) {
	result := wire.AuthResult{IPv4: lease, Prefix4: 16, TunMTU: 1280, Features: wire.FeatureStreams | wire.FeatureServices}
	other := netip.MustParsePrefix("10.79.0.0/16")
	for _, subnetFirst := range []bool{false, true} {
		rc := defaultRelayConfig()
		rc.Authorize = func([]byte, []byte, *wire.AuthResult) (Authorization, error) { return Authorization{}, ErrAuthPending }
		n := newNetwork(t, 510, rc, ClientConfig{})
		if !n.runUntil(10*time.Second, func() bool { return n.client.State() == StateAuthenticating }) {
			t.Fatal("client not authenticating")
		}
		now := n.now
		c := n.client
		if subnetFirst {
			c.onServiceSubnet(now, wire.ServiceSubnet{Prefix: testServiceNet})
			if c.State() != StateAuthenticating {
				t.Fatal("active on SERVICE_SUBNET alone")
			}
			c.onAuthResult(now, result)
		} else {
			c.onAuthResult(now, result)
			if c.State() != StateAuthenticating {
				t.Fatal("active without SERVICE_SUBNET")
			}
			c.onAuthResult(now, result) // a repeat still waits
			if c.State() != StateAuthenticating {
				t.Fatal("active on a repeated AUTH_RESULT")
			}
			c.onServiceSubnet(now, wire.ServiceSubnet{Prefix: testServiceNet})
		}
		if c.State() != StateActive {
			t.Fatalf("subnet first %v: not active", subnetFirst)
		}
		c.onServiceSubnet(now, wire.ServiceSubnet{Prefix: other}) // ignored once active
		c.onAuthResult(now, result)
		var es []Established
		for e, ok := c.PollEvent(); ok; e, ok = c.PollEvent() {
			if e, ok := e.(Established); ok {
				es = append(es, e)
			}
		}
		if len(es) != 1 || es[0].ServiceSubnet != testServiceNet {
			t.Errorf("subnet first %v: established %+v", subnetFirst, es)
		}
	}
}

// TestServiceSubnetAbsent: without FeatureServices (a relay with no
// subnet, or one predating services) the client does not wait, and
// ignores a stray SERVICE_SUBNET; FeatureServices without FeatureStreams
// is not a service subnet either.
func TestServiceSubnetAbsent(t *testing.T) {
	for _, features := range []uint64{wire.FeatureStreams, wire.FeatureServices} {
		rc := defaultRelayConfig()
		rc.Authorize = func([]byte, []byte, *wire.AuthResult) (Authorization, error) { return Authorization{}, ErrAuthPending }
		n := newNetwork(t, 520, rc, ClientConfig{})
		if !n.runUntil(10*time.Second, func() bool { return n.client.State() == StateAuthenticating }) {
			t.Fatal("client not authenticating")
		}
		c := n.client
		c.onServiceSubnet(n.now, wire.ServiceSubnet{Prefix: testServiceNet})
		c.onAuthResult(n.now, wire.AuthResult{IPv4: lease, Prefix4: 16, TunMTU: 1280, Features: features})
		if c.State() != StateActive {
			t.Fatalf("features %#x: not active", features)
		}
		for e, ok := c.PollEvent(); ok; e, ok = c.PollEvent() {
			if e, ok := e.(Established); ok && e.ServiceSubnet.IsValid() {
				t.Errorf("features %#x: established with %v", features, e.ServiceSubnet)
			}
		}
	}

	// A relay without a subnet: no feature, no frame.
	n := newNetwork(t, 521, defaultRelayConfig(), ClientConfig{})
	s := n.establish()
	if es := established(n.clientEvents); len(es) != 1 || es[0].ServiceSubnet.IsValid() || es[0].Config.Features&wire.FeatureServices != 0 {
		t.Errorf("no subnet: established %+v", es)
	}
	if s.ServiceSubnet().IsValid() {
		t.Errorf("no subnet: relay announced %v", s.ServiceSubnet())
	}
}

// TestServiceSubnetNeedsStreams: a relay that declines streams announces
// no service subnet, since its services are unreachable.
func TestServiceSubnetNeedsStreams(t *testing.T) {
	rc := defaultRelayConfig()
	rc.Authorize, rc.NoStreams = serviceAuthorizer, true
	n := newNetwork(t, 530, rc, ClientConfig{})
	s := n.establish()
	if es := established(n.clientEvents); len(es) != 1 || es[0].ServiceSubnet.IsValid() || es[0].Config.Features&wire.FeatureServices != 0 {
		t.Errorf("established %+v", es)
	}
	if s.ServiceSubnet().IsValid() {
		t.Errorf("relay announced %v", s.ServiceSubnet())
	}
}

// TestTunnelResolverOffered: a relay running the private resolver offers
// FeatureTunnelDNS with no service subnet, and without streams, but only
// at its tunnel network's resolver address, never at the service
// subnet's first host (the retired bit 7's resolver), and never sets
// bit 7. The session answers at the address it offered.
func TestTunnelResolverOffered(t *testing.T) {
	res := wire.TunnelResolver(lease, 16) // 10.77.255.254
	for _, tc := range []struct {
		name      string
		subnet    bool
		resolver  netip.Addr
		noStreams bool
		tunnel    bool
	}{
		{"resolver alone", false, res, false, true},
		{"without streams", false, res, true, true},
		{"another address", false, netip.MustParseAddr("10.77.0.9"), false, false},
		{"and the service subnet", true, res, false, true},
		{"the service subnet alone", true, netip.Addr{}, false, false},
	} {
		rc := defaultRelayConfig()
		rc.PrivateDNS, rc.NoStreams = true, tc.noStreams
		rc.Authorize = func(c, k []byte, prior *wire.AuthResult) (Authorization, error) {
			a, err := testAuthorizer(c, k, prior)
			if tc.subnet {
				a.ServiceSubnet = testServiceNet
			}
			a.Resolver = tc.resolver
			return a, err
		}
		n := newNetwork(t, 1, rc, ClientConfig{})
		s := n.establish()
		f := s.Config().Features
		if got := f&wire.FeatureTunnelDNS != 0; got != tc.tunnel {
			t.Errorf("%s: FeatureTunnelDNS %v, want %v", tc.name, got, tc.tunnel)
		}
		if got := s.IsResolver(res); got != tc.tunnel {
			t.Errorf("%s: answers at %v: %v, want %v", tc.name, res, got, tc.tunnel)
		}
		if s.IsResolver(testServiceNet.Addr().Next()) {
			t.Errorf("%s: answers at the subnet's first host", tc.name)
		}
		if f&(1<<7) != 0 {
			t.Errorf("%s: sets the retired bit 7", tc.name)
		}
		if s.IsResolver(netip.Addr{}) {
			t.Errorf("%s: answers at the zero address", tc.name)
		}
		// DNS over TCP: a stream to the resolver's port 53 alone needs no
		// FeatureStreams.
		if got := n.client.ResolverStreamsSupported(); got != tc.tunnel {
			t.Errorf("%s: resolver streams %v, want %v", tc.name, got, tc.tunnel)
		}
		if tc.noStreams {
			if n.client.StreamsSupported() {
				t.Errorf("%s: streams supported", tc.name)
			}
			if _, err := n.client.OpenStream(n.now, netip.AddrPortFrom(res, 80)); !errors.Is(err, ErrStreamsUnsupported) {
				t.Errorf("%s: a stream elsewhere at the resolver: %v", tc.name, err)
			}
			if _, err := n.client.OpenStream(n.now, netip.MustParseAddrPort("192.0.2.1:53")); !errors.Is(err, ErrStreamsUnsupported) {
				t.Errorf("%s: a stream to another resolver: %v", tc.name, err)
			}
			if _, err := n.client.OpenStream(n.now, netip.AddrPortFrom(res, 53)); err != nil {
				t.Errorf("%s: a stream to the resolver: %v", tc.name, err)
			}
		}
	}
}
