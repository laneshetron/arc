package session

import (
	"errors"
	"net/netip"
	"testing"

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
		if f&(1<<6|1<<7) != 0 {
			t.Errorf("%s: retired features offered: %#x", tc.name, f)
		}
		if got := s.IsResolver(res); got != tc.tunnel {
			t.Errorf("%s: answers at %v: %v, want %v", tc.name, res, got, tc.tunnel)
		}
		if s.IsResolver(netip.Addr{}) || s.IsResolver(netip.MustParseAddr("10.78.0.1")) {
			t.Errorf("%s: answers elsewhere", tc.name)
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
			for _, dst := range []netip.AddrPort{netip.AddrPortFrom(res, 80), netip.MustParseAddrPort("192.0.2.1:53")} {
				if _, err := n.client.OpenStream(n.now, dst); !errors.Is(err, ErrStreamsUnsupported) {
					t.Errorf("%s: a stream to %v: %v", tc.name, dst, err)
				}
			}
			if _, err := n.client.OpenStream(n.now, netip.AddrPortFrom(res, 53)); err != nil {
				t.Errorf("%s: a stream to the resolver: %v", tc.name, err)
			}
		}
	}
}
