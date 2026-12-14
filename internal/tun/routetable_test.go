package tun

import (
	"net/netip"
	"testing"
)

// A macOS routing table, with another VPN (utun3) routing 10/8 and the
// LAN on en0.
const netstatSample = `Routing tables

Internet:
Destination        Gateway            Flags               Netif Expire
default            192.168.1.1        UGScg                 en0       
default            link#20            UCSIg               utun7       
0/1                link#20            UCS                 utun7       
10                 10.8.0.1           UGSc                utun3       
10.8.0.1           10.8.0.1           UH                  utun3       
127                127.0.0.1          UCS                   lo0       
127.0.0.1          127.0.0.1          UH                    lo0       
169.254            link#6             UCS                   en0      !
172.20.4/22        link#6             UCS                   en0      !
192.168.1          link#6             UCS                   en0      !
192.168.1.1/32     link#6             UCS                   en0      !
192.168.1.1        a0:b1:c2:d3:e4:f5  UHLWIir               en0   1197
224.0.0/4          link#6             UmCS                  en0      !
255.255.255.255/32 link#6             UCS                   en0      !
`

func TestParseNetstatRoutes(t *testing.T) {
	routes := parseNetstatRoutes([]byte(netstatSample))
	got := map[string]string{}
	for _, r := range routes {
		got[r.Dst.String()] = r.Iface
	}
	for dst, iface := range map[string]string{
		"0.0.0.0/1": "utun7", "10.0.0.0/8": "utun3", "10.8.0.1/32": "utun3", "127.0.0.0/8": "lo0",
		"169.254.0.0/16": "en0", "172.20.4.0/22": "en0", "192.168.1.0/24": "en0", "192.168.1.1/32": "en0",
		"224.0.0.0/4": "en0", "255.255.255.255/32": "en0",
	} {
		if got[dst] != iface {
			t.Errorf("%s: interface %q, want %q", dst, got[dst], iface)
		}
	}
	for _, r := range routes {
		if r.Dst.Bits() == 0 {
			t.Errorf("kept the default route %v via %s", r.Dst, r.Iface)
		}
	}
}

// TestOverlappingRoute: a service subnet is refused when a route through
// another interface covers it, lies inside it or equals it, and allowed
// when it is disjoint from every such route; routes through the tunnel
// itself (its full-tunnel halves) and default routes do not count.
func TestOverlappingRoute(t *testing.T) {
	routes := parseNetstatRoutes([]byte(netstatSample))
	for subnet, want := range map[string]string{
		"10.78.0.0/16":   "10.0.0.0/8",     // covered by another VPN's route
		"172.20.0.0/16":  "172.20.4.0/22",  // holds a LAN route
		"192.168.1.0/24": "192.168.1.0/24", // the LAN itself
		"192.168.1.0/30": "192.168.1.0/24", // inside the LAN
		"172.21.0.0/16":  "",               // disjoint
		"100.64.0.0/10":  "",
	} {
		r, ok := overlappingRoute(routes, netip.MustParsePrefix(subnet), "utun7")
		if ok != (want != "") || (ok && r.Dst.String() != want) {
			t.Errorf("%s: overlaps %v (%v), want %q", subnet, r.Dst, ok, want)
		}
	}
}
