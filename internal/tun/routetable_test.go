package tun

import (
	"net/netip"
	"strings"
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
	routes, err := parseNetstatRoutes([]byte(netstatSample))
	if err != nil {
		t.Fatal(err)
	}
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
	routes, err := parseNetstatRoutes([]byte(netstatSample))
	if err != nil {
		t.Fatal(err)
	}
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

// TestParseNetstatRoutesFailsClosed: output it cannot fully read is an
// error, since a row it skipped could be the route a service subnet
// would shadow.
func TestParseNetstatRoutesFailsClosed(t *testing.T) {
	header := "Routing tables\n\nInternet:\nDestination        Gateway            Flags               Netif Expire\n"
	for name, out := range map[string]string{
		"empty":                "",
		"no header":            "Routing tables\n\nInternet:\n",
		"rows without header":  "10                 10.8.0.1           UGSc                utun3\n",
		"unknown preamble":     "Something else\n" + header,
		"header without Netif": "Destination Gateway Flags Refs Use\n10 10.8.0.1 UGSc 1 0\n",
		"truncated row":        header + "10                 10.8.0.1\n",
		"bad destination":      header + "10.x/8             10.8.0.1           UGSc                utun3\n",
		"bad length":           header + "10.78/40           10.8.0.1           UGSc                utun3\n",
		"too many octets":      header + "10.78.0.0.1        10.8.0.1           UGSc                utun3\n",
		"another family":       header + "default            192.168.1.1        UGScg                 en0\n\nInternet6:\n",
		"second header":        header + header,
		"overlong line":        header + strings.Repeat("1", 70000) + "\n",
	} {
		if routes, err := parseNetstatRoutes([]byte(out)); err == nil {
			t.Errorf("%s: read %v, want an error", name, routes)
		}
	}
	if _, err := parseNetstatRoutes([]byte(header)); err != nil {
		t.Errorf("a table with no routes: %v", err)
	}
}
