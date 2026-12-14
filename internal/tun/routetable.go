package tun

import (
	"bufio"
	"bytes"
	"net/netip"
	"strconv"
	"strings"
)

// hostRoute is one IPv4 route of the host's routing table.
type hostRoute struct {
	Dst   netip.Prefix
	Iface string
}

// parseNetstatRoutes reads the IPv4 routes from the output of BSD
// `netstat -rn -f inet`, skipping default routes and lines it cannot
// read. netstat abbreviates destinations: "10" is 10.0.0.0/8,
// "192.168.1" 192.168.1.0/24, "10.78/16" 10.78.0.0/16, and a full
// address without a length is a host route.
func parseNetstatRoutes(out []byte) []hostRoute {
	var routes []hostRoute
	netif := -1
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		if f[0] == "Destination" {
			netif = -1
			for i, h := range f {
				if h == "Netif" {
					netif = i
				}
			}
			continue
		}
		if netif < 0 || len(f) <= netif || f[0] == "default" {
			continue
		}
		if p, ok := parseNetstatDst(f[0]); ok && p.Bits() > 0 {
			routes = append(routes, hostRoute{Dst: p, Iface: f[netif]})
		}
	}
	return routes
}

func parseNetstatDst(s string) (netip.Prefix, bool) {
	s, _, _ = strings.Cut(s, "%")
	addr, length, explicit := strings.Cut(s, "/")
	octets := strings.Split(addr, ".")
	if len(octets) > 4 {
		return netip.Prefix{}, false
	}
	var a [4]byte
	for i, o := range octets {
		n, err := strconv.ParseUint(o, 10, 8)
		if err != nil {
			return netip.Prefix{}, false
		}
		a[i] = byte(n)
	}
	bits := 8 * len(octets)
	if explicit {
		n, err := strconv.Atoi(length)
		if err != nil || n < 0 || n > 32 {
			return netip.Prefix{}, false
		}
		bits = n
	}
	p := netip.PrefixFrom(netip.AddrFrom4(a), bits)
	return p.Masked(), p.IsValid()
}

// overlappingRoute is the first route of routes overlapping p that is
// not through the interface own, or false if there is none.
func overlappingRoute(routes []hostRoute, p netip.Prefix, own string) (hostRoute, bool) {
	for _, r := range routes {
		if r.Iface != own && r.Dst.Overlaps(p) {
			return r, true
		}
	}
	return hostRoute{}, false
}
