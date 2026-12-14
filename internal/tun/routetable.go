package tun

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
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
// `netstat -rn -f inet`, skipping default routes. netstat abbreviates
// destinations: "10" is 10.0.0.0/8, "192.168.1" 192.168.1.0/24,
// "10.78/16" 10.78.0.0/16, and a full address without a length is a
// host route. The table decides whether a route may be installed, so it
// is read strictly: anything it does not recognize (a line before the
// header other than the titles, a row without an interface or with a
// destination it cannot parse, another address family's section, no
// header at all) is an error, not a line to skip.
func parseNetstatRoutes(out []byte) ([]hostRoute, error) {
	var routes []hostRoute
	netif := -1
	sc := bufio.NewScanner(bytes.NewReader(out))
	for line := 1; sc.Scan(); line++ {
		text := strings.TrimSpace(sc.Text())
		f := strings.Fields(text)
		switch {
		case len(f) == 0:
			continue
		case netif < 0 && (text == "Routing tables" || text == "Internet:"):
			continue
		case f[0] == "Destination":
			if netif >= 0 {
				return nil, fmt.Errorf("netstat line %d: a second header", line)
			}
			for i, h := range f {
				if h == "Netif" {
					netif = i
				}
			}
			if netif < 1 {
				return nil, fmt.Errorf("netstat line %d: no Netif column in %q", line, text)
			}
			continue
		case netif < 0:
			return nil, fmt.Errorf("netstat line %d: %q before the header", line, text)
		case len(f) <= netif:
			return nil, fmt.Errorf("netstat line %d: no interface in %q", line, text)
		case f[0] == "default":
			continue
		}
		p, ok := parseNetstatDst(f[0])
		if !ok {
			return nil, fmt.Errorf("netstat line %d: unreadable destination %q", line, f[0])
		}
		if p.Bits() > 0 {
			routes = append(routes, hostRoute{Dst: p, Iface: f[netif]})
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("reading netstat: %w", err)
	}
	if netif < 0 {
		return nil, errors.New("netstat printed no routing table header")
	}
	return routes, nil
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
