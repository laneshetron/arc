package tun

import (
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"time"
)

// ConfigureDNS requires systemd-resolved. Hosts using another resolver
// manager must configure their resolver explicitly with -dns-mode manual.
func (d *Device) ConfigureDNS(addr netip.Addr) (func() error, error) {
	return d.configureDNS(addr, "")
}

// ConfigureZone routes names under zone alone to the resolver at addr,
// through the tunnel (split DNS), leaving every other name to the host's
// resolvers. It requires systemd-resolved, and replaces ConfigureDNS's
// settings: on one link, resolved has one list of servers. A failed
// change removes the link's settings rather than restore the earlier
// zone's; if that fails, the error wraps ErrDNSUnremoved and the
// function to retry it is returned. Where resolved does not manage the
// link, nothing is installed and the error does not wrap it.
func (d *Device) ConfigureZone(zone string, addr netip.Addr) (func() error, error) {
	return d.configureDNS(addr, zone)
}

func (d *Device) configureDNS(addr netip.Addr, zone string) (func() error, error) {
	if err := ValidateDNS(addr); err != nil {
		return nil, err
	}
	if addr == d.dns.current && zone == d.dns.zone {
		return d.dns.cleanup, nil
	}
	path, err := exec.LookPath("resolvectl")
	if err != nil {
		return nil, fmt.Errorf("tun: resolvectl is required for managed DNS (or use -dns-mode manual -dns ADDRESS): %w", err)
	}
	run := func(args ...string) error {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, path, args...).CombinedOutput()
		if err != nil {
			return fmt.Errorf("resolvectl %v: %w: %s", args, err, out)
		}
		return nil
	}
	// With nothing of ours installed, first ask whether resolved manages
	// this link at all (resolvectl without a running resolved, a system
	// bus or the link in its namespace): if not, no setting can have been
	// made, and the error says so plainly instead of claiming settings
	// that could not be removed.
	if d.dns.cleanup == nil {
		if err := run("status", d.name); err != nil {
			return nil, fmt.Errorf("tun: systemd-resolved does not manage %s (or use -dns-mode manual -dns ADDRESS): %w", d.name, err)
		}
	}
	return d.dns.configure(run, d.name, addr, zone)
}
