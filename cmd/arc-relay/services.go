package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/laneshetron/arc/internal/accounts"
)

// servicesCmd runs an operator command on the service registry
// (service-publication.md §3), which lives in the accounts store: like
// accountsCmd, through a running relay's control socket if one answers,
// else as the writer itself.
func servicesCmd(args []string) error {
	fs := flag.NewFlagSet("services", flag.ExitOnError)
	storeURL := fs.String("store", "", "accounts store, as the relay's accounts.store (used when no relay is running)")
	controlDir := fs.String("control", defaultControlDir, "the relay's control directory (accounts.control)")
	configPath := fs.String("config", defaultConfig, "the relay's configuration file, for its accounts.control and accounts.store when -control and -store are not given")
	port := fs.Uint("port", 0, "add: the service's TCP port at its virtual address")
	provider := fs.String("provider", "", "add, provider: relay, or the key-bound ACCOUNT/DEVICE that provides the service")
	upstream := fs.String("upstream", "", "add, provider: with -provider relay, the exact upstream: tcp:IP:PORT or unix:/PATH")
	devicePort := fs.Uint("device-port", 0, "add, provider: with a device provider, the TCP port at the device's tunnel address (default -port)")
	ttl := fs.Duration("ttl", 0, "add, grant: expire the registration or grant after this long (default never)")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), `usage: arc-relay services [flags] COMMAND
commands:
  list                          the service subnet, capacity, services and grants
  subnet PREFIX                 set the service subnet (only before any service
                                is registered in it)
  add ACCOUNT/NAME              register a service at the subnet's next address;
                                NAME is a lowercase DNS label
                                (-port, -provider, -upstream or -device-port, -ttl)
  remove ACCOUNT/NAME           delete a service and its grants; its name and
                                address are never reused
  provider ACCOUNT/NAME         assign the service's provider (-provider,
                                -upstream or -device-port), as after its device was
                                revoked; closes its connections
  grant ACCOUNT/NAME PRINCIPAL  let ACCOUNT/DEVICE (key-bound), or every
                                key-bound device of ACCOUNT, connect (-ttl)
  ungrant ACCOUNT/NAME PRINCIPAL
flags:`)
		fs.PrintDefaults()
	}
	var rest []string
	for len(args) > 0 {
		fs.Parse(args)
		args = fs.Args()
		if len(args) > 0 {
			rest = append(rest, args[0])
			args = args[1:]
		}
	}
	if len(rest) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	if err := operatorConfig(fs, *configPath, controlDir, storeURL); err != nil {
		return err
	}
	if *port > 65535 {
		return fmt.Errorf("-port %d: at most 65535", *port)
	}
	if *devicePort > 65535 {
		return fmt.Errorf("-device-port %d: at most 65535", *devicePort)
	}
	if *upstream != "" && *devicePort != 0 {
		return fmt.Errorf("give -upstream (relay provider) or -device-port (device provider), not both")
	}
	target := *upstream
	if *devicePort != 0 {
		target = fmt.Sprintf("port:%d", *devicePort)
	}
	req := accounts.Request{Op: "service-" + rest[0], Args: rest[1:],
		Service: &accounts.ServiceRequest{Port: uint16(*port), Provider: *provider, Target: target, TTL: *ttl}}
	return runRequest(accounts.Control{Dir: *controlDir}, *storeURL, req)
}
