package tun

import (
	"errors"
	"net/netip"
	"reflect"
	"testing"
)

func TestConfigureDNSAndRestore(t *testing.T) {
	var calls [][]string
	run := func(args ...string) error { calls = append(calls, append([]string(nil), args...)); return nil }
	cleanup, err := configureDNS(run, "arc0", netip.MustParseAddr("10.77.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if err := cleanup(); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"dns", "arc0", "10.77.0.1"}, {"domain", "arc0", "~."}, {"default-route", "arc0", "yes"}, {"revert", "arc0"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("DNS calls: %v", calls)
	}
}
func TestConfigureDNSRollsBackPartialFailure(t *testing.T) {
	var calls []string
	failure := errors.New("resolver service unavailable")
	run := func(args ...string) error {
		calls = append(calls, args[0])
		if args[0] == "domain" {
			return failure
		}
		return nil
	}
	cleanup, err := configureDNS(run, "arc0", netip.MustParseAddr("1.1.1.1"))
	if cleanup != nil || !errors.Is(err, failure) || !reflect.DeepEqual(calls, []string{"dns", "domain", "revert"}) {
		t.Fatalf("partial setup: %v, %v", calls, err)
	}
}
func TestInvalidDNSRejectedBeforeSetup(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "127.0.0.53", "169.254.1.1", "224.0.0.1", "255.255.255.255", "::1", "2001:db8::1"} {
		_, err := configureDNS(func(...string) error { t.Fatal("invalid resolver reached setup"); return nil }, "arc0", netip.MustParseAddr(s))
		if err == nil {
			t.Fatalf("accepted %s", s)
		}
	}
}

func TestDNSReconnectSkipsUnchangedSettingsAndUpdatesInPlace(t *testing.T) {
	var s dnsState
	var calls [][]string
	run := func(args ...string) error { calls = append(calls, append([]string(nil), args...)); return nil }
	first := netip.MustParseAddr("1.1.1.1")
	second := netip.MustParseAddr("9.9.9.9")
	if _, err := s.configure(run, "arc0", first, ""); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if _, err := s.configure(run, "arc0", first, ""); err != nil || len(calls) != 0 {
		t.Fatal("unchanged reconnect touched DNS")
	}
	if _, err := s.configure(run, "arc0", second, ""); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 3 || calls[0][2] != second.String() {
		t.Fatalf("update calls: %v", calls)
	}
	for _, args := range calls {
		if args[0] == "revert" {
			t.Fatal("update reverted DNS")
		}
	}
	calls = nil
	failure := errors.New("new resolver failed")
	failedRun := func(args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		if args[0] == "dns" && args[2] == first.String() {
			return failure
		}
		return nil
	}
	if _, err := s.configure(failedRun, "arc0", first, ""); !errors.Is(err, failure) {
		t.Fatal("expected update failure")
	}
	if s.current != second || len(calls) != 4 || calls[1][2] != second.String() {
		t.Fatalf("old resolver not restored: %v", calls)
	}
	for _, args := range calls {
		if args[0] == "revert" {
			t.Fatal("failed update reverted prior DNS")
		}
	}
}

// TestDNSZone: a zone routes only its names to the link's resolver, not
// the default route, and changing between a zone and every name is a
// change, not a no-op.
func TestDNSZone(t *testing.T) {
	var s dnsState
	var calls [][]string
	run := func(args ...string) error { calls = append(calls, append([]string(nil), args...)); return nil }
	res := netip.MustParseAddr("10.78.0.1")
	if _, err := s.configure(run, "arc0", res, "arc.internal"); err != nil {
		t.Fatal(err)
	}
	want := [][]string{{"dns", "arc0", "10.78.0.1"}, {"domain", "arc0", "~arc.internal"}, {"default-route", "arc0", "no"}}
	if !reflect.DeepEqual(calls, want) {
		t.Fatalf("zone calls: %v", calls)
	}
	calls = nil
	if _, err := s.configure(run, "arc0", res, ""); err != nil || len(calls) != 3 || calls[1][2] != "~." || calls[2][2] != "yes" {
		t.Fatalf("every name after the zone: %v %v", calls, err)
	}
	// A failed change to a zone removes the link's settings, rather than
	// restore a resolver that may be an old tunnel network's.
	calls = nil
	failure := errors.New("failed")
	failing := func(args ...string) error {
		calls = append(calls, append([]string(nil), args...))
		if args[0] == "domain" && args[2] == "~arc.internal" {
			return failure
		}
		return nil
	}
	other := netip.MustParseAddr("10.79.0.1")
	if _, err := s.configure(failing, "arc0", other, "arc.internal"); !errors.Is(err, failure) || errors.Is(err, ErrDNSUnremoved) {
		t.Fatalf("expected failure, removed: %v", err)
	}
	if last := calls[len(calls)-1]; last[0] != "revert" || s.current.IsValid() || s.cleanup != nil {
		t.Fatalf("not removed: %v state %+v", calls, s)
	}
	// And from a zone: the new zone fails, the old one is removed.
	if _, err := s.configure(run, "arc0", res, "arc.internal"); err != nil {
		t.Fatal(err)
	}
	calls = nil
	if _, err := s.configure(failing, "arc0", other, "arc.internal"); !errors.Is(err, failure) {
		t.Fatal("expected failure")
	}
	if last := calls[len(calls)-1]; last[0] != "revert" || s.current.IsValid() {
		t.Fatalf("old zone kept: %v", calls)
	}
}

// TestDNSZoneUnremoved: a zone change whose removal fails too says so,
// and returns the removal to retry, which keeps working until it does.
func TestDNSZoneUnremoved(t *testing.T) {
	var s dnsState
	res := netip.MustParseAddr("10.78.0.1")
	ok := func(...string) error { return nil }
	if _, err := s.configure(ok, "arc0", res, "arc.internal"); err != nil {
		t.Fatal(err)
	}
	broken := true
	failure := errors.New("failed")
	failing := func(args ...string) error {
		if args[0] == "dns" || (args[0] == "revert" && broken) {
			return failure
		}
		return nil
	}
	retry, err := s.configure(failing, "arc0", netip.MustParseAddr("10.79.0.1"), "arc.internal")
	if !errors.Is(err, ErrDNSUnremoved) || retry == nil {
		t.Fatalf("want ErrDNSUnremoved and a retry: %v %v", err, retry != nil)
	}
	if err := retry(); err == nil {
		t.Fatal("removal reported done while still failing")
	}
	broken = false
	if err := retry(); err != nil || s.current.IsValid() || s.cleanup != nil {
		t.Fatalf("retry: %v state %+v", err, s)
	}
	// With nothing before it, a failed zone whose removal fails still
	// hands back the removal.
	broken = true
	if retry, err := s.configure(failing, "arc0", res, "arc.internal"); !errors.Is(err, ErrDNSUnremoved) || retry == nil {
		t.Fatalf("first zone: %v", err)
	}
}
