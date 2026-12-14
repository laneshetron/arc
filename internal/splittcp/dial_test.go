package splittcp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"
)

// pump moves a stack's outbound packets into another, until ctx ends.
func pump(ctx context.Context, from func(context.Context, int) ([][]byte, error), to func([]byte)) {
	for {
		pkts, err := from(ctx, 64)
		if err != nil {
			return
		}
		for _, p := range pkts {
			to(p)
		}
	}
}

// TestDialer connects a Dialer to a "device" (a Stack accepting any
// connection, standing in for the device's host), carries bytes both
// ways, and aborts the device's connections.
func TestDialer(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	src := netip.MustParseAddr("10.77.255.254")
	d, err := NewDialer(src, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if d.Addr() != src {
		t.Errorf("addr %v", d.Addr())
	}
	device, err := New(1280)
	if err != nil {
		t.Fatal(err)
	}
	defer device.Close()
	go pump(ctx, d.ReadOutbound, device.Inject)
	go pump(ctx, device.ReadOutbound, d.Inject)
	go func() { // the device's service: an echo
		for {
			select {
			case c := <-device.Accept():
				go func() {
					io.Copy(c, c)
					c.CloseWrite()
				}()
			case <-ctx.Done():
				return
			}
		}
	}()

	dst := netip.MustParseAddrPort("10.77.0.9:22")
	c, err := d.Dial(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	if c.Dst != dst || c.Src.Addr() != src || c.Src.Port() == 0 {
		t.Errorf("conn %v -> %v", c.Src, c.Dst)
	}
	msg := bytes.Repeat([]byte("device service "), 20_000)
	go func() {
		c.Write(msg)
		c.CloseWrite()
	}()
	got, err := io.ReadAll(c)
	if err != nil || !bytes.Equal(got, msg) {
		t.Fatalf("echoed %d of %d bytes: %v", len(got), len(msg), err)
	}
	c.Close()

	// AbortTo resets what is open to the address, and only that.
	a, err := d.Dial(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	other, err := d.Dial(ctx, netip.MustParseAddrPort("10.77.0.10:22"))
	if err != nil {
		t.Fatal(err)
	}
	d.AbortTo(dst.Addr())
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("read after AbortTo: %v, want a reset", err)
	}
	if _, err := other.Write([]byte("x")); err != nil {
		t.Errorf("another address's connection: %v", err)
	}
	other.Close()

	// AbortTo ends a dial in progress to the address: nothing answers
	// it, and the address may be another device's next.
	silent := netip.MustParseAddrPort("10.77.0.11:22")
	quietDev, err := NewDialer(src, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer quietDev.Close()
	dialErr := make(chan error, 1)
	go func() {
		_, err := quietDev.Dial(ctx, silent)
		dialErr <- err
	}()
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		quietDev.mu.Lock()
		n := len(quietDev.conns[silent.Addr()])
		quietDev.mu.Unlock()
		if n == 1 {
			break
		}
		if time.Since(start) > 5*time.Second {
			t.Fatal("the dial never started")
		}
	}
	quietDev.AbortTo(silent.Addr())
	select {
	case err := <-dialErr:
		if err == nil {
			t.Error("an aborted dial connected")
		}
	case <-time.After(5 * time.Second):
		t.Error("AbortTo left a dial in progress")
	}

	// Nothing answers: the dial ends with its context.
	quiet, err := NewDialer(src, 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer quiet.Close()
	short, done := context.WithTimeout(ctx, 200*time.Millisecond)
	defer done()
	if _, err := quiet.Dial(short, dst); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("unanswered dial: %v", err)
	}
	if _, err := quiet.Dial(ctx, netip.MustParseAddrPort("10.77.0.9:0")); err == nil {
		t.Error("dialed port 0")
	}
}
