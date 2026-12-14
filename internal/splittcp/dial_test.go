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

	// Close ends a dial in progress, and every connection: its session
	// ended, so nothing more of them would arrive. Nothing is dialed
	// after it, not even a SYN.
	a, err := d.Dial(ctx, dst)
	if err != nil {
		t.Fatal(err)
	}
	quietDev, err := NewDialer(src, 1280)
	if err != nil {
		t.Fatal(err)
	}
	dialErr := make(chan error, 1)
	go func() {
		_, err := quietDev.Dial(ctx, netip.MustParseAddrPort("10.77.0.11:22"))
		dialErr <- err
	}()
	if syn, err := quietDev.ReadOutbound(ctx, 1); err != nil {
		t.Fatal(err)
	} else if _, isSyn, ok := TCPFlow(syn[0]); !ok || !isSyn {
		t.Fatalf("the dial sent %x, not a SYN", syn[0])
	}
	quietDev.Close()
	select {
	case err := <-dialErr:
		if err == nil {
			t.Error("a closed dialer's dial connected")
		}
	case <-time.After(5 * time.Second):
		t.Error("Close left a dial in progress")
	}
	if _, err := quietDev.Dial(ctx, dst); !errors.Is(err, ErrDialerClosed) {
		t.Errorf("dial after Close: %v", err)
	}
	if pkts, err := quietDev.ReadOutbound(ctx, 1); err == nil {
		t.Errorf("a closed dialer sent %d packets", len(pkts))
	}
	d.Close()
	a.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := a.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Errorf("read after Close: %v, want a reset", err)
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
