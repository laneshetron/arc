package diag

import (
	"bytes"
	"fmt"
	"io"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// gate is a writer that blocks every write until opened, like a terminal
// or pipe whose reader has stopped reading.
type gate struct {
	open chan struct{}
	mu   sync.Mutex
	buf  bytes.Buffer
}

func newGate() *gate { return &gate{open: make(chan struct{})} }

func (g *gate) Write(p []byte) (int, error) {
	<-g.open
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

func (g *gate) String() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.String()
}

// within fails the test if f does not return within d.
func within(t *testing.T, d time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { f(); close(done) }()
	select {
	case <-done:
	case <-time.After(d):
		t.Fatalf("%s blocked for more than %v", what, d)
	}
}

func TestConsoleNeverBlocksOnAStalledReader(t *testing.T) {
	g := newGate()
	c := NewConsole(g, 1000)
	line := strings.Repeat("x", 99) + "\n" // 100 bytes
	within(t, 2*time.Second, "writes to a stalled reader", func() {
		for i := 0; i < 1000; i++ {
			if n, err := c.Write([]byte(line)); n != len(line) || err != nil {
				t.Errorf("Write = %d, %v", n, err)
			}
		}
	})
	if c.Dropped() == 0 {
		t.Fatal("nothing dropped although 100 KB went to a 1 KB buffer nobody read")
	}
	close(g.open) // the reader catches up
	within(t, 2*time.Second, "Close after the reader caught up", func() { c.Close(time.Second) })
	out := g.String()
	if !strings.Contains(out, "arc: dropped ") {
		t.Fatalf("no report of dropped lines in %q", out[:min(len(out), 200)])
	}
	if c.Dropped() != 0 {
		t.Errorf("Dropped = %d after the report", c.Dropped())
	}
	// Whole lines only: every line is either the report or intact.
	for _, l := range strings.Split(strings.TrimSuffix(out, "\n"), "\n") {
		if l != line[:99] && !strings.HasPrefix(l, "arc: dropped ") {
			t.Fatalf("cut or garbled line %q", l)
		}
	}
}

func TestConsoleReportsDropsBeforeLaterLines(t *testing.T) {
	g := newGate()
	c := NewConsole(g, 10)
	c.Write([]byte("first\n")) // taken by the drain goroutine, which then blocks
	time.Sleep(50 * time.Millisecond)
	c.Write([]byte("second\n")) // queued: 7 of 10 bytes
	c.Write([]byte("third\n"))  // does not fit: dropped
	close(g.open)
	c.Close(time.Second)
	want := "first\narc: dropped 1 log lines: nothing read this output while its buffer was full\nsecond\n"
	if got := g.String(); got != want {
		t.Fatalf("output %q, want %q", got, want)
	}
}

type failing struct{ writes int }

func (f *failing) Write(p []byte) (int, error) {
	f.writes++
	return 0, fmt.Errorf("write /dev/stderr: %w", syscall.EPIPE)
}

func TestConsoleDiscardsAfterTheReaderIsGone(t *testing.T) {
	f := &failing{}
	c := NewConsole(f, 0)
	c.Write([]byte("one\n"))
	time.Sleep(50 * time.Millisecond)
	for i := 0; i < 100; i++ {
		if _, err := c.Write([]byte("more\n")); err != nil {
			t.Fatalf("Write returned %v; the caller must never see the reader's failure", err)
		}
	}
	c.Close(time.Second)
	if f.writes != 1 {
		t.Fatalf("%d writes reached a writer that failed on the first", f.writes)
	}
}

func TestConsoleCloseFlushes(t *testing.T) {
	var buf bytes.Buffer
	c := NewConsole(&buf, 0)
	for i := 0; i < 100; i++ {
		fmt.Fprintf(c, "line %d\n", i)
	}
	c.Close(time.Second)
	if n := strings.Count(buf.String(), "\n"); n != 100 {
		t.Fatalf("%d lines written before Close returned, want 100", n)
	}
	if _, err := c.Write([]byte("late\n")); err != nil || strings.Contains(buf.String(), "late") {
		t.Fatalf("write after Close: err %v, output has it: %v", err, strings.Contains(buf.String(), "late"))
	}
}

func TestConsoleCloseGivesUpOnAStalledReader(t *testing.T) {
	c := NewConsole(newGate(), 0)
	c.Write([]byte("never read\n"))
	start := time.Now()
	c.Close(100 * time.Millisecond)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v with a 100ms timeout", d)
	}
}

var _ io.Writer = (*Console)(nil)
