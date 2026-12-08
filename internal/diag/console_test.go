package diag

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// gate is a writer that blocks every write until opened, like a terminal
// or pipe whose reader has stopped reading. entered receives once per
// write as it starts, so a test knows the drain goroutine is inside it.
type gate struct {
	entered chan struct{}
	open    chan struct{}
	closed  atomic.Bool // Close was called on it
	mu      sync.Mutex
	buf     bytes.Buffer
}

func newGate() *gate {
	return &gate{entered: make(chan struct{}, 1<<16), open: make(chan struct{})}
}

func (g *gate) Write(p []byte) (int, error) {
	g.entered <- struct{}{}
	<-g.open
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

func (g *gate) Close() error { g.closed.Store(true); return nil }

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

func waitEntered(t *testing.T, g *gate) {
	t.Helper()
	select {
	case <-g.entered:
	case <-time.After(5 * time.Second):
		t.Fatal("the console never wrote to the underlying writer")
	}
}

var dropLine = regexp.MustCompile(`^arc: dropped (\d+) log lines: nothing read this output while its buffer was full$`)

func TestConsoleNeverBlocksOnAStalledReader(t *testing.T) {
	const ring, sent = 8, 1000
	g := newGate()
	c := NewConsole(g, ring)
	c.Write([]byte("rec 0\n"))
	waitEntered(t, g) // the drain goroutine holds rec 0, blocked
	within(t, 2*time.Second, "writes to a stalled reader", func() {
		for i := 1; i <= sent; i++ {
			line := fmt.Sprintf("rec %d\n", i)
			if n, err := c.Write([]byte(line)); n != len(line) || err != nil {
				t.Errorf("Write = %d, %v", n, err)
			}
		}
	})
	close(g.open) // the reader catches up
	within(t, 5*time.Second, "Close after the reader caught up", func() { c.Close(5 * time.Second) })

	// rec 0, then the report of the gap, then the newest records, in
	// order and contiguous through the last one sent.
	lines := strings.Split(strings.TrimSuffix(g.String(), "\n"), "\n")
	if len(lines) < 3 || lines[0] != "rec 0" {
		t.Fatalf("output starts %q", lines[:min(len(lines), 3)])
	}
	m := dropLine.FindStringSubmatch(lines[1])
	if m == nil {
		t.Fatalf("line after rec 0 is %q, want the drop report", lines[1])
	}
	dropped, _ := strconv.Atoi(m[1])
	kept := lines[2:]
	if dropped+len(kept) != sent {
		t.Fatalf("dropped %d + kept %d = %d, want %d sent after rec 0", dropped, len(kept), dropped+len(kept), sent)
	}
	if len(kept) > ring {
		t.Fatalf("kept %d records with a ring of %d", len(kept), ring)
	}
	for i, l := range kept {
		if want := fmt.Sprintf("rec %d", dropped+1+i); l != want {
			t.Fatalf("kept record %d is %q, want %q", i, l, want)
		}
	}
	if g.closed.Load() {
		t.Error("Close closed the underlying writer")
	}
}

// failing returns EPIPE, like stderr after its reader has gone.
type failing struct {
	entered chan struct{}
	writes  atomic.Int32
}

func (f *failing) Write(p []byte) (int, error) {
	f.writes.Add(1)
	f.entered <- struct{}{}
	return 0, fmt.Errorf("write /dev/stderr: %w", syscall.EPIPE)
}

func TestConsoleDiscardsAfterTheReaderIsGone(t *testing.T) {
	f := &failing{entered: make(chan struct{}, 1<<10)}
	c := NewConsole(f, 0)
	c.Write([]byte("one\n"))
	<-f.entered // the write failed; the console marks itself failed before reading on
	for i := 0; i < 100; i++ {
		if _, err := c.Write([]byte("more\n")); err != nil {
			t.Fatalf("Write returned %v; the caller must never see the reader's failure", err)
		}
	}
	c.Close(5 * time.Second)
	if n := f.writes.Load(); n != 1 {
		t.Fatalf("%d writes reached a writer that failed on the first", n)
	}
}

func TestConsoleCloseFlushes(t *testing.T) {
	var buf bytes.Buffer
	c := NewConsole(&buf, 0)
	for i := 0; i < 100; i++ {
		fmt.Fprintf(c, "line %d\n", i)
	}
	c.Close(5 * time.Second)
	if n := strings.Count(buf.String(), "\n"); n != 100 {
		t.Fatalf("%d lines written before Close returned, want 100", n)
	}
}

func TestConsoleCloseGivesUpOnAStalledReader(t *testing.T) {
	g := newGate()
	t.Cleanup(func() { close(g.open) }) // release the drain goroutine
	c := NewConsole(g, 0)
	c.Write([]byte("never read\n"))
	waitEntered(t, g)
	start := time.Now()
	c.Close(100 * time.Millisecond)
	if d := time.Since(start); d > time.Second {
		t.Fatalf("Close took %v with a 100ms timeout", d)
	}
}

func TestConsoleDiscardsWritesAfterClose(t *testing.T) {
	var buf bytes.Buffer
	c := NewConsole(&buf, 0)
	c.Write([]byte("before\n"))
	c.Close(5 * time.Second)
	c.Write([]byte("after\n"))
	c.StdLog().Write([]byte("after std\n"))
	time.Sleep(3 * consolePoll) // were it queued, a drain would have had time
	if got := buf.String(); got != "before\n" {
		t.Fatalf("output %q, want only the record written before Close", got)
	}
}

func TestConsoleDiscardsWritesAfterATimedOutClose(t *testing.T) {
	g := newGate()
	c := NewConsole(g, 0)
	c.Write([]byte("before\n"))
	waitEntered(t, g)
	c.Close(50 * time.Millisecond) // times out: the drain is stuck in "before"
	c.Write([]byte("after\n"))
	close(g.open) // the reader resumes
	c.d.Close()   // wait for the drain to finish
	if got := g.String(); got != "before\n" {
		t.Fatalf("output %q, want only the record written before Close", got)
	}
}

func TestConsoleStdLogNeverBlocks(t *testing.T) {
	g := newGate()
	t.Cleanup(func() { close(g.open) })
	c := NewConsole(g, 0)
	l := log.New(c.StdLog(), "", 0)
	within(t, 2*time.Second, "standard-log lines to a stalled reader", func() {
		for i := 0; i < 10000; i++ {
			l.Printf("std %d", i)
		}
	})
}

// Writers racing the drain for a slot make diode log a collision through
// the standard log package. With its output on StdLog, no writer blocks
// even while the reader is stalled.
func TestConsoleCollisionsDoNotBlock(t *testing.T) {
	g := newGate()
	t.Cleanup(func() { close(g.open) })
	c := NewConsole(g, 4)
	prev := log.Writer()
	log.SetOutput(c.StdLog())
	t.Cleanup(func() { log.SetOutput(prev) })
	within(t, 10*time.Second, "concurrent writes to a stalled console", func() {
		var wg sync.WaitGroup
		for w := 0; w < 8; w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for i := 0; i < 20000; i++ {
					c.Write([]byte("x\n"))
				}
			}()
		}
		wg.Wait()
	})
}

var _ io.Writer = (*Console)(nil)
