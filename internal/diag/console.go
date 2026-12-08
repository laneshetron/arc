package diag

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// DefaultConsoleBuffer is how much log output a Console holds for a slow
// reader: hours of -status lines, a few seconds of a burst.
const DefaultConsoleBuffer = 1 << 20

// Console is an io.Writer for log output (stderr) that never blocks its
// caller. The client logs from its event loop, and a write to a terminal
// or pipe nobody reads blocks once the kernel's buffer is full: an agent
// that reads a terminal every few minutes, or Ctrl-S, would stop the
// tunnel with it. Console queues writes for a goroutine that drains them
// to the underlying writer, drops what does not fit, and reports how much
// it dropped once output flows again. After the underlying writer fails
// (its reader gone: EPIPE), Console discards everything.
type Console struct {
	w   io.Writer
	max int

	mu      sync.Mutex
	queue   [][]byte
	queued  int  // bytes in queue
	dropped int  // writes dropped since the last report
	failed  bool // the underlying writer failed; discard
	closed  bool
	wake    chan struct{}
	done    chan struct{}
}

// NewConsole starts a Console writing to w and holding at most max bytes
// (DefaultConsoleBuffer if max <= 0).
func NewConsole(w io.Writer, max int) *Console {
	if max <= 0 {
		max = DefaultConsoleBuffer
	}
	c := &Console{w: w, max: max, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go c.drain()
	return c
}

// Write queues a copy of p and returns at once. A write that does not fit
// is dropped whole (slog writes one record per call, so no line is cut).
func (c *Console) Write(p []byte) (int, error) {
	c.mu.Lock()
	switch {
	case c.failed || c.closed:
	case c.queued+len(p) > c.max:
		c.dropped++
	default:
		c.queue = append(c.queue, append([]byte(nil), p...))
		c.queued += len(p)
	}
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	return len(p), nil
}

// Dropped reports how many writes were dropped and not yet reported.
func (c *Console) Dropped() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.dropped
}

func (c *Console) drain() {
	defer close(c.done)
	for {
		c.mu.Lock()
		for len(c.queue) == 0 && c.dropped == 0 && !c.closed {
			c.mu.Unlock()
			<-c.wake
			c.mu.Lock()
		}
		if len(c.queue) == 0 && c.dropped == 0 { // closed and drained
			c.mu.Unlock()
			return
		}
		batch, dropped := c.queue, c.dropped
		c.queue, c.queued, c.dropped = nil, 0, 0
		c.mu.Unlock()

		var err error
		// Reported ahead of the batch, so the reader learns of the gap
		// before the lines that follow it.
		if dropped > 0 {
			_, err = fmt.Fprintf(c.w, "arc: dropped %d log lines: nothing read this output while its buffer was full\n", dropped)
		}
		for _, b := range batch {
			if err != nil {
				break
			}
			_, err = c.w.Write(b)
		}
		if err != nil {
			c.mu.Lock()
			c.failed, c.queue, c.queued, c.dropped = true, nil, 0, 0
			c.mu.Unlock()
		}
	}
}

// Close stops accepting writes and waits up to timeout for what is queued
// to be written, so a final error reaches a reader that is keeping up
// without letting one that is not hold up exit.
func (c *Console) Close(timeout time.Duration) {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	select {
	case c.wake <- struct{}{}:
	default:
	}
	select {
	case <-c.done:
	case <-time.After(timeout):
	}
}
