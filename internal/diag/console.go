package diag

import (
	"fmt"
	"io"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/diode"
)

// DefaultConsoleRecords is how many log records a Console holds for a slow
// reader: over an hour of -status lines, a few seconds of a burst. The
// bound is in records, not bytes: the client's records are single slog
// lines, well under 1 KB, so this is about 1 MB at worst.
const DefaultConsoleRecords = 4096

// consolePoll is how often an idle Console looks for new records. Polling
// rather than diode's waiter, whose Set can broadcast between the reader's
// empty check and its wait, leaving a record unwritten until the next one
// arrives: with -status off, possibly a long time.
const consolePoll = 100 * time.Millisecond

// Console is an io.Writer for log output (stderr) that never blocks its
// caller. The client logs from its event loop, and a write to a terminal
// or pipe nobody reads blocks once the kernel's buffer is full: a tool
// that reads a terminal every few minutes, or Ctrl-S, would stop the
// tunnel with it.
//
// Records go into a ring buffer (zerolog's diode) drained to the
// underlying writer by its own goroutine. When the ring is full, the
// oldest unwritten records are overwritten, and a line reporting how many
// were lost is written where they would have been. Once the underlying
// writer fails (its reader gone: EPIPE), everything is discarded. Console
// never closes the underlying writer.
//
// Writes must not be concurrent (slog's handlers serialize them):
// concurrent writers can collide in the ring, and diode then reports the
// collision through the standard log package, which writes to stderr
// synchronously.
type Console struct {
	d    diode.Writer
	sink *consoleSink
}

// consoleSink writes to the underlying writer until a write fails. It has
// no Close method, so diode's Close leaves the underlying writer open.
type consoleSink struct {
	w      io.Writer
	failed atomic.Bool
}

func (s *consoleSink) Write(p []byte) (int, error) {
	if !s.failed.Load() {
		if _, err := s.w.Write(p); err != nil {
			s.failed.Store(true)
		}
	}
	return len(p), nil
}

// NewConsole starts a Console writing to w and holding at most records
// unwritten records (DefaultConsoleRecords if records <= 0).
func NewConsole(w io.Writer, records int) *Console {
	if records <= 0 {
		records = DefaultConsoleRecords
	}
	s := &consoleSink{w: w}
	// The alert runs on the draining goroutine, just before the first
	// record after the gap, so the report sits where the loss was.
	alert := func(missed int) {
		fmt.Fprintf(s, "arc: dropped %d log lines: nothing read this output while its buffer was full\n", missed)
	}
	return &Console{d: diode.NewWriter(s, records, consolePoll, alert), sink: s}
}

// Write queues a copy of p and returns at once.
func (c *Console) Write(p []byte) (int, error) { return c.d.Write(p) }

// Close stops the Console and waits up to timeout for what is queued to
// be written, so a final error reaches a reader that is keeping up without
// letting one that is not hold up exit. Records written after Close are
// discarded.
func (c *Console) Close(timeout time.Duration) {
	done := make(chan struct{})
	go func() {
		c.d.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
	}
}
