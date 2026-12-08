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
// Diode reports a collision in its ring (a write racing the drain for the
// same slot, possible even with one writer) through the standard log
// package, synchronously. Send that package's output to StdLog, never to
// Console itself: a collision message written back into the ring could
// collide again while the standard logger holds its lock.
type Console struct {
	d      diode.Writer
	sink   *consoleSink
	closed atomic.Bool
	stdlog chan []byte
}

// stdLogQueue is how many standard-log lines StdLog holds for a slow
// reader before dropping.
const stdLogQueue = 64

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
	c := &Console{d: diode.NewWriter(s, records, consolePoll, alert), sink: s, stdlog: make(chan []byte, stdLogQueue)}
	go func() {
		for p := range c.stdlog {
			s.Write(p)
		}
	}()
	return c
}

// Write queues a copy of p and returns at once. After Close, or once the
// underlying writer has failed, it discards p.
func (c *Console) Write(p []byte) (int, error) {
	if c.closed.Load() || c.sink.failed.Load() {
		return len(p), nil
	}
	return c.d.Write(p)
}

// StdLog returns a writer for the standard log package (log.SetOutput),
// which libraries such as diode itself and uTLS write to synchronously,
// from any goroutine. It never blocks: lines that do not fit in a small
// queue are dropped. It bypasses the ring, so its lines can appear out of
// order with Console's.
func (c *Console) StdLog() io.Writer { return stdLogWriter{c} }

type stdLogWriter struct{ c *Console }

func (w stdLogWriter) Write(p []byte) (int, error) {
	if w.c.closed.Load() || w.c.sink.failed.Load() {
		return len(p), nil
	}
	select {
	case w.c.stdlog <- append([]byte(nil), p...):
	default:
	}
	return len(p), nil
}

// Close stops the Console and waits up to timeout for what is queued to
// be written, so a final error reaches a reader that is keeping up without
// letting one that is not hold up exit. Records written after Close are
// discarded; records written before it may still reach the underlying
// writer after a Close that timed out, should its reader resume.
func (c *Console) Close(timeout time.Duration) {
	c.closed.Store(true)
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
