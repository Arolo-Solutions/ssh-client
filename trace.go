package ssh_client

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// maxEarlyBytes bounds what is held in memory while no trace writer is
	// attached. Callers are expected to enable tracing before Connect, in which
	// case nothing is ever held here. It only covers a caller that enables
	// tracing on an already-running session and still wants the login banner and
	// shell setup that came before.
	maxEarlyBytes = 64 << 10

	// maxPendingLine forces a flush when a device sends a very long line with no
	// newline, so an unterminated line cannot grow without bound.
	maxPendingLine = 1 << 20
)

// sessionTrace streams the pty transcript to a writer as it is read, instead of
// holding the whole session in memory and writing it once at Close.
//
// Backspaces are resolved per line: bytes stay in pending until their newline
// arrives, so a "\b" is always applied against the complete line it belongs to.
// That is what makes streaming possible at all — resolving them over the whole
// session, as before, cannot write anything until the session ends.
//
// Safe for concurrent use: the read goroutine, Run and Close all go through the
// same mutex.
type sessionTrace struct {
	mu        sync.Mutex
	writer    io.Writer
	file      *os.File // set only when EnableTrace opened the file itself
	pending   []byte   // current line, not yet terminated
	early     []byte   // flushed lines held until a writer is attached
	earlyFull bool
	closed    bool
	secrets   []string // replaced by *** before anything is written
}

// redact adds a secret the trace must never show. Lines are written whole,
// so a secret the box echoes is never split between two writes.
func (trace *sessionTrace) redact(secret string) {
	if secret == "" {
		return
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	trace.secrets = append(trace.secrets, secret)
}

// attach starts streaming to writer, flushing anything recorded beforehand.
func (trace *sessionTrace) attach(writer io.Writer, owned *os.File) {
	trace.mu.Lock()
	defer trace.mu.Unlock()

	if trace.closed {
		return
	}

	trace.writer = writer
	trace.file = owned

	if len(trace.early) > 0 {
		trace.writeLocked(trace.early)
		trace.early = nil
	}
}

// record adds raw transcript bytes and flushes every line they complete.
func (trace *sessionTrace) record(text string) {
	if text == "" {
		return
	}

	trace.mu.Lock()
	defer trace.mu.Unlock()

	if trace.closed {
		return
	}

	trace.pending = append(trace.pending, text...)

	lastNewline := bytes.LastIndexByte(trace.pending, '\n')
	if lastNewline < 0 {
		if len(trace.pending) > maxPendingLine {
			trace.flushLocked(trace.pending)
			trace.pending = nil
		}
		return
	}

	trace.flushLocked(trace.pending[:lastNewline+1])
	trace.pending = append([]byte(nil), trace.pending[lastNewline+1:]...)
}

// close flushes the line in progress and releases the file we own. Idempotent:
// the read timeout path calls Close before the caller does.
func (trace *sessionTrace) close() {
	trace.mu.Lock()
	defer trace.mu.Unlock()

	if trace.closed {
		return
	}
	trace.closed = true

	if len(trace.pending) > 0 {
		trace.flushLocked(trace.pending)
		trace.pending = nil
	}

	if trace.file != nil {
		if err := trace.file.Close(); err != nil {
			slog.Error("Failed to close ssh trace file", "error", err.Error())
		}
		trace.file = nil
	}

	trace.writer = nil
}

// flushLocked resolves backspaces on complete lines, masks the secrets, then
// writes them out.
func (trace *sessionTrace) flushLocked(raw []byte) {
	if len(raw) == 0 {
		return
	}
	text := processBackspaces(string(raw))
	for _, secret := range trace.secrets {
		text = strings.ReplaceAll(text, secret, "***")
	}
	trace.writeLocked([]byte(text))
}

// writeLocked sends already-processed bytes to the writer, or holds them until
// one is attached.
func (trace *sessionTrace) writeLocked(processed []byte) {
	if trace.writer != nil {
		if _, err := trace.writer.Write(processed); err != nil {
			slog.Error("Failed to write ssh trace", "error", err.Error())
		}
		return
	}

	if trace.earlyFull {
		return
	}

	room := maxEarlyBytes - len(trace.early)
	if room <= 0 {
		trace.earlyFull = true
		return
	}
	if len(processed) > room {
		processed = processed[:room]
		trace.earlyFull = true
	}
	trace.early = append(trace.early, processed...)
}

// EnableTraceTo streams the pty transcript to writer as the session runs, so a
// process killed mid-session still leaves everything read so far on disk. At
// most the line in progress is lost.
//
// Call it before Connect to capture the login banner and the shell setup; on an
// already-running session, up to 64 KiB of what came before is flushed first.
//
// The caller owns writer and its lifetime; use EnableTrace instead to let the
// client open and close a .trace file itself.
func (client *SshClient) EnableTraceTo(writer io.Writer) {
	if writer == nil {
		return
	}
	client.trace.attach(writer, nil)
}

// EnableTrace streams the session to traceDir/<filePrefix>-<timestamp>.trace.
// The file is created immediately, not at Close.
func (client *SshClient) EnableTrace(traceDir string, filePrefix string, errorMessage string) {
	path := fmt.Sprintf("%s/%s-%s.trace", traceDir, filePrefix, time.Now().Format("20060102-150405"))

	// O_APPEND, not O_TRUNC: two connections in the same second must not erase
	// each other's transcript.
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		slog.Error("Failed to open ssh trace file", "file", path, "error", err.Error())
		return
	}

	client.trace.attach(file, file)

	if errorMessage != "" {
		client.trace.record(fmt.Sprintf("\n[ERROR] %s", errorMessage))
	}
}
