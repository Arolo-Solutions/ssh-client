package ssh_client

import (
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// syncBuffer is a writer that is safe to read from the test goroutine while the
// trace writes from another one.
type syncBuffer struct {
	mu      sync.Mutex
	content strings.Builder
}

func (buffer *syncBuffer) Write(data []byte) (int, error) {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.content.Write(data)
}

func (buffer *syncBuffer) String() string {
	buffer.mu.Lock()
	defer buffer.mu.Unlock()
	return buffer.content.String()
}

// TestTraceStreamsBeforeClose is the point of the whole change: a session that
// never reaches Close must still have left its completed lines on disk.
func TestTraceStreamsBeforeClose(t *testing.T) {
	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	client.trace.record("\nstdin> show version\n")
	client.trace.record("Cisco IOS XE Software, Version 17.3\n")

	if got := writer.String(); !strings.Contains(got, "show version") ||
		!strings.Contains(got, "Version 17.3") {
		t.Fatalf("expected both lines streamed before Close, got %q", got)
	}
}

// TestTraceHoldsIncompleteLineUntilClose documents the one thing that is lost
// on a crash: the line still being received.
func TestTraceHoldsIncompleteLineUntilClose(t *testing.T) {
	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	client.trace.record("router#")

	if got := writer.String(); got != "" {
		t.Fatalf("expected the unterminated line to be held, got %q", got)
	}

	client.trace.close()

	if got := writer.String(); got != "router#" {
		t.Fatalf("expected the pending line flushed at close, got %q", got)
	}
}

// TestTraceBackspacesMatchWholeSessionProcessing pins the streaming output
// against what the previous whole-session implementation produced. The one
// deliberate divergence is covered by the next test.
func TestTraceBackspacesMatchWholeSessionProcessing(t *testing.T) {
	chunks := []string{
		"\nstdin> show ver",
		"sionn\b\n",
		"hello   \b\b\b\b\bworld\n",
		"he\bllo there\n",
	}

	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)
	for _, chunk := range chunks {
		client.trace.record(chunk)
	}
	client.trace.close()

	expected := processBackspaces(strings.Join(chunks, ""))
	if writer.String() != expected {
		t.Fatalf("streaming output diverged from whole-session processing:\n got %q\nwant %q",
			writer.String(), expected)
	}
}

// TestTraceBackspaceAtLineStartKeepsNewline covers the single behaviour change.
// Processing the whole session at once let a backspace at the start of a line
// delete the preceding newline and join two lines; resolving per line matches
// what a real terminal does, where backspace at column 0 does nothing.
func TestTraceBackspaceAtLineStartKeepsNewline(t *testing.T) {
	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	client.trace.record("first\n")
	client.trace.record("\bsecond\n")
	client.trace.close()

	if got, want := writer.String(), "first\nsecond\n"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}

	if joined := processBackspaces("first\n\bsecond\n"); joined != "firstsecond\n" {
		t.Fatalf("expected the old implementation to join the lines, got %q", joined)
	}
}

// TestTraceFlushesEarlyBytesOnAttach covers enabling the trace on an already
// running session: the login banner and shell setup must not be lost.
func TestTraceFlushesEarlyBytesOnAttach(t *testing.T) {
	client := &SshClient{}

	client.trace.record("banner: authorised access only\n")
	client.trace.record("router#terminal length 0\n")

	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	if got := writer.String(); !strings.Contains(got, "authorised access only") ||
		!strings.Contains(got, "terminal length 0") {
		t.Fatalf("expected pre-attach lines flushed, got %q", got)
	}
}

// TestTraceEarlyBufferIsBounded guards the memory growth this change exists to
// fix: with no writer ever attached, held bytes must stop growing.
func TestTraceEarlyBufferIsBounded(t *testing.T) {
	client := &SshClient{}

	line := strings.Repeat("x", 1023) + "\n"
	for range 200 {
		client.trace.record(line)
	}

	client.trace.mu.Lock()
	held := len(client.trace.early)
	client.trace.mu.Unlock()

	if held > maxEarlyBytes {
		t.Fatalf("held %d bytes, expected at most %d", held, maxEarlyBytes)
	}
}

// TestTraceCloseIsIdempotent covers the read-timeout path, which calls Close
// before the caller does. The old implementation wrote the file twice.
func TestTraceCloseIsIdempotent(t *testing.T) {
	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	client.trace.record("output")
	client.trace.close()
	client.trace.close()
	client.trace.record("after close")

	if got, want := writer.String(), "output"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

// TestTraceConcurrentRecord must be run under -race: the read goroutine, Run
// and Close all write through the same trace.
func TestTraceConcurrentRecord(t *testing.T) {
	client := &SshClient{}
	writer := &syncBuffer{}
	client.EnableTraceTo(writer)

	var waitGroup sync.WaitGroup
	for writerIndex := range 8 {
		waitGroup.Add(1)
		go func(index int) {
			defer waitGroup.Done()
			for range 100 {
				client.trace.record("line from goroutine\n")
			}
		}(writerIndex)
	}
	waitGroup.Wait()
	client.trace.close()

	if got, want := strings.Count(writer.String(), "\n"), 800; got != want {
		t.Fatalf("got %d lines, want %d", got, want)
	}
}

// TestEnableTraceCreatesFileImmediately checks the file exists and has content
// before anything closes the client.
func TestEnableTraceCreatesFileImmediately(t *testing.T) {
	directory := t.TempDir()

	client := &SshClient{}
	client.EnableTrace(directory, "router1", "")
	client.trace.record("\nstdin> show version\n")

	entries, err := filepath.Glob(filepath.Join(directory, "router1-*.trace"))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected 1 trace file, got %d", len(entries))
	}

	content, err := os.ReadFile(entries[0])
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(content), "show version") {
		t.Fatalf("expected the file written before Close, got %q", content)
	}

	client.trace.close()
}

// TestEnableTraceAppends checks two connections in the same second do not erase
// each other.
func TestEnableTraceAppends(t *testing.T) {
	directory := t.TempDir()

	first := &SshClient{}
	first.EnableTrace(directory, "router1", "")
	first.trace.record("first session\n")
	first.trace.close()

	second := &SshClient{}
	second.EnableTrace(directory, "router1", "")
	second.trace.record("second session\n")
	second.trace.close()

	entries, err := filepath.Glob(filepath.Join(directory, "router1-*.trace"))
	if err != nil {
		t.Fatal(err)
	}

	combined := ""
	for _, entry := range entries {
		content, err := os.ReadFile(entry)
		if err != nil {
			t.Fatal(err)
		}
		combined += string(content)
	}

	if !strings.Contains(combined, "first session") || !strings.Contains(combined, "second session") {
		t.Fatalf("expected both sessions kept, got %q", combined)
	}
}

// TestEnableTraceToIgnoresNilWriter keeps a caller passing a nil writer from
// silently disabling nothing and panicking later.
func TestEnableTraceToIgnoresNilWriter(t *testing.T) {
	client := &SshClient{}
	client.EnableTraceTo(nil)
	client.trace.record("still safe\n")
	client.trace.close()
}
