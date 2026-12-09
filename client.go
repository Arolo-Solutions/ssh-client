package ssh_client

import (
	"context"
	"fmt"
	"github.com/Arolo-Solutions/ssh-client/netos"
	"github.com/Arolo-Solutions/ssh-client/netos/generic"
	"github.com/Arolo-Solutions/ssh-client/types"
	"golang.org/x/crypto/ssh"
	"io"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"
)

type SshClient struct {
	config  *ssh.ClientConfig
	conn    net.Conn
	client  *ssh.Client
	session *ssh.Session
	host    string
	stdin   io.WriteCloser
	stdout  io.Reader
	stderr  io.Reader
	prompt  string
	netos   ssh_netos.Netos
	trace   sessionTrace
	// traceInput is SshOptions.TraceInput.
	traceInput bool

	hostKeyMu sync.Mutex
	hostKey   string // the fingerprint presented at Connect

	// A read timeout and the end of a context can close the client at once.
	closeMu sync.Mutex
}

func NewSshClient(host string, netosKey string, user string, password string, options *SshOptions) (*SshClient, error) {
	options.sanitize()

	var client SshClient
	// Driver resolution, in precedence order: a caller-supplied driver (e.g.
	// built from a vendor profile), then the hardcoded per-vendor driver for
	// netosKey, then a permissive generic fallback so an unknown key degrades
	// gracefully instead of failing the connection.
	switch {
	case options.Netos != nil:
		client.netos = options.Netos
	default:
		client.netos = ssh_netos.GetNetos(netosKey)
		if client.netos == nil {
			client.netos = generic.New()
		}
	}

	client.host = host
	client.traceInput = options.TraceInput
	client.config = clientConfig(user, password, client.recordHostKey(options.HostKeyCallback), options.Timeout)

	// The password never reaches a trace, should the box echo it.
	client.trace.redact(password)

	return &client, nil
}

// Connect dials, signs in and sets the shell up. Options.Timeout bounds the
// dial, then the key exchange and the authentication together, then each read
// of the shell setup. A failure to reach the box or to sign in is a
// *ConnectError (errors.go).
func (client *SshClient) Connect() error {
	return client.connect(context.Background())
}

// ConnectContext is Connect bounded by ctx as well: when ctx ends, whatever
// runs (the dial, the key exchange, the authentication, the shell setup)
// stops, the connection is closed, and the error wraps ctx.Err().
func (client *SshClient) ConnectContext(ctx context.Context) error {
	return client.connect(ctx)
}

func (client *SshClient) connect(ctx context.Context) (err error) {
	conn, sshClient, err := dial(ctx, client.host, client.config)
	if err != nil {
		return err
	}
	client.conn = conn
	client.client = sshClient
	// A connection that failed is closed, not left to the caller: a box that
	// keeps sending would keep it busy. The trace stays open, for EnableTrace.
	defer func() {
		if err != nil {
			client.closeSession()
		}
	}()
	// Closing the socket is what interrupts a blocked read, safely from
	// another goroutine; the client's own fields are left to this one.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	if err := client.openShell(); err != nil {
		return shellError(ctx, err)
	}
	if ctx.Err() != nil {
		return shellError(ctx, ctx.Err())
	}
	return nil
}

// clientConfig signs in user with password, by the password method or by
// keyboard-interactive (EOS offers only the latter).
func clientConfig(user, password string, hostKeyCallback ssh.HostKeyCallback, timeout time.Duration) *ssh.ClientConfig {
	keyboardInteractive := ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
		answers := make([]string, len(questions))
		for index := range questions {
			answers[index] = password
		}
		return answers, nil
	})
	return &ssh.ClientConfig{
		User: user,
		Auth: []ssh.AuthMethod{
			ssh.Password(password),
			keyboardInteractive,
		},
		HostKeyCallback: hostKeyCallback,
		Timeout:         timeout,
	}
}

// dial reaches host and signs in: the dial, then the key exchange and the
// authentication together, each bounded by config.Timeout and by ctx. A
// failure is a *ConnectError when it sorts, and leaves nothing open.
func dial(ctx context.Context, host string, config *ssh.ClientConfig) (net.Conn, *ssh.Client, error) {
	dialer := net.Dialer{Timeout: config.Timeout}
	conn, err := dialer.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, nil, connectError(ctx, err)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	// The deadline is on the socket: ssh.Dial bounds only the TCP connect, and
	// a box that accepts and says nothing would hold the key exchange forever.
	deadline := time.Now().Add(config.Timeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	sshConn, channels, requests, err := ssh.NewClientConn(conn, host, config)
	if err != nil {
		_ = conn.Close()
		return nil, nil, connectError(ctx, err)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, nil, err
	}
	return conn, ssh.NewClient(sshConn, channels, requests), nil
}

// openShell opens the session, its pty and its shell, and sets the shell up
// according to the netos.
func (client *SshClient) openShell() error {
	var err error
	client.session, err = client.client.NewSession()
	if err != nil {
		return err
	}
	if err = client.getPipes(); err != nil {
		return err
	}
	if err = client.shell(); err != nil {
		return err
	}
	return client.configureShell()
}

func (client *SshClient) Close() {
	if client == nil {
		return
	}
	// The end of the input first, which the box may be waiting for. It is not
	// closeSession's: its write can race a send of the goroutine closeSession
	// interrupts, which x/crypto/ssh does not allow.
	if client.stdin != nil {
		_ = client.stdin.Close()
	}
	client.closeSession()
	// Flush the line in progress and close the trace file, last: until then, a
	// caller can still attach a trace to a session that failed (EnableTrace).
	client.trace.close()
}

// closeSession closes the connection and leaves the trace open: a blocked
// read or write then fails. Idempotent: a read timeout, the end of a context
// or a failed Connect close the session, and the caller closes the client
// afterwards.
func (client *SshClient) closeSession() {
	client.closeMu.Lock()
	defer client.closeMu.Unlock()

	if client.session != nil {
		_ = client.session.Close()
	}

	if client.client != nil {
		_ = client.client.Close()
	}

	// What a connection that failed before the client was built leaves open.
	if client.conn != nil {
		_ = client.conn.Close()
	}
}

func (client *SshClient) getPipes() error {
	var err error

	// Get pipes for stdin, stdout, and stderr
	client.stdin, err = client.session.StdinPipe()
	if err != nil {
		return err
	}

	client.stdout, err = client.session.StdoutPipe()
	if err != nil {
		return err
	}

	client.stderr, err = client.session.StderrPipe()
	if err != nil {
		return err
	}

	return nil
}

// Pseudo-terminal geometry. Named because RequestPty takes height before width,
// which is easy to fill in the wrong order.
//
// The width is deliberately generous: these sessions are parsed, and a device
// that hard-wraps a table makes it unparseable. Most drivers also send a
// terminal-width command in CleanShell which overrides this, but some vendors
// have no such command and size their output from the pty instead (SR Linux
// wraps `show` tables at exactly this width). Height only matters for paging,
// which CleanShell disables.
const (
	ptyHeightRows = 40
	ptyWidthCols  = 512
)

func (client *SshClient) shell() error {
	// Request pseudo terminal
	if err := client.session.RequestPty("xterm", ptyHeightRows, ptyWidthCols, ssh.TerminalModes{}); err != nil {
		return err
	}

	// Start remote shell
	if err := client.session.Shell(); err != nil {
		return err
	}

	return nil
}

func (client *SshClient) configureShell() error {
	// The shell has just opened but may not be ready: on slow devices the login
	// banner / MOTD / auth handshake is still arriving. Sending clean-shell
	// commands blindly (after a fixed sleep) let them race ahead of the prompt
	// and be dropped, so e.g. paging was never disabled. Nudge with a newline
	// and sync on the prompt so the shell is confirmed ready before configuring.
	if err := client.send(""); err != nil {
		return err
	}
	if err := client.drainToPrompt(); err != nil {
		return err
	}

	// Each clean-shell command is read to its own prompt, as a Run: sent in a
	// row, their prompts came after the one the setup waited for, and the
	// first Run took one of them for the end of its answer.
	for _, cmd := range client.netos.CleanShell() {
		if _, _, err := client.run(cmd, CommandOptions{}, time.Now().Add(client.answerTimeout(0)), client.netos.GetAutoResponses()); err != nil {
			return err
		}
	}
	return nil
}

// drainToPrompt reads output until the driver's prompt is detected, answering
// any auto-response prompts (e.g. RouterOS license / confirmation dialogs)
// along the way. Handles a banner that arrives in multiple chunks, and a
// prompt split between two of them. A device that keeps sending without a
// prompt it knows for answerTimeout is ErrCommandTimeout, which Connect sorts
// as ErrNoPrompt.
func (client *SshClient) drainToPrompt() error {
	fullOutput := ""
	for until := time.Now().Add(client.answerTimeout(0)); time.Now().Before(until); {
		output, err := client.read(client.config.Timeout)
		if err != nil {
			return err
		}
		fullOutput += output

		// Check for interactive prompts requiring automatic responses
		// (e.g., RouterOS license prompt, confirmation dialogs, etc.)
		for _, autoResp := range client.netos.GetAutoResponses() {
			if autoResp.Pattern.MatchString(fullOutput) {
				// Send automatic response
				err = client.send(autoResp.Response)
				if err != nil {
					return err
				}
				// Reset output buffer and continue reading for the actual prompt
				fullOutput = ""
				time.Sleep(100 * time.Millisecond)
				break
			}
		}

		// Stop when we detect the prompt
		if client.matchPrompt(fullOutput) {
			client.prompt = promptLine(fullOutput, client.prompt)
			return nil
		}
	}

	return ErrCommandTimeout
}

func (client *SshClient) read(timeout time.Duration) (string, error) {
	if timeout == 0 {
		timeout = client.config.Timeout
	}

	// Create a context with timeout
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Create a channel for read completion
	done := make(chan struct{})

	// Buffer to store output
	buffer := make([]byte, readChunk)
	var err error = nil
	var n int

	// Start reading in a goroutine
	go func() {
		n, err = client.stdout.Read(buffer)
		client.trace.record(string(buffer[:n]))
		close(done)
	}()

	// Wait for either timeout or read completion
	select {
	case <-ctx.Done():
		// We need to force the session to close to interrupt the blocking Read()
		client.closeSession()
		return "", ErrReadTimeout
	case <-done:
		return string(buffer[:n]), err
	}
}

func processBackspaces(content string) string {
	var result []rune
	for _, char := range content {
		if char == '\b' {
			if len(result) > 0 {
				result = result[:len(result)-1]
			}
		} else {
			result = append(result, char)
		}
	}
	return string(result)
}

// terminalEscapePattern matches the escape sequences a CLI wraps its prompt in:
// CSI sequences (colour, cursor moves, bracketed-paste toggles) first, then any
// other two-byte ESC sequence (e.g. ESC 7 / ESC 8 cursor save-restore).
var terminalEscapePattern = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b.`)

// escapeAtStart is terminalEscapePattern anchored where it is tried.
var escapeAtStart = regexp.MustCompile(`^(?:` + terminalEscapePattern.String() + `)`)

// matchPrompt reports whether content ends in the driver's prompt.
//
// content is the whole answer so far, so that a prompt split between two
// reads is found, but the driver sees its visible end only (visibleTail): an
// answer can be megabytes long. It sees that end, which a pattern spanning
// two lines needs, then its last line alone, for the patterns anchored at the
// start ("^A:box#$").
func (client *SshClient) matchPrompt(content string) bool {
	tail := visibleTail(content)
	if client.netos.MatchPrompt(tail) {
		return true
	}
	at := strings.LastIndexAny(tail, "\r\n")
	return at >= 0 && client.netos.MatchPrompt(tail[at+1:])
}

// tailWindow is how much of the end of an answer visibleTail reads: a prompt
// or a question, with the escape sequences around them, fits in it many times.
const tailWindow = 2048

// visibleTail is the end of output as a terminal shows it: its last
// tailWindow bytes, from the start of a line, escape sequences removed, the
// blanks after it trimmed. A driver's prompt pattern describes visible text
// and is anchored at the end: SR Linux redraws its prompt in colour and cursor
// codes and emits more of them after the "#", so the raw answer never ends
// with the prompt.
//
// Line breaks are left as they came, "\r" included, for patterns that spell
// them, and one at the end is kept: a prompt waits on its line, so an answer
// that ends in a line break has not reached its prompt. Trimmed, a data line
// "  description core#\r\n" that a read ends on, even between its "\r" and
// its "\n", would pass for one.
func visibleTail(output string) string {
	cut := len(output) > tailWindow
	if cut {
		output = output[len(output)-tailWindow:]
	}
	visible := strings.TrimRight(terminalEscapePattern.ReplaceAllString(output, ""), " \t")
	if at := strings.IndexByte(visible, '\n'); cut && at >= 0 {
		visible = visible[at:]
	}
	return visible
}

// echoWindow is how much of the start of an answer echoOf reads: the echo
// comes first, after at most what an earlier command left.
const echoWindow = 64 * 1024

// echoOf finds the echo of command in answer: where it starts and where it
// ends, or -1, -1. A command of several lines is echoed with the answers of
// the first ones in between: its echo starts with its first line and ends
// with its last. A line is compared blanks aside, as scrapli does, on the
// text a terminal shows: a box can redraw the line it echoes with escape
// sequences and backspaces.
func echoOf(answer, command string) (int, int) {
	lines := strings.Split(strings.TrimSpace(command), "\n")
	first, last := lines[0], lines[len(lines)-1]
	if len(answer) > echoWindow {
		answer = answer[:echoWindow]
	}
	start, end := lineEcho(answer, first)
	if start < 0 || len(lines) == 1 {
		return start, end
	}
	_, lastEnd := lineEcho(answer[end:], last)
	if lastEnd < 0 {
		return -1, -1
	}
	return start, end + lastEnd
}

// lineEcho is echoOf for one line.
func lineEcho(answer, line string) (int, int) {
	want := strings.Join(strings.Fields(line), "")
	if want == "" {
		return 0, 0
	}
	var seen []byte
	var at []int // where in answer each byte of seen is
	for i := 0; i < len(answer); {
		switch c := answer[i]; c {
		case '\x1b':
			if loc := escapeAtStart.FindStringIndex(answer[i:]); loc != nil {
				i += loc[1]
				continue
			}
		case '\b':
			if len(seen) > 0 {
				seen, at = seen[:len(seen)-1], at[:len(at)-1]
			}
			i++
			continue
		case ' ', '\t', '\r', '\n':
			i++
			continue
		}
		seen, at = append(seen, answer[i]), append(at, i)
		i++
	}
	found := strings.Index(string(seen), want)
	if found < 0 {
		return -1, -1
	}
	return at[found], at[found+len(want)-1] + 1
}

func (client *SshClient) send(command string) error {
	if !strings.HasSuffix(command, "\n") {
		command += "\n"
	}

	_, err := client.stdin.Write([]byte(command))
	if err != nil {
		return err
	}

	return nil
}

func (client *SshClient) IsAlive() bool {
	err := client.send("\n")
	if err != nil {
		return false
	}
	_, _ = client.read(100 * time.Millisecond)
	return true
}

// Run types command and reads the answer up to the next prompt. The bool says
// the driver of the netos recognised an error in the answer (HasError): in
// the whole of it, or, for a data answer, where the driver says a refusal is.
//
// The answer starts at the echo of the command. One that keeps coming without
// reaching its prompt for answerTimeout is ErrCommandTimeout, however much of
// it has come: the bound is on time, not on size. RunContext with a deadline
// is bounded by the deadline instead.
func (client *SshClient) Run(command string, options CommandOptions) (string, bool, error) {
	return client.run(command, options, time.Now().Add(client.answerTimeout(options.ReadTimeout)), nil)
}

// answerTimeout bounds an answer when nothing else does: twice the Timeout,
// or the ReadTimeout of the command when it is longer, since a command given
// an hour between two reads (a copy that prints its progress) is given an
// hour in all.
func (client *SshClient) answerTimeout(readTimeout time.Duration) time.Duration {
	return max(2*client.config.Timeout, readTimeout)
}

// run is Run giving up at until, or never with a zero until, and answering
// the dialogs of autoResponses as it goes (the shell setup's).
func (client *SshClient) run(command string, options CommandOptions, until time.Time, autoResponses []types.AutoResponse) (_ string, _ bool, err error) {
	for _, input := range options.Inputs {
		if input.Match != Suffix && input.Match != Contains {
			return "", true, fmt.Errorf("input %q: match %q is neither %q nor %q", input.Prompt, input.Match, Suffix, Contains)
		}
	}
	// The trace shows the command as the box echoes it, after its prompt,
	// as a terminal would. What the echo cannot show is marked when Run
	// ends: a command not sent, one whose echo never came. TraceInput writes
	// every command as it is sent besides.
	sent, start, echoed, replied := false, -1, -1, 0
	defer func() {
		if err != nil {
			client.traceUnseen(command, sent, echoed, err)
		}
	}()
	if client.traceInput {
		client.trace.record(markLines("stdin> ", command))
	}
	if err = client.send(command); err != nil {
		return "", true, err
	}
	sent = true

	var answer strings.Builder
	// The answer starts at the echo of the command: what came before it was
	// left from before, a prompt no one read, which would end the answer at
	// once. Questions are looked for after the echo, then after the last
	// reply: the question answered stays at the end until more comes.
	for {
		output, err := client.read(options.ReadTimeout)
		if err != nil {
			return answer.String(), true, err
		}
		answer.WriteString(output)

		if echoed < 0 {
			start, echoed = echoOf(answer.String(), command)
			replied = echoed
		}
		if echoed >= 0 {
			if client.matchPrompt(answer.String()[echoed:]) {
				finalOutput := processBackspaces(answer.String()[start:])
				hasError := client.netos.HasError(answerHead(finalOutput, command, client.errorHeadLines(options)))
				if options.Body {
					from := bodyStart(answer.String(), command, start, echoed)
					finalOutput = answerBody(answer.String()[from:], client.prompt, client.isPromptContext)
				}
				client.prompt = promptLine(answer.String(), client.prompt)
				return finalOutput, hasError, nil
			}
			if reply, ok := replyTo(answer.String()[replied:], options.Inputs, autoResponses); ok {
				if err := client.send(reply); err != nil {
					return "", true, err
				}
				replied = answer.Len()
			}
		}

		if !until.IsZero() && time.Now().After(until) {
			// The box is still sending: what it sends would be read as the
			// answer of the next command.
			client.closeSession()
			if echoed < 0 {
				return answer.String(), true, fmt.Errorf("%w: the echo of the command never came", ErrCommandTimeout)
			}
			return answer.String(), true, ErrCommandTimeout
		}
	}
}

// traceUnseen marks in the trace a command Run failed on that the box's echo
// does not show: not sent at all, or sent with no echo back. Each line of
// the command is marked, so none reads as the box's output.
func (client *SshClient) traceUnseen(command string, sent bool, echoed int, err error) {
	switch {
	case !sent:
		client.trace.record(markLines("[not sent] ", command) + fmt.Sprintf("[not sent] %v\n", err))
	case echoed < 0:
		client.trace.record(markLines("[not echoed] ", command))
	}
}

// markLines is command on lines of their own, each after mark.
func markLines(mark, command string) string {
	var marked strings.Builder
	marked.WriteString("\n")
	for _, line := range strings.Split(strings.TrimSuffix(command, "\n"), "\n") {
		marked.WriteString(mark + line + "\n")
	}
	return marked.String()
}

// replyTo is the reply to the question text ends in, if one of inputs or
// autoResponses is it. An auto-response pattern is matched on the raw text,
// as drainToPrompt does: some are escape sequences themselves.
func replyTo(text string, inputs []InputReply, autoResponses []types.AutoResponse) (string, bool) {
	for _, input := range inputs {
		if asks(text, input) {
			return input.Answer, true
		}
	}
	for _, autoResponse := range autoResponses {
		if autoResponse.Pattern.MatchString(text) {
			return autoResponse.Response, true
		}
	}
	return "", false
}

// asks reports whether text, what came since the echo of the command or the
// last reply, ends in the question of input: it ends with input.Prompt
// (Suffix), or its end holds it (Contains). A box waits after a question, so
// the question is at the end, seen as a terminal shows it (visibleTail).
func asks(text string, input InputReply) bool {
	visible := strings.TrimSpace(visibleTail(text))
	switch input.Match {
	case Suffix:
		return strings.HasSuffix(visible, input.Prompt)
	case Contains:
		return strings.Contains(visible, input.Prompt)
	}
	return false
}

// RunContext is Run bounded by ctx as well: when ctx ends, the session is
// closed (a read cannot be interrupted otherwise, and Run closes it on a read
// timeout too) and the error is ctx.Err(). Without a ReadTimeout, a read waits
// up to the deadline of ctx.
//
// With a deadline, the deadline alone bounds the answer, not answerTimeout: a
// long show is read to its prompt, and an answer that never reaches it, a
// command that keeps printing, ends with the context, the session closed.
func (client *SshClient) RunContext(ctx context.Context, command string, options CommandOptions) (string, bool, error) {
	if err := ctx.Err(); err != nil {
		return "", true, err
	}
	until := time.Now().Add(client.answerTimeout(options.ReadTimeout))
	if deadline, ok := ctx.Deadline(); ok {
		// No bound of run's own: only the context ends the answer, so that it
		// ends with ctx.Err() and the session closed, whichever comes first.
		until = time.Time{}
		if options.ReadTimeout == 0 {
			options.ReadTimeout = time.Until(deadline)
		}
	}
	// Once ctx has begun closing the client, RunContext waits for the close to
	// end: a caller's next call on the client would race it.
	closed := make(chan struct{})
	stop := context.AfterFunc(ctx, func() {
		client.closeSession()
		close(closed)
	})
	defer func() {
		if !stop() {
			<-closed
		}
	}()

	output, hasError, err := client.run(command, options, until, nil)
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
		return output, true, ctxErr
	}
	return output, hasError, err
}

// errorHeadLines is how much of the answer HasError reads: all of it (0),
// unless the answer is data and the driver says where its refusals are.
func (client *SshClient) errorHeadLines(options CommandOptions) int {
	if !options.DataAnswer {
		return 0
	}
	if head, ok := client.netos.(ssh_netos.ErrorHead); ok {
		return head.ErrorHeadLines()
	}
	return 0
}

// answerHead is the part of an answer HasError reads: all of it, or its first
// lines lines below the echo of the command, blank lines aside. Below them, an
// answer is the box's data (the configuration a show prints), whatever it
// says: a description with "not found" is not a refusal.
func answerHead(answer, command string, lines int) string {
	if lines <= 0 {
		return answer
	}
	command = strings.TrimSpace(command)
	var head []string
	for _, raw := range strings.Split(answer, "\n") {
		text := strings.TrimSpace(raw)
		if text == "" || (len(head) == 0 && strings.HasSuffix(text, command)) {
			continue
		}
		if head = append(head, text); len(head) == lines {
			break
		}
	}
	return strings.Join(head, "\n")
}

// bodyStart is where the body of an answer starts: at the end of the echo of
// the command, which runs from start to echoed. A command of several lines is
// echoed with the answers to its first lines in between, a refusal among them:
// its body starts at the end of the echo of its first line, so that nothing
// the box printed is left out, the prompts and echoes of the next lines kept.
func bodyStart(answer, command string, start, echoed int) int {
	first, _, several := strings.Cut(strings.TrimSpace(command), "\n")
	if !several {
		return echoed
	}
	_, end := lineEcho(answer[start:echoed], first)
	return start + end
}

// answerBody is what a box printed between the echo of its command and its
// prompt, from afterEcho, the answer from the end of the echo: the rest of the
// line of the echo and the prompt left out, backspaces applied.
//
// The prompt waits on the last line. An output with no line break at its end
// leaves that end on the line, before the prompt: it is kept when the line ends
// with prompt, the prompt the previous answer ended on, as netmiko cuts at the
// prompt it found. A line a box prints above its prompt (isContext: "[edit]" on
// Junos, "--{ running }--[  ]--" on SR Linux) is left out, with the blank line
// above it.
func answerBody(afterEcho, prompt string, isContext func(line string) bool) string {
	at := strings.IndexByte(afterEcho, '\n')
	if at < 0 {
		return ""
	}
	body := afterEcho[at+1:]
	end := strings.LastIndexByte(body, '\n') + 1
	if rest := beforePrompt(body[end:], prompt); rest != "" {
		return processBackspaces(body[:end] + rest)
	}
	body = body[:end]
	if line := lastLineStart(body); isContext(visibleLine(body[line:])) {
		body = body[:line]
		if line := lastLineStart(body); visibleLine(body[line:]) == "" {
			body = body[:line]
		}
	}
	return processBackspaces(body)
}

// beforePrompt is what a terminal shows before prompt on line, the line an
// answer ends on, or "" if the line does not end with prompt. A carriage
// return before the prompt has it drawn over what came before.
func beforePrompt(line, prompt string) string {
	visible := strings.TrimRight(terminalEscapePattern.ReplaceAllString(line, ""), " \t")
	if prompt == "" || !strings.HasSuffix(visible, prompt) {
		return ""
	}
	rest := visible[:len(visible)-len(prompt)]
	return rest[strings.LastIndexByte(rest, '\r')+1:]
}

// lastLineStart is where the last line of text, which ends in a line break,
// starts.
func lastLineStart(text string) int {
	return strings.LastIndexByte(strings.TrimSuffix(text, "\n"), '\n') + 1
}

// visibleLine is line as a terminal shows it, blanks around it trimmed.
func visibleLine(line string) string {
	return strings.TrimSpace(terminalEscapePattern.ReplaceAllString(line, ""))
}

// promptLine is the prompt an answer ends on, as a terminal shows it: the last
// line of its visible tail, or prompt, the one before, if the line ends with
// it, since an output with no line break at its end leaves that end before it.
func promptLine(answer, prompt string) string {
	tail := visibleTail(answer)
	line := tail[strings.LastIndexAny(tail, "\r\n")+1:]
	if prompt != "" && strings.HasSuffix(line, prompt) {
		return prompt
	}
	return line
}

// isPromptContext reports whether line is one the driver's box prints above
// its prompt (ssh_netos.PromptContext). A driver that does not say has none.
func (client *SshClient) isPromptContext(line string) bool {
	context, ok := client.netos.(ssh_netos.PromptContext)
	return ok && context.IsPromptContext(line)
}

// readChunk is the most one read of the shell returns: a long answer comes in
// few reads.
const readChunk = 32 * 1024
