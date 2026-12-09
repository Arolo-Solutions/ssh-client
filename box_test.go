package ssh_client

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Arolo-Solutions/ssh-client/netos/configurable"
	"github.com/Arolo-Solutions/ssh-client/netos/junos"
	"github.com/Arolo-Solutions/ssh-client/netos/srlinux"
	"golang.org/x/crypto/ssh"
)

// A box on the loopback, to test what needs no real device: the dial, the
// key exchange, the authentication, the shell setup and the answers.

// boxPrompt is an IOS-XR prompt, the one the ios-xr driver knows.
const boxPrompt = "RP/0/RP0/CPU0:box#"

type box struct {
	address     string
	fingerprint string
	logins      atomic.Int32 // password attempts
}

// startBox serves a box that signs in the password "secret", writes greeting
// once the shell opens, then echoes each line it reads and answers it with
// what answer writes.
func startBox(t *testing.T, greeting string, answer func(line string, shell io.Writer)) *box {
	t.Helper()
	return startBoxEchoing(t, greeting, func(string) bool { return true }, answer)
}

// startBoxEchoing is startBox with a box that echoes only the lines echo
// says it does.
func startBoxEchoing(t *testing.T, greeting string, echo func(line string) bool, answer func(line string, shell io.Writer)) *box {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	started := &box{fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	config := &ssh.ServerConfig{PasswordCallback: func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
		started.logins.Add(1)
		if string(password) != "secret" {
			return nil, errors.New("wrong password")
		}
		return nil, nil
	}}
	config.AddHostKey(signer)

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			go serveBox(connection, config, greeting, echo, answer)
		}
	}()
	started.address = listener.Addr().String()
	return started
}

func serveBox(connection net.Conn, config *ssh.ServerConfig, greeting string, echo func(string) bool, answer func(string, io.Writer)) {
	defer func() { _ = connection.Close() }()
	_, channels, requests, err := ssh.NewServerConn(connection, config)
	if err != nil {
		return
	}
	go ssh.DiscardRequests(requests)
	for newChannel := range channels {
		channel, channelRequests, err := newChannel.Accept()
		if err != nil {
			return
		}
		go func() {
			for request := range channelRequests {
				_ = request.Reply(request.Type == "pty-req" || request.Type == "shell", nil)
				if request.Type == "shell" {
					go func() {
						_, _ = io.WriteString(channel, greeting)
						lines := bufio.NewScanner(channel)
						for lines.Scan() {
							line := strings.TrimRight(lines.Text(), "\r")
							if echo(line) {
								_, _ = io.WriteString(channel, line+"\r\n")
							}
							answer(line, channel)
						}
					}()
				}
			}
		}()
	}
}

// answerPrompt answers every line with the prompt alone.
func answerPrompt(_ string, shell io.Writer) { _, _ = io.WriteString(shell, boxPrompt) }

// silentListener accepts connections and never says a word.
func silentListener(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = connection.Close() })
		}
	}()
	return listener.Addr().String()
}

func newBoxClient(t *testing.T, address, password string, options *SshOptions) *SshClient {
	t.Helper()
	client, err := NewSshClient(address, "ios-xr", "admin", password, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

func TestConnect_SignsInAndRuns(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "show clock" {
			_, _ = io.WriteString(shell, "08:46:50.123 UTC Tue Sep 29 2026\r\n")
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.ConnectContext(context.Background()); err != nil {
		t.Fatal(err)
	}
	if client.HostKeyFingerprint() != started.fingerprint {
		t.Errorf("fingerprint %q, want %q", client.HostKeyFingerprint(), started.fingerprint)
	}
	output, refused, err := client.RunContext(context.Background(), "show clock", CommandOptions{})
	if err != nil || refused || !strings.Contains(output, "UTC Tue Sep 29 2026") {
		t.Fatalf("output %q, refused %v, err %v", output, refused, err)
	}
}

// Connect used to bound only the TCP connect: a port that accepts and never
// speaks SSH held the key exchange forever.
func TestConnect_SilentListener_IsBoundedByTimeout(t *testing.T) {
	client := newBoxClient(t, silentListener(t), "secret", &SshOptions{Timeout: 300 * time.Millisecond})
	started := time.Now()
	err := client.Connect()
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("error %v, want ErrUnreachable", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("Connect waited %s past its 300 ms timeout", elapsed)
	}
}

func TestConnectContext_SilentListener_IsBoundedByTheContext(t *testing.T) {
	client := newBoxClient(t, silentListener(t), "secret", &SshOptions{Timeout: 30 * time.Second})
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	err := client.ConnectContext(ctx)
	if !errors.Is(err, ErrUnreachable) || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want ErrUnreachable and the deadline", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("ConnectContext waited %s past its 300 ms deadline", elapsed)
	}
}

func TestConnect_SortsTheFailures(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)

	closed, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refusedAddress := closed.Addr().String()
	_ = closed.Close()

	for name, tc := range map[string]struct {
		address, password string
		options           *SshOptions
		want              error
	}{
		"wrong password":               {started.address, "wrong", &SshOptions{Timeout: 2 * time.Second}, ErrAuthentication},
		"nothing on the port":          {refusedAddress, "secret", &SshOptions{Timeout: 2 * time.Second}, ErrConnectionRefused},
		"a name that resolves nowhere": {"box.invalid:22", "secret", &SshOptions{Timeout: 2 * time.Second}, ErrUnknownHost},
		"another host key": {started.address, "secret", &SshOptions{Timeout: 2 * time.Second,
			HostKeyCallback: HostKeyPolicy(false, "SHA256:the-key-pinned-before")}, ErrHostKeyMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			err := newBoxClient(t, tc.address, tc.password, tc.options).Connect()
			var failed *ConnectError
			if !errors.Is(err, tc.want) || !errors.As(err, &failed) {
				t.Fatalf("error %v, want a *ConnectError of %v", err, tc.want)
			}
		})
	}
}

// A key other than the pinned one stops the connection before the password
// is sent; the key presented is still known, to show it.
func TestHostKeyPolicy(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)

	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second,
		HostKeyCallback: HostKeyPolicy(false, "SHA256:the-key-pinned-before")})
	if err := client.Connect(); !errors.Is(err, ErrHostKeyMismatch) {
		t.Fatalf("error %v", err)
	}
	if started.logins.Load() != 0 {
		t.Error("the password was sent to a box presenting another key")
	}
	if client.HostKeyFingerprint() != started.fingerprint {
		t.Errorf("fingerprint %q, want %q", client.HostKeyFingerprint(), started.fingerprint)
	}

	for name, policy := range map[string]ssh.HostKeyCallback{
		"pinned":             HostKeyPolicy(false, started.fingerprint),
		"trust on first use": HostKeyPolicy(false, ""),
		"insecure":           HostKeyPolicy(true, "SHA256:the-key-pinned-before"),
	} {
		t.Run(name, func(t *testing.T) {
			client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second, HostKeyCallback: policy})
			if err := client.Connect(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestFetchHostKey(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)
	fingerprint, err := FetchHostKey(context.Background(), started.address)
	if err != nil || fingerprint != started.fingerprint {
		t.Fatalf("fingerprint %q, err %v; want %q", fingerprint, err, started.fingerprint)
	}
	if started.logins.Load() != 0 {
		t.Error("FetchHostKey signed in")
	}
}

func TestFetchHostKey_SilentListener_TimesOut(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := FetchHostKey(ctx, silentListener(t))
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("error %v, want ErrUnreachable", err)
	}
	if elapsed := time.Since(started); elapsed > 2*time.Second {
		t.Fatalf("FetchHostKey waited %s past its 300 ms deadline", elapsed)
	}
}

// Signed in, and the shell never shows a prompt the driver knows.
func TestConnect_NoPrompt(t *testing.T) {
	started := startBox(t, "Welcome to box\r\n", func(string, io.Writer) {})
	err := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 300 * time.Millisecond}).Connect()
	if !errors.Is(err, ErrNoPrompt) || errors.Is(err, ErrUnreachable) {
		t.Fatalf("error %v, want ErrNoPrompt", err)
	}
}

// A command still answering when ctx ends: RunContext returns the context's
// error in time, and the session is closed.
func TestRunContext_EndsWithTheContext(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "show tech-support" {
			return // thinks forever
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 30 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	begun := time.Now()
	_, _, err := client.RunContext(ctx, "show tech-support", CommandOptions{})
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want the deadline", err)
	}
	if elapsed := time.Since(begun); elapsed > 2*time.Second {
		t.Fatalf("RunContext waited %s past its 300 ms deadline", elapsed)
	}
	if _, _, err := client.Run("show clock", CommandOptions{}); err == nil {
		t.Error("the session still answers after its context ended")
	}
}

// A long answer against a short connect Timeout: the bound is on time, not
// on size, so Run and RunContext both read it to its prompt.
func TestRun_ALongAnswerIsReadToItsPrompt(t *testing.T) {
	longAnswer := strings.Repeat(strings.Repeat("x", 99)+"\r\n", 10_000) // 1 MB
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "show running-config" {
			_, _ = io.WriteString(shell, longAnswer)
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 300 * time.Millisecond})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	output, refused, err := client.Run("show running-config", CommandOptions{DataAnswer: true})
	if err != nil || refused || !strings.Contains(output, longAnswer) {
		t.Fatalf("Run: refused %v, err %v, read %d bytes of %d", refused, err, len(output), len(longAnswer))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	output, refused, err = client.RunContext(ctx, "show running-config", CommandOptions{DataAnswer: true})
	if err != nil || refused || !strings.Contains(output, longAnswer) {
		t.Fatalf("RunContext: refused %v, err %v, read %d bytes of %d", refused, err, len(output), len(longAnswer))
	}
}

// An answer that keeps coming and never reaches its prompt: Run gives up
// after answerTimeout and closes the session.
func TestRun_AnAnswerThatNeverReachesItsPrompt(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "show logging follow" {
			for {
				if _, err := io.WriteString(shell, "%LINK-3-UPDOWN: Interface Gi0/0, changed state to up\r\n"); err != nil {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 200 * time.Millisecond})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	begun := time.Now()
	if _, _, err := client.Run("show logging follow", CommandOptions{}); !errors.Is(err, ErrCommandTimeout) {
		t.Fatalf("error %v, want ErrCommandTimeout", err)
	}
	if elapsed := time.Since(begun); elapsed > 2*time.Second {
		t.Fatalf("Run gave up after %s, want about 400 ms", elapsed)
	}
	// The box is still sending: the session is closed rather than read as the
	// answer of the next command.
	if _, _, err := client.Run("show clock", CommandOptions{}); err == nil || errors.Is(err, ErrCommandTimeout) {
		t.Errorf("after ErrCommandTimeout, the next Run: error %v, want the session closed", err)
	}
}

// A question split between two reads: neither part alone is the question,
// the end of what came is.
func TestRun_AQuestionSplitBetweenTwoReads(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch line {
		case "copy running tftp:":
			_, _ = io.WriteString(shell, "Destination filen")
			time.Sleep(300 * time.Millisecond)
			_, _ = io.WriteString(shell, "ame [box-confg]?")
		case "backup.cfg":
			_, _ = io.WriteString(shell, "[OK - 1234 bytes]\r\n"+boxPrompt)
		default:
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	output, _, err := client.Run("copy running tftp:", CommandOptions{Inputs: []InputReply{
		{Prompt: "Destination filename [box-confg]?", Answer: "backup.cfg", Match: Suffix},
	}})
	if err != nil || !strings.Contains(output, "[OK - 1234 bytes]") {
		t.Fatalf("output %q, err %v", output, err)
	}
}

// The prompt at connect split between two reads: the shell setup finds it
// instead of waiting for a read to time out.
func TestConnect_APromptSplitBetweenTwoReads(t *testing.T) {
	started := startBox(t, "Welcome\r\n", func(line string, shell io.Writer) {
		if line == "" {
			_, _ = io.WriteString(shell, strings.TrimSuffix(boxPrompt, "#"))
			time.Sleep(300 * time.Millisecond)
			_, _ = io.WriteString(shell, "#")
			return
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	begun := time.Now()
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(begun); elapsed > 1500*time.Millisecond {
		t.Fatalf("the split prompt was found after %s, at a read timeout", elapsed)
	}
}

// A prompt split between two reads: the last chunk alone ("#") is no
// prompt, the end of the whole answer is.
func TestRunContext_APromptSplitBetweenTwoReads(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "show running-config" {
			_, _ = io.WriteString(shell, "interface Loopback0\r\n!\r\n"+strings.TrimSuffix(boxPrompt, "#"))
			time.Sleep(300 * time.Millisecond)
			_, _ = io.WriteString(shell, "#")
			return
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	begun := time.Now()
	output, _, err := client.RunContext(ctx, "show running-config", CommandOptions{DataAnswer: true})
	if err != nil || !strings.Contains(output, "interface Loopback0") {
		t.Fatalf("output %q, err %v", output, err)
	}
	if elapsed := time.Since(begun); elapsed > 2*time.Second {
		t.Fatalf("the split prompt was found after %s, at the deadline", elapsed)
	}
}

// A prompt the setup did not read, still coming when Run begins: the answer
// starts at the echo of the command, so that prompt does not end it.
func TestRun_ALeftoverPromptDoesNotEndTheNextAnswer(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch line {
		case "terminal exec prompt no-timestamp": // the last clean-shell command of ios-xr
			_, _ = io.WriteString(shell, boxPrompt)
			time.Sleep(200 * time.Millisecond)
			_, _ = io.WriteString(shell, "\r\n"+boxPrompt)
		case "show version":
			_, _ = io.WriteString(shell, "Cisco IOS XR Software, Version 7.11.2\r\n"+boxPrompt)
		default:
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	output, _, err := client.Run("show version", CommandOptions{})
	if err != nil || !strings.Contains(output, "Version 7.11.2") {
		t.Fatalf("output %q, err %v", output, err)
	}
	if !strings.HasPrefix(output, "show version") {
		t.Errorf("the answer starts before the echo: %q", output)
	}
}

// A copy that prints its progress for longer than answerTimeout: a long
// ReadTimeout gives it as long in all.
func TestRun_ALongReadTimeoutBoundsTheAnswer(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		if line == "copy tftp: harddisk:" {
			for range 20 {
				_, _ = io.WriteString(shell, "!")
				time.Sleep(50 * time.Millisecond)
			}
			_, _ = io.WriteString(shell, "\r\nCopy operation success\r\n"+boxPrompt)
			return
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	// answerTimeout alone would be 400 ms; the copy takes a second.
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 200 * time.Millisecond})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	output, _, err := client.Run("copy tftp: harddisk:", CommandOptions{ReadTimeout: 3 * time.Second})
	if err != nil || !strings.Contains(output, "Copy operation success") {
		t.Fatalf("output %q, err %v", output, err)
	}
}

// A shell that keeps sending its banner and never shows a prompt: Connect
// fails with ErrNoPrompt instead of carrying on as if it had one.
func TestConnect_NoPromptWhileTheBannerKeepsComing(t *testing.T) {
	started := startBox(t, "", func(line string, shell io.Writer) {
		for {
			if _, err := io.WriteString(shell, "*** Authorized access only ***\r\n"); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	// No clean-shell command, whose missing echo would fail Connect anyway.
	driver, err := configurable.New(configurable.Config{PromptPatterns: []string{`[\w/:]+#$`}})
	if err != nil {
		t.Fatal(err)
	}
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 200 * time.Millisecond, Netos: driver})
	begun := time.Now()
	if err := client.Connect(); !errors.Is(err, ErrNoPrompt) {
		t.Fatalf("error %v, want ErrNoPrompt", err)
	}
	if elapsed := time.Since(begun); elapsed > 2*time.Second {
		t.Fatalf("Connect gave up after %s, want about 400 ms", elapsed)
	}
	if client.IsAlive() {
		t.Error("a failed Connect left the session open")
	}
}

// A command of several lines: the box answers each with a prompt, and the
// answer ends at the prompt after the last one, not at the first.
func TestRun_ACommandOfSeveralLines(t *testing.T) {
	const configPrompt = "RP/0/RP0/CPU0:box(config-if)#"
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch strings.TrimSpace(line) {
		case "interface Loopback0", "description core":
			_, _ = io.WriteString(shell, configPrompt)
		case "show clock":
			_, _ = io.WriteString(shell, "08:46:50.123 UTC\r\n"+boxPrompt)
		default:
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	output, _, err := client.Run("interface Loopback0\n description core", CommandOptions{})
	if err != nil || strings.Count(output, configPrompt) != 2 {
		t.Fatalf("output %q, err %v", output, err)
	}
	if output, _, err := client.Run("show clock", CommandOptions{}); err != nil || !strings.Contains(output, "08:46:50") {
		t.Fatalf("the next command: output %q, err %v", output, err)
	}
}

// A match that is neither Suffix nor Contains ("prefix", from JSON) is an
// error, not a question never answered.
func TestRun_AnUnknownMatchIsAnError(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	_, _, err := client.Run("copy running tftp:", CommandOptions{Inputs: []InputReply{{Prompt: "Destination", Answer: "x", Match: "prefix"}}})
	if err == nil || !strings.Contains(err.Error(), "prefix") {
		t.Fatalf("error %v, want the unknown match", err)
	}
}

// A dialog the driver answers (GetAutoResponses) asked by a clean-shell
// command: the setup answers it.
func TestConnect_AnswersADialogOfTheShellSetup(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch line {
		case "terminal length 0":
			_, _ = io.WriteString(shell, "Do you want to see the software license? [Y/n]: ")
		case "n":
			_, _ = io.WriteString(shell, boxPrompt)
		default:
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	driver, err := configurable.New(configurable.Config{
		PromptPatterns: []string{`[\w/:]+#$`},
		CleanShell:     []string{"terminal length 0"},
		AutoResponses:  []configurable.AutoResponseSpec{{Pattern: `software license\? \[Y/n\]`, Response: "n"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: time.Second, Netos: driver})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
}

// SR OS as the client's box behaves, no SR OS being in the lab: a connect
// that lands on the prompt with no banner and no line break before it (the
// driver's "^A:box#$" fallback), then the two clean-shell commands, one of
// which the box refuses whichever CLI it runs.
func TestConnect_SROS(t *testing.T) {
	for _, testCase := range []struct {
		name, prompt, refused string
	}{
		{"classic CLI", "*A:box#", "environment more false"},
		{"MD-CLI", "[/]\r\nA:admin@box#", "environment no more"},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			started := startBox(t, testCase.prompt, func(line string, shell io.Writer) {
				switch line {
				case testCase.refused:
					_, _ = io.WriteString(shell, "MINOR: CLI #2004: Unknown element\r\n\r\n"+testCase.prompt)
				case "show router interface":
					_, _ = io.WriteString(shell, "system    Up   Up/Down  Network n/a\r\n\r\n"+testCase.prompt)
				default:
					_, _ = io.WriteString(shell, "\r\n"+testCase.prompt)
				}
			})
			client, err := NewSshClient(started.address, "sros", "admin", "secret", &SshOptions{Timeout: 2 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(client.Close)
			begun := time.Now()
			if err := client.Connect(); err != nil {
				t.Fatal(err)
			}
			if elapsed := time.Since(begun); elapsed > time.Second {
				t.Fatalf("Connect took %s: a prompt was missed and a read timed out", elapsed)
			}
			output, refused, err := client.Run("show router interface", CommandOptions{})
			if err != nil || refused || !strings.Contains(output, "system    Up") {
				t.Fatalf("output %q, refused %v, err %v", output, refused, err)
			}
		})
	}
}

func TestEchoOf(t *testing.T) {
	testCases := []struct {
		name       string
		answer     string
		start, end int
	}{
		{"plain", "show version\r\nCisco", 0, 12},
		{"after a leftover prompt", "\r\nbox#show version\r\n", 6, 18},
		{"redrawn in colour", "\x1b[1mshow\x1b[0m version\r\n", 4, 20},
		{"typed with a backspace", "show verx\bsion\r\n", 0, 14},
		{"not yet", "\r\nbox#show ver", -1, -1},
		{"past the window", strings.Repeat("x", echoWindow) + "show version\r\n", -1, -1},
	}
	for _, testCase := range testCases {
		start, end := echoOf(testCase.answer, "show version")
		if start != testCase.start || end != testCase.end {
			t.Errorf("%s: echoOf = %d, %d, want %d, %d", testCase.name, start, end, testCase.start, testCase.end)
		}
	}
}

func TestRun_DataAnswer(t *testing.T) {
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch line {
		case "show running-config interface":
			_, _ = io.WriteString(shell, "Tue Sep 29 08:46:50.123 UTC\r\n"+
				"interface Loopback0\r\n ipv4 address 10.0.0.1 255.255.255.255\r\n!\r\n"+
				"interface GigabitEthernet0/0/0/9.4412 l2transport\r\n description peer route not found\r\n!\r\n")
		case "show runing-config":
			_, _ = io.WriteString(shell, "                ^\r\n% Invalid input detected at '^' marker.\r\n")
		}
		_, _ = io.WriteString(shell, boxPrompt)
	})
	xr := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	// A driver that does not say where its refusals are: the patterns of
	// ios-xr, no ErrorHeadLines.
	silent, err := configurable.New(configurable.Config{
		PromptPatterns: []string{`[\w+\-\.:\/\[\]\~]+(?:\([^\)]+\)){0,1}(?:>|#|\$) ?$`},
		ErrorPatterns:  []string{`% ?Error`, `Invalid input`, `[^\r\n]+ not found`},
	})
	if err != nil {
		t.Fatal(err)
	}
	other := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second, Netos: silent})
	for _, client := range []*SshClient{xr, other} {
		if err := client.Connect(); err != nil {
			t.Fatal(err)
		}
	}
	for name, tc := range map[string]struct {
		client     *SshClient
		command    string
		dataAnswer bool
		want       bool
	}{
		"a command, a description looks like an error":         {xr, "show running-config interface", false, true},
		"a data answer, the description is data":               {xr, "show running-config interface", true, false},
		"a data answer, a refusal is still one":                {xr, "show runing-config", true, true},
		"a driver that does not say, the whole answer is read": {other, "show running-config interface", true, true},
	} {
		t.Run(name, func(t *testing.T) {
			output, refused, err := tc.client.Run(tc.command, CommandOptions{DataAnswer: tc.dataAnswer})
			if err != nil {
				t.Fatal(err)
			}
			if refused != tc.want {
				t.Errorf("refused %v, want %v, in %q", refused, tc.want, output)
			}
		})
	}
}

// With Body, the answer is what the box printed between the echo and the
// prompt: a parser reads no echo and no prompt, and a show that printed
// nothing answers "".
func TestRun_Body(t *testing.T) {
	const configPrompt = "RP/0/RP0/CPU0:box(config-if)#"
	started := startBox(t, boxPrompt, func(line string, shell io.Writer) {
		switch strings.TrimSpace(line) {
		case "show clock":
			// IOS-XR starts its answer with a carriage return.
			_, _ = io.WriteString(shell, "\r08:46:50.123 UTC\r\n"+boxPrompt)
		case "show running-config formal | include ZZZ":
			_, _ = io.WriteString(shell, "\r"+boxPrompt)
		case "show runing-config":
			_, _ = io.WriteString(shell, "                ^\r\n% Invalid input detected at '^' marker.\r\n"+boxPrompt)
		case "show users":
			_, _ = io.WriteString(shell, "admix\bn vty0\r\n"+boxPrompt)
		case "printf ok":
			// An output with no line break at its end.
			_, _ = io.WriteString(shell, "ok"+boxPrompt)
		case "cat file":
			_, _ = io.WriteString(shell, "line1\r\nlast-line"+boxPrompt)
		case "interface Loopback0", "description core", "mtu 1500":
			_, _ = io.WriteString(shell, configPrompt)
		case "descriptoin core":
			_, _ = io.WriteString(shell, "                ^\r\n% Invalid input detected at '^' marker.\r\n"+configPrompt)
		default:
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name    string
		command string
		want    string
		refused bool
	}{
		{"an answer", "show clock", "\r08:46:50.123 UTC\r\n", false},
		{"nothing printed", "show running-config formal | include ZZZ", "", false},
		{"a refusal, found as without Body", "show runing-config",
			"                ^\r\n% Invalid input detected at '^' marker.\r\n", true},
		{"a backspace applied", "show users", "admin vty0\r\n", false},
		{"no line break at the end", "printf ok", "ok", false},
		{"no line break after the last line", "cat file", "line1\r\nlast-line", false},
		{"a command of several lines, from the end of its first line", "interface Loopback0\n description core",
			configPrompt + " description core\r\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, refused, err := client.Run(tc.command, CommandOptions{Body: true, DataAnswer: true})
			if err != nil {
				t.Fatal(err)
			}
			if output != tc.want || refused != tc.refused {
				t.Errorf("output %q refused %v, want %q refused %v", output, refused, tc.want, tc.refused)
			}
		})
	}

	// A line of a command of several lines that the box refuses is in the body,
	// with the refusal.
	output, refused, err := client.Run("interface Loopback0\n descriptoin core\n mtu 1500", CommandOptions{Body: true})
	want := configPrompt + " descriptoin core\r\n                ^\r\n% Invalid input detected at '^' marker.\r\n" +
		configPrompt + " mtu 1500\r\n"
	if err != nil || output != want || !refused {
		t.Errorf("output %q refused %v err %v, want %q refused", output, refused, err, want)
	}
}

// The body leaves out a line the box prints above its prompt, and the blank
// line above it, and keeps the end of an output with no line break after it.
func TestAnswerBody(t *testing.T) {
	const junosPrompt = "user@r1#"
	none := func(string) bool { return false }
	for _, tc := range []struct {
		name      string
		afterEcho string
		isContext func(string) bool
		want      string
	}{
		{"junos configuration context", "\r\n[edit interfaces]\r\n-   mtu 1500;\r\n\r\n[edit]\r\n" + junosPrompt + " ",
			junos.Junos{}.IsPromptContext, "[edit interfaces]\r\n-   mtu 1500;\r\n"},
		{"junos routing engine", "\r\nJunos: 23.4R1\r\n\r\n{master:0}\r\nuser@r1> ",
			junos.Junos{}.IsPromptContext, "Junos: 23.4R1\r\n"},
		{"junos, nothing printed", "\r\n\r\n[edit]\r\n" + junosPrompt + " ", junos.Junos{}.IsPromptContext, ""},
		{"junos operational mode, no context", "\r\nline\r\nuser@r1> ", junos.Junos{}.IsPromptContext, "line\r\n"},
		{"sr linux", "\r\n    admin-state enable\r\n--{ running }--[  ]--\r\n\x1b[1mA:admin@r1#\x1b[0m ",
			srlinux.SrLinux{}.IsPromptContext, "    admin-state enable\r\n"},
		{"a driver with no context", "\r\n[edit]\r\n" + junosPrompt, none, "[edit]\r\n"},
		{"a context line ending an output with no line break is data", "\r\nline\r\n[edit]" + junosPrompt,
			junos.Junos{}.IsPromptContext, "line\r\n[edit]"},
		{"a prompt drawn at the start of its line", "\r\nline\r\n\r" + junosPrompt, none, "line\r\n"},
		{"a prompt that changed", "\r\nok" + "user@r1>", none, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if body := answerBody(tc.afterEcho, junosPrompt, tc.isContext); body != tc.want {
				t.Errorf("body %q, want %q", body, tc.want)
			}
		})
	}
}

func TestAnswerHead(t *testing.T) {
	answer := "show run\r\n\r\nline 1\r\nline 2\r\n\r\nline 3\r\nline 4\r\n" + boxPrompt
	if head := answerHead(answer, "show run", 3); head != "line 1\nline 2\nline 3" {
		t.Errorf("head %q", head)
	}
	if head := answerHead(answer, "show run", 0); head != answer {
		t.Errorf("0 lines must keep the whole answer, got %q", head)
	}
}

// The password never reaches the trace, even when the box echoes it.
func TestTrace_MasksThePassword(t *testing.T) {
	started := startBox(t, "last login by admin/secret\r\n"+boxPrompt, answerPrompt)
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	client.Close()
	if text := trace.String(); strings.Contains(text, "secret") || !strings.Contains(text, "admin/***") {
		t.Errorf("trace %q", text)
	}
}

// A command shows once in the trace, as the box echoes it after its prompt.
func TestTrace_ShowsACommandOnce(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Run("show clock", CommandOptions{}); err != nil {
		t.Fatal(err)
	}
	client.Close()
	if text := trace.String(); strings.Count(text, "show clock") != 1 || !strings.Contains(text, boxPrompt+"show clock") {
		t.Errorf("trace %q", text)
	}
}

// A command the box never echoes is still in the trace when Run gives up on
// it, marked: the trace shows the others only as the box echoes them.
func TestTrace_MarksACommandNeverEchoed(t *testing.T) {
	started := startBoxEchoing(t, boxPrompt, func(line string) bool { return line != "show stuck" }, func(line string, shell io.Writer) {
		if line != "show stuck" {
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: time.Second})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Run("show stuck", CommandOptions{ReadTimeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("a command never echoed did not fail")
	}
	client.Close()
	if text := trace.String(); !strings.Contains(text, "[not echoed] show stuck\n") {
		t.Errorf("trace %q", text)
	}
}

// A box that keeps talking without ever echoing the command: Run gives up
// on its time limit, not on a read, and the command is marked all the same.
func TestTrace_MarksACommandNeverEchoedPastItsTimeLimit(t *testing.T) {
	started := startBoxEchoing(t, boxPrompt, func(line string) bool { return line != "show flood" }, func(line string, shell io.Writer) {
		if line != "show flood" {
			_, _ = io.WriteString(shell, boxPrompt)
			return
		}
		for range 40 {
			_, _ = io.WriteString(shell, "noise\r\n")
			time.Sleep(50 * time.Millisecond)
		}
	})
	// The connect and the reads are given room; the answer's limit, twice the
	// timeout, falls well inside the two seconds of noise.
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 500 * time.Millisecond})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Run("show flood", CommandOptions{}); !errors.Is(err, ErrCommandTimeout) {
		t.Fatalf("error %v, want the command's time limit", err)
	}
	client.Close()
	if text := trace.String(); !strings.Contains(text, "[not echoed] show flood\n") {
		t.Errorf("trace %q", text)
	}
}

// TraceInput writes each command as it is sent, on its own line, before the
// box's echo: the full record.
func TestTrace_TraceInputWritesTheCommandAsSent(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second, TraceInput: true})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Run("show clock", CommandOptions{}); err != nil {
		t.Fatal(err)
	}
	client.Close()
	if text := trace.String(); !strings.Contains(text, boxPrompt+"\nstdin> show clock\nshow clock") {
		t.Errorf("trace %q", text)
	}
}

// A command that could not be sent at all is marked with the reason: the
// trace would show nothing of it otherwise.
func TestTrace_MarksACommandNotSent(t *testing.T) {
	started := startBox(t, boxPrompt, answerPrompt)
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	_ = client.stdin.Close()
	if _, _, err := client.Run("show clock", CommandOptions{}); err == nil {
		t.Fatal("a command on a closed session was sent")
	}
	client.Close()
	if text := trace.String(); !strings.Contains(text, "\n[not sent] show clock\n[not sent] ") {
		t.Errorf("trace %q", text)
	}
}

// Every line of a command never echoed is marked, so none reads as the box's
// output.
func TestTrace_MarksEachLineOfACommandNeverEchoed(t *testing.T) {
	silent := func(line string) bool { return line == "interface Gi0/0/0/9" || line == " description acme" }
	started := startBoxEchoing(t, boxPrompt, func(line string) bool { return !silent(line) }, func(line string, shell io.Writer) {
		if !silent(line) {
			_, _ = io.WriteString(shell, boxPrompt)
		}
	})
	client := newBoxClient(t, started.address, "secret", &SshOptions{Timeout: time.Second})
	trace := &syncBuffer{}
	client.EnableTraceTo(trace)
	if err := client.Connect(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := client.Run("interface Gi0/0/0/9\n description acme", CommandOptions{ReadTimeout: 200 * time.Millisecond}); err == nil {
		t.Fatal("a command never echoed did not fail")
	}
	client.Close()
	if text := trace.String(); !strings.Contains(text, "[not echoed] interface Gi0/0/0/9\n[not echoed]  description acme\n") {
		t.Errorf("trace %q", text)
	}
}

func TestClose_NilClient(t *testing.T) {
	var client *SshClient
	client.Close()
}
