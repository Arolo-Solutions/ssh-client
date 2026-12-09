package ssh_client

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// An exec box on the loopback: it signs in the password "secret" and answers
// each exec request with what answers holds for its command.

type execAnswer struct {
	output string
	status uint32
	// silent: the command is accepted and never answers.
	silent bool
}

type execBox struct {
	address     string
	fingerprint string
	logins      atomic.Int32 // authentications that succeeded
}

type execBoxOptions struct {
	// keyboardInteractiveOnly: the box offers no password method, as EOS.
	keyboardInteractiveOnly bool
	// refuseExec: the box replies false to every exec request.
	refuseExec bool
}

func startExecBox(t *testing.T, answers map[string]execAnswer, options execBoxOptions) *execBox {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	started := &execBox{fingerprint: ssh.FingerprintSHA256(signer.PublicKey())}
	config := &ssh.ServerConfig{}
	if options.keyboardInteractiveOnly {
		config.KeyboardInteractiveCallback = func(_ ssh.ConnMetadata, challenge ssh.KeyboardInteractiveChallenge) (*ssh.Permissions, error) {
			answers, err := challenge("", "", []string{"Password: "}, []bool{false})
			if err != nil || len(answers) != 1 || answers[0] != "secret" {
				return nil, errors.New("wrong password")
			}
			started.logins.Add(1)
			return nil, nil
		}
	} else {
		config.PasswordCallback = func(_ ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			if string(password) != "secret" {
				return nil, errors.New("wrong password")
			}
			started.logins.Add(1)
			return nil, nil
		}
	}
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
			go serveExecBox(connection, config, answers, options.refuseExec)
		}
	}()
	started.address = listener.Addr().String()
	return started
}

func serveExecBox(connection net.Conn, config *ssh.ServerConfig, answers map[string]execAnswer, refuseExec bool) {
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
				if request.Type != "exec" || refuseExec {
					_ = request.Reply(false, nil)
					continue
				}
				// The payload is the command, as an SSH string.
				command := string(request.Payload[4:])
				_ = request.Reply(true, nil)
				answer := answers[command]
				if answer.silent {
					continue
				}
				_, _ = io.WriteString(channel, answer.output)
				status := make([]byte, 4)
				binary.BigEndian.PutUint32(status, answer.status)
				_, _ = channel.SendRequest("exit-status", false, status)
				_ = channel.Close()
			}
		}()
	}
}

func dialExecBox(t *testing.T, address, password string, options *SshOptions) *ExecClient {
	t.Helper()
	client, err := DialExec(context.Background(), address, "admin", password, options)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(client.Close)
	return client
}

// Each command runs on its own channel of one connection: one sign-in for all.
func TestExec_RunsEachCommandOnOneSignIn(t *testing.T) {
	started := startExecBox(t, map[string]execAnswer{
		"show version":    {output: "Cisco IOS XR Software, Version 25.4.2\n"},
		"display version": {output: "Huawei Versatile Routing Platform Software\n"},
	}, execBoxOptions{})
	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})

	for command, want := range map[string]string{
		"show version":    "Cisco IOS XR Software, Version 25.4.2\n",
		"display version": "Huawei Versatile Routing Platform Software\n",
	} {
		output, err := client.Run(context.Background(), command)
		if err != nil {
			t.Fatalf("%s: %v", command, err)
		}
		if output != want {
			t.Errorf("%s: output %q, want %q", command, output, want)
		}
	}
	if logins := started.logins.Load(); logins != 1 {
		t.Errorf("%d sign-ins, want 1", logins)
	}
}

// EOS offers keyboard-interactive and no password method.
func TestExec_SignsInByKeyboardInteractive(t *testing.T) {
	started := startExecBox(t, map[string]execAnswer{"show version": {output: "Arista cEOSLab\n"}},
		execBoxOptions{keyboardInteractiveOnly: true})
	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})

	output, err := client.Run(context.Background(), "show version")
	if err != nil || output != "Arista cEOSLab\n" {
		t.Fatalf("output %q, error %v", output, err)
	}
}

// A box that refuses exec says so with ErrExecRefused, not with an empty answer.
func TestExec_ARefusedExecIsErrExecRefused(t *testing.T) {
	started := startExecBox(t, nil, execBoxOptions{refuseExec: true})
	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})

	if _, err := client.Run(context.Background(), "show version"); !errors.Is(err, ErrExecRefused) {
		t.Fatalf("error %v, want ErrExecRefused", err)
	}
}

// A command the box ends with a non-zero status keeps its output: a refusal
// is read from it.
func TestExec_ANonZeroStatusKeepsTheOutput(t *testing.T) {
	started := startExecBox(t, map[string]execAnswer{
		"display version": {output: "% Invalid input detected at '^' marker.\n", status: 1},
	}, execBoxOptions{})
	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})

	output, err := client.Run(context.Background(), "display version")
	var exitError *ssh.ExitError
	if !errors.As(err, &exitError) || exitError.ExitStatus() != 1 {
		t.Fatalf("error %v, want an *ssh.ExitError of status 1", err)
	}
	if output != "% Invalid input detected at '^' marker.\n" {
		t.Errorf("output %q", output)
	}
}

// A command that never answers ends with the context.
func TestExec_ASilentCommandEndsWithTheContext(t *testing.T) {
	started := startExecBox(t, map[string]execAnswer{"show version": {silent: true}}, execBoxOptions{})
	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second})

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	begin := time.Now()
	_, err := client.Run(ctx, "show version")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error %v, want the context's", err)
	}
	if elapsed := time.Since(begin); elapsed > time.Second {
		t.Errorf("Run took %s after its context ended", elapsed)
	}
}

// The dial sorts its failures as Connect does, and keeps the key presented.
func TestDialExec_SortsTheFailures(t *testing.T) {
	started := startExecBox(t, nil, execBoxOptions{})

	_, err := DialExec(context.Background(), started.address, "admin", "wrong", &SshOptions{Timeout: 2 * time.Second})
	if !errors.Is(err, ErrAuthentication) {
		t.Errorf("wrong password: error %v, want ErrAuthentication", err)
	}

	_, err = DialExec(context.Background(), started.address, "admin", "secret", &SshOptions{Timeout: 2 * time.Second,
		HostKeyCallback: HostKeyPolicy(false, "SHA256:the-key-pinned-before")})
	var failed *ConnectError
	if !errors.Is(err, ErrHostKeyMismatch) || !errors.As(err, &failed) {
		t.Errorf("another host key: error %v, want a *ConnectError of ErrHostKeyMismatch", err)
	}
	if started.logins.Load() != 0 {
		t.Error("signed in to a box presenting another key")
	}

	client := dialExecBox(t, started.address, "secret", &SshOptions{Timeout: 2 * time.Second, HostKeyCallback: HostKeyPolicy(false, "")})
	if client.HostKeyFingerprint() != started.fingerprint {
		t.Errorf("fingerprint %q, want %q", client.HostKeyFingerprint(), started.fingerprint)
	}
}

// A port that accepts and never speaks SSH is bounded by Options.Timeout.
func TestDialExec_SilentListener_IsBoundedByTimeout(t *testing.T) {
	address := silentListener(t)
	begin := time.Now()
	_, err := DialExec(context.Background(), address, "admin", "secret", &SshOptions{Timeout: 300 * time.Millisecond})
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("error %v, want ErrUnreachable", err)
	}
	if elapsed := time.Since(begin); elapsed > 2*time.Second {
		t.Errorf("DialExec took %s", elapsed)
	}
}
