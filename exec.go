package ssh_client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"sync"

	"golang.org/x/crypto/ssh"
)

// ErrExecRefused: the box refused to run a command on an exec channel. Some
// boxes take a shell only.
var ErrExecRefused = errors.New("exec refused")

// ExecClient runs commands on exec channels, as "ssh box 'show version'"
// does: the box runs the command, sends its whole output and closes the
// channel. There is no shell, so no prompt to know and no paging to turn off:
// it reads a box whose netos is not known yet.
type ExecClient struct {
	conn   net.Conn
	client *ssh.Client

	hostKeyMu sync.Mutex
	hostKey   string // the fingerprint presented at DialExec
}

// DialExec reaches host and signs in, as Connect does without opening a
// shell. Options.Timeout and ctx bound the dial, the key exchange and the
// authentication; a failure is a *ConnectError when it sorts. The client
// comes back with the error too: HostKeyFingerprint tells the key presented.
func DialExec(ctx context.Context, host, user, password string, options *SshOptions) (*ExecClient, error) {
	if options == nil {
		options = &SshOptions{}
	}
	options.sanitize()

	client := &ExecClient{}
	config := clientConfig(user, password, client.recordHostKey(options.HostKeyCallback), options.Timeout)
	conn, sshClient, err := dial(ctx, host, config)
	if err != nil {
		return client, err
	}
	client.conn = conn
	client.client = sshClient
	return client, nil
}

// Run runs command on a channel of its own and returns what the box wrote on
// stdout and stderr. A command the box ends with a non-zero status returns its
// output with an *ssh.ExitError. When ctx ends first, the channel is closed and
// the error wraps ctx.Err().
func (client *ExecClient) Run(ctx context.Context, command string) (string, error) {
	if client.client == nil {
		return "", errors.New("exec client is not connected")
	}
	session, err := client.client.NewSession()
	if err != nil {
		return "", err
	}
	defer func() { _ = session.Close() }()

	// x/crypto/ssh copies stdout and stderr on two goroutines.
	output := &lockedBuffer{}
	session.Stdout = output
	session.Stderr = output

	if err := session.Start(command); err != nil {
		// x/crypto/ssh reports a refused exec request this way, with no type.
		return "", fmt.Errorf("%w: %q: %v", ErrExecRefused, command, err)
	}
	done := make(chan error, 1)
	go func() { done <- session.Wait() }()
	select {
	case err := <-done:
		return output.String(), err
	case <-ctx.Done():
		_ = session.Close()
		<-done
		return output.String(), fmt.Errorf("%q: %w", command, ctx.Err())
	}
}

// HostKeyFingerprint is the SHA256 fingerprint of the key the box presented
// at DialExec, accepted or not; empty before the key exchange.
func (client *ExecClient) HostKeyFingerprint() string {
	client.hostKeyMu.Lock()
	defer client.hostKeyMu.Unlock()
	return client.hostKey
}

// Close closes the connection. Safe on a client whose dial failed.
func (client *ExecClient) Close() {
	if client == nil {
		return
	}
	if client.client != nil {
		_ = client.client.Close()
	}
	if client.conn != nil {
		_ = client.conn.Close()
	}
}

// recordHostKey wraps the caller's policy so the key presented is kept.
func (client *ExecClient) recordHostKey(policy ssh.HostKeyCallback) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		client.hostKeyMu.Lock()
		client.hostKey = ssh.FingerprintSHA256(key)
		client.hostKeyMu.Unlock()
		return policy(hostname, remote, key)
	}
}

// lockedBuffer is a buffer two goroutines write to.
type lockedBuffer struct {
	mu     sync.Mutex
	buffer bytes.Buffer
}

func (locked *lockedBuffer) Write(data []byte) (int, error) {
	locked.mu.Lock()
	defer locked.mu.Unlock()
	return locked.buffer.Write(data)
}

func (locked *lockedBuffer) String() string {
	locked.mu.Lock()
	defer locked.mu.Unlock()
	return locked.buffer.String()
}
