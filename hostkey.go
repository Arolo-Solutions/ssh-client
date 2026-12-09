package ssh_client

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"golang.org/x/crypto/ssh"
)

// HostKeyPolicy checks the key a box presents against pinned, its SHA256
// fingerprint as ssh.FingerprintSHA256 writes it:
//   - insecure accepts any key (labs, boxes rebuilt at will);
//   - an empty pinned accepts any key, for the caller to pin it afterwards
//     from HostKeyFingerprint (trust on first use);
//   - otherwise only pinned; another key fails with ErrHostKeyMismatch,
//     before authentication.
func HostKeyPolicy(insecure bool, pinned string) ssh.HostKeyCallback {
	return func(hostname string, _ net.Addr, key ssh.PublicKey) error {
		fingerprint := ssh.FingerprintSHA256(key)
		if insecure || pinned == "" || fingerprint == pinned {
			return nil
		}
		return fmt.Errorf("%w: %s presents %s", ErrHostKeyMismatch, hostname, fingerprint)
	}
}

// HostKeyFingerprint is the SHA256 fingerprint of the key the box presented
// at Connect, accepted or not; empty before the key exchange.
func (client *SshClient) HostKeyFingerprint() string {
	client.hostKeyMu.Lock()
	defer client.hostKeyMu.Unlock()
	return client.hostKey
}

// recordHostKey wraps the caller's policy so the key presented is kept.
func (client *SshClient) recordHostKey(policy ssh.HostKeyCallback) ssh.HostKeyCallback {
	return func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		client.hostKeyMu.Lock()
		client.hostKey = ssh.FingerprintSHA256(key)
		client.hostKeyMu.Unlock()
		return policy(hostname, remote, key)
	}
}

// defaultFetchTimeout bounds FetchHostKey when ctx has no deadline.
const defaultFetchTimeout = 30 * time.Second

var errKeyCaptured = errors.New("host key captured")

// FetchHostKey reads the key address (host:port) presents and returns its
// SHA256 fingerprint, without signing in: the key is exchanged before the
// authentication, so no credential is sent. The deadline of ctx (30 s without
// one) is set on the socket itself: a port that accepts and never speaks SSH
// cannot hold the key exchange. A failure is a *ConnectError when it sorts.
func FetchHostKey(ctx context.Context, address string) (string, error) {
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(defaultFetchTimeout)
	}
	connection, err := (&net.Dialer{Deadline: deadline}).DialContext(ctx, "tcp", address)
	if err != nil {
		return "", connectError(ctx, err)
	}
	defer func() { _ = connection.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = connection.Close() })
	defer stop()
	if err := connection.SetDeadline(deadline); err != nil {
		return "", err
	}

	fingerprint := ""
	config := &ssh.ClientConfig{
		User: "keyscan",
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			fingerprint = ssh.FingerprintSHA256(key)
			return errKeyCaptured
		},
	}
	_, _, _, err = ssh.NewClientConn(connection, address, config)
	if fingerprint != "" {
		return fingerprint, nil
	}
	if err != nil {
		return "", connectError(ctx, err)
	}
	return "", fmt.Errorf("no host key presented by %s", address)
}
