package ssh_client

import (
	"context"
	"errors"
	"net"
	"strings"
	"syscall"
)

// Why a connection failed. Connect, ConnectContext and FetchHostKey return a
// *ConnectError whose Kind is one of them, so a caller sorts a failure with
// errors.Is instead of reading the message.
var (
	// ErrHostKeyMismatch: the box presented a key other than the pinned one
	// (HostKeyPolicy). The connection stopped before authentication.
	ErrHostKeyMismatch = errors.New("host key mismatch")
	// ErrAuthentication: the box refused the credentials.
	ErrAuthentication = errors.New("authentication failed")
	// ErrConnectionRefused: nothing listens on the port.
	ErrConnectionRefused = errors.New("connection refused")
	// ErrUnreachable: no answer in time, or no route to the box.
	ErrUnreachable = errors.New("unreachable")
	// ErrUnknownHost: the address is a name that does not resolve.
	ErrUnknownHost = errors.New("unknown host")
	// ErrNoPrompt: signed in, but the shell showed no prompt the driver knows
	// before a read timed out or the context ended.
	ErrNoPrompt = errors.New("signed in, but no prompt came")
)

// Why a read failed, in Connect or in Run.
var (
	// ErrReadTimeout: the box sent nothing for a read timeout. The session is
	// closed, since the blocked read cannot be interrupted otherwise.
	ErrReadTimeout = errors.New("read operation timed out")
	// ErrCommandTimeout: the answer kept coming without reaching the prompt,
	// or its echo never came. The session is closed: the box is still sending,
	// and what it sends would be read as the answer of the next command.
	ErrCommandTimeout = errors.New("read command output timeout")
)

// ConnectError is a failed connection, sorted: Kind is one of the Err*
// connection errors above, Err what failed underneath. errors.Is matches both.
type ConnectError struct {
	Kind error
	Err  error
}

func (e *ConnectError) Error() string {
	return e.Kind.Error() + ": " + e.Err.Error()
}

func (e *ConnectError) Unwrap() []error {
	return []error{e.Kind, e.Err}
}

// connectError sorts a failure before the shell is open: the dial, the key
// exchange, the authentication. An error it cannot sort comes back as is.
func connectError(ctx context.Context, err error) error {
	var dnsError *net.DNSError
	var netError net.Error
	switch {
	case errors.Is(err, ErrHostKeyMismatch):
		return &ConnectError{Kind: ErrHostKeyMismatch, Err: err}
	// x/crypto/ssh has no typed error for it.
	case strings.Contains(err.Error(), "unable to authenticate"):
		return &ConnectError{Kind: ErrAuthentication, Err: err}
	case errors.As(err, &dnsError):
		return &ConnectError{Kind: ErrUnknownHost, Err: err}
	case errors.Is(err, syscall.ECONNREFUSED):
		return &ConnectError{Kind: ErrConnectionRefused, Err: err}
	case ctx.Err() != nil:
		// The context closed the socket: what failed is the context.
		return &ConnectError{Kind: ErrUnreachable, Err: ctx.Err()}
	case errors.As(err, &netError) && netError.Timeout(),
		errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH):
		return &ConnectError{Kind: ErrUnreachable, Err: err}
	default:
		return err
	}
}

// shellError sorts a failure once signed in, while the shell is set up.
func shellError(ctx context.Context, err error) error {
	switch {
	case ctx.Err() != nil:
		return &ConnectError{Kind: ErrNoPrompt, Err: ctx.Err()}
	case errors.Is(err, ErrReadTimeout), errors.Is(err, ErrCommandTimeout):
		return &ConnectError{Kind: ErrNoPrompt, Err: err}
	default:
		return err
	}
}
