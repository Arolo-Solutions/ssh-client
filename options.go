package ssh_client

import (
	"time"

	ssh_netos "github.com/Arolo-Solutions/ssh-client/netos"
	"golang.org/x/crypto/ssh"
)

type SshOptions struct {
	HostKeyCallback ssh.HostKeyCallback
	Timeout         time.Duration

	// Netos, when non-nil, supplies the prompt/error/shell behaviour for this
	// connection and takes precedence over the netosKey lookup. Callers use it
	// to drive the session from a data source (e.g. a vendor profile) instead
	// of a hardcoded per-vendor driver. Leave nil to keep the legacy behaviour.
	Netos ssh_netos.Netos

	// TraceInput writes each command to the trace as it is sent, on a line
	// of its own after "stdin> ", before the box's echo: the full record, for
	// looking into a box. Off, the trace shows a command as the box echoes
	// it, and marks only what the echo cannot show.
	TraceInput bool
}

type MatchType string

// Constants for valid MatchType values
const (
	Suffix   MatchType = "suffix"
	Contains MatchType = "contains"
)

type InputReply struct {
	Prompt string    `json:"prompt"`
	Answer string    `json:"answer"`
	Match  MatchType `json:"match"`
}

type CommandOptions struct {
	Inputs      []InputReply  `json:"inputs"`
	ReadTimeout time.Duration `json:"timeout"`

	// DataAnswer says the command only reads (a show): its answer is data,
	// and a line of it can look like an error (a description with "not
	// found"). The driver's error patterns are then looked for only where the
	// driver says its box puts a refusal (ssh_netos.ErrorHead); a driver that
	// does not say has the whole answer read, as without DataAnswer.
	DataAnswer bool `json:"data_answer"`

	// Body says the answer is what the box printed between the echo of the
	// command and its prompt, both left out, for a caller that parses it:
	// with the line a box prints above its prompt (ssh_netos.PromptContext),
	// and with the end of an output that has no line break after it kept.
	// For a command of several lines, it starts after the echo of the first
	// line: the prompts and echoes of the others stay, and so does what the
	// box answered to them, a refusal included. Without Body, the answer runs
	// from the echo to the prompt. Errors are looked for as without it.
	Body bool `json:"body"`
}

func (options *SshOptions) sanitize() {
	if options.HostKeyCallback == nil {
		options.HostKeyCallback = ssh.InsecureIgnoreHostKey()
	}

	if options.Timeout == 0 {
		options.Timeout = 30 * time.Second
	}
}
