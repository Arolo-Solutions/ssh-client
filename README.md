# Go SSH Client

```go
package main

import (
	"fmt"
	"log"
	"github.com/Arolo-Solutions/ssh-client"
)

func main() {
	client := ssh_client.NewSshClient("172.16.0.1:22", "admin", "password", &ssh_client.SshOptions{})
	err := client.Connect()
	if err != nil {
		log.Fatalf("Failed to connect: %v", err)
	}
	defer client.Close()

	output, err := client.Run("show version", ssh_client.CommandOptions{})
	if err != nil {
		log.Fatalf("Failed to run command: %v", err)
	}
	fmt.Println(output)

	options := ssh_client.CommandOptions{
		Inputs: []ssh_client.InputReply{
			{
				Prompt: "[/disk0:/config.tmp]?",
				Answer: "\n",
				Match:  ssh_client.Suffix,
			}, {
				Prompt: "Do you want to overwrite?",
				Answer: "yes",
				Match:  ssh_client.Contains,
			},
		},
	}
	output, err = client.Run("copy running disk0:/config.tmp", options)
	if err != nil {
		log.Fatalf("Failed to run command: %v", err)
	}
	fmt.Println(output)
}
```
## Contexts, errors, host keys

```go
client, _ := ssh_client.NewSshClient("172.16.0.1:22", "ios-xr", "admin", "password", &ssh_client.SshOptions{
	Timeout:         10 * time.Second,
	HostKeyCallback: ssh_client.HostKeyPolicy(false, pinned), // pinned "" trusts the first key
})
ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
defer cancel()
if err := client.ConnectContext(ctx); err != nil {
	switch {
	case errors.Is(err, ssh_client.ErrHostKeyMismatch): // stopped before authentication
	case errors.Is(err, ssh_client.ErrAuthentication):
	case errors.Is(err, ssh_client.ErrUnreachable), errors.Is(err, ssh_client.ErrConnectionRefused),
		errors.Is(err, ssh_client.ErrUnknownHost):
	case errors.Is(err, ssh_client.ErrNoPrompt): // signed in, no prompt the driver knows
	}
}
pin := client.HostKeyFingerprint() // the key presented, to pin on first use

// A show prints data: a refusal is looked for only where the driver says its box
// puts one (ssh_netos.ErrorHead); a driver that does not say has it all read.
output, refused, err := client.RunContext(ctx, "show running-config", ssh_client.CommandOptions{DataAnswer: true})

// The key of a box, without signing in.
fingerprint, err := ssh_client.FetchHostKey(ctx, "172.16.0.1:22")
```

`Connect` bounds the dial, then the key exchange and the authentication, by `Timeout`, on the socket;
`ConnectContext` and `RunContext` also stop, and close the connection, when their context ends. The
password is replaced by `***` in the session trace.

An answer is bounded by time, not by size: `Run` reads it to its prompt, however long, and returns
`ErrCommandTimeout` when it keeps coming without reaching the prompt for twice `Timeout`, or for the
command's `ReadTimeout` when that is longer (a copy given an hour between two reads is given an hour in
all). The session is then closed, since the box is still sending. `RunContext` with a deadline is bounded
by the deadline alone: a long show is read to its prompt, and a command that keeps printing ends with the
context (`ctx.Err()`, the connection closed).

The answer starts at the echo of the command, and its prompt and questions are looked for after it: a
prompt left over from before cannot end it. A question (`Inputs`) is matched on what came since the echo
or the last reply, with `Suffix` or `Contains`.

With `Body`, the answer is what the box printed between the echo and the prompt, both left out: what
a parser reads. A show that prints nothing answers `""`. Errors are looked for as without it. The line a
box prints above its prompt (Junos `[edit]`, SR Linux `--{ running }--[  ]--`) is left out when the
driver knows it (`PromptContext`). An output with no line break at its end keeps that end: the answer is
cut where the prompt the previous answer ended on starts. A command of several lines has its body start
after the echo of its first line, so the answers to the others, a refusal included, are in it.

## Exec channels

```go
client, err := ssh_client.DialExec(ctx, "172.16.0.1:22", "admin", "password", &ssh_client.SshOptions{
	Timeout:         10 * time.Second,
	HostKeyCallback: ssh_client.HostKeyPolicy(false, pinned),
})
defer client.Close()
output, err := client.Run(ctx, "show version")
```

`DialExec` signs in as `Connect` does, without opening a shell. `Run` runs one command on an exec channel,
as `ssh box 'show version'` does: the box sends the whole output and closes the channel, so there is no
prompt to know and no paging to turn off, which reads a box whose netos is not known yet. A box that
refuses exec answers `ErrExecRefused`; a command ended with a non-zero status returns its output with an
`*ssh.ExitError`. IOS-XE closes the connection after one exec: dial again for the next command.

## License

BSD-3-Clause, see `LICENSE`. Dependency: `golang.org/x/crypto` (BSD-3-Clause).
