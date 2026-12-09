package srlinux

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

type SrLinux struct {
}

// SR Linux interactive prompt looks like:
//
//	--{ running }--[  ]--
//	A:admin@r1-srlinux#
//
// or in candidate mode:
//
//	--{ + candidate shared default }--[  ]--
//	A:admin@r1-srlinux#
//
// We only match the second line — anchored at end of stream — tolerating `@`
// and the optional A:/B: role prefix.
func (sr SrLinux) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		regexp.MustCompile(`[\r\n][\w+\-\.:/\[\]\~@]+(?:\([^\)]+\)){0,1}(?:>|#|\$) ?$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// promptContext matches the line SR Linux prints above its prompt, the mode
// and the context path: "--{ running }--[  ]--". netmiko strips it too
// (nokia_srl.py, _strip_context_items).
var promptContext = regexp.MustCompile(`^--\{.*\}--`)

func (sr SrLinux) IsPromptContext(line string) bool {
	return promptContext.MatchString(line)
}

// errorRegex reads a refusal at the head of a line: SR Linux writes it right
// under the echo of the command ("Parsing error: Unknown token ...", "Error:
// Failed to parse value ..."; seen on SR Linux 24.10.2). Read anywhere,
// a description or a commit comment quoting "Error: " was taken for one.
var errorRegex = regexp.MustCompile(`(?m)^\s*(?:Parsing error:|Error: |Unknown command|Unknown token|\[FailedPrecondition\]|Failed to commit|Invalid input)`)

func (sr SrLinux) HasError(content string) bool {
	return errorRegex.MatchString(content)
}

// ErrorHeadLines: the refusal is the line under the echo of the command.
func (sr SrLinux) ErrorHeadLines() int {
	return 2
}

func (sr SrLinux) CleanShell() []string {
	return []string{
		"environment cli-engine type basic",
		"environment complete-on-space false",
	}
}

func (sr SrLinux) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
