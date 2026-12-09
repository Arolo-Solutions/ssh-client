package nxos

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// Cisco NX-OS (Nexus) CLI personality.
// Prompts look like IOS: `switch#`, `switch(config)#`, `switch(config-if)#`.
// The IOS-XR regex handles all of these without change.
// Errors use the `% Prefix` convention plus a few lowercase variants.
type NxOs struct {
}

func (nx NxOs) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		regexp.MustCompile(`[\r\n]*[\w+\-\.:\/\[\]\~]+(?:\([^\)]+\)){0,1}(?:>|#|\$) ?$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (nx NxOs) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`% ?Invalid`),
		regexp.MustCompile(`% ?Incomplete`),
		regexp.MustCompile(`% ?Ambiguous`),
		regexp.MustCompile(`% ?Permission denied`),
		regexp.MustCompile(`% ?Authorization failed`),
		regexp.MustCompile(`% ?Error`),
		regexp.MustCompile(`[Ee]rror: `),
		regexp.MustCompile(`Syntax error`),
		regexp.MustCompile(`[^\r\n]+ not found`),
		// NX-OS 10.5(2) also refuses without a "%", under the caret line:
		// "Invalid range at '^' marker.", "Invalid interface format at '^'
		// marker." (seen on a n9kv).
		regexp.MustCompile(`(?m)^\s*Invalid [\w ]+ at '\^' marker`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// ErrorHeadLines: NX-OS writes the caret line and the refusal right under the
// command (seen on a n9kv, 10.5(2)). Below them, a data answer is data:
// a description saying "not found" is no refusal.
func (nx NxOs) ErrorHeadLines() int {
	return 2
}

// CleanShell disables pagination and widens the terminal so long outputs are
// returned in a single response. NX-OS caps terminal width at 511.
func (nx NxOs) CleanShell() []string {
	return []string{
		"terminal length 0",
		"terminal width 511",
		"terminal session-timeout 0",
	}
}

func (nx NxOs) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
