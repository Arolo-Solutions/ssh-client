package junos

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// Juniper Junos CLI personality.
//
// Operational-mode prompt: `user@host>` — configuration mode: `user@host#`.
// Netmiko's juniper driver pattern set: `[%>$#]`. We anchor at end-of-stream
// on one of `>`, `#`, or `$` (shell-fallback) preceded by hostname tokens
// including `@`.
//
// Pagination is disabled via `set cli screen-length 0` and we also widen the
// screen; the `complete-on-space` toggle avoids command-echo mismatches.
type Junos struct {
}

func (j Junos) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		regexp.MustCompile(`[\r\n]+[\w\-\.:/\[\]\~@]+(?:\{[^}]+\}){0,1}[>#\$%] ?$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// promptContext matches a line Junos prints above its prompt: the
// configuration context ("[edit]", "[edit interfaces ge-0/0/0]") and, on a box
// with two routing engines, the one the session is on ("{master:0}",
// "{backup:1}"). These are the lines netmiko strips (strip_context_items),
// anchored to the whole line here, so that a data line holding one is kept.
var promptContext = regexp.MustCompile(`(?i)^(?:\[edit(?: [^\]]*)?\]|\{(?:master|backup|line|primary|secondary)[^}]*\})$`)

func (j Junos) IsPromptContext(line string) bool {
	return promptContext.MatchString(line)
}

func (j Junos) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`(?i)syntax error`),
		regexp.MustCompile(`(?i)unknown command`),
		regexp.MustCompile(`(?i)invalid value`),
		regexp.MustCompile(`error:`),
		regexp.MustCompile(`missing argument`),
		regexp.MustCompile(`[^\r\n]+ not found`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (j Junos) CleanShell() []string {
	return []string{
		"set cli screen-length 0",
		"set cli screen-width 511",
		"set cli complete-on-space off",
	}
}

func (j Junos) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
