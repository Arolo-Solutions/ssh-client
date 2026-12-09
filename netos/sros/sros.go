package sros

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// Nokia SR OS (TiMOS) CLI personality. Covers both Classical CLI and MD-CLI.
//
// Classical CLI prompt: `A:hostname#` or `*A:hostname#` / `*B:hostname#`
//   - `*` signals unsaved config
//   - `A` / `B` is the active CPM
//
// MD-CLI prompt is of the form `[/] A:admin@hostname#` or
// `[ex:/configure router] A:admin@hostname#`. We only match the trailing
// `A:admin@hostname#` portion, tolerating `@`, `*`, `!`, and `/` in the name.
//
// Error messages on SR OS are prefixed with severity: MINOR / MAJOR / CRITICAL
// or `Error: ` — plus the classic `invalid` / `not found` free text.
type SrOs struct {
}

func (sr SrOs) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		regexp.MustCompile(`[\r\n]+[*!]?[AB]:[\w\-\.:/\[\]\~@]+(?:\([^\)]+\)){0,1}[#>\$] ?$`),
		// Fallback: bare `A:hostname#` at end of stream (no leading newline when
		// the banner-less connect lands directly on the prompt).
		regexp.MustCompile(`^[*!]?[AB]:[\w\-\.:/\[\]\~@]+[#>\$] ?$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (sr SrOs) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`MINOR: `),
		regexp.MustCompile(`MAJOR: `),
		regexp.MustCompile(`CRITICAL: `),
		regexp.MustCompile(`ERROR: `),
		regexp.MustCompile(`Error: `),
		regexp.MustCompile(`invalid token`),
		regexp.MustCompile(`[Ii]nvalid parameter`),
		regexp.MustCompile(`[^\r\n]+ not found`),
		regexp.MustCompile(`Access denied`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// CleanShell disables pagination for both Classical CLI (`environment no more`)
// and MD-CLI (`environment more false`). Whichever mode the session is in, the
// other command will emit a benign error that `HasError` could match — callers
// should send these during a setup phase where errors are tolerated.
func (sr SrOs) CleanShell() []string {
	return []string{
		"environment no more",
		"environment more false",
	}
}

func (sr SrOs) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
