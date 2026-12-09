package eos

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

type Eos struct {
}

func (eos Eos) MatchPrompt(content string) bool {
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

// HasError: EOS writes every refusal as a line of its own that starts with
// "%", under the command, whatever its words: "% Invalid input", but also
// "% VRF T-BLUE is already mapped to VNI 50001", "% RD … already in use by
// VRF …", "% Address … is already assigned to interface …" (cEOS 4.35.3F). A list of known words let those through and a
// configuration session committed without the lines the box refused. The
// sign is followed by a blank and starts the line: "%" inside a line (a rate
// column "0.0%", "description 50% of traffic") or glued to a word at the
// start of a line ("%Cpu(s):" of a top) is no refusal. The words below stay
// for "%Error"-style answers without the blank, and "not found" for a "!"
// line that refuses ("! MAC address could not be removed: Address not
// found"): EOS writes a warning with "!", not caught as such. A multi-line
// command whose later lines are echoed at column 0 (a banner) could be read
// as refused if one of them starts with "% ": a banner is sent line by line.
func (eos Eos) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`(?m)^% \S`),
		regexp.MustCompile(`% ?Invalid input`),
		regexp.MustCompile(`% ?Incomplete command`),
		regexp.MustCompile(`% ?Ambiguous command`),
		regexp.MustCompile(`% ?Authorization failed`),
		regexp.MustCompile(`% ?Unable to`),
		regexp.MustCompile(`% ?Error`),
		regexp.MustCompile(`[^\r\n]+ not found`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// ErrorHeadLines: EOS writes its refusal alone, on the line under the command
// ("% Invalid input (at token 0: ...)", cEOS 4.35.3F). Below it, a
// data answer is data: a description saying "not found" is no refusal.
func (eos Eos) ErrorHeadLines() int {
	return 1
}

func (eos Eos) CleanShell() []string {
	return []string{
		"terminal length 0",
		"terminal width 32767",
		"no terminal monitor",
	}
}

func (eos Eos) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
