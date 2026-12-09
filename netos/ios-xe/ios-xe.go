package ios_xe

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// Cisco IOS XE CLI personality. Prompt and error patterns are effectively
// identical to classic IOS — covers `Router>`, `Router#`, `Router(config)#`,
// `Router(config-if)#`. Mirrored from netmiko's cisco_ios base driver.
type IosXE struct {
}

func (xe IosXE) MatchPrompt(content string) bool {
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

func (xe IosXE) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`% ?Invalid`),
		regexp.MustCompile(`% ?Incomplete`),
		regexp.MustCompile(`% ?Ambiguous`),
		regexp.MustCompile(`% ?Authorization failed`),
		regexp.MustCompile(`% ?Error`),
		regexp.MustCompile(`% ?Bad secret`),
		regexp.MustCompile(`Syntax error`),
		regexp.MustCompile(`[^\r\n]+ not found`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// ErrorHeadLines: IOS-XE writes the caret line and "% Invalid input detected at
// '^' marker." right under the command (IOS-XE 17.15.3a). Below them, a
// data answer is data: a description saying "not found" is no refusal.
func (xe IosXE) ErrorHeadLines() int {
	return 2
}

func (xe IosXE) CleanShell() []string {
	return []string{
		"terminal length 0",
		"terminal width 512",
		"terminal no monitor",
	}
}

func (xe IosXE) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
