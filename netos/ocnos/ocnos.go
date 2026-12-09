package ocnos

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// IP Infusion OcNOS CLI personality.
//
// Cisco-style prompt: `OcNOS>`, `OcNOS#`, `OcNOS(config)#`, `OcNOS(config-if)#`.
// Netmiko's ipinfusion_ocnos driver inherits from CiscoBaseConnection and uses
// `terminal length 0` + `terminal no monitor` for session prep.
type OcNos struct {
}

func (oc OcNos) MatchPrompt(content string) bool {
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

func (oc OcNos) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`% ?Invalid`),
		regexp.MustCompile(`% ?Incomplete`),
		regexp.MustCompile(`% ?Ambiguous`),
		regexp.MustCompile(`% ?Unknown command`),
		regexp.MustCompile(`% ?Error`),
		regexp.MustCompile(`Error: `),
		regexp.MustCompile(`Failed to commit`),
		regexp.MustCompile(`[^\r\n]+ not found`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (oc OcNos) CleanShell() []string {
	return []string{
		"terminal length 0",
		"terminal no monitor",
	}
}

func (oc OcNos) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
