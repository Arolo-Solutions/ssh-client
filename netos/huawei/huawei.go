package huawei

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

// Huawei VRP CLI personality.
//
// User view prompt:   `<hostname>`
// System view prompt: `[hostname]`, `[hostname-GigabitEthernet0/0/0]`
// HA stack may prefix with `HRP_M.` / `HRP_S.` — we don't strip it, the regex
// just tolerates the extra characters.
//
// Patterns mirrored from netmiko's huawei driver: `prompt_pattern = r"[\]>]"`.
type Huawei struct {
}

func (h Huawei) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		// User view: ends in `>` wrapped by `<...>` or trailing `>` after hostname
		regexp.MustCompile(`[\r\n]*<[\w\-\.:/\[\]\~]+>\s*$`),
		// System view: ends in `]` with optional context in brackets
		regexp.MustCompile(`[\r\n]*\[[\w\-\.:/\[\]\~]+\]\s*$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (h Huawei) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`Error: `),
		regexp.MustCompile(`Unrecognized command`),
		regexp.MustCompile(`Wrong parameter`),
		regexp.MustCompile(`Incomplete command`),
		regexp.MustCompile(`Ambiguous command`),
		regexp.MustCompile(`Invalid parameter`),
		regexp.MustCompile(`\^ position`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (h Huawei) CleanShell() []string {
	return []string{
		"screen-length 0 temporary",
	}
}

func (h Huawei) GetAutoResponses() []types.AutoResponse {
	return []types.AutoResponse{}
}
