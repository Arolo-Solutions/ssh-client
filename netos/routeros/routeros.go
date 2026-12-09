package routeros

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

type RouterOS struct {
}

func (ros RouterOS) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		// Match RouterOS prompt: [admin@CPE-NAME] > or [admin@CPE-NAME] /interface>
		regexp.MustCompile(`\[[^\]]+@[^\]]+\]\s+[/>]\s*$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (ros RouterOS) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`(?i)invalid command`),
		regexp.MustCompile(`(?i)syntax error`),
		regexp.MustCompile(`(?i)failure:`),
		regexp.MustCompile(`(?i)bad command name`),
		regexp.MustCompile(`(?i)no such item`),
		regexp.MustCompile(`(?i)expected end of command`),
		regexp.MustCompile(`(?i)connection.*(?:closed|lost|terminated)`),
		regexp.MustCompile(`(?i)permission denied`),
		regexp.MustCompile(`(?i)access denied`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (ros RouterOS) CleanShell() []string {
	// Send multiple dummy commands to flush the initial banner and system logs
	// RouterOS can have a large ASCII art banner + system logs that exceed 1024 bytes
	// Single :delay 0 is not enough - banner arrives in multiple chunks
	// Multiple :delay 0 force multiple reads to fully clear the buffer
	return []string{
		":delay 0",
	}
}

func (ros RouterOS) GetAutoResponses() []types.AutoResponse {
	// Define automatic responses for interactive prompts
	return []types.AutoResponse{
		{
			Pattern:  regexp.MustCompile(`(?i)software license.*\[?[Yy]/[Nn]\]?`),
			Response: "n",
		},
	}
}
