package ios_xr

import (
	"regexp"

	"github.com/Arolo-Solutions/ssh-client/types"
)

type IosXR struct {
}

func (xr IosXR) MatchPrompt(content string) bool {
	promptRegex := []*regexp.Regexp{
		regexp.MustCompile(`[\r\n]*[\w+\-\.:\/\[\]\~]+(?:\([^\)]+\)){0,1}(?:>|#|\$) ?$`),
		//regexp.MustCompile(`]]>]]>[\r\n]?`),
		//regexp.MustCompile(`^.+\(config(-.*)?\)#$`),
	}

	for _, regex := range promptRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

func (xr IosXR) HasError(content string) bool {
	errorRegex := []*regexp.Regexp{
		regexp.MustCompile(`% ?Error`),
		regexp.MustCompile(`% ?Bad secret`),
		regexp.MustCompile(`% ?This command is not authorized`),
		regexp.MustCompile(`Invalid input`),
		regexp.MustCompile(`(?:incomplete|ambiguous) command`),
		regexp.MustCompile(`(<!\()connection timed out(!\))`),
		regexp.MustCompile(`[^\r\n]+ not found`),
		regexp.MustCompile(`'[^']' +returned error code: ?\d+`),
		regexp.MustCompile(`Failed to commit`),
	}

	for _, regex := range errorRegex {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// ErrorHeadLines: IOS-XR writes the caret line and "% Invalid input detected
// at '^' marker." right under the command, a timestamp line above them when
// the shell still prints one (seen on IOS-XR 24.2.2).
func (xr IosXR) ErrorHeadLines() int {
	return 3
}

func (xr IosXR) CleanShell() []string {
	return []string{
		"terminal length 0",
		"terminal width 512",
		"terminal exec prompt no-timestamp",
	}
}

func (xr IosXR) GetAutoResponses() []types.AutoResponse {
	// IOS-XR does not have interactive prompts requiring automatic responses
	return []types.AutoResponse{}
}
