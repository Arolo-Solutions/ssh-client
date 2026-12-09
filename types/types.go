package types

import (
	"regexp"
)

// AutoResponse defines an automatic response to an interactive prompt
// Pattern: regex to match in the output
// Response: string to send automatically when pattern is detected
type AutoResponse struct {
	Pattern  *regexp.Regexp
	Response string
}
