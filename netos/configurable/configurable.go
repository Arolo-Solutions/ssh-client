// Package configurable provides a data-driven implementation of the
// ssh_netos.Netos interface. Instead of hardcoding prompt/error matching and
// shell setup per platform (see the sibling netos/<vendor> packages), it is
// built at runtime from a Config — typically derived from a vendor
// profile — so vendor behaviour can be edited as data rather than code.
package configurable

import (
	"fmt"
	"regexp"

	ssh_netos "github.com/Arolo-Solutions/ssh-client/netos"
	"github.com/Arolo-Solutions/ssh-client/types"
)

// Compile-time assurance that Netos satisfies the driver interfaces.
var (
	_ ssh_netos.Netos         = (*Netos)(nil)
	_ ssh_netos.ErrorHead     = (*Netos)(nil)
	_ ssh_netos.PromptContext = (*Netos)(nil)
)

// AutoResponseSpec describes one interactive prompt → automatic reply, in the
// plain-string form a caller would carry in a vendor profile. Pattern is a
// regular expression matched against the accumulated login output.
type AutoResponseSpec struct {
	Pattern  string
	Response string
}

// Config is the plain-data description of a vendor's CLI behaviour. All regex
// strings are compiled by New, so consumers can pass profile values through
// untouched.
type Config struct {
	PromptPatterns []string           // regexes → MatchPrompt
	ErrorPatterns  []string           // regexes → HasError
	CleanShell     []string           // commands run after login → CleanShell()
	AutoResponses  []AutoResponseSpec // interactive prompt replies → GetAutoResponses()
	ErrorHeadLines int                // where a refusal is, for a data answer → ErrorHeadLines(); 0 reads it all
	PromptContexts []string           // regexes → IsPromptContext: a line the box prints above its prompt
}

// Netos is a data-driven ssh_netos.Netos. Build one with New.
type Netos struct {
	promptRegexes  []*regexp.Regexp
	errorRegexes   []*regexp.Regexp
	cleanShell     []string
	autoResponses  []types.AutoResponse
	errorHeadLines int
	contexts       []*regexp.Regexp
}

// New compiles the regexes in config and returns a ready Netos. It returns an
// error on the first regex that fails to compile, so a bad vendor profile is
// rejected up front rather than silently degrading at connect time.
func New(config Config) (*Netos, error) {
	netos := &Netos{
		cleanShell:     append([]string(nil), config.CleanShell...),
		errorHeadLines: config.ErrorHeadLines,
	}

	for _, pattern := range config.PromptPatterns {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid prompt pattern %q: %w", pattern, err)
		}
		netos.promptRegexes = append(netos.promptRegexes, compiled)
	}

	for _, pattern := range config.ErrorPatterns {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid error pattern %q: %w", pattern, err)
		}
		netos.errorRegexes = append(netos.errorRegexes, compiled)
	}

	for _, pattern := range config.PromptContexts {
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid prompt context pattern %q: %w", pattern, err)
		}
		netos.contexts = append(netos.contexts, compiled)
	}

	for _, spec := range config.AutoResponses {
		compiled, err := regexp.Compile(spec.Pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid auto-response pattern %q: %w", spec.Pattern, err)
		}
		netos.autoResponses = append(netos.autoResponses, types.AutoResponse{
			Pattern:  compiled,
			Response: spec.Response,
		})
	}

	return netos, nil
}

// MatchPrompt reports whether content ends in a known device prompt.
func (netos *Netos) MatchPrompt(content string) bool {
	for _, regex := range netos.promptRegexes {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// HasError reports whether content contains a known device error line.
func (netos *Netos) HasError(content string) bool {
	for _, regex := range netos.errorRegexes {
		if regex.MatchString(content) {
			return true
		}
	}
	return false
}

// ErrorHeadLines returns how many lines of a data answer, below the echo of
// the command, can hold a refusal; 0 has the whole answer read.
func (netos *Netos) ErrorHeadLines() int {
	return netos.errorHeadLines
}

// IsPromptContext reports whether line, as a terminal shows it, is one the box
// prints above its prompt.
func (netos *Netos) IsPromptContext(line string) bool {
	for _, regex := range netos.contexts {
		if regex.MatchString(line) {
			return true
		}
	}
	return false
}

// CleanShell returns the commands sent right after login (e.g. disable paging).
func (netos *Netos) CleanShell() []string {
	return netos.cleanShell
}

// GetAutoResponses returns the interactive prompt → reply pairs to apply during
// shell setup.
func (netos *Netos) GetAutoResponses() []types.AutoResponse {
	return netos.autoResponses
}
