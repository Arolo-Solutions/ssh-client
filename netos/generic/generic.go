// Package generic provides a permissive, vendor-agnostic fallback driver. It
// is used when no platform-specific (netos/<vendor>) and no caller-supplied
// (configurable) driver is available, so an unknown netos key degrades to a
// best-effort prompt match instead of failing the connection outright.
package generic

import (
	"regexp"

	ssh_netos "github.com/Arolo-Solutions/ssh-client/netos"
	"github.com/Arolo-Solutions/ssh-client/types"
)

// Compile-time assurance that Netos satisfies the driver interface.
var _ ssh_netos.Netos = Netos{}

// promptPattern matches the common network-OS / shell prompt shapes: a
// hostname-like token, an optional "(config-...)" mode suffix, and a #, >, or $
// terminator. It is deliberately loose — the generic driver makes no
// vendor-specific assumptions.
var promptPattern = regexp.MustCompile(`[\w\-.:/\[\]~]+(?:\([^)]+\))?[#>$] ?$`)

// Netos is the fallback driver. It only knows how to spot a generic prompt: it
// runs no clean-shell commands, flags no command errors, and answers no
// interactive prompts.
type Netos struct{}

// New returns the generic fallback driver.
func New() Netos { return Netos{} }

func (Netos) MatchPrompt(content string) bool { return promptPattern.MatchString(content) }

func (Netos) HasError(string) bool { return false }

func (Netos) CleanShell() []string { return nil }

func (Netos) GetAutoResponses() []types.AutoResponse { return nil }
