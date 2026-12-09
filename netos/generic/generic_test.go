package generic

import "testing"

func TestGenericMatchesCommonPrompts(t *testing.T) {
	netos := New()

	matches := []string{
		"host#",
		"host>",
		"user@host:~$",
		"some output\nRP/0/RP0/CPU0:host#",
		"host(config)#",
	}
	for _, content := range matches {
		if !netos.MatchPrompt(content) {
			t.Errorf("expected generic driver to match prompt %q", content)
		}
	}

	nonMatches := []string{
		"just some text without a terminator",
		"host ",
	}
	for _, content := range nonMatches {
		if netos.MatchPrompt(content) {
			t.Errorf("expected generic driver NOT to match %q", content)
		}
	}
}

func TestGenericHasNoErrorsOrShellSetup(t *testing.T) {
	netos := New()
	if netos.HasError("% Error: anything") {
		t.Error("generic driver should not flag errors")
	}
	if netos.CleanShell() != nil {
		t.Error("generic driver should run no clean-shell commands")
	}
	if netos.GetAutoResponses() != nil {
		t.Error("generic driver should have no auto-responses")
	}
}
