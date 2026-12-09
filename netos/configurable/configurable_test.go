package configurable

import "testing"

func TestErrorHeadLines(t *testing.T) {
	netos, err := New(Config{ErrorHeadLines: 2})
	if err != nil {
		t.Fatal(err)
	}
	if netos.ErrorHeadLines() != 2 {
		t.Errorf("ErrorHeadLines %d, want 2", netos.ErrorHeadLines())
	}
	if unset, _ := New(Config{}); unset.ErrorHeadLines() != 0 {
		t.Error("a profile without it must have the whole answer read")
	}
}

func TestPromptContexts(t *testing.T) {
	netos, err := New(Config{PromptContexts: []string{`^\[edit.*\]$`}})
	if err != nil {
		t.Fatal(err)
	}
	if !netos.IsPromptContext("[edit interfaces]") || netos.IsPromptContext("description [edit]") {
		t.Error("IsPromptContext must match the profile's patterns")
	}
	if _, err := New(Config{PromptContexts: []string{"("}}); err == nil {
		t.Error("a bad prompt context pattern must be rejected")
	}
}

func TestNewCompilesAndMatches(t *testing.T) {
	netos, err := New(Config{
		PromptPatterns: []string{`[\w\-.:/\[\]~]+[#>] ?$`},
		ErrorPatterns:  []string{`% ?Error`, `Invalid input`},
		CleanShell:     []string{"terminal length 0", "terminal width 512"},
		AutoResponses: []AutoResponseSpec{
			{Pattern: `Continue\? \[yes\]`, Response: "yes"},
		},
	})
	if err != nil {
		t.Fatalf("New returned error: %v", err)
	}

	if !netos.MatchPrompt("RP/0/RP0/CPU0:host#") {
		t.Error("MatchPrompt should match an IOS-XR-style prompt")
	}
	if netos.MatchPrompt("partial output without a prompt") {
		t.Error("MatchPrompt should not match a non-prompt line")
	}

	if !netos.HasError("% Error: something bad") {
		t.Error("HasError should match a '% Error' line")
	}
	if !netos.HasError("config\nInvalid input detected") {
		t.Error("HasError should match an 'Invalid input' line")
	}
	if netos.HasError("clean output\nhost#") {
		t.Error("HasError should not flag clean output")
	}

	clean := netos.CleanShell()
	if len(clean) != 2 || clean[0] != "terminal length 0" || clean[1] != "terminal width 512" {
		t.Errorf("CleanShell mismatch: %v", clean)
	}

	autos := netos.GetAutoResponses()
	if len(autos) != 1 || autos[0].Response != "yes" || autos[0].Pattern == nil {
		t.Errorf("GetAutoResponses mismatch: %+v", autos)
	}
	if !autos[0].Pattern.MatchString("Continue? [yes]") {
		t.Error("auto-response pattern should match the prompt")
	}
}

func TestNewRejectsBadRegex(t *testing.T) {
	cases := []Config{
		{PromptPatterns: []string{"("}},
		{ErrorPatterns: []string{"["}},
		{AutoResponses: []AutoResponseSpec{{Pattern: "(", Response: "x"}}},
	}
	for index, config := range cases {
		if _, err := New(config); err == nil {
			t.Errorf("case %d: expected an error for an invalid regex, got nil", index)
		}
	}
}

func TestEmptyConfigMatchesNothing(t *testing.T) {
	netos, err := New(Config{})
	if err != nil {
		t.Fatalf("New returned error for empty config: %v", err)
	}
	if netos.MatchPrompt("host#") {
		t.Error("empty config should match no prompt")
	}
	if netos.HasError("% Error") {
		t.Error("empty config should flag no error")
	}
	if netos.CleanShell() != nil {
		t.Error("empty config should have no clean-shell commands")
	}
	if netos.GetAutoResponses() != nil {
		t.Error("empty config should have no auto-responses")
	}
}
