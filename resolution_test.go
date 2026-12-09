package ssh_client

import (
	"testing"

	"github.com/Arolo-Solutions/ssh-client/netos/configurable"
)

// TestNewSshClientUsesInjectedNetos verifies that a caller-supplied driver in
// SshOptions.Netos takes precedence over the netosKey lookup.
func TestNewSshClientUsesInjectedNetos(t *testing.T) {
	driver, err := configurable.New(configurable.Config{
		PromptPatterns: []string{`custom-prompt# ?$`},
	})
	if err != nil {
		t.Fatalf("failed to build configurable driver: %v", err)
	}

	// netosKey is "ios-xr" (a real hardcoded driver) but the injected driver
	// must win.
	client, err := NewSshClient("localhost:22", "ios-xr", "user", "pass", &SshOptions{Netos: driver})
	if err != nil {
		t.Fatalf("NewSshClient returned error: %v", err)
	}
	if !client.netos.MatchPrompt("custom-prompt#") {
		t.Error("expected the injected driver to be used (custom prompt should match)")
	}
	if client.netos.MatchPrompt("RP/0/RP0/CPU0:host#") {
		t.Error("expected the injected driver to be used, not the ios-xr hardcoded driver")
	}
}

// TestNewSshClientUnknownKeyFallsBackToGeneric verifies that an unknown netos
// key no longer fails the connection but degrades to the generic driver.
func TestNewSshClientUnknownKeyFallsBackToGeneric(t *testing.T) {
	client, err := NewSshClient("localhost:22", "totally-unknown-os", "user", "pass", &SshOptions{})
	if err != nil {
		t.Fatalf("an unknown netos key should fall back, not error: %v", err)
	}
	if client.netos == nil {
		t.Fatal("expected a fallback driver, got nil netos")
	}
	if !client.netos.MatchPrompt("host#") {
		t.Error("expected the generic fallback to match a basic prompt")
	}
}

// TestNewSshClientKnownKeyUsesHardcodedDriver verifies the legacy path still
// resolves the hardcoded per-vendor driver when no driver is injected.
func TestNewSshClientKnownKeyUsesHardcodedDriver(t *testing.T) {
	client, err := NewSshClient("localhost:22", "ios-xr", "user", "pass", &SshOptions{})
	if err != nil {
		t.Fatalf("NewSshClient returned error: %v", err)
	}
	if !client.netos.MatchPrompt("RP/0/RP0/CPU0:host#") {
		t.Error("expected the ios-xr hardcoded driver to match an IOS-XR prompt")
	}
}
