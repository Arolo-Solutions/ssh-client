package ssh_client

import (
	"os"
	"strings"
	"testing"
	"time"

	ssh_netos "github.com/Arolo-Solutions/ssh-client/netos"
	"github.com/Arolo-Solutions/ssh-client/netos/configurable"
	"github.com/Arolo-Solutions/ssh-client/netos/generic"
	ios_xr "github.com/Arolo-Solutions/ssh-client/netos/ios-xr"
	"github.com/Arolo-Solutions/ssh-client/netos/srlinux"
	"github.com/Arolo-Solutions/ssh-client/netos/sros"
	"golang.org/x/crypto/ssh"
)

// Environment variables for test configuration
const (
	ENV_HOST    = "SSH_TEST_HOST"
	ENV_PORT    = "SSH_TEST_PORT"
	ENV_USER    = "SSH_TEST_USER"
	ENV_PASS    = "SSH_TEST_PASS"
	ENV_COMMAND = "SSH_TEST_COMMAND"
)

// Default values
const (
	DEFAULT_PORT    = "22"
	DEFAULT_COMMAND = "show version"
)

// GetTestSshOptions creates ssh options suitable for testing
func GetTestSshOptions() *SshOptions {
	return &SshOptions{
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
}

// getEnvOrDefault gets an environment variable or returns a default value
func getEnvOrDefault(key, defaultValue string) string {
	value := os.Getenv(key)
	if value == "" {
		return defaultValue
	}
	return value
}

// skipIfMissingRealDeviceInfo skips the test if real device info is not provided
func skipIfMissingRealDeviceInfo(t *testing.T) {
	host := os.Getenv(ENV_HOST)
	user := os.Getenv(ENV_USER)
	pass := os.Getenv(ENV_PASS)

	if host == "" || user == "" || pass == "" {
		t.Skip("Skipping test: Missing device info. Set SSH_TEST_HOST, SSH_TEST_USER, and SSH_TEST_PASS environment variables")
	}
}

// getRealDeviceAddress returns the address string for the real device
func getRealDeviceAddress() string {
	host := os.Getenv(ENV_HOST)
	port := getEnvOrDefault(ENV_PORT, DEFAULT_PORT)
	return host + ":" + port
}

// getCredentials returns the username and password for the real device
func getCredentials() (string, string) {
	user := os.Getenv(ENV_USER)
	pass := os.Getenv(ENV_PASS)
	return user, pass
}

// getTestCommand returns the command to test
func getTestCommand() string {
	return getEnvOrDefault(ENV_COMMAND, DEFAULT_COMMAND)
}

// TestNewSshClient tests the creation of a new SSH client
func TestNewSshClient(t *testing.T) {
	// This test doesn't require a real device
	options := GetTestSshOptions()
	client, err := NewSshClient("localhost:22", "ios-xr", "testuser", "testpass", options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	if client == nil {
		t.Fatal("Failed to create SSH client")
	}

	if client.host != "localhost:22" {
		t.Errorf("Expected host to be localhost:22, got %s", client.host)
	}

	if client.config.User != "testuser" {
		t.Errorf("Expected user to be testuser, got %s", client.config.User)
	}

	if client.answerTimeout(0) != 2*options.Timeout {
		t.Errorf("Expected answerTimeout to be %v, got %v", 2*options.Timeout, client.answerTimeout(0))
	}
}

// TestSshOptionsDefaults tests that default values are set for SSH options
func TestSshOptionsDefaults(t *testing.T) {
	options := &SshOptions{}
	options.sanitize()

	if options.HostKeyCallback == nil {
		t.Error("Expected default HostKeyCallback to be set")
	}

	if options.Timeout != 30*time.Second {
		t.Errorf("Expected default Timeout to be 30s, got %v", options.Timeout)
	}
}

// TestConnectAndRun tests connecting to a device and running commands
func TestConnectAndRun(t *testing.T) {
	skipIfMissingRealDeviceInfo(t)

	// Get connection details
	addr := getRealDeviceAddress()
	username, password := getCredentials()
	command := getTestCommand()

	// Create client
	options := GetTestSshOptions()
	client, err := NewSshClient(addr, "ios-xr", username, password, options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	// Connect
	err = client.Connect()
	if err != nil {
		t.Fatalf("Failed to connect to %s: %v", addr, err)
	}
	defer client.Close()

	// Test command
	output, _, err := client.Run(command, CommandOptions{})
	if err != nil {
		t.Fatalf("Failed to run command %q: %v", command, err)
	}

	t.Logf("Command output: %s", output)
}

func TestCommandFlow(t *testing.T) {
	skipIfMissingRealDeviceInfo(t)

	// Get connection details
	addr := getRealDeviceAddress()
	username, password := getCredentials()

	// Create client
	options := GetTestSshOptions()
	client, err := NewSshClient(addr, "ios-xr", username, password, options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	// Connect
	err = client.Connect()
	if err != nil {
		t.Fatalf("Failed to connect to %s: %v", addr, err)
	}
	defer client.Close()

	command := "ping 172.31.0.254 vrf mgmt"
	output, _, err := client.Run(command, CommandOptions{})
	if err != nil {
		t.Fatalf("Failed to run command %q: %v", command, err)
	}
	t.Logf("Command output: %s", output)

	command = "config"
	output, _, err = client.Run(command, CommandOptions{})
	if err != nil {
		t.Fatalf("Failed to run command %q: %v", command, err)
	}
	t.Logf("Command output: %s", output)

	command = "hostname core1-oups"
	output, _, err = client.Run(command, CommandOptions{})
	if err != nil {
		t.Fatalf("Failed to run command %q: %v", command, err)
	}
	t.Logf("Command output: %s", output)

	command = "end"
	output, _, err = client.Run(command, CommandOptions{
		Inputs: []InputReply{
			{
				Prompt: "commit them before exiting(yes/no/cancel)? [cancel]:",
				Answer: "no",
				Match:  Suffix,
			},
		},
	})
	if err != nil {
		t.Fatalf("Failed to run command %q: %v", command, err)
	}
	t.Logf("Command output: %s", output)
}

// TestAuthFailure tests handling of authentication failures
func TestAuthFailure(t *testing.T) {
	skipIfMissingRealDeviceInfo(t)

	// Get connection details
	addr := getRealDeviceAddress()
	username, password := getCredentials()

	// Create client with wrong password
	options := GetTestSshOptions()
	wrongPassword := password + "_wrong"
	client, err := NewSshClient(addr, "ios-xr", username, wrongPassword, options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	// Try to connect
	err = client.Connect()
	if err == nil {
		t.Fatal("Expected authentication to fail, but it succeeded")
	}

	// Check if error message indicates authentication failure
	if !strings.Contains(strings.ToLower(err.Error()), "auth") &&
		!strings.Contains(strings.ToLower(err.Error()), "authenticate") &&
		!strings.Contains(strings.ToLower(err.Error()), "permission") {
		t.Errorf("Expected authentication error, got: %v", err)
	}
}

// TestInteractiveCommand tests a command with interactive prompts if provided
func TestInteractiveCommand(t *testing.T) {
	skipIfMissingRealDeviceInfo(t)

	interactiveCmd := os.Getenv("SSH_TEST_INTERACTIVE_CMD")
	promptStr := os.Getenv("SSH_TEST_PROMPT_STR")
	answerStr := os.Getenv("SSH_TEST_ANSWER_STR")
	expectedStr := os.Getenv("SSH_TEST_EXPECTED_STR")

	// Skip if interactive test info is not provided
	if interactiveCmd == "" || promptStr == "" || answerStr == "" || expectedStr == "" {
		t.Skip("Skipping interactive test: Set SSH_TEST_INTERACTIVE_CMD, SSH_TEST_PROMPT_STR, SSH_TEST_ANSWER_STR, and SSH_TEST_EXPECTED_STR environment variables")
	}

	// Get connection details
	addr := getRealDeviceAddress()
	username, password := getCredentials()

	// Create client
	options := GetTestSshOptions()
	client, err := NewSshClient(addr, "ios-xr", username, password, options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	// Connect
	err = client.Connect()
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}
	defer client.Close()

	// Run command that requires input
	cmdOpts := CommandOptions{
		Inputs: []InputReply{
			{
				Prompt: promptStr,
				Answer: answerStr,
				Match:  Contains,
			},
		},
	}

	output, _, err := client.Run(interactiveCmd, cmdOpts)
	if err != nil {
		t.Fatalf("Failed to run interactive command: %v", err)
	}

	if !strings.Contains(output, expectedStr) {
		t.Errorf("Expected output to contain %q, got: %s", expectedStr, output)
	}
}

// TestIsAlive tests the IsAlive method
func TestIsAlive(t *testing.T) {
	skipIfMissingRealDeviceInfo(t)

	// Get connection details
	addr := getRealDeviceAddress()
	username, password := getCredentials()

	// Create client
	options := GetTestSshOptions()
	client, err := NewSshClient(addr, "ios-xr", username, password, options)
	if err != nil {
		t.Fatalf("Failed to create SSH client: %v", err)
	}

	// Connect
	err = client.Connect()
	if err != nil {
		t.Fatalf("Failed to connect: %v", err)
	}

	// Test IsAlive
	if !client.IsAlive() {
		t.Error("Expected IsAlive to return true for active connection")
	}

	// Close connection
	client.Close()

	// Test IsAlive again
	if client.IsAlive() {
		t.Error("Expected IsAlive to return false for closed connection")
	}
}

// TestMatchPrompt tests the prompt matching functionality
func TestMatchPrompt(t *testing.T) {
	client := &SshClient{
		netos: generic.New(),
	}

	testCases := []struct {
		input    string
		expected bool
	}{
		{"router>", true},
		{"some output\nrouter>", true},
		{"router(config)>", true}, // Different prompt format
		{"router ", false},        // Incomplete prompt
		{"not a prompt", false},   // Not a prompt
	}

	for _, tc := range testCases {
		result := client.matchPrompt(tc.input)
		if result != tc.expected {
			t.Errorf("matchPrompt(%q) = %v, expected %v", tc.input, result, tc.expected)
		}
	}
}

// TestMatchPromptStripsTerminalEscapes covers a prompt wrapped in terminal
// control codes. SR Linux redraws its prompt in colour and appends cursor moves
// after the "#", so the raw chunk does not end with the prompt and an
// end-anchored driver pattern cannot match it. Without stripping, drainToPrompt
// never detects the prompt and burns its whole maxTry budget on every connect.
func TestMatchPromptStripsTerminalEscapes(t *testing.T) {
	client := &SshClient{netos: srlinux.SrLinux{}}

	// Exactly what SR Linux 24.10 sends after the cursor-position query is answered.
	realChunk := "\x1b[6n\x1b[?2004h\x1b[?25l\x1b[0m\x1b[?7l\x1b[0m\x1b[J\x1b[0m" +
		"--{ + running }--[  ]--\x1b[0m\r\r\n\x1b[0mA:r1-srl#\x1b[9D\x1b[10C" +
		"\x1b[?7h\x1b[0m\x1b[?12l\x1b[?25h\x1b[?2004l"

	testCases := []struct {
		name     string
		input    string
		expected bool
	}{
		{"colour-wrapped prompt with trailing cursor moves", realChunk, true},
		// A prompt waits on its line: a line break after it is data going on.
		{"prompt followed by a newline", "\r\nA:r1-srl#\r\n", false},
		{"escape-free prompt still matches", "\nA:r1-srl#", true},
		{"ESC 7 / ESC 8 cursor save-restore stripped", "\x1b7\r\nA:r1-srl#\x1b8", true},
		{"mid-stream output is not a prompt", "\x1b[0msome output\x1b[0m", false},
		{"escapes alone are not a prompt", "\x1b[?2004h\x1b[0m", false},
	}

	for _, testCase := range testCases {
		if result := client.matchPrompt(testCase.input); result != testCase.expected {
			t.Errorf("%s: matchPrompt(%q) = %v, expected %v",
				testCase.name, testCase.input, result, testCase.expected)
		}
	}
}

// TestMatchPromptOnTheLastLine: the prompt is matched on the last line of the
// whole answer, with and without the line break before it.
func TestMatchPromptOnTheLastLine(t *testing.T) {
	anchored, err := configurable.New(configurable.Config{PromptPatterns: []string{`^[\w:]+#$`}})
	if err != nil {
		t.Fatal(err)
	}
	twoLines, err := configurable.New(configurable.Config{PromptPatterns: []string{`--\{.*\}--.*\n[AB]:\S+#$`}})
	if err != nil {
		t.Fatal(err)
	}
	crlf, err := configurable.New(configurable.Config{PromptPatterns: []string{`--\{.*\}--.*\r\n[AB]:\S+#$`}})
	if err != nil {
		t.Fatal(err)
	}
	longAnswer := strings.Repeat("interface Loopback0\r\n", 1000)
	testCases := []struct {
		name     string
		netos    ssh_netos.Netos
		input    string
		expected bool
	}{
		{"a pattern anchored at the start, after an answer", anchored, longAnswer + "A:box#", true},
		{"a pattern anchored at the start, alone", anchored, "A:box#", true},
		{"SR OS after an answer", sros.SrOs{}, longAnswer + "A:box#", true},
		{"SR OS alone", sros.SrOs{}, "*A:box#", true},
		{"a prompt split between two reads", ios_xr.IosXR{}, longAnswer + "RP/0/RP0/CPU0:box" + "#", true},
		{"a data line a read ends on", ios_xr.IosXR{}, longAnswer + " description core#\r\n", false},
		{"an answer that has not reached its prompt", ios_xr.IosXR{}, longAnswer, false},
		{"a pattern spanning two lines", twoLines, longAnswer + "--{ running }--[  ]--\r\nA:srl#", true},
		{"a prompt redrawn after a carriage return", sros.SrOs{}, longAnswer + "data\rA:box#", true},
		{"a data line a read ends on before its \\n", ios_xr.IosXR{}, longAnswer + " description core#\r", false},
		{"a pattern that spells \\r\\n", crlf, longAnswer + "--{ running }--[  ]--\r\nA:srl#", true},
	}
	for _, testCase := range testCases {
		client := &SshClient{netos: testCase.netos}
		if result := client.matchPrompt(testCase.input); result != testCase.expected {
			t.Errorf("%s: matchPrompt = %v, expected %v", testCase.name, result, testCase.expected)
		}
	}
}

// TestProcessBackspaces tests the backspace processing functionality
func TestProcessBackspaces(t *testing.T) {
	testCases := []struct {
		input    string
		expected string
	}{
		{"hello", "hello"},
		{"hello\b", "hell"},
		{"hello\b\b", "hel"},
		{"hello\bworld", "hellworld"},
		{"hello   \b\b\b\b\bworld", "helworld"},
		{"\b\bhello", "hello"},
		{"he\bllo", "hllo"},
	}

	for _, tc := range testCases {
		result := processBackspaces(tc.input)
		if result != tc.expected {
			t.Errorf("processBackspaces(%q) = %q, expected %q", tc.input, result, tc.expected)
		}
	}
}
