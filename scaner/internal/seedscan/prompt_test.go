package seedscan

import (
	"strings"
	"testing"
)

func TestSystemPromptUsesGenericVulnerabilityLenses(t *testing.T) {
	prompt := systemPrompt()
	for _, want := range []string{
		"Generic vulnerability lenses",
		"Path/resource traversal",
		"Command, code, and expression injection",
		"Archive/package extraction",
		"Constructor, reflection, and sandbox boundaries",
		"Do not assume or target external answer keys",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("system prompt missing %q", want)
		}
	}
}
