package contextaudit

import (
	"strings"
	"testing"
)

func TestParseTaggedToolCalls(t *testing.T) {
	content := `<|tool_calls_section_begin|><|tool_call_begin|>functions.Read:0<|tool_call_argument_begin|>{"file_path":"A.java","offset":1,"limit":20}<|tool_call_end|><|tool_calls_section_end|>`
	action, err := parseAction(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(action.ToolCalls) != 1 || action.ToolCalls[0].Tool != "Read" {
		t.Fatalf("unexpected calls: %+v", action.ToolCalls)
	}
}

func TestSystemPromptHasGenericLensesAndAntiOverfitRule(t *testing.T) {
	prompt := systemPrompt()
	for _, want := range []string{
		"Generic vulnerability lenses",
		"Path/resource traversal",
		"Archive/package extraction",
		"Constructor/reflection/sandbox boundaries",
		"content.effect",
		"Do not assume or target external answer keys",
		"Seed rationale, titles, and propagation hints are hypotheses",
	} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("system prompt missing %q", want)
		}
	}
}
