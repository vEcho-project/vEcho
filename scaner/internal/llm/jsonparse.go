package llm

import (
	"encoding/json"
	"fmt"
	"strings"

	"vecho_final/scaner/internal/model"
)

func ParseAction(content string) (model.ActionEnvelope, error) {
	var action model.ActionEnvelope
	clean := extractJSON(content)
	if clean == "" {
		return action, fmt.Errorf("no JSON object found in LLM response")
	}
	if err := json.Unmarshal([]byte(clean), &action); err != nil {
		return action, err
	}
	return action, nil
}

func extractJSON(s string) string {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "```") {
		lines := strings.Split(s, "\n")
		if len(lines) >= 3 {
			lines = lines[1 : len(lines)-1]
			s = strings.Join(lines, "\n")
		}
	}
	start := strings.Index(s, "{")
	end := strings.LastIndex(s, "}")
	if start < 0 || end < start {
		return ""
	}
	return s[start : end+1]
}
