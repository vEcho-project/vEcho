package model

import "encoding/json"

type ToolCallRequest struct {
	ID   string          `json:"id,omitempty"`
	Tool string          `json:"tool"`
	Args json.RawMessage `json:"args"`
}

type BlockUpdate struct {
	Status                   BlockStatus `json:"status"`
	Summary                  string      `json:"summary,omitempty"`
	SkippedReason            string      `json:"skipped_reason,omitempty"`
	StaticAnalysisHypothesis string      `json:"static_analysis_hypothesis,omitempty"`
}

type ActionEnvelope struct {
	Thought           string            `json:"thought,omitempty"`
	ToolCalls         []ToolCallRequest `json:"tool_calls,omitempty"`
	EmitSeeds         []Seed            `json:"emit_seed,omitempty"`
	UpdateBlockStatus *BlockUpdate      `json:"update_block_status,omitempty"`
	Finalize          bool              `json:"finalize,omitempty"`
}
