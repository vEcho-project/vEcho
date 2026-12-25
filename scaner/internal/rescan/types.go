package rescan

import "vecho_final/scaner/internal/vecho"

const (
	Mode          = "rescan"
	SourceScanner = "vecho_rescan"
)

type GuidanceRecord struct {
	Fingerprint string   `json:"fingerprint,omitempty"`
	Source      string   `json:"source"`
	Content     string   `json:"content"`
	Tags        []string `json:"tags,omitempty"`
	ProjectID   string   `json:"project_id,omitempty"`
}

type Bundle struct {
	ProjectID            string                      `json:"project_id"`
	RepoPath             string                      `json:"repo_path"`
	KnownVulnerabilities []vecho.VulnerabilityRecord `json:"known_vulnerabilities"`
	Guidance             []GuidanceRecord            `json:"guidance"`
	Metadata             map[string]any              `json:"metadata,omitempty"`
}

type Input struct {
	Bundle     Bundle           `json:"bundle"`
	Guidance   []GuidanceRecord `json:"guidance"`
	PromptText string           `json:"prompt_text"`
}
