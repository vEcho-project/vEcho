package vecho

import (
	"time"

	"vecho_final/scaner/internal/contextaudit"
	"vecho_final/scaner/internal/model"
)

const (
	DefaultScannerVersion = "vecho-scan/dev"
	DefaultSourceScanner  = "vecho_scan"
)

type Options struct {
	OutDir         string
	ProjectID      string
	ProjectName    string
	ProjectVersion string
	Technology     string
	ScannerVersion string
	SourceScanner  string
	Mode           string
}

type ProjectInfo struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Version    string `json:"version"`
	Technology string `json:"technology"`
}

type ScanMetadata struct {
	ScanDate       string      `json:"scan_date"`
	ScannerVersion string      `json:"scanner_version"`
	ProjectInfo    ProjectInfo `json:"project_info"`
}

type AffectedFile struct {
	FilePath    string `json:"file_path"`
	LineNumbers []int  `json:"line_numbers"`
}

type FlowNode struct {
	ID          string   `json:"id"`
	Description string   `json:"description"`
	Serial      string   `json:"serial"`
	ParentIDs   []string `json:"parent_ids"`
	FilePath    string   `json:"file_path"`
	FileName    string   `json:"file_name"`
	LineNumber  int      `json:"line_number"`
	Tag         string   `json:"tag"`
}

type VulnerabilityRecord struct {
	Fingerprint      string         `json:"fingerprint"`
	Description      string         `json:"description"`
	ShortDescription string         `json:"short_description"`
	AffectedFiles    []AffectedFile `json:"affected_files"`
	SourceScanner    string         `json:"source_scanner"`
	TaintedDataFlow  [][]FlowNode   `json:"tainted_data_flow"`
	CWE              string         `json:"cwe,omitempty"`
	Category         string         `json:"category,omitempty"`
	Severity         string         `json:"severity,omitempty"`
	Score            float64        `json:"score,omitempty"`
	Metadata         map[string]any `json:"metadata,omitempty"`
}

type ProjectReport struct {
	ScanMetadata    ScanMetadata          `json:"scan_metadata"`
	Vulnerabilities []VulnerabilityRecord `json:"vulnerabilities"`
}

type Summary struct {
	RunID                 string         `json:"run_id"`
	Mode                  string         `json:"mode"`
	RepoPath              string         `json:"repo_path"`
	Commit                string         `json:"commit,omitempty"`
	RunStatus             string         `json:"run_status"`
	SeedCount             int            `json:"seed_count"`
	CaseCount             int            `json:"case_count"`
	ConfirmedCaseCount    int            `json:"confirmed_case_count"`
	VulnerabilityCount    int            `json:"vulnerability_count"`
	RejectedCaseCount     int            `json:"rejected_case_count"`
	ExportedAt            time.Time      `json:"exported_at"`
	RunDir                string         `json:"run_dir"`
	VechoDir              string         `json:"vecho_dir"`
	ReportPath            string         `json:"report_path"`
	VulnerabilitiesPath   string         `json:"vulnerabilities_path"`
	RejectedCasesPath     string         `json:"rejected_cases_path,omitempty"`
	InternalArtifactsPath string         `json:"internal_artifacts_path,omitempty"`
	ByCategory            map[string]int `json:"by_category,omitempty"`
	BySeverity            map[string]int `json:"by_severity,omitempty"`
}

type RunManifest struct {
	RunID              string      `json:"run_id"`
	Mode               string      `json:"mode"`
	RepoPath           string      `json:"repo_path"`
	Commit             string      `json:"commit,omitempty"`
	RunStatus          string      `json:"run_status"`
	RunRoot            string      `json:"run_root"`
	VechoDir           string      `json:"vecho_dir"`
	GeneratedAt        time.Time   `json:"generated_at"`
	ProjectInfo        ProjectInfo `json:"project_info"`
	ScannerVersion     string      `json:"scanner_version"`
	SourceScanner      string      `json:"source_scanner"`
	VulnerabilityCount int         `json:"vulnerability_count"`
	SeedCount          int         `json:"seed_count"`
	CaseCount          int         `json:"case_count"`
	Usage              any         `json:"usage,omitempty"`
}

type Closure struct {
	RunStatus          string         `json:"run_status"`
	Closure            string         `json:"closure"`
	ClosureReason      string         `json:"closure_reason"`
	SeedCount          int            `json:"seed_count"`
	CaseCount          int            `json:"case_count"`
	ByStatus           map[string]int `json:"by_status"`
	VulnerabilityCount int            `json:"vulnerability_count"`
	RejectedCaseCount  int            `json:"rejected_case_count"`
}

type InternalVulnerability struct {
	VulnerabilityID string         `json:"vulnerability_id"`
	RunID           string         `json:"run_id"`
	CaseID          string         `json:"case_id"`
	Commit          string         `json:"commit,omitempty"`
	PluginID        string         `json:"plugin_id"`
	VulnType        string         `json:"vuln_type"`
	Title           string         `json:"title"`
	Confidence      float64        `json:"confidence"`
	DedupKey        string         `json:"dedup_key"`
	Source          InternalNode   `json:"source"`
	Sink            InternalNode   `json:"sink"`
	Path            []InternalNode `json:"path"`
	EvidenceRefs    []string       `json:"evidence_refs,omitempty"`
	CreatedAt       time.Time      `json:"created_at"`
	UpdatedAt       time.Time      `json:"updated_at"`
	Metadata        map[string]any `json:"metadata,omitempty"`
}

type InternalNode struct {
	NodeID      string `json:"node_id,omitempty"`
	Kind        string `json:"kind"`
	Symbol      string `json:"symbol,omitempty"`
	FilePath    string `json:"file_path"`
	Line        int    `json:"line"`
	Description string `json:"description"`
}

type RejectedCase struct {
	CaseID string `json:"case_id"`
	SeedID string `json:"seed_id,omitempty"`
	Status string `json:"status"`
	Reason string `json:"reason"`
}

type candidateCase struct {
	Result contextaudit.CaseResult
	Case   contextaudit.Case
	Seed   model.Seed
	Source contextaudit.ChainStep
	Sink   contextaudit.ChainStep
	Flow   []contextaudit.ChainStep
}
