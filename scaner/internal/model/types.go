package model

import "time"

type SeedKind string

const (
	SeedSource         SeedKind = "source"
	SeedSink           SeedKind = "sink"
	SeedSanitizer      SeedKind = "sanitizer"
	SeedPropagationHop SeedKind = "propagation_hop"
	SeedControlPoint   SeedKind = "control_point"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

type Location struct {
	File   string `json:"file"`
	Line   int    `json:"line,omitempty"`
	Column int    `json:"column,omitempty"`
	Symbol string `json:"symbol,omitempty"`
}

type Evidence struct {
	File    string `json:"file"`
	Line    int    `json:"line,omitempty"`
	Snippet string `json:"snippet,omitempty"`
}

type AuditFocus struct {
	SASTGapFocus             []string `json:"sast_gap_focus,omitempty"`
	WhyStaticAnalysisMayMiss string   `json:"why_static_analysis_may_miss,omitempty"`
}

type Seed struct {
	ID                  string     `json:"id"`
	Kind                SeedKind   `json:"kind"`
	Subkind             string     `json:"subkind,omitempty"`
	Confidence          Confidence `json:"confidence"`
	Title               string     `json:"title"`
	Location            Location   `json:"location"`
	Module              string     `json:"module,omitempty"`
	Language            string     `json:"language,omitempty"`
	AuditFocus          AuditFocus `json:"audit_focus,omitempty"`
	Evidence            []Evidence `json:"evidence,omitempty"`
	TaintTags           []string   `json:"taint_tags,omitempty"`
	Rationale           string     `json:"rationale"`
	PropagationHint     string     `json:"propagation_hint,omitempty"`
	DownstreamQuestions []string   `json:"downstream_questions,omitempty"`
	ScanBlockID         string     `json:"scan_block_id,omitempty"`
	DiscoveredAt        time.Time  `json:"discovered_at,omitempty"`
	QualityScore        int        `json:"quality_score,omitempty"`
}

type Scope struct {
	Paths []string `json:"paths,omitempty"`
	Globs []string `json:"globs,omitempty"`
}

type BlockStatus string

const (
	BlockPending           BlockStatus = "pending"
	BlockInProgress        BlockStatus = "in_progress"
	BlockCompleted         BlockStatus = "completed"
	BlockSkippedWithReason BlockStatus = "skipped_with_reason"
)

type ScanBlock struct {
	ID                         string      `json:"id"`
	Title                      string      `json:"title"`
	Scope                      Scope       `json:"scope"`
	Focus                      []string    `json:"focus,omitempty"`
	SASTGapFocus               []string    `json:"sast_gap_focus,omitempty"`
	WhyStaticAnalysisMayMiss   string      `json:"why_static_analysis_may_miss,omitempty"`
	Rationale                  string      `json:"rationale,omitempty"`
	Queries                    []string    `json:"queries,omitempty"`
	Status                     BlockStatus `json:"status"`
	DoneCondition              string      `json:"done_condition,omitempty"`
	Summary                    string      `json:"summary,omitempty"`
	SkippedReason              string      `json:"skipped_reason,omitempty"`
	StartedAt                  time.Time   `json:"started_at,omitempty"`
	CompletedAt                time.Time   `json:"completed_at,omitempty"`
	ToolCalls                  int         `json:"tool_calls,omitempty"`
	SeedsFound                 int         `json:"seeds_found,omitempty"`
	StaticAnalysisHypothesisOK *bool       `json:"static_analysis_hypothesis_ok,omitempty"`
}

type Plan struct {
	CreatedAt time.Time   `json:"created_at"`
	Blocks    []ScanBlock `json:"blocks"`
}

type Module struct {
	Name    string   `json:"name"`
	Paths   []string `json:"paths,omitempty"`
	Globs   []string `json:"globs,omitempty"`
	Signals []string `json:"signals,omitempty"`
}

type Inventory struct {
	RepoPath       string              `json:"repo_path"`
	GitBranch      string              `json:"git_branch,omitempty"`
	GitHead        string              `json:"git_head,omitempty"`
	Languages      []string            `json:"languages"`
	LanguageCounts map[string]int      `json:"language_counts,omitempty"`
	BuildFiles     []string            `json:"build_files,omitempty"`
	Frameworks     []string            `json:"frameworks,omitempty"`
	Modules        []Module            `json:"modules,omitempty"`
	HighSignalDocs []string            `json:"high_signal_docs,omitempty"`
	Signals        map[string][]string `json:"signals,omitempty"`
	FileCount      int                 `json:"file_count"`
	ScannedAt      time.Time           `json:"scanned_at"`
}
