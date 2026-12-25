package vecho

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"vecho_final/scaner/internal/contextaudit"
	"vecho_final/scaner/internal/model"
	"vecho_final/scaner/internal/output"
	"vecho_final/scaner/internal/session"
)

type exportInput struct {
	Session   session.Metadata
	Inventory model.Inventory
	Seeds     []model.Seed
	SeedsByID map[string]model.Seed
	Results   contextaudit.Summary
	CasesByID map[string]contextaudit.Case
	Usage     session.UsageSummary
}

func ExportSession(sessionDir string, opts Options) (Summary, error) {
	abs, err := filepath.Abs(sessionDir)
	if err != nil {
		return Summary{}, err
	}
	in, err := loadExportInput(abs)
	if err != nil {
		return Summary{}, err
	}
	return exportLoaded(in, abs, opts)
}

func exportLoaded(in exportInput, sessionDir string, opts Options) (Summary, error) {
	normalizeOptions(&opts)
	vechoDir := opts.OutDir
	if strings.TrimSpace(vechoDir) == "" {
		vechoDir = filepath.Join(sessionDir, "vecho")
	}
	if !filepath.IsAbs(vechoDir) {
		vechoDir = filepath.Join(sessionDir, vechoDir)
	}
	internalDir := filepath.Join(vechoDir, "internal")
	if err := os.MkdirAll(internalDir, 0o700); err != nil {
		return Summary{}, err
	}

	records := []VulnerabilityRecord{}
	internalVulns := []InternalVulnerability{}
	rejected := []RejectedCase{}
	cases := make([]contextaudit.Case, 0, len(in.CasesByID))
	confirmedCount := 0

	for _, result := range in.Results.Results {
		if result.Status == contextaudit.StatusConfirmed {
			confirmedCount++
		}
		c, hasCase := in.CasesByID[result.CaseID]
		if hasCase {
			cases = append(cases, c)
		}
		if result.Status != contextaudit.StatusConfirmed {
			rejected = append(rejected, RejectedCase{CaseID: result.CaseID, SeedID: result.SeedID, Status: string(result.Status), Reason: "not_confirmed"})
			continue
		}
		if !hasCase {
			rejected = append(rejected, RejectedCase{CaseID: result.CaseID, SeedID: result.SeedID, Status: string(result.Status), Reason: "case_file_missing"})
			continue
		}
		cand, ok, reason := buildCandidateCase(result, c, in.SeedsByID)
		if !ok {
			rejected = append(rejected, RejectedCase{CaseID: result.CaseID, SeedID: result.SeedID, Status: string(result.Status), Reason: reason})
			continue
		}
		record, internal := buildVulnerabilityRecord(in, cand, opts)
		if err := validateRecord(record); err != nil {
			rejected = append(rejected, RejectedCase{CaseID: result.CaseID, SeedID: result.SeedID, Status: string(result.Status), Reason: "invalid_record: " + err.Error()})
			continue
		}
		records = append(records, record)
		internalVulns = append(internalVulns, internal)
	}

	sort.Slice(records, func(i, j int) bool { return records[i].Fingerprint < records[j].Fingerprint })
	sort.Slice(internalVulns, func(i, j int) bool { return internalVulns[i].VulnerabilityID < internalVulns[j].VulnerabilityID })
	sort.Slice(cases, func(i, j int) bool { return cases[i].CaseID < cases[j].CaseID })

	report := buildProjectReport(in, records, opts)
	summary := buildSummary(in, sessionDir, vechoDir, records, rejected, confirmedCount, opts)
	manifest := buildManifest(in, summary, report.ScanMetadata.ProjectInfo, opts)
	closure := buildClosure(in, records, rejected)

	reportPath := filepath.Join(vechoDir, "report.json")
	vulnsPath := filepath.Join(vechoDir, "vulnerabilities.jsonl")
	rejectedPath := filepath.Join(internalDir, "rejected_cases.json")
	if err := output.WriteJSON(reportPath, report); err != nil {
		return Summary{}, err
	}
	if err := writeJSONL(vulnsPath, records); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(vechoDir, "summary.json"), summary); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(vechoDir, "run_manifest.json"), manifest); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(vechoDir, "scan_closure.json"), closure); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(internalDir, "run.json"), in.Session); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(internalDir, "seeds.json"), in.Seeds); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(internalDir, "cases.json"), cases); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(filepath.Join(internalDir, "vulnerabilities.internal.json"), internalVulns); err != nil {
		return Summary{}, err
	}
	if err := output.WriteJSON(rejectedPath, rejected); err != nil {
		return Summary{}, err
	}
	return summary, nil
}

func loadExportInput(sessionDir string) (exportInput, error) {
	meta, err := session.LoadMetadata(sessionDir)
	if err != nil {
		return exportInput{}, err
	}
	store := session.NewStore(sessionDir)
	inv, err := store.LoadInventory()
	if err != nil {
		return exportInput{}, err
	}
	seeds, err := store.LoadSeeds()
	if err != nil {
		return exportInput{}, err
	}
	seedsByID := map[string]model.Seed{}
	for _, seed := range seeds {
		seedsByID[seed.ID] = seed
	}
	var ctxSummary contextaudit.Summary
	ctxStore := contextaudit.NewStore(sessionDir)
	if err := readJSON(ctxStore.ResultsPath, &ctxSummary); err != nil {
		return exportInput{}, err
	}
	casesByID := map[string]contextaudit.Case{}
	for _, result := range ctxSummary.Results {
		var c contextaudit.Case
		if err := readJSON(ctxStore.CasePath(result.CaseID), &c); err == nil {
			casesByID[result.CaseID] = c
		}
	}
	var usage session.UsageSummary
	_ = readJSON(store.UsagePath, &usage)
	return exportInput{Session: meta, Inventory: inv, Seeds: seeds, SeedsByID: seedsByID, Results: ctxSummary, CasesByID: casesByID, Usage: usage}, nil
}

func buildCandidateCase(result contextaudit.CaseResult, c contextaudit.Case, seedsByID map[string]model.Seed) (candidateCase, bool, string) {
	seed := c.Seed
	if existing, ok := seedsByID[result.SeedID]; ok {
		seed = existing
	}
	if len(c.Steps) < 2 {
		return candidateCase{}, false, "insufficient_flow_steps"
	}
	source, ok := findStep(c.Steps, result.SourceStepID, contextaudit.StepSource, true)
	if !ok {
		return candidateCase{}, false, "missing_source_or_sink"
	}
	sink, ok := findStep(c.Steps, result.SinkStepID, contextaudit.StepSink, false)
	if !ok {
		return candidateCase{}, false, "missing_source_or_sink"
	}
	flow := append([]contextaudit.ChainStep(nil), c.Steps...)
	return candidateCase{Result: result, Case: c, Seed: seed, Source: source, Sink: sink, Flow: flow}, true, ""
}

func findStep(steps []contextaudit.ChainStep, id string, kind contextaudit.StepKind, first bool) (contextaudit.ChainStep, bool) {
	if strings.TrimSpace(id) != "" {
		for _, step := range steps {
			if step.StepID == id {
				return step, step.Kind == kind
			}
		}
	}
	if first {
		for _, step := range steps {
			if step.Kind == kind {
				return step, true
			}
		}
	} else {
		for i := len(steps) - 1; i >= 0; i-- {
			if steps[i].Kind == kind {
				return steps[i], true
			}
		}
	}
	return contextaudit.ChainStep{}, false
}

func buildProjectReport(in exportInput, records []VulnerabilityRecord, opts Options) ProjectReport {
	return ProjectReport{ScanMetadata: ScanMetadata{ScanDate: scanDate(in.Session), ScannerVersion: opts.ScannerVersion, ProjectInfo: projectInfo(in, opts)}, Vulnerabilities: records}
}

func buildVulnerabilityRecord(in exportInput, cand candidateCase, opts Options) (VulnerabilityRecord, InternalVulnerability) {
	category := classifyCategory(cand.Seed, cand.Case, cand.Flow)
	primaryFile, primaryLine := primaryAnchor(cand.Source, cand.Sink, cand.Flow)
	fingerprint, fullDigest := stableFingerprint(category, primaryFile, primaryLine, opts.SourceScanner)
	severity := severityFor(cand.Seed, category, false)
	flowNodes := buildFlowNodes(cand.Case.CaseID, cand.Flow)
	affected := buildAffectedFiles(flowNodes)
	dedup := dedupKey(category, cand.Source, cand.Sink)
	short := shortDescription(category, cand.Seed)
	desc := buildDescription(short, cand)
	metadata := map[string]any{
		"session_id":                   in.Session.SessionID,
		"run_id":                       in.Session.SessionID,
		"case_id":                      cand.Case.CaseID,
		"seed_id":                      cand.Seed.ID,
		"seed_kind":                    cand.Seed.Kind,
		"scan_block_id":                cand.Seed.ScanBlockID,
		"commit":                       in.Inventory.GitHead,
		"confidence":                   cand.Seed.Confidence,
		"quality_score":                cand.Seed.QualityScore,
		"sast_gap_focus":               cand.Seed.AuditFocus.SASTGapFocus,
		"why_static_analysis_may_miss": cand.Seed.AuditFocus.WhyStaticAnalysisMayMiss,
		"dedup_key":                    dedup,
		"full_fingerprint_sha1":        fullDigest,
		"contextaudit_status":          cand.Result.Status,
		"contextaudit_reason":          cand.Result.Reason,
		"step_count":                   cand.Result.StepCount,
		"fact_count":                   cand.Result.FactCount,
		"source_step_id":               cand.Source.StepID,
		"sink_step_id":                 cand.Sink.StepID,
	}
	if !in.Usage.Total.IsZero() {
		metadata["usage"] = in.Usage.Total
	}
	record := VulnerabilityRecord{Fingerprint: fingerprint, Description: desc, ShortDescription: short, AffectedFiles: affected, SourceScanner: opts.SourceScanner, TaintedDataFlow: [][]FlowNode{flowNodes}, CWE: cweForCategory(category), Category: category, Severity: severity, Score: scoreForSeverity(severity), Metadata: metadata}
	internal := buildInternalVulnerability(in, cand, record, fullDigest, dedup)
	return record, internal
}

func buildFlowNodes(caseID string, steps []contextaudit.ChainStep) []FlowNode {
	nodes := make([]FlowNode, 0, len(steps))
	for i, step := range steps {
		id := stableFlowNodeID(caseID, step.StepID, i)
		parents := []string{}
		if i > 0 {
			parents = []string{nodes[i-1].ID}
		}
		file := canonicalPath(step.File)
		nodes = append(nodes, FlowNode{ID: id, Description: firstNonEmpty(step.Summary, step.Snippet, step.Symbol, string(step.Kind)), Serial: strconv.Itoa(i + 1), ParentIDs: parents, FilePath: file, FileName: filepath.Base(file), LineNumber: maxInt(step.Line, 1), Tag: mapStepKind(step.Kind)})
	}
	return nodes
}

func stableFlowNodeID(caseID, stepID string, index int) string {
	if strings.TrimSpace(stepID) == "" {
		stepID = fmt.Sprintf("step-%06d", index+1)
	}
	return safeID(caseID + "-" + stepID)
}

func mapStepKind(kind contextaudit.StepKind) string {
	switch kind {
	case contextaudit.StepSource:
		return "source"
	case contextaudit.StepSink:
		return "sink"
	default:
		return "propagator"
	}
}

func buildDescription(short string, cand candidateCase) string {
	source := fmt.Sprintf("%s:%d", canonicalPath(cand.Source.File), maxInt(cand.Source.Line, 1))
	sink := fmt.Sprintf("%s:%d", canonicalPath(cand.Sink.File), maxInt(cand.Sink.Line, 1))
	reason := firstNonEmpty(cand.Result.Reason, cand.Case.Reason, cand.Seed.Rationale, cand.Seed.Title)
	if reason == "" {
		return fmt.Sprintf("%s. ContextAudit confirmed an evidence-backed flow from %s to %s.", short, source, sink)
	}
	return fmt.Sprintf("%s. ContextAudit confirmed an evidence-backed flow from %s to %s. %s", short, source, sink, reason)
}

func buildInternalVulnerability(in exportInput, cand candidateCase, record VulnerabilityRecord, fullDigest, dedup string) InternalVulnerability {
	nodes := make([]InternalNode, 0, len(cand.Flow))
	for _, step := range cand.Flow {
		nodes = append(nodes, internalNode(step))
	}
	now := time.Now().UTC()
	return InternalVulnerability{VulnerabilityID: "vuln_" + record.Fingerprint, RunID: in.Session.SessionID, CaseID: cand.Case.CaseID, Commit: in.Inventory.GitHead, PluginID: "generic/vecho-scan", VulnType: record.Category, Title: record.ShortDescription, Confidence: confidenceFloat(cand.Seed.Confidence), DedupKey: dedup, Source: internalNode(cand.Source), Sink: internalNode(cand.Sink), Path: nodes, CreatedAt: now, UpdatedAt: now, Metadata: map[string]any{"full_fingerprint_sha1": fullDigest, "seed_id": cand.Seed.ID}}
}

func internalNode(step contextaudit.ChainStep) InternalNode {
	return InternalNode{NodeID: step.StepID, Kind: string(step.Kind), Symbol: step.Symbol, FilePath: canonicalPath(step.File), Line: maxInt(step.Line, 1), Description: firstNonEmpty(step.Summary, step.Snippet, step.Symbol, string(step.Kind))}
}

func confidenceFloat(conf model.Confidence) float64 {
	switch conf {
	case model.ConfidenceHigh:
		return 0.9
	case model.ConfidenceLow:
		return 0.4
	default:
		return 0.7
	}
}

func buildSummary(in exportInput, sessionDir, vechoDir string, records []VulnerabilityRecord, rejected []RejectedCase, confirmed int, opts Options) Summary {
	byCategory := map[string]int{}
	bySeverity := map[string]int{}
	for _, record := range records {
		byCategory[record.Category]++
		bySeverity[record.Severity]++
	}
	return Summary{RunID: in.Session.SessionID, Mode: opts.Mode, RepoPath: in.Session.RepoPath, Commit: in.Inventory.GitHead, RunStatus: in.Session.Status, SeedCount: len(in.Seeds), CaseCount: in.Results.Total, ConfirmedCaseCount: confirmed, VulnerabilityCount: len(records), RejectedCaseCount: len(rejected), ExportedAt: time.Now().UTC(), RunDir: sessionDir, VechoDir: vechoDir, ReportPath: filepath.Join(vechoDir, "report.json"), VulnerabilitiesPath: filepath.Join(vechoDir, "vulnerabilities.jsonl"), RejectedCasesPath: filepath.Join(vechoDir, "internal", "rejected_cases.json"), InternalArtifactsPath: filepath.Join(vechoDir, "internal"), ByCategory: byCategory, BySeverity: bySeverity}
}

func buildManifest(in exportInput, summary Summary, project ProjectInfo, opts Options) RunManifest {
	var usage any
	if !in.Usage.Total.IsZero() {
		usage = in.Usage
	}
	return RunManifest{RunID: summary.RunID, Mode: summary.Mode, RepoPath: summary.RepoPath, Commit: summary.Commit, RunStatus: summary.RunStatus, RunRoot: summary.RunDir, VechoDir: summary.VechoDir, GeneratedAt: summary.ExportedAt, ProjectInfo: project, ScannerVersion: opts.ScannerVersion, SourceScanner: opts.SourceScanner, VulnerabilityCount: summary.VulnerabilityCount, SeedCount: summary.SeedCount, CaseCount: summary.CaseCount, Usage: usage}
}

func buildClosure(in exportInput, records []VulnerabilityRecord, rejected []RejectedCase) Closure {
	byStatus := map[string]int{}
	for status, count := range in.Results.ByStatus {
		byStatus[string(status)] = count
	}
	closure := "completed_without_vulnerabilities"
	reason := "scan completed but no confirmed source-to-sink vulnerabilities were exportable"
	if in.Session.Status != "completed" {
		closure = "not_completed"
		reason = firstNonEmpty(in.Session.Error, "session is not completed")
	} else if len(records) > 0 {
		closure = "completed_with_vulnerabilities"
		reason = fmt.Sprintf("exported %d confirmed vulnerability record(s)", len(records))
	}
	return Closure{RunStatus: in.Session.Status, Closure: closure, ClosureReason: reason, SeedCount: len(in.Seeds), CaseCount: in.Results.Total, ByStatus: byStatus, VulnerabilityCount: len(records), RejectedCaseCount: len(rejected)}
}

func projectInfo(in exportInput, opts Options) ProjectInfo {
	repoBase := filepath.Base(in.Session.RepoPath)
	return ProjectInfo{ID: firstNonEmpty(opts.ProjectID, repoBase), Name: firstNonEmpty(opts.ProjectName, repoBase), Version: firstNonEmpty(opts.ProjectVersion, "unknown"), Technology: firstNonEmpty(opts.Technology, in.Session.Config.LanguageHint, strings.Join(in.Inventory.Languages, ","), "mixed")}
}

func scanDate(meta session.Metadata) string {
	when := meta.UpdatedAt
	if when.IsZero() {
		when = meta.StartedAt
	}
	if when.IsZero() {
		when = time.Now().UTC()
	}
	return when.UTC().Format("2006-01-02")
}

func normalizeOptions(opts *Options) {
	opts.ScannerVersion = firstNonEmpty(opts.ScannerVersion, DefaultScannerVersion)
	opts.SourceScanner = firstNonEmpty(opts.SourceScanner, DefaultSourceScanner)
	opts.Mode = firstNonEmpty(opts.Mode, "scan")
}

func validateRecord(record VulnerabilityRecord) error {
	if strings.TrimSpace(record.Fingerprint) == "" {
		return fmt.Errorf("fingerprint is required")
	}
	if strings.TrimSpace(record.Description) == "" {
		return fmt.Errorf("description is required")
	}
	if strings.TrimSpace(record.ShortDescription) == "" {
		return fmt.Errorf("short_description is required")
	}
	if strings.TrimSpace(record.SourceScanner) == "" {
		return fmt.Errorf("source_scanner is required")
	}
	if len(record.AffectedFiles) == 0 {
		return fmt.Errorf("affected_files is required")
	}
	if len(record.TaintedDataFlow) == 0 || len(record.TaintedDataFlow[0]) == 0 {
		return fmt.Errorf("tainted_data_flow is required")
	}
	for _, flow := range record.TaintedDataFlow {
		for _, node := range flow {
			if node.Tag != "source" && node.Tag != "propagator" && node.Tag != "sink" {
				return fmt.Errorf("unsupported flow tag %q", node.Tag)
			}
		}
	}
	return nil
}

func readJSON(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}

func writeJSONL(path string, records []VulnerabilityRecord) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetEscapeHTML(false)
	for _, record := range records {
		if err := enc.Encode(record); err != nil {
			return err
		}
	}
	return nil
}

func safeID(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}
