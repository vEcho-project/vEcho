package vecho

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vecho_final/scaner/internal/config"
	"vecho_final/scaner/internal/contextaudit"
	"vecho_final/scaner/internal/model"
	"vecho_final/scaner/internal/session"
)

func TestExportSessionBuildsVechoReportFromConfirmedCases(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	store := session.NewStore(filepath.Join(tmp, "run"))
	if err := store.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{RepoPath: repo, OutDir: store.Dir, LanguageHint: "java", VechoReport: true}
	meta := session.Metadata{SessionID: "sess-1", RepoPath: repo, OutDir: store.Dir, Config: cfg, Status: "completed", StartedAt: time.Date(2026, 4, 27, 1, 0, 0, 0, time.UTC)}
	if err := store.SaveMetadata(meta); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveInventory(model.Inventory{RepoPath: repo, GitHead: "abc123", Languages: []string{"java"}}); err != nil {
		t.Fatal(err)
	}
	seed := model.Seed{ID: "seed-1", Kind: model.SeedSource, Confidence: model.ConfidenceHigh, Title: "request source", Location: model.Location{File: "src/App.java", Line: 10, Symbol: "cmd"}, AuditFocus: model.AuditFocus{SASTGapFocus: []string{"unresolved_call_flow"}}, Rationale: "user command source", ScanBlockID: "block-001", QualityScore: 90}
	if err := store.SaveSeeds([]model.Seed{seed}); err != nil {
		t.Fatal(err)
	}
	if err := store.SaveUsage(session.UsageSummary{}); err != nil {
		t.Fatal(err)
	}

	ctxStore := contextaudit.NewStore(store.Dir)
	if err := ctxStore.Init(); err != nil {
		t.Fatal(err)
	}
	c := contextaudit.Case{CaseID: "case-1", SeedID: seed.ID, Seed: seed, Status: contextaudit.StatusConfirmed, Reason: "source reaches Runtime.exec", Steps: []contextaudit.ChainStep{
		{StepID: "step-000001", Kind: contextaudit.StepSource, Symbol: "cmd", File: "src/App.java", Line: 10, Summary: "request command source"},
		{StepID: "step-000002", Kind: contextaudit.StepPropagation, Symbol: "decoded", File: "src/App.java", Line: 11, Summary: "decoded command propagates"},
		{StepID: "step-000003", Kind: contextaudit.StepSink, Symbol: "Runtime.exec", File: "src/App.java", Line: 12, Summary: "Runtime.exec executes command"},
	}}
	if err := ctxStore.SaveCase(c); err != nil {
		t.Fatal(err)
	}
	summary := contextaudit.Summary{Total: 2, ByStatus: map[contextaudit.CaseStatus]int{contextaudit.StatusConfirmed: 1, contextaudit.StatusBlocked: 1}, Results: []contextaudit.CaseResult{
		{CaseID: "case-1", SeedID: seed.ID, SeedKind: seed.Kind, Status: contextaudit.StatusConfirmed, Reason: "source reaches Runtime.exec", StepCount: 3, FactCount: 1, SourceStepID: "step-000001", SinkStepID: "step-000003"},
		{CaseID: "case-2", SeedID: "seed-2", Status: contextaudit.StatusBlocked, Reason: "budget"},
	}}
	if err := ctxStore.SaveSummary(summary); err != nil {
		t.Fatal(err)
	}

	exportSummary, err := ExportSession(store.Dir, Options{ProjectID: "p1", ProjectName: "demo", ProjectVersion: "1.0.0", Technology: "Java"})
	if err != nil {
		t.Fatal(err)
	}
	if exportSummary.VulnerabilityCount != 1 || exportSummary.RejectedCaseCount != 1 {
		t.Fatalf("summary=%+v", exportSummary)
	}
	data, err := os.ReadFile(filepath.Join(store.Dir, "vecho", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var report ProjectReport
	if err := json.Unmarshal(data, &report); err != nil {
		t.Fatal(err)
	}
	if got := report.ScanMetadata.ProjectInfo.ID; got != "p1" {
		t.Fatalf("project id=%q", got)
	}
	if len(report.Vulnerabilities) != 1 {
		t.Fatalf("vuln count=%d", len(report.Vulnerabilities))
	}
	vuln := report.Vulnerabilities[0]
	if vuln.Category != "command_injection" || vuln.CWE != "CWE-78" || vuln.SourceScanner != DefaultSourceScanner {
		t.Fatalf("unexpected vuln classification: %+v", vuln)
	}
	if len(vuln.TaintedDataFlow) != 1 || len(vuln.TaintedDataFlow[0]) != 3 {
		t.Fatalf("unexpected flow: %+v", vuln.TaintedDataFlow)
	}
	if vuln.TaintedDataFlow[0][0].Tag != "source" || vuln.TaintedDataFlow[0][2].Tag != "sink" {
		t.Fatalf("unexpected tags: %+v", vuln.TaintedDataFlow[0])
	}
	if vuln.AffectedFiles[0].FilePath != "/src/App.java" {
		t.Fatalf("unexpected affected file: %+v", vuln.AffectedFiles)
	}
}
