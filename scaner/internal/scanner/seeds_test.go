package scanner

import (
	"testing"

	"vecho_final/scaner/internal/model"
)

func TestCollectorDedupesAndScores(t *testing.T) {
	c := NewCollector()
	seed := model.Seed{Kind: model.SeedSource, Confidence: model.ConfidenceHigh, Title: "request", Location: model.Location{File: "A.java", Line: 10}, Rationale: "external input", AuditFocus: model.AuditFocus{SASTGapFocus: []string{"unresolved_call_flow"}, WhyStaticAnalysisMayMiss: "framework callback"}}
	first, isNew, err := c.Add(seed)
	if err != nil || !isNew {
		t.Fatalf("first add err=%v isNew=%v", err, isNew)
	}
	if first.ID == "" || first.QualityScore == 0 {
		t.Fatalf("seed was not normalized/scored: %+v", first)
	}
	_, isNew, err = c.Add(seed)
	if err != nil || isNew {
		t.Fatalf("duplicate add err=%v isNew=%v", err, isNew)
	}
	if got := len(c.Seeds()); got != 1 {
		t.Fatalf("got %d seeds, want 1", got)
	}
}
