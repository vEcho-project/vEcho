package rescan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"vecho_final/scaner/internal/model"
	"vecho_final/scaner/internal/vecho"
)

func TestLoadGuidanceMarkdown(t *testing.T) {
	path := filepath.Join(t.TempDir(), "guidance.md")
	if err := os.WriteFile(path, []byte("# Re-Scan Guidance\nCheck sibling parser factories."), 0o600); err != nil {
		t.Fatal(err)
	}
	records, err := LoadGuidance(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || records[0].Source != "guidance" || !strings.Contains(records[0].Content, "sibling parser") {
		t.Fatalf("unexpected guidance: %+v", records)
	}
}

func TestApplyGuidancePlanPrependsSingleBlock(t *testing.T) {
	plan := model.Plan{Blocks: []model.ScanBlock{{ID: "block-001", Title: "base", Status: model.BlockPending}}}
	bundle := Bundle{
		ProjectID: "p",
		RepoPath:  "/tmp/repo",
		KnownVulnerabilities: []vecho.VulnerabilityRecord{{
			Fingerprint: "fp",
			Category:    "unsafe_deserialization",
			AffectedFiles: []vecho.AffectedFile{{
				FilePath: "src/main/java/demo/Foo.java",
			}},
		}},
		Guidance: []GuidanceRecord{},
	}
	got := ApplyGuidancePlan(plan, []GuidanceRecord{{Source: "vecho_judge", Content: "Check `ParserFactory` sibling parser factories."}}, bundle)
	if len(got.Blocks) != 2 {
		t.Fatalf("blocks=%d, want 2", len(got.Blocks))
	}
	if got.Blocks[0].ID != "rescan-guidance-001" {
		t.Fatalf("first block=%s", got.Blocks[0].ID)
	}
	if !contains(got.Blocks[0].Queries, "ParserFactory") {
		t.Fatalf("queries missing guidance token: %+v", got.Blocks[0].Queries)
	}
}

func contains(values []string, want string) bool {
	for _, value := range values {
		if value == want {
			return true
		}
	}
	return false
}
