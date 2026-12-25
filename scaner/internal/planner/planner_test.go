package planner

import (
	"strings"
	"testing"

	"vecho_final/scaner/internal/model"
)

func TestBuildCreatesGapFocusedBlocks(t *testing.T) {
	inv := model.Inventory{Languages: []string{"java"}, Frameworks: []string{"spring"}, Modules: []model.Module{{Name: "src/main/java", Paths: []string{"src/main/java"}}}}
	plan := Planner{}.Build(inv)
	if len(plan.Blocks) < 5 {
		t.Fatalf("expected multiple scan blocks, got %d", len(plan.Blocks))
	}
	for _, block := range plan.Blocks {
		if block.ID == "" || block.Title == "" {
			t.Fatalf("block missing identity: %+v", block)
		}
		if len(block.SASTGapFocus) == 0 {
			t.Fatalf("block missing SAST gap focus: %+v", block)
		}
		if block.WhyStaticAnalysisMayMiss == "" {
			t.Fatalf("block missing why_static_analysis_may_miss: %+v", block)
		}
	}
}

func TestFrameworkBlockCoversMultiModuleRepos(t *testing.T) {
	inv := model.Inventory{
		Languages:  []string{"java"},
		Frameworks: []string{"spring"},
		Modules: []model.Module{
			{Name: "src", Paths: []string{"src"}},
			{Name: "service-a", Paths: []string{"service-a"}},
			{Name: "service-b", Paths: []string{"service-b"}},
		},
	}
	plan := Planner{}.Build(inv)
	if got := plan.Blocks[0].Scope.Paths; len(got) != 3 {
		t.Fatalf("framework block scope paths=%v, want all module roots", got)
	}
	if len(plan.Blocks[0].Scope.Globs) == 0 {
		t.Fatalf("framework block should retain controller/resource globs")
	}
}

func TestPlannerUsesGenericArchiveAndConstructorLens(t *testing.T) {
	plan := Planner{}.Build(model.Inventory{Languages: []string{"java"}})
	var found *model.ScanBlock
	for i := range plan.Blocks {
		if strings.Contains(plan.Blocks[i].Title, "Archive extraction") {
			found = &plan.Blocks[i]
			break
		}
	}
	if found == nil {
		t.Fatal("planner missing generic archive/constructor block")
	}
	joined := strings.Join(found.Queries, "\n")
	for _, want := range []string{"ZipEntry", "getNextEntry", "FileOutputStream", "Constructor", "newInstance", "getDeclaredConstructors", "allowlist"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("archive/constructor queries missing %q: %s", want, joined)
		}
	}
}
