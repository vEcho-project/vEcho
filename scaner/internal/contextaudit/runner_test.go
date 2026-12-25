package contextaudit

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"vecho_final/scaner/internal/config"
	"vecho_final/scaner/internal/model"
)

func TestRunnerRunsAllSeedsConcurrently(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	code := `class A {
  void a(String p) {}
  void b(String p) {}
  void c(String p) {}
  void d(String p) {}
  void e(String p) {}
  void f(String p) {}
  void g(String p) {}
  void h(String p) {}
  void sink(String p) throws Exception { Runtime.getRuntime().exec(p); }
}
`
	if err := os.WriteFile(filepath.Join(repo, "A.java"), []byte(code), 0o600); err != nil {
		t.Fatal(err)
	}

	var inFlight int64
	var maxInFlight int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current := atomic.AddInt64(&inFlight, 1)
		for {
			observed := atomic.LoadInt64(&maxInFlight)
			if current <= observed || atomic.CompareAndSwapInt64(&maxInFlight, observed, current) {
				break
			}
		}
		time.Sleep(80 * time.Millisecond)
		atomic.AddInt64(&inFlight, -1)

		content, err := json.Marshal(map[string]any{
			"thought": "generic source reaches a process execution sink",
			"append_steps": []map[string]any{
				{
					"kind":               "sink",
					"symbol":             "Runtime.exec",
					"file":               "A.java",
					"line":               10,
					"snippet":            "void sink(String p) throws Exception { Runtime.getRuntime().exec(p); }",
					"summary":            "the tracked value reaches process execution",
					"relation_from_prev": "arg_pass",
					"proof": []map[string]any{
						{"file": "A.java", "line": 10, "snippet": "void sink(String p) throws Exception { Runtime.getRuntime().exec(p); }"},
					},
				},
			},
			"case_status": map[string]any{"status": "confirmed", "reason": "source reaches sink"},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"choices": []map[string]any{
				{"message": map[string]string{"role": "assistant", "content": string(content)}},
			},
		})
	}))
	t.Cleanup(server.Close)

	cfg := config.Default()
	cfg.RepoPath = repo
	cfg.OutDir = filepath.Join(tmp, "out")
	cfg.APIKey = "test-key"
	cfg.BaseURL = server.URL
	cfg.ContextConcurrency = 3
	cfg.MaxContextStepsPerCase = 1
	cfg.MaxContextTurnsPerStep = 1
	cfg.MaxContextToolCallsPerCase = 4
	cfg.Timeout = 2 * time.Second
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}

	seeds := []model.Seed{
		testSourceSeed("seed-000001", 2, "a"),
		testSourceSeed("seed-000002", 3, "b"),
		testSourceSeed("seed-000003", 4, "c"),
		testSourceSeed("seed-000004", 5, "d"),
		testSourceSeed("seed-000005", 6, "e"),
	}
	summary, err := NewRunner(cfg, NewStore(cfg.OutDir), nil).Run(context.Background(), seeds)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Total != len(seeds) {
		t.Fatalf("total=%d, want %d", summary.Total, len(seeds))
	}
	if len(summary.Results) != len(seeds) {
		t.Fatalf("results=%d, want %d", len(summary.Results), len(seeds))
	}
	for i, result := range summary.Results {
		if result.SeedID != seeds[i].ID {
			t.Fatalf("result order changed at %d: got %s want %s", i, result.SeedID, seeds[i].ID)
		}
		if result.Status != StatusConfirmed {
			t.Fatalf("result %s status=%s", result.CaseID, result.Status)
		}
	}
	if atomic.LoadInt64(&maxInFlight) < 2 {
		t.Fatalf("expected concurrent LLM calls, max in flight was %d", maxInFlight)
	}
}

func testSourceSeed(id string, line int, symbol string) model.Seed {
	return model.Seed{
		ID:         id,
		Kind:       model.SeedSource,
		Confidence: model.ConfidenceHigh,
		Title:      "generic request-derived source",
		Location:   model.Location{File: "A.java", Line: line, Symbol: symbol},
		Rationale:  "Useful source anchor for later propagation.",
		Evidence:   []model.Evidence{{File: "A.java", Line: line}},
	}
}
