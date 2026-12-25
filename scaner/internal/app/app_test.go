package app

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"vecho_final/scaner/internal/config"
	"vecho_final/scaner/internal/model"
)

func TestRunScanWithLLMProducesSeeds(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "src/main/java/com/acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "pom.xml"), `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>`)
	writeFile(t, filepath.Join(repo, "src/main/java/com/acme/UserController.java"), `package com.acme;
import org.springframework.web.bind.annotation.*;
@RestController
class UserController {
  @GetMapping("/run")
  String run(@RequestParam String cmd) throws Exception {
    if (Validator.validate(cmd)) {
      String decoded = java.net.URLDecoder.decode(cmd, "UTF-8");
      return Runtime.getRuntime().exec(decoded).toString();
    }
    return "no";
  }
}
class Validator { static boolean validate(String s) { return s.matches("[a-z]+"); } }
`)
	cfg := config.Default()
	cfg.RepoPath = repo
	cfg.OutDir = filepath.Join(tmp, "out")
	cfg.APIKey = "test-key"
	cfg.BaseURL = fakeLLMServer(t).URL
	cfg.MaxTurnsPerBlock = 2
	cfg.MaxContextCases = 1
	cfg.MaxContextTurnsPerStep = 2
	cfg.Format = "json"
	if err := cfg.Normalize(); err != nil {
		t.Fatal(err)
	}
	if err := RunScan(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(cfg.OutDir, "seeds.json"))
	if err != nil {
		t.Fatal(err)
	}
	var seeds []model.Seed
	if err := json.Unmarshal(data, &seeds); err != nil {
		t.Fatal(err)
	}
	if len(seeds) < 5 {
		t.Fatalf("expected at least 5 seeds, got %d", len(seeds))
	}
	kinds := map[string]bool{}
	for _, seed := range seeds {
		kinds[string(seed.Kind)] = true
		if seed.Rationale == "" {
			t.Fatalf("seed missing rationale: %+v", seed)
		}
	}
	for _, want := range []string{"source", "sink", "sanitizer", "propagation_hop", "control_point"} {
		if !kinds[want] {
			t.Fatalf("missing seed kind %s in %+v", want, kinds)
		}
	}
	ctxData, err := os.ReadFile(filepath.Join(cfg.OutDir, "contextaudit", "results.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ctxSummary map[string]interface{}
	if err := json.Unmarshal(ctxData, &ctxSummary); err != nil {
		t.Fatal(err)
	}
	if got := int(ctxSummary["total"].(float64)); got != 1 {
		t.Fatalf("contextaudit total=%d, want 1", got)
	}
	usageData, err := os.ReadFile(filepath.Join(cfg.OutDir, "usage.json"))
	if err != nil {
		t.Fatal(err)
	}
	var usageSummary map[string]map[string]float64
	if err := json.Unmarshal(usageData, &usageSummary); err != nil {
		t.Fatal(err)
	}
	if usageSummary["total"]["total_tokens"] == 0 {
		t.Fatalf("expected token usage to be recorded: %+v", usageSummary)
	}
	vechoData, err := os.ReadFile(filepath.Join(cfg.OutDir, "vecho", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vechoReport struct {
		Vulnerabilities []map[string]interface{} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(vechoData, &vechoReport); err != nil {
		t.Fatal(err)
	}
	if len(vechoReport.Vulnerabilities) != 1 {
		t.Fatalf("vecho vulnerabilities=%d, want 1", len(vechoReport.Vulnerabilities))
	}
}

func TestRunRescanUsesGuidanceAndExportsVechoRescan(t *testing.T) {
	tmp := t.TempDir()
	repo := filepath.Join(tmp, "repo")
	if err := os.MkdirAll(filepath.Join(repo, "src/main/java/com/acme"), 0o700); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(repo, "pom.xml"), `<project><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>`)
	writeFile(t, filepath.Join(repo, "src/main/java/com/acme/UserController.java"), `package com.acme;
import org.springframework.web.bind.annotation.*;
@RestController
class UserController {
  @GetMapping("/run")
  String run(@RequestParam String cmd) throws Exception {
    String decoded = java.net.URLDecoder.decode(cmd, "UTF-8");
    return Runtime.getRuntime().exec(decoded).toString();
  }
}
`)
	guidancePath := filepath.Join(tmp, "guidance.md")
	writeFile(t, guidancePath, "# Re-Scan Guidance\nCheck sibling controller methods that decode request data before command sinks.")
	cfg := config.Default()
	cfg.RepoPath = repo
	cfg.OutDir = filepath.Join(tmp, "out")
	cfg.ProjectID = "demo"
	cfg.RescanGuidancePath = guidancePath
	cfg.APIKey = "test-key"
	cfg.BaseURL = fakeLLMServer(t).URL
	cfg.MaxTurnsPerBlock = 2
	cfg.MaxContextCases = 1
	cfg.MaxContextTurnsPerStep = 2
	cfg.Format = "json"
	if err := RunRescan(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(cfg.OutDir, "rescan", "guidance.json")); err != nil {
		t.Fatal(err)
	}
	planData, err := os.ReadFile(filepath.Join(cfg.OutDir, "plan.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(planData), "rescan-guidance-001") {
		t.Fatalf("rescan plan missing guidance block: %s", planData)
	}
	vechoData, err := os.ReadFile(filepath.Join(cfg.OutDir, "vecho", "report.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vechoReport struct {
		Vulnerabilities []struct {
			SourceScanner string `json:"source_scanner"`
		} `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(vechoData, &vechoReport); err != nil {
		t.Fatal(err)
	}
	if len(vechoReport.Vulnerabilities) != 1 {
		t.Fatalf("vecho vulnerabilities=%d, want 1", len(vechoReport.Vulnerabilities))
	}
	if vechoReport.Vulnerabilities[0].SourceScanner != "vecho_rescan" {
		t.Fatalf("source_scanner=%q, want vecho_rescan", vechoReport.Vulnerabilities[0].SourceScanner)
	}
}

func fakeLLMServer(t *testing.T) *httptest.Server {
	t.Helper()
	var calls int64
	seeds := []map[string]interface{}{
		seedPayload("source", "http_request_binding", "Controller binds request parameter", 6, "run"),
		seedPayload("sink", "command_execution", "Runtime exec consumes decoded command", 8, "exec"),
		seedPayload("sanitizer", "semantic_validation", "Validator.validate may be semantically incomplete", 6, "validate"),
		seedPayload("propagation_hop", "codec_transform", "URLDecoder changes downstream path semantics", 7, "decode"),
		seedPayload("control_point", "branch_guard", "Validation branch controls reachability", 6, "if"),
		seedPayload("source", "framework_entrypoint", "Controller method is framework invoked", 5, "run"),
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-key" {
			t.Fatalf("missing bearer auth header")
		}
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Fatal(err)
		}
		if len(req.Messages) > 0 && strings.Contains(req.Messages[0].Content, "vEcho Flow Verification") {
			content, err := json.Marshal(map[string]interface{}{
				"thought": "fake flow verification turn",
				"append_steps": []map[string]interface{}{
					{
						"kind":               "sink",
						"symbol":             "Runtime.exec",
						"file":               "src/main/java/com/acme/UserController.java",
						"line":               8,
						"snippet":            "return Runtime.getRuntime().exec(decoded).toString();",
						"summary":            "decoded command reaches Runtime.exec",
						"relation_from_prev": "arg_pass",
						"proof": []map[string]interface{}{
							{"file": "src/main/java/com/acme/UserController.java", "line": 8, "snippet": "return Runtime.getRuntime().exec(decoded).toString();"},
						},
					},
				},
				"case_status": map[string]interface{}{"status": "confirmed", "reason": "source reaches exec"},
			})
			if err != nil {
				t.Fatal(err)
			}
			_ = json.NewEncoder(w).Encode(map[string]interface{}{
				"choices": []map[string]interface{}{
					{"message": map[string]string{"role": "assistant", "content": string(content)}},
				},
				"usage": map[string]interface{}{"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18},
			})
			return
		}
		idx := int(atomic.AddInt64(&calls, 1)) - 1
		var emit []map[string]interface{}
		if idx < len(seeds) {
			emit = []map[string]interface{}{seeds[idx]}
		}
		content, err := json.Marshal(map[string]interface{}{
			"thought":   "fake review turn",
			"emit_seed": emit,
			"update_block_status": map[string]interface{}{
				"status":                     "completed",
				"summary":                    "fake block completed",
				"static_analysis_hypothesis": "true",
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		_ = json.NewEncoder(w).Encode(map[string]interface{}{
			"choices": []map[string]interface{}{
				{"message": map[string]string{"role": "assistant", "content": string(content)}},
			},
			"usage": map[string]interface{}{"prompt_tokens": 13, "completion_tokens": 5, "total_tokens": 18},
		})
	}))
	t.Cleanup(server.Close)
	return server
}

func seedPayload(kind, subkind, title string, line int, symbol string) map[string]interface{} {
	return map[string]interface{}{
		"kind":       kind,
		"subkind":    subkind,
		"confidence": "high",
		"title":      title,
		"location": map[string]interface{}{
			"file":   "src/main/java/com/acme/UserController.java",
			"line":   line,
			"symbol": symbol,
		},
		"audit_focus": map[string]interface{}{
			"sast_gap_focus":               []string{"unresolved_call_flow", "semantic_sanitizer_gap"},
			"why_static_analysis_may_miss": "Framework binding and validation semantics are not fully visible to static analysis.",
		},
		"evidence": []map[string]interface{}{
			{"file": "src/main/java/com/acme/UserController.java", "line": line, "snippet": title},
		},
		"rationale":            "Useful graph anchor for later taint propagation.",
		"propagation_hint":     "Trace through controller, validator, decoder, and sink.",
		"downstream_questions": []string{"Does validation constrain the decoded value?"},
	}
}

func writeFile(t *testing.T, path string, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
