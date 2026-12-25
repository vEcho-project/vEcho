package session

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"vecho_final/scaner/internal/config"
	"vecho_final/scaner/internal/llm"
	"vecho_final/scaner/internal/model"
	"vecho_final/scaner/internal/output"
)

type Metadata struct {
	SessionID string        `json:"session_id"`
	RepoPath  string        `json:"repo_path"`
	OutDir    string        `json:"out_dir"`
	Config    config.Config `json:"config"`
	Status    string        `json:"status"`
	StartedAt time.Time     `json:"started_at"`
	UpdatedAt time.Time     `json:"updated_at"`
	Error     string        `json:"error,omitempty"`
}

type Store struct {
	Dir             string
	SessionPath     string
	PlanPath        string
	InventoryPath   string
	SeedsJSONPath   string
	SeedsNDJSONPath string
	TranscriptPath  string
	ToolResultDir   string
	SummaryPath     string
	UsagePath       string
}

func NewStore(outDir string) *Store {
	return &Store{
		Dir:             outDir,
		SessionPath:     filepath.Join(outDir, "session.json"),
		PlanPath:        filepath.Join(outDir, "plan.json"),
		InventoryPath:   filepath.Join(outDir, "inventory.json"),
		SeedsJSONPath:   filepath.Join(outDir, "seeds.json"),
		SeedsNDJSONPath: filepath.Join(outDir, "seeds.ndjson"),
		TranscriptPath:  filepath.Join(outDir, "transcript.jsonl"),
		ToolResultDir:   filepath.Join(outDir, "tool-results"),
		SummaryPath:     filepath.Join(outDir, "summary.md"),
		UsagePath:       filepath.Join(outDir, "usage.json"),
	}
}

type UsageSummary struct {
	SeedDiscovery llm.Usage `json:"seed_discovery"`
	ContextAudit  llm.Usage `json:"contextaudit"`
	Total         llm.Usage `json:"total"`
}

func (s *Store) Init() error {
	if err := os.MkdirAll(s.ToolResultDir, 0o700); err != nil {
		return err
	}
	return nil
}

func (s *Store) SaveMetadata(meta Metadata) error {
	meta.UpdatedAt = time.Now().UTC()
	return output.WriteJSON(s.SessionPath, meta)
}

func LoadMetadata(dir string) (Metadata, error) {
	var meta Metadata
	path := filepath.Join(dir, "session.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return meta, err
	}
	if err := json.Unmarshal(data, &meta); err != nil {
		return meta, err
	}
	return meta, nil
}

func (s *Store) SaveInventory(inv model.Inventory) error {
	return output.WriteJSON(s.InventoryPath, inv)
}

func (s *Store) LoadInventory() (model.Inventory, error) {
	var inv model.Inventory
	data, err := os.ReadFile(s.InventoryPath)
	if err != nil {
		return inv, err
	}
	return inv, json.Unmarshal(data, &inv)
}

func (s *Store) SavePlan(plan model.Plan) error {
	return output.WriteJSON(s.PlanPath, plan)
}

func (s *Store) LoadPlan() (model.Plan, error) {
	var plan model.Plan
	data, err := os.ReadFile(s.PlanPath)
	if err != nil {
		return plan, err
	}
	return plan, json.Unmarshal(data, &plan)
}

func (s *Store) AppendTranscript(value interface{}) error {
	return output.AppendNDJSON(s.TranscriptPath, value)
}

func (s *Store) AppendSeed(seed model.Seed) error {
	return output.AppendNDJSON(s.SeedsNDJSONPath, seed)
}

func (s *Store) SaveSeeds(seeds []model.Seed) error {
	return output.WriteJSON(s.SeedsJSONPath, seeds)
}

func (s *Store) LoadSeeds() ([]model.Seed, error) {
	var seeds []model.Seed
	data, err := os.ReadFile(s.SeedsJSONPath)
	if err == nil {
		return seeds, json.Unmarshal(data, &seeds)
	}
	data, err = os.ReadFile(s.SeedsNDJSONPath)
	if err != nil {
		return nil, err
	}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var seed model.Seed
		if err := json.Unmarshal([]byte(line), &seed); err != nil {
			return nil, err
		}
		seeds = append(seeds, seed)
	}
	return seeds, nil
}

func (s *Store) WriteSummary(summary string) error {
	return os.WriteFile(s.SummaryPath, []byte(summary), 0o600)
}

func (s *Store) SaveUsage(summary UsageSummary) error {
	return output.WriteJSON(s.UsagePath, summary)
}

func (s *Store) ToolResultPath(index int, tool string) string {
	name := fmt.Sprintf("%06d-%s.json", index, safeName(tool))
	return filepath.Join(s.ToolResultDir, name)
}

func safeName(s string) string {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			out = append(out, r)
		} else {
			out = append(out, '-')
		}
	}
	if len(out) == 0 {
		return "tool"
	}
	return string(out)
}
