package contextaudit

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"vecho_final/scaner/internal/model"
	"vecho_final/scaner/internal/output"
	"vecho_final/scaner/internal/tools"
)

type Store struct {
	Dir         string
	CasesDir    string
	EventsPath  string
	ResultsPath string
	mu          sync.Mutex
}

func NewStore(outDir string) *Store {
	dir := filepath.Join(outDir, "contextaudit")
	return &Store{
		Dir:         dir,
		CasesDir:    filepath.Join(dir, "cases"),
		EventsPath:  filepath.Join(dir, "events.ndjson"),
		ResultsPath: filepath.Join(dir, "results.json"),
	}
}

func (s *Store) Init() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.CasesDir, 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.EventsPath)
	return nil
}

func (s *Store) CaseDir(caseID string) string {
	return filepath.Join(s.CasesDir, safeName(caseID))
}

func (s *Store) CasePath(caseID string) string {
	return filepath.Join(s.CaseDir(caseID), "case.json")
}

func (s *Store) ResultPath(caseID string) string {
	return filepath.Join(s.CaseDir(caseID), "result.json")
}

func (s *Store) TranscriptPath(caseID string) string {
	return filepath.Join(s.CaseDir(caseID), "transcript.jsonl")
}

func (s *Store) ToolResultDir(caseID string) string {
	return filepath.Join(s.CaseDir(caseID), "tool-results")
}

func (s *Store) ToolResultPath(caseID string, index int, tool string) string {
	name := fmt.Sprintf("%06d-%s.json", index, safeName(tool))
	return filepath.Join(s.ToolResultDir(caseID), name)
}

func (s *Store) InitCase(caseID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.ToolResultDir(caseID), 0o700); err != nil {
		return err
	}
	_ = os.Remove(s.TranscriptPath(caseID))
	return nil
}

func (s *Store) SaveCase(c Case) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(s.CaseDir(c.CaseID), 0o700); err != nil {
		return err
	}
	return output.WriteJSON(s.CasePath(c.CaseID), c)
}

func (s *Store) SaveResult(result CaseResult) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return output.WriteJSON(s.ResultPath(result.CaseID), result)
}

func (s *Store) SaveSummary(summary Summary) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return output.WriteJSON(s.ResultsPath, summary)
}

func (s *Store) AppendTranscript(caseID string, value any) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return output.AppendNDJSON(s.TranscriptPath(caseID), value)
}

func (s *Store) SaveToolResult(caseID string, index int, result tools.ToolResult) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	path := s.ToolResultPath(caseID, index, result.Tool)
	return path, output.WriteJSON(path, result)
}

func (s *Store) Emit(event model.Event) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return output.AppendNDJSON(s.EventsPath, event)
}

func safeName(s string) string {
	var b strings.Builder
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	if b.Len() == 0 {
		return "item"
	}
	return b.String()
}
