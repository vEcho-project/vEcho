package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultModel   = "Pro/moonshotai/Kimi-K2.6"
	DefaultBaseURL = "https://api.siliconflow.cn/v1/chat/completions"
)

type Config struct {
	RepoPath                   string        `json:"repo_path"`
	OutDir                     string        `json:"out_dir"`
	LanguageHint               string        `json:"language_hint,omitempty"`
	Format                     string        `json:"format"`
	SessionID                  string        `json:"session_id"`
	Model                      string        `json:"model"`
	BaseURL                    string        `json:"base_url"`
	APIKey                     string        `json:"-"`
	UseLLM                     bool          `json:"use_llm"`
	MaxTurnsPerBlock           int           `json:"max_turns_per_block"`
	MaxFilesPerBlock           int           `json:"max_files_per_block"`
	MaxContextCases            int           `json:"max_context_cases,omitempty"`
	ContextConcurrency         int           `json:"context_concurrency"`
	MaxContextStepsPerCase     int           `json:"max_context_steps_per_case"`
	MaxContextTurnsPerStep     int           `json:"max_context_turns_per_step"`
	MaxContextToolCallsPerCase int           `json:"max_context_tool_calls_per_case"`
	AllowMutatingBash          bool          `json:"allow_mutating_bash"`
	Mode                       string        `json:"mode,omitempty"`
	VechoSourceScanner         string        `json:"vecho_source_scanner,omitempty"`
	VechoReport                bool          `json:"vecho_report"`
	VechoOut                   string        `json:"vecho_out,omitempty"`
	ProjectID                  string        `json:"project_id,omitempty"`
	ProjectName                string        `json:"project_name,omitempty"`
	ProjectVersion             string        `json:"project_version,omitempty"`
	Technology                 string        `json:"technology,omitempty"`
	ScannerVersion             string        `json:"scanner_version,omitempty"`
	RescanBundlePath           string        `json:"rescan_bundle_path,omitempty"`
	RescanGuidancePath         string        `json:"rescan_guidance_path,omitempty"`
	RescanGuidancePrompt       string        `json:"-"`
	MemoryMCP                  MemoryMCP     `json:"memory_mcp,omitempty"`
	Timeout                    time.Duration `json:"timeout"`
	ResumeSessionDir           string        `json:"resume_session_dir,omitempty"`
}

type MemoryMCP struct {
	Enabled        bool   `json:"enabled,omitempty"`
	URL            string `json:"url,omitempty"`
	Project        string `json:"project,omitempty"`
	TimeoutSeconds int    `json:"timeout_seconds,omitempty"`
}

func Default() Config {
	return Config{
		Format:                     "ndjson",
		Model:                      envFirst("VECHO_SCAN_MODEL", "SILICONFLOW_MODEL", DefaultModel),
		BaseURL:                    envFirst("VECHO_SCAN_BASE_URL", "SILICONFLOW_BASE_URL", DefaultBaseURL),
		APIKey:                     envFirst("VECHO_SCAN_API_KEY", "SILICONFLOW_API_KEY", ""),
		MaxTurnsPerBlock:           8,
		MaxFilesPerBlock:           40,
		ContextConcurrency:         5,
		MaxContextStepsPerCase:     8,
		MaxContextTurnsPerStep:     6,
		MaxContextToolCallsPerCase: 30,
		Mode:                       "scan",
		VechoSourceScanner:         "vecho_scan",
		VechoReport:                true,
		Timeout:                    180 * time.Second,
	}
}

func (c *Config) Normalize() error {
	c.Mode = strings.ToLower(strings.TrimSpace(c.Mode))
	if c.Mode == "" {
		c.Mode = "scan"
	}
	if c.Mode != "scan" && c.Mode != "rescan" {
		return fmt.Errorf("unsupported mode %q", c.Mode)
	}
	if strings.TrimSpace(c.VechoSourceScanner) == "" {
		if c.Mode == "rescan" {
			c.VechoSourceScanner = "vecho_rescan"
		} else {
			c.VechoSourceScanner = "vecho_scan"
		}
	}
	if c.RepoPath == "" {
		return errors.New("--repo is required")
	}
	absRepo, err := filepath.Abs(c.RepoPath)
	if err != nil {
		return fmt.Errorf("resolve repo path: %w", err)
	}
	st, err := os.Stat(absRepo)
	if err != nil {
		return fmt.Errorf("repo path is not readable: %w", err)
	}
	if !st.IsDir() {
		return fmt.Errorf("repo path is not a directory: %s", absRepo)
	}
	c.RepoPath = absRepo

	if c.SessionID == "" {
		c.SessionID = NewSessionID()
	}
	if c.OutDir == "" {
		c.OutDir = filepath.Join("runs", c.SessionID)
	}
	absOut, err := filepath.Abs(c.OutDir)
	if err != nil {
		return fmt.Errorf("resolve out dir: %w", err)
	}
	c.OutDir = absOut

	if c.Format == "" {
		c.Format = "ndjson"
	}
	if c.Format != "ndjson" && c.Format != "json" {
		return fmt.Errorf("unsupported --format %q", c.Format)
	}
	if c.Model == "" {
		c.Model = DefaultModel
	}
	if c.BaseURL == "" {
		c.BaseURL = DefaultBaseURL
	}
	if c.VechoOut != "" {
		absVechoOut, err := filepath.Abs(c.VechoOut)
		if err != nil {
			return fmt.Errorf("resolve vecho out dir: %w", err)
		}
		c.VechoOut = absVechoOut
	}
	if c.MaxTurnsPerBlock <= 0 {
		c.MaxTurnsPerBlock = 8
	}
	if c.MaxFilesPerBlock <= 0 {
		c.MaxFilesPerBlock = 40
	}
	if c.MaxContextCases < 0 {
		c.MaxContextCases = 0
	}
	if c.ContextConcurrency <= 0 {
		c.ContextConcurrency = 5
	}
	if c.MaxContextStepsPerCase <= 0 {
		c.MaxContextStepsPerCase = 8
	}
	if c.MaxContextTurnsPerStep <= 0 {
		c.MaxContextTurnsPerStep = 6
	}
	if c.MaxContextToolCallsPerCase <= 0 {
		c.MaxContextToolCallsPerCase = 30
	}
	if c.MemoryMCP.TimeoutSeconds <= 0 {
		c.MemoryMCP.TimeoutSeconds = 10
	}
	if c.Timeout <= 0 {
		c.Timeout = 180 * time.Second
	}
	if strings.TrimSpace(c.APIKey) == "" {
		return errors.New("API key is required; set VECHO_SCAN_API_KEY or SILICONFLOW_API_KEY")
	}
	c.UseLLM = true
	return nil
}

func envFirst(names ...string) string {
	fallback := ""
	if len(names) > 0 {
		fallback = names[len(names)-1]
		names = names[:len(names)-1]
	}
	for _, name := range names {
		if value := strings.TrimSpace(os.Getenv(name)); value != "" {
			return value
		}
	}
	return fallback
}

func NewSessionID() string {
	return time.Now().UTC().Format("20060102T150405Z")
}
