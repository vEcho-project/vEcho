package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type GlobTool struct{}

type GlobInput struct {
	Pattern string `json:"pattern"`
	Path    string `json:"path,omitempty"`
	Limit   int    `json:"limit,omitempty"`
	Offset  int    `json:"offset,omitempty"`
}

type GlobOutput struct {
	DurationMS int64    `json:"duration_ms"`
	NumFiles   int      `json:"num_files"`
	Filenames  []string `json:"filenames"`
	Truncated  bool     `json:"truncated"`
}

func (GlobTool) Name() string            { return "Glob" }
func (GlobTool) Description() string     { return "Finds files based on glob pattern matching." }
func (GlobTool) IsReadOnly() bool        { return true }
func (GlobTool) IsConcurrencySafe() bool { return true }
func (GlobTool) MaxResultBytes() int     { return 100_000 }

func (GlobTool) Validate(ctx context.Context, raw json.RawMessage, tc ToolContext) error {
	var in GlobInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Pattern) == "" {
		return fmt.Errorf("pattern is required")
	}
	_, rel, err := cleanRepoPath(tc.RepoRoot, in.Path)
	if err != nil {
		return err
	}
	if rel != "" && !scopeAllowsPath(tc.ActiveBlock, rel) {
		return fmt.Errorf("path %q is outside active scan block scope", rel)
	}
	return nil
}

func (GlobTool) Call(ctx context.Context, raw json.RawMessage, tc ToolContext) (ToolResult, error) {
	var in GlobInput
	_ = json.Unmarshal(raw, &in)
	start := time.Now()
	limit := in.Limit
	if limit <= 0 {
		limit = 100
	}
	absPath, _, err := cleanRepoPath(tc.RepoRoot, in.Path)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	var matches []fileWithTime
	walkErr := filepath.WalkDir(absPath, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != absPath && ignoredDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		_, rel, err := cleanRepoPath(tc.RepoRoot, path)
		if err != nil || !scopeAllowsPath(tc.ActiveBlock, rel) {
			return nil
		}
		ok, err := matchGlob(in.Pattern, rel)
		if err != nil || !ok {
			return nil
		}
		info, _ := d.Info()
		mtime := time.Time{}
		if info != nil {
			mtime = info.ModTime()
		}
		matches = append(matches, fileWithTime{path: rel, mod: mtime})
		return nil
	})
	if walkErr != nil {
		return ToolResult{Input: in}, walkErr
	}
	sort.Slice(matches, func(i, j int) bool { return matches[i].mod.After(matches[j].mod) })
	offset := in.Offset
	if offset < 0 {
		offset = 0
	}
	end := offset + limit
	truncated := false
	if end < len(matches) {
		truncated = true
	} else {
		end = len(matches)
	}
	if offset > len(matches) {
		offset = len(matches)
	}
	files := make([]string, 0, end-offset)
	for _, m := range matches[offset:end] {
		files = append(files, m.path)
	}
	out := GlobOutput{DurationMS: time.Since(start).Milliseconds(), NumFiles: len(files), Filenames: files, Truncated: truncated}
	return ToolResult{Input: in, Data: out, DisplayText: strings.Join(files, "\n"), Truncated: truncated}, nil
}

type fileWithTime struct {
	path string
	mod  time.Time
}
