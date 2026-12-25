package tools

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type ReadTool struct{}

type ReadInput struct {
	FilePath string `json:"file_path"`
	File     string `json:"file,omitempty"`
	Offset   int    `json:"offset,omitempty"`
	Limit    int    `json:"limit,omitempty"`
}

type ReadOutput struct {
	FilePath   string `json:"file_path"`
	Relative   string `json:"relative"`
	Offset     int    `json:"offset"`
	LinesRead  int    `json:"lines_read"`
	TotalLines int    `json:"total_lines"`
	SHA256     string `json:"sha256"`
	Content    string `json:"content"`
	Truncated  bool   `json:"truncated"`
}

func (ReadTool) Name() string            { return "Read" }
func (ReadTool) Description() string     { return "Reads the contents of a file." }
func (ReadTool) IsReadOnly() bool        { return true }
func (ReadTool) IsConcurrencySafe() bool { return true }
func (ReadTool) MaxResultBytes() int     { return 120_000 }

func (ReadTool) Validate(ctx context.Context, raw json.RawMessage, tc ToolContext) error {
	var in ReadInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	in.normalize()
	if strings.TrimSpace(in.FilePath) == "" {
		return fmt.Errorf("file_path is required")
	}
	abs, rel, err := cleanRepoPath(tc.RepoRoot, in.FilePath)
	if err != nil {
		return err
	}
	if !scopeAllowsPath(tc.ActiveBlock, rel) {
		return fmt.Errorf("file %q is outside active scan block scope", rel)
	}
	info, err := os.Stat(abs)
	if err != nil {
		return err
	}
	if info.IsDir() {
		return fmt.Errorf("Read can only read files, not directories: %s", in.FilePath)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("refusing to read non-regular file: %s", in.FilePath)
	}
	return nil
}

func (ReadTool) Call(ctx context.Context, raw json.RawMessage, tc ToolContext) (ToolResult, error) {
	var in ReadInput
	_ = json.Unmarshal(raw, &in)
	in.normalize()
	abs, rel, err := cleanRepoPath(tc.RepoRoot, in.FilePath)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	if bytes.Contains(data[:min(len(data), 8192)], []byte{0}) {
		return ToolResult{Input: in}, fmt.Errorf("refusing to read binary file: %s", rel)
	}
	hash := sha256.Sum256(data)
	limit := in.Limit
	if limit <= 0 || limit > 2000 {
		limit = 2000
	}
	offset := in.Offset
	if offset <= 0 {
		offset = 1
	}
	lines := splitLines(data)
	total := len(lines)
	start := offset - 1
	if start > total {
		start = total
	}
	end := start + limit
	truncated := false
	if end < total {
		truncated = true
	} else {
		end = total
	}
	var b strings.Builder
	for i := start; i < end; i++ {
		fmt.Fprintf(&b, "%6d\t%s\n", i+1, lines[i])
	}
	content := b.String()
	out := ReadOutput{FilePath: abs, Relative: rel, Offset: offset, LinesRead: end - start, TotalLines: total, SHA256: hex.EncodeToString(hash[:]), Content: content, Truncated: truncated}
	return ToolResult{Input: in, Data: out, DisplayText: content, Truncated: truncated}, nil
}

func (in *ReadInput) normalize() {
	if strings.TrimSpace(in.FilePath) == "" {
		in.FilePath = in.File
	}
}

func splitLines(data []byte) []string {
	reader := bufio.NewReader(bytes.NewReader(data))
	var lines []string
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimRight(line, "\r\n")
		if line != "" || err == nil {
			lines = append(lines, line)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			break
		}
	}
	if len(lines) == 0 && len(data) == 0 {
		return []string{""}
	}
	return lines
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = filepath.Separator
