package tools

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

type GrepTool struct{}

type GrepInput struct {
	Pattern    string `json:"pattern"`
	Path       string `json:"path,omitempty"`
	Glob       string `json:"glob,omitempty"`
	OutputMode string `json:"output_mode,omitempty"`
	Output     string `json:"output,omitempty"`
	Before     int    `json:"-B,omitempty"`
	After      int    `json:"-A,omitempty"`
	Context    int    `json:"context,omitempty"`
	OutputCtx  bool   `json:"output_context,omitempty"`
	LineNumber *bool  `json:"-n,omitempty"`
	IgnoreCase bool   `json:"-i,omitempty"`
	Type       string `json:"type,omitempty"`
	HeadLimit  int    `json:"head_limit,omitempty"`
	Offset     int    `json:"offset,omitempty"`
	Multiline  bool   `json:"multiline,omitempty"`
}

type GrepOutput struct {
	Mode          string   `json:"mode"`
	NumFiles      int      `json:"num_files"`
	Filenames     []string `json:"filenames"`
	Content       string   `json:"content,omitempty"`
	NumLines      int      `json:"num_lines,omitempty"`
	NumMatches    int      `json:"num_matches,omitempty"`
	AppliedLimit  int      `json:"applied_limit,omitempty"`
	AppliedOffset int      `json:"applied_offset,omitempty"`
}

func (GrepTool) Name() string            { return "Grep" }
func (GrepTool) Description() string     { return "Searches for patterns in file contents." }
func (GrepTool) IsReadOnly() bool        { return true }
func (GrepTool) IsConcurrencySafe() bool { return true }
func (GrepTool) MaxResultBytes() int     { return 80_000 }

func (GrepTool) Validate(ctx context.Context, raw json.RawMessage, tc ToolContext) error {
	var in GrepInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	in.normalize()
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

func (GrepTool) Call(ctx context.Context, raw json.RawMessage, tc ToolContext) (ToolResult, error) {
	var in GrepInput
	_ = json.Unmarshal(raw, &in)
	in.normalize()
	if in.HeadLimit < 0 {
		in.HeadLimit = 0
	}
	if _, err := exec.LookPath("rg"); err == nil && !in.Multiline {
		res, err := runRipgrep(ctx, in, tc)
		if err == nil {
			return res, nil
		}
	}
	return runGoGrep(ctx, in, tc)
}

func (in *GrepInput) normalize() {
	if in.OutputMode == "" {
		switch strings.ToLower(strings.TrimSpace(in.Output)) {
		case "content", "snippet", "snippets", "context":
			in.OutputMode = "content"
		case "count", "counts":
			in.OutputMode = "count"
		default:
			in.OutputMode = "files_with_matches"
		}
	}
	if in.OutputCtx && in.Context <= 0 {
		in.Context = 2
	}
}

func runRipgrep(ctx context.Context, in GrepInput, tc ToolContext) (ToolResult, error) {
	path, _, err := cleanRepoPath(tc.RepoRoot, in.Path)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	args := []string{"--hidden", "--glob", "!.git/**", "--glob", "!node_modules/**", "--glob", "!target/**", "--glob", "!build/**"}
	if in.IgnoreCase {
		args = append(args, "-i")
	}
	if in.Type != "" {
		if globs := typeGlobs(in.Type); len(globs) > 0 {
			for _, glob := range globs {
				args = append(args, "--glob", glob)
			}
		} else {
			args = append(args, "--type", in.Type)
		}
	}
	if in.Glob != "" {
		args = append(args, "--glob", in.Glob)
	}
	switch in.OutputMode {
	case "files_with_matches":
		args = append(args, "--files-with-matches")
	case "count":
		args = append(args, "--count-matches")
	case "content":
		args = append(args, "-n")
		ctxLines := in.Context
		if ctxLines > 0 {
			args = append(args, "-C", strconv.Itoa(ctxLines))
		} else {
			if in.Before > 0 {
				args = append(args, "-B", strconv.Itoa(in.Before))
			}
			if in.After > 0 {
				args = append(args, "-A", strconv.Itoa(in.After))
			}
		}
	default:
		return ToolResult{Input: in}, fmt.Errorf("unsupported output_mode %q", in.OutputMode)
	}
	args = append(args, in.Pattern, path)
	cmd := exec.CommandContext(ctx, "rg", args...)
	cmd.Dir = tc.RepoRoot
	out, err := cmd.Output()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok && ee.ExitCode() == 1 {
			out = nil
		} else {
			return ToolResult{Input: in}, err
		}
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) == 1 && lines[0] == "" {
		lines = nil
	}
	for i, line := range lines {
		if filepath.IsAbs(line) {
			if _, rel, err := cleanRepoPath(tc.RepoRoot, line); err == nil {
				lines[i] = rel
			}
		}
	}
	return shapeGrepResult(in, lines), nil
}

func runGoGrep(ctx context.Context, in GrepInput, tc ToolContext) (ToolResult, error) {
	absPath, _, err := cleanRepoPath(tc.RepoRoot, in.Path)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	pattern := in.Pattern
	if in.IgnoreCase {
		pattern = "(?i)" + pattern
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	var contentLines []string
	fileMatches := map[string]int{}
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
		if in.Glob != "" {
			ok, _ := matchGlob(in.Glob, rel)
			if !ok {
				return nil
			}
		}
		if in.Type != "" && !matchesType(in.Type, rel) {
			return nil
		}
		matches, lines := grepFile(path, rel, re, in)
		if matches > 0 {
			fileMatches[rel] += matches
			contentLines = append(contentLines, lines...)
		}
		return nil
	})
	if walkErr != nil {
		return ToolResult{Input: in}, walkErr
	}
	var lines []string
	switch in.OutputMode {
	case "", "files_with_matches":
		for f := range fileMatches {
			lines = append(lines, f)
		}
		sort.Strings(lines)
	case "count":
		for f, c := range fileMatches {
			lines = append(lines, fmt.Sprintf("%s:%d", f, c))
		}
		sort.Strings(lines)
	case "content":
		lines = contentLines
	default:
		return ToolResult{Input: in}, fmt.Errorf("unsupported output_mode %q", in.OutputMode)
	}
	return shapeGrepResult(in, lines), nil
}

func grepFile(path, rel string, re *regexp.Regexp, in GrepInput) (int, []string) {
	f, err := os.Open(path)
	if err != nil {
		return 0, nil
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	var all []string
	for scanner.Scan() {
		all = append(all, scanner.Text())
	}
	matches := 0
	var out []string
	for i, line := range all {
		if !re.MatchString(line) {
			continue
		}
		matches++
		if in.OutputMode != "content" {
			continue
		}
		before := in.Before
		after := in.After
		if in.Context > 0 {
			before = in.Context
			after = in.Context
		}
		start := i - before
		if start < 0 {
			start = 0
		}
		end := i + after
		if end >= len(all) {
			end = len(all) - 1
		}
		for j := start; j <= end; j++ {
			out = append(out, fmt.Sprintf("%s:%d:%s", rel, j+1, all[j]))
		}
	}
	return matches, out
}

func shapeGrepResult(in GrepInput, lines []string) ToolResult {
	limit := in.HeadLimit
	if limit <= 0 {
		limit = 250
	}
	offset := in.Offset
	if offset < 0 {
		offset = 0
	}
	end := offset + limit
	truncated := false
	if end < len(lines) {
		truncated = true
	} else {
		end = len(lines)
	}
	if offset > len(lines) {
		offset = len(lines)
	}
	selected := lines[offset:end]
	files := uniqueFilesFromGrep(selected)
	out := GrepOutput{Mode: in.OutputMode, NumFiles: len(files), Filenames: files, Content: strings.Join(selected, "\n"), NumLines: len(selected), NumMatches: len(selected), AppliedOffset: offset}
	if truncated {
		out.AppliedLimit = limit
	}
	return ToolResult{Input: in, Data: out, DisplayText: strings.Join(selected, "\n"), Truncated: truncated}
}

func uniqueFilesFromGrep(lines []string) []string {
	set := map[string]bool{}
	for _, line := range lines {
		file := line
		if idx := strings.Index(line, ":"); idx >= 0 {
			file = line[:idx]
		}
		if file != "" {
			set[file] = true
		}
	}
	files := make([]string, 0, len(set))
	for f := range set {
		files = append(files, f)
	}
	sort.Strings(files)
	return files
}

func matchesType(typ, rel string) bool {
	ext := strings.TrimPrefix(strings.ToLower(filepath.Ext(rel)), ".")
	switch strings.ToLower(typ) {
	case "java":
		return ext == "java" || ext == "jsp" || ext == "jspx"
	case "go":
		return ext == "go"
	case "js", "javascript":
		return ext == "js" || ext == "jsx" || ext == "ts" || ext == "tsx"
	case "py", "python":
		return ext == "py"
	case "rb", "ruby":
		return ext == "rb"
	case "php":
		return ext == "php"
	default:
		return true
	}
}

func typeGlobs(typ string) []string {
	switch strings.ToLower(typ) {
	case "java":
		return []string{"*.java", "*.jsp", "*.jspx"}
	case "go":
		return []string{"*.go"}
	case "js", "javascript":
		return []string{"*.js", "*.jsx", "*.ts", "*.tsx"}
	case "py", "python":
		return []string{"*.py"}
	case "rb", "ruby":
		return []string{"*.rb"}
	case "php":
		return []string{"*.php"}
	default:
		return nil
	}
}
