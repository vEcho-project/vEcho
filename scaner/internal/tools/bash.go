package tools

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
	"time"
)

type BashTool struct{}

type BashInput struct {
	Command   string `json:"command"`
	Workdir   string `json:"workdir,omitempty"`
	TimeoutMS int    `json:"timeout_ms,omitempty"`
}

type BashOutput struct {
	Command  string `json:"command"`
	Workdir  string `json:"workdir"`
	Stdout   string `json:"stdout"`
	Stderr   string `json:"stderr"`
	ExitCode int    `json:"exit_code"`
}

func (BashTool) Name() string { return "Bash" }
func (BashTool) Description() string {
	return "Executes read-oriented shell commands in the target repository."
}
func (BashTool) IsReadOnly() bool        { return false }
func (BashTool) IsConcurrencySafe() bool { return false }
func (BashTool) MaxResultBytes() int     { return 120_000 }

func (BashTool) Validate(ctx context.Context, raw json.RawMessage, tc ToolContext) error {
	var in BashInput
	if err := json.Unmarshal(raw, &in); err != nil {
		return err
	}
	if strings.TrimSpace(in.Command) == "" {
		return fmt.Errorf("command is required")
	}
	_, rel, err := cleanRepoPath(tc.RepoRoot, in.Workdir)
	if err != nil {
		return err
	}
	if rel != "" && !scopeAllowsPath(tc.ActiveBlock, rel) {
		return fmt.Errorf("workdir %q is outside active scan block scope", rel)
	}
	if !tc.AllowMutatingBash && !looksReadOnlyShell(in.Command) {
		return fmt.Errorf("Bash command is not classified as read-only: %s", in.Command)
	}
	return nil
}

func (BashTool) Call(ctx context.Context, raw json.RawMessage, tc ToolContext) (ToolResult, error) {
	var in BashInput
	_ = json.Unmarshal(raw, &in)
	workdir, _, err := cleanRepoPath(tc.RepoRoot, in.Workdir)
	if err != nil {
		return ToolResult{Input: in}, err
	}
	timeout := tc.Timeout
	if in.TimeoutMS > 0 {
		timeout = time.Duration(in.TimeoutMS) * time.Millisecond
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := shellCommand(cctx, in.Command)
	cmd.Dir = workdir
	stdout, stderr := &strings.Builder{}, &strings.Builder{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err = cmd.Run()
	exitCode := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	out := BashOutput{Command: in.Command, Workdir: workdir, Stdout: stdout.String(), Stderr: stderr.String(), ExitCode: exitCode}
	display := strings.TrimRight(out.Stdout, "\n")
	if out.Stderr != "" {
		if display != "" {
			display += "\n"
		}
		display += "[stderr]\n" + strings.TrimRight(out.Stderr, "\n")
	}
	return ToolResult{Input: in, Data: out, DisplayText: display}, err
}

func shellCommand(ctx context.Context, command string) *exec.Cmd {
	if runtime.GOOS == "windows" {
		return exec.CommandContext(ctx, "cmd.exe", "/C", command)
	}
	return exec.CommandContext(ctx, "/bin/sh", "-c", command)
}

var destructiveShellPattern = regexp.MustCompile(`(?i)(^|[;&|]\s*)(rm|mv|cp|mkdir|rmdir|touch|chmod|chown|chgrp|dd|truncate|tee|curl|wget|python|python3|perl|ruby|node|npm|yarn|pnpm|mvn|gradle|go|cargo|make)\b|>\s*[^&]|>>|\bsed\s+[^\n]*\s-i\b|\bgit\s+(reset|checkout|restore|clean|commit|push|pull|merge|rebase|switch|branch|tag|add|stash)\b`)

func looksReadOnlyShell(command string) bool {
	cmd := strings.TrimSpace(command)
	if cmd == "" {
		return false
	}
	if destructiveShellPattern.MatchString(cmd) {
		return false
	}
	allowedStarts := []string{
		"pwd", "ls", "find", "rg", "grep", "cat", "head", "tail", "wc", "stat", "file", "strings", "awk", "sed", "sort", "uniq", "cut", "tr", "jq",
		"git status", "git diff", "git log", "git show", "git ls-files", "git grep", "git rev-parse", "git branch", "git remote", "git config --get",
	}
	for _, start := range allowedStarts {
		if cmd == start || strings.HasPrefix(cmd, start+" ") || strings.HasPrefix(cmd, start+"|") {
			return true
		}
	}
	// Compound read commands are allowed if every segment starts with an allowed command.
	parts := regexp.MustCompile(`\s*(?:&&|\|\||;|\|)\s*`).Split(cmd, -1)
	if len(parts) > 1 {
		for _, part := range parts {
			if !looksReadOnlyShell(part) {
				return false
			}
		}
		return true
	}
	return false
}
