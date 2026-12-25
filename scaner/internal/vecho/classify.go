package vecho

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"vecho_final/scaner/internal/contextaudit"
	"vecho_final/scaner/internal/model"
)

type categoryRule struct {
	Category string
	CWE      string
	Terms    []string
}

var categoryRules = []categoryRule{
	{Category: "command_injection", CWE: "CWE-78", Terms: []string{"runtime.exec", "processbuilder", "/bin/sh", "shell", "command execution", "exec("}},
	{Category: "path_traversal", CWE: "CWE-22", Terms: []string{"path traversal", "../", "canonical path", "fileinputstream", "fileoutputstream", "copyfile", "deletefile", "zip entry", "archive extraction", "new file("}},
	{Category: "sql_injection", CWE: "CWE-89", Terms: []string{"sql", "statement.execute", "preparedstatement", "db.exec", "query concatenation"}},
	{Category: "ssrf", CWE: "CWE-918", Terms: []string{"url.openconnection", "httpclient", "resttemplate", "server-side request", "internal url"}},
	{Category: "unsafe_deserialization", CWE: "CWE-502", Terms: []string{"readobject", "objectinputstream", "deserialize", "deserialization", "polymorphic"}},
	{Category: "xxe", CWE: "CWE-611", Terms: []string{"documentbuilderfactory", "saxparserfactory", "xmlinputfactory", "external entity", "xxe"}},
	{Category: "template_injection", CWE: "CWE-1336", Terms: []string{"template", "expression language", "freemarker", "velocity", "thymeleaf"}},
	{Category: "xss", CWE: "CWE-79", Terms: []string{"cross-site scripting", "response.write", "innerhtml", "<script", "html"}},
	{Category: "open_redirect", CWE: "CWE-601", Terms: []string{"open redirect", "location header", "sendredirect", "redirect"}},
	{Category: "auth_bypass", CWE: "CWE-285", Terms: []string{"authorization", "permission", "role", "acl", "bypass"}},
}

func classifyCategory(seed model.Seed, c contextaudit.Case, flow []contextaudit.ChainStep) string {
	var parts []string
	parts = append(parts, seed.Subkind, seed.Title, seed.Rationale, seed.PropagationHint)
	parts = append(parts, seed.TaintTags...)
	parts = append(parts, seed.AuditFocus.SASTGapFocus...)
	parts = append(parts, c.Reason)
	for _, step := range flow {
		parts = append(parts, step.Symbol, step.Summary, step.Snippet, step.File)
	}
	text := strings.ToLower(strings.Join(parts, "\n"))
	for _, rule := range categoryRules {
		for _, term := range rule.Terms {
			if strings.Contains(text, strings.ToLower(term)) {
				return rule.Category
			}
		}
	}
	return "generic_security_flow"
}

func cweForCategory(category string) string {
	for _, rule := range categoryRules {
		if rule.Category == category {
			return rule.CWE
		}
	}
	return "CWE-20"
}

func shortDescription(category string, seed model.Seed) string {
	switch category {
	case "command_injection":
		return "Command injection"
	case "path_traversal":
		return "Path traversal"
	case "sql_injection":
		return "SQL injection"
	case "ssrf":
		return "Server-side request forgery"
	case "unsafe_deserialization":
		return "Unsafe deserialization"
	case "xxe":
		return "XML external entity injection"
	case "template_injection":
		return "Template injection"
	case "xss":
		return "Cross-site scripting"
	case "open_redirect":
		return "Open redirect"
	case "auth_bypass":
		return "Authorization bypass"
	}
	if strings.TrimSpace(seed.Title) != "" {
		return strings.TrimSpace(seed.Title)
	}
	return "Security-relevant data flow"
}

func severityFor(seed model.Seed, category string, warning bool) string {
	if warning {
		return "low"
	}
	if seed.Confidence == model.ConfidenceHigh || highRiskCategory(category) {
		return "high"
	}
	if seed.Confidence == model.ConfidenceLow {
		return "low"
	}
	return "medium"
}

func highRiskCategory(category string) bool {
	switch category {
	case "command_injection", "path_traversal", "sql_injection", "unsafe_deserialization", "xxe":
		return true
	default:
		return false
	}
}

func scoreForSeverity(severity string) float64 {
	switch severity {
	case "high":
		return 8.5
	case "low":
		return 3.5
	default:
		return 5.5
	}
}

func stableFingerprint(category, filePath string, line int, scanner string) (short string, full string) {
	material := strings.Join([]string{
		strings.ToLower(strings.TrimSpace(firstNonEmpty(category, "generic_security_flow"))),
		canonicalPath(filePath),
		fmt.Sprintf("%d", maxInt(line, 1)),
		strings.ToLower(strings.TrimSpace(firstNonEmpty(scanner, DefaultSourceScanner))),
	}, "|")
	sum := sha1.Sum([]byte(material))
	full = hex.EncodeToString(sum[:])
	return full[:16], full
}

func dedupKey(category string, source, sink contextaudit.ChainStep) string {
	return strings.Join([]string{category, canonicalPath(source.File), fmt.Sprintf("%d", maxInt(source.Line, 1)), canonicalPath(sink.File), fmt.Sprintf("%d", maxInt(sink.Line, 1))}, "|")
}

func canonicalPath(path string) string {
	path = strings.TrimSpace(filepath.ToSlash(path))
	if path == "" {
		return "/unknown"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + strings.TrimLeft(path, "/")
	}
	return path
}

func primaryAnchor(source, sink contextaudit.ChainStep, flow []contextaudit.ChainStep) (string, int) {
	if strings.TrimSpace(source.File) != "" && source.Line > 0 {
		return canonicalPath(source.File), source.Line
	}
	if strings.TrimSpace(sink.File) != "" && sink.Line > 0 {
		return canonicalPath(sink.File), sink.Line
	}
	for _, step := range flow {
		if strings.TrimSpace(step.File) != "" {
			return canonicalPath(step.File), maxInt(step.Line, 1)
		}
	}
	return "/unknown", 1
}

func buildAffectedFiles(flow []FlowNode) []AffectedFile {
	linesByFile := map[string]map[int]struct{}{}
	for _, node := range flow {
		file := canonicalPath(node.FilePath)
		line := maxInt(node.LineNumber, 1)
		if linesByFile[file] == nil {
			linesByFile[file] = map[int]struct{}{}
		}
		linesByFile[file][line] = struct{}{}
	}
	out := make([]AffectedFile, 0, len(linesByFile))
	for file, set := range linesByFile {
		lines := make([]int, 0, len(set))
		for line := range set {
			lines = append(lines, line)
		}
		sort.Ints(lines)
		out = append(out, AffectedFile{FilePath: file, LineNumbers: lines})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].FilePath < out[j].FilePath })
	return out
}

func firstNonEmpty(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func maxInt(values ...int) int {
	max := 0
	for _, value := range values {
		if value > max {
			max = value
		}
	}
	if max <= 0 {
		return 1
	}
	return max
}
