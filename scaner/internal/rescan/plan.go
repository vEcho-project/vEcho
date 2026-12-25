package rescan

import (
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vecho_final/scaner/internal/model"
)

func BuildPromptText(bundle Bundle, guidance []GuidanceRecord, maxBytes int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Rescan project_id: %s\n", bundle.ProjectID)
	if len(bundle.KnownVulnerabilities) > 0 {
		b.WriteString("Known vulnerabilities are prior review context. Use them only to infer generic root causes and sibling patterns; do not restate them as new findings.\n")
		for _, vuln := range bundle.KnownVulnerabilities {
			line := strings.TrimSpace(strings.Join([]string{vuln.Fingerprint, vuln.Category, vuln.CWE, vuln.ShortDescription}, " | "))
			if line != "" {
				fmt.Fprintf(&b, "- %s\n", line)
			}
		}
	}
	if len(guidance) > 0 {
		b.WriteString("\nRescan guidance:\n")
		for _, item := range guidance {
			label := strings.TrimSpace(item.Source)
			if label == "" {
				label = "guidance"
			}
			content := strings.TrimSpace(item.Content)
			if content == "" {
				continue
			}
			fmt.Fprintf(&b, "- %s", label)
			if item.Fingerprint != "" {
				fmt.Fprintf(&b, " (%s)", item.Fingerprint)
			}
			b.WriteString(": ")
			b.WriteString(compact(content, 1400))
			b.WriteByte('\n')
		}
	}
	out := b.String()
	if maxBytes > 0 && len(out) > maxBytes {
		return out[:maxBytes] + "\n[truncated rescan guidance]"
	}
	return out
}

func ApplyGuidancePlan(plan model.Plan, guidance []GuidanceRecord, bundle Bundle) model.Plan {
	if len(guidance) == 0 && len(bundle.KnownVulnerabilities) == 0 {
		return plan
	}
	block := model.ScanBlock{
		ID:                       "rescan-guidance-001",
		Title:                    "Rescan guidance follow-up",
		Scope:                    model.Scope{Paths: deriveScopePaths(bundle, guidance)},
		Focus:                    []string{"source", "sink", "propagation_hop", "sanitizer", "control_point"},
		SASTGapFocus:             []string{"guided_rescan", "dependency_framework_interaction", "semantic_sanitizer_gap", "unresolved_call_flow"},
		WhyStaticAnalysisMayMiss: "Rescan starts from judge guidance and known root-cause patterns, then checks sibling code paths that static tools may not connect to the original finding.",
		Rationale:                "Use rescan guidance as audit experience; find additional seed nodes in similar code, not external answer keys.",
		Queries:                  deriveQueries(bundle, guidance),
		Status:                   model.BlockPending,
		DoneCondition:            "Guidance-linked sibling paths have been inspected and any seed-worthy nodes emitted.",
	}
	if len(block.Scope.Paths) == 0 {
		block.Scope.Paths = []string{""}
	}
	if len(block.Queries) == 0 {
		block.Queries = []string{"security validation bypass", "source sink propagation", "unsafe parser resource reflection"}
	}
	blocks := make([]model.ScanBlock, 0, len(plan.Blocks)+1)
	blocks = append(blocks, block)
	for i := range plan.Blocks {
		cp := plan.Blocks[i]
		cp.ID = fmt.Sprintf("base-%03d", i+1)
		blocks = append(blocks, cp)
	}
	plan.Blocks = blocks
	if plan.CreatedAt.IsZero() {
		plan.CreatedAt = time.Now().UTC()
	}
	return plan
}

func deriveScopePaths(bundle Bundle, guidance []GuidanceRecord) []string {
	var out []string
	for _, vuln := range bundle.KnownVulnerabilities {
		for _, file := range vuln.AffectedFiles {
			out = appendUnique(out, topScope(file.FilePath))
		}
		for _, flow := range vuln.TaintedDataFlow {
			for _, node := range flow {
				out = appendUnique(out, topScope(node.FilePath))
			}
		}
	}
	pathRe := regexp.MustCompile(`(?:[A-Za-z0-9_.-]+/)+(?:[A-Za-z0-9_$.-]+)\.(?:java|go|js|ts|py|rb|php|xml|yml|yaml)`)
	for _, item := range guidance {
		for _, match := range pathRe.FindAllString(item.Content, -1) {
			out = appendUnique(out, topScope(match))
		}
	}
	sort.Strings(out)
	return out
}

func deriveQueries(bundle Bundle, guidance []GuidanceRecord) []string {
	var out []string
	for _, vuln := range bundle.KnownVulnerabilities {
		out = appendUnique(out, vuln.Category, vuln.CWE, vuln.ShortDescription)
		for _, flow := range vuln.TaintedDataFlow {
			for _, node := range flow {
				out = appendUnique(out, node.Tag, node.Description, node.FileName)
			}
		}
	}
	tokenRe := regexp.MustCompile("`([^`]{2,120})`|\\b[A-Z][A-Za-z0-9_$.]{2,80}\\b|\\b[a-zA-Z_][A-Za-z0-9_]{2,80}\\s*\\(")
	for _, item := range guidance {
		out = appendUnique(out, item.Tags...)
		for _, match := range tokenRe.FindAllStringSubmatch(item.Content, -1) {
			token := strings.Trim(match[0], "`")
			token = strings.TrimSuffix(token, "(")
			out = appendUnique(out, token)
		}
	}
	if len(out) > 30 {
		out = out[:30]
	}
	sort.Strings(out)
	return out
}

func topScope(path string) string {
	clean := strings.Trim(filepath.ToSlash(strings.TrimSpace(path)), "/")
	if clean == "" {
		return ""
	}
	parts := strings.Split(clean, "/")
	if len(parts) <= 1 {
		return ""
	}
	if parts[0] == "src" && len(parts) >= 3 {
		return strings.Join(parts[:3], "/")
	}
	return parts[0]
}

func compact(value string, limit int) string {
	value = strings.Join(strings.Fields(value), " ")
	if limit > 0 && len(value) > limit {
		return value[:limit] + "..."
	}
	return value
}

func appendUnique(items []string, values ...string) []string {
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		seen[item] = struct{}{}
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}
		if _, ok := seen[value]; ok {
			continue
		}
		seen[value] = struct{}{}
		items = append(items, value)
	}
	return items
}
