package scanner

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"vecho_final/scaner/internal/model"
)

type Collector struct {
	seeds []model.Seed
	seen  map[string]int
	next  int
}

func NewCollector() *Collector {
	return &Collector{seen: map[string]int{}, next: 1}
}

func (c *Collector) Add(seed model.Seed) (model.Seed, bool, error) {
	if seed.Confidence == "" {
		seed.Confidence = model.ConfidenceMedium
	}
	if err := ValidateSeed(seed); err != nil {
		return seed, false, err
	}
	key := seedKey(seed)
	if idx, ok := c.seen[key]; ok {
		merged := mergeSeed(c.seeds[idx], seed)
		c.seeds[idx] = merged
		return merged, false, nil
	}
	if seed.ID == "" {
		seed.ID = fmt.Sprintf("seed-%06d", c.next)
		c.next++
	}
	if seed.DiscoveredAt.IsZero() {
		seed.DiscoveredAt = time.Now().UTC()
	}
	seed.QualityScore = Score(seed)
	c.seen[key] = len(c.seeds)
	c.seeds = append(c.seeds, seed)
	return seed, true, nil
}

func (c *Collector) Seeds() []model.Seed {
	out := append([]model.Seed(nil), c.seeds...)
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].QualityScore == out[j].QualityScore {
			return out[i].ID < out[j].ID
		}
		return out[i].QualityScore > out[j].QualityScore
	})
	return out
}

func ValidateSeed(seed model.Seed) error {
	if seed.Kind == "" {
		return fmt.Errorf("seed kind is required")
	}
	switch seed.Kind {
	case model.SeedSource, model.SeedSink, model.SeedSanitizer, model.SeedPropagationHop, model.SeedControlPoint:
	default:
		return fmt.Errorf("unsupported seed kind %q", seed.Kind)
	}
	if strings.TrimSpace(seed.Title) == "" {
		return fmt.Errorf("seed title is required")
	}
	if strings.TrimSpace(seed.Rationale) == "" {
		return fmt.Errorf("seed rationale is required")
	}
	if strings.TrimSpace(seed.Location.File) == "" {
		return fmt.Errorf("seed location.file is required")
	}
	return nil
}

func Score(seed model.Seed) int {
	score := 10
	switch seed.Confidence {
	case model.ConfidenceHigh:
		score += 30
	case model.ConfidenceMedium:
		score += 20
	case model.ConfidenceLow:
		score += 5
	}
	if len(seed.AuditFocus.SASTGapFocus) > 0 {
		score += 20
	}
	if seed.AuditFocus.WhyStaticAnalysisMayMiss != "" {
		score += 15
	}
	if len(seed.Evidence) > 0 {
		score += 10
	}
	if seed.PropagationHint != "" {
		score += 10
	}
	if len(seed.DownstreamQuestions) > 0 {
		score += 5
	}
	return score
}

func Summary(seeds []model.Seed) string {
	byKind := map[model.SeedKind]int{}
	byFocus := map[string]int{}
	for _, s := range seeds {
		byKind[s.Kind]++
		for _, focus := range s.AuditFocus.SASTGapFocus {
			byFocus[focus]++
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# vEcho Scan Summary\n\n")
	fmt.Fprintf(&b, "Total seeds: %d\n\n", len(seeds))
	fmt.Fprintf(&b, "## By Kind\n\n")
	for _, kind := range sortedKindKeys(byKind) {
		fmt.Fprintf(&b, "- %s: %d\n", kind, byKind[kind])
	}
	fmt.Fprintf(&b, "\n## By SAST Gap Focus\n\n")
	for _, focus := range sortedStringKeys(byFocus) {
		fmt.Fprintf(&b, "- %s: %d\n", focus, byFocus[focus])
	}
	fmt.Fprintf(&b, "\n## Seeds\n\n")
	for _, s := range seeds {
		fmt.Fprintf(&b, "- `%s` %s %s:%d - %s\n", s.ID, s.Kind, s.Location.File, s.Location.Line, s.Title)
	}
	return b.String()
}

func seedKey(seed model.Seed) string {
	return strings.Join([]string{string(seed.Kind), seed.Subkind, seed.Location.File, fmt.Sprint(seed.Location.Line), seed.Location.Symbol, seed.Title}, "|")
}

func mergeSeed(a, b model.Seed) model.Seed {
	a.Evidence = appendEvidence(a.Evidence, b.Evidence)
	a.DownstreamQuestions = appendUnique(a.DownstreamQuestions, b.DownstreamQuestions)
	a.TaintTags = appendUnique(a.TaintTags, b.TaintTags)
	if len(a.AuditFocus.SASTGapFocus) == 0 {
		a.AuditFocus.SASTGapFocus = appendUnique(a.AuditFocus.SASTGapFocus, b.AuditFocus.SASTGapFocus)
	}
	if a.AuditFocus.WhyStaticAnalysisMayMiss == "" {
		a.AuditFocus.WhyStaticAnalysisMayMiss = b.AuditFocus.WhyStaticAnalysisMayMiss
	}
	if a.PropagationHint == "" {
		a.PropagationHint = b.PropagationHint
	}
	a.QualityScore = Score(a)
	return a
}

func appendEvidence(a, b []model.Evidence) []model.Evidence {
	seen := map[string]bool{}
	for _, e := range a {
		seen[fmt.Sprintf("%s:%d:%s", e.File, e.Line, e.Snippet)] = true
	}
	for _, e := range b {
		key := fmt.Sprintf("%s:%d:%s", e.File, e.Line, e.Snippet)
		if !seen[key] {
			a = append(a, e)
			seen[key] = true
		}
	}
	return a
}

func appendUnique(a, b []string) []string {
	seen := map[string]bool{}
	for _, v := range a {
		seen[v] = true
	}
	for _, v := range b {
		if v != "" && !seen[v] {
			a = append(a, v)
			seen[v] = true
		}
	}
	sort.Strings(a)
	return a
}

func sortedKindKeys(m map[model.SeedKind]int) []model.SeedKind {
	keys := make([]model.SeedKind, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}

func sortedStringKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
