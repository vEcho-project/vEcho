package repo

import (
	"bufio"
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"vecho_final/scaner/internal/model"
)

type Analyzer struct {
	MaxFiles int
}

func (a Analyzer) Analyze(ctx context.Context, repoPath, languageHint string) (model.Inventory, error) {
	if a.MaxFiles <= 0 {
		a.MaxFiles = 200_000
	}
	inv := model.Inventory{RepoPath: repoPath, LanguageCounts: map[string]int{}, Signals: map[string][]string{}, ScannedAt: time.Now().UTC()}
	inv.GitBranch = gitOutput(ctx, repoPath, "rev-parse", "--abbrev-ref", "HEAD")
	inv.GitHead = gitOutput(ctx, repoPath, "rev-parse", "--short", "HEAD")
	var topDirs = map[string]bool{}
	var fileSamples []string
	_ = filepath.WalkDir(repoPath, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			if path != repoPath && ignoredDir(d.Name()) {
				return filepath.SkipDir
			}
			return nil
		}
		inv.FileCount++
		if inv.FileCount > a.MaxFiles {
			return filepath.SkipDir
		}
		rel := relSlash(repoPath, path)
		if dir := strings.Split(rel, "/")[0]; dir != rel {
			topDirs[dir] = true
		}
		classifyFile(&inv, rel)
		if isHighSignalDoc(rel) {
			inv.HighSignalDocs = append(inv.HighSignalDocs, rel)
		}
		if isSourceExt(rel) && len(fileSamples) < 4000 {
			fileSamples = append(fileSamples, rel)
		}
		return nil
	})
	if languageHint != "" {
		inv.LanguageCounts[strings.ToLower(languageHint)]++
	}
	inv.Languages = sortedKeys(inv.LanguageCounts)
	inv.BuildFiles = sortedUnique(inv.BuildFiles)
	inv.HighSignalDocs = sortedUnique(inv.HighSignalDocs)
	inv.Frameworks = detectFrameworks(repoPath, inv.BuildFiles, fileSamples)
	inv.Modules = buildModules(repoPath, topDirs, inv.Languages, inv.Frameworks)
	detectSignals(repoPath, fileSamples, &inv)
	return inv, nil
}

func classifyFile(inv *model.Inventory, rel string) {
	base := strings.ToLower(filepath.Base(rel))
	ext := strings.ToLower(filepath.Ext(rel))
	switch ext {
	case ".java":
		inv.LanguageCounts["java"]++
	case ".go":
		inv.LanguageCounts["go"]++
	case ".js", ".jsx", ".ts", ".tsx":
		inv.LanguageCounts["javascript"]++
	case ".py":
		inv.LanguageCounts["python"]++
	case ".rb":
		inv.LanguageCounts["ruby"]++
	case ".php":
		inv.LanguageCounts["php"]++
	case ".cs":
		inv.LanguageCounts["csharp"]++
	}
	switch base {
	case "pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "package.json", "go.mod", "requirements.txt", "pyproject.toml", "gemfile", "composer.json":
		inv.BuildFiles = append(inv.BuildFiles, rel)
	}
}

func detectFrameworks(root string, buildFiles, samples []string) []string {
	set := map[string]bool{}
	for _, rel := range buildFiles {
		data, _ := os.ReadFile(filepath.Join(root, rel))
		lower := strings.ToLower(string(data))
		for token, name := range map[string]string{
			"spring-boot": "spring", "spring-web": "spring", "springframework": "spring", "jakarta.ws.rs": "jax-rs", "javax.ws.rs": "jax-rs",
			"log4j": "log4j", "jackson": "jackson", "hibernate": "hibernate", "mybatis": "mybatis", "thymeleaf": "thymeleaf", "freemarker": "freemarker",
			"express": "express", "django": "django", "flask": "flask", "gin-gonic": "gin", "gorilla/mux": "gorilla/mux",
		} {
			if strings.Contains(lower, token) {
				set[name] = true
			}
		}
	}
	for _, rel := range samples {
		if len(set) > 20 {
			break
		}
		data, _ := os.ReadFile(filepath.Join(root, rel))
		lower := strings.ToLower(string(data))
		for token, name := range map[string]string{
			"@restcontroller": "spring", "@controller": "spring", "@requestmapping": "spring", "@getmapping": "spring", "@postmapping": "spring",
			"@path(": "jax-rs", "servlet": "servlet", "express.": "express", "django": "django", "flask": "flask",
		} {
			if strings.Contains(lower, token) {
				set[name] = true
			}
		}
	}
	return sortedKeysBool(set)
}

func detectSignals(root string, samples []string, inv *model.Inventory) {
	patterns := map[string][]string{
		"sources":     {"@requestparam", "@requestbody", "@pathvariable", "getparameter", "getheader", "getcookies", "system.getenv", "properties.getproperty", "message<?>"},
		"sinks":       {"runtime.getruntime().exec", "processbuilder", "scriptengine", "method.invoke", "class.forname", "objectinputstream", "statement.execute", "createstatement", "template.process", "new file("},
		"sanitizers":  {"sanitize", "validate", "escape", "canonical", "normalize", "allowlist", "whitelist", "checkauth", "haspermission"},
		"propagation": {"decode", "encode", "mapper", "builder", "copyproperties", "deserialize", "serialize", "fromjson", "tojson"},
		"gap_focus":   {"reflect", "invoke", "callback", "listener", "interceptor", "filter", "resolver", "factory", "registry", "external", "config"},
	}
	for _, rel := range samples {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil || bytes.Contains(data[:min(len(data), 4096)], []byte{0}) {
			continue
		}
		lower := strings.ToLower(string(data))
		for cat, toks := range patterns {
			for _, tok := range toks {
				if strings.Contains(lower, tok) {
					inv.Signals[cat] = appendLimited(inv.Signals[cat], rel, 200)
					break
				}
			}
		}
	}
	for k, v := range inv.Signals {
		inv.Signals[k] = sortedUnique(v)
	}
}

func buildModules(root string, topDirs map[string]bool, languages, frameworks []string) []model.Module {
	var modules []model.Module
	candidates := []string{"src/main/java", "src", "app", "lib", "server", "cmd", "internal", "pkg", "web", "api", "services", "controllers", "routes"}
	for _, c := range candidates {
		if st, err := os.Stat(filepath.Join(root, c)); err == nil && st.IsDir() {
			modules = append(modules, model.Module{Name: c, Paths: []string{c}, Signals: []string{"common_source_layout"}})
		}
	}
	for dir := range topDirs {
		if ignoredDir(dir) || dir == "docs" || dir == "test" || dir == "tests" {
			continue
		}
		found := false
		for _, m := range modules {
			if len(m.Paths) > 0 && m.Paths[0] == dir {
				found = true
				break
			}
		}
		if !found {
			modules = append(modules, model.Module{Name: dir, Paths: []string{dir}})
		}
	}
	if len(modules) == 0 {
		modules = append(modules, model.Module{Name: "repo", Paths: []string{""}, Signals: append(languages, frameworks...)})
	}
	sort.Slice(modules, func(i, j int) bool { return modules[i].Name < modules[j].Name })
	return modules
}

func gitOutput(ctx context.Context, dir string, args ...string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, "git", args...)
	cmd.Dir = dir
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func isHighSignalDoc(rel string) bool {
	base := strings.ToLower(filepath.Base(rel))
	return base == "readme.md" || base == "security.md" || base == "agents.md" || base == "claude.md" || base == "package.json" || base == "pom.xml" || strings.Contains(rel, "security")
}

func isSourceExt(rel string) bool {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".java", ".go", ".js", ".jsx", ".ts", ".tsx", ".py", ".rb", ".php", ".cs", ".kt", ".scala":
		return true
	default:
		return false
	}
}

func ignoredDir(name string) bool {
	switch name {
	case ".git", ".hg", ".svn", ".jj", "node_modules", "vendor", "third_party", "target", "build", "dist", "out", ".gradle", ".idea", ".vscode", "coverage", ".next":
		return true
	default:
		return false
	}
}

func relSlash(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v > 0 {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func sortedKeysBool(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k, v := range m {
		if v {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}

func sortedUnique(values []string) []string {
	set := map[string]bool{}
	for _, v := range values {
		if v != "" {
			set[v] = true
		}
	}
	out := make([]string, 0, len(set))
	for v := range set {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func appendLimited(values []string, value string, limit int) []string {
	for _, v := range values {
		if v == value {
			return values
		}
	}
	if len(values) >= limit {
		return values
	}
	return append(values, value)
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

var _ = bufio.ErrFinalToken
