package planner

import (
	"fmt"
	"strings"
	"time"

	"vecho_final/scaner/internal/model"
)

type Planner struct{}

func (Planner) Build(inv model.Inventory) model.Plan {
	blocks := make([]model.ScanBlock, 0, 8)
	java := contains(inv.Languages, "java")
	rootScope := defaultScope(inv)
	if java || containsAny(inv.Frameworks, []string{"spring", "jax-rs", "servlet"}) {
		blocks = append(blocks, model.ScanBlock{
			ID:                       nextID(len(blocks)),
			Title:                    "Framework request entrypoints and binding",
			Scope:                    withGlobs(rootScope, []string{"**/*Controller.java", "**/*Resource.java", "**/*Servlet.java", "**/*Filter.java"}),
			Focus:                    []string{"source", "framework_callback", "binding"},
			SASTGapFocus:             []string{"unresolved_call_flow", "dependency_framework_interaction"},
			WhyStaticAnalysisMayMiss: "Framework routing, binding, filters, and interceptors are invoked by runtime registration rather than explicit project-local calls.",
			Rationale:                "External input often enters through framework adapters before business code sees direct values.",
			Queries:                  []string{"@RestController|@Controller|@RequestMapping|@GetMapping|@PostMapping|@Path\\(", "@RequestParam|@PathVariable|@RequestBody|getParameter|getHeader|getCookies"},
			Status:                   model.BlockPending,
			DoneCondition:            "Relevant framework entrypoints and binding sites have been inspected and candidate source/control seeds emitted.",
		})
	}
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Dependency and framework propagation boundaries",
		Scope:                    rootScope,
		Focus:                    []string{"propagation_hop", "sanitizer", "dependency_boundary"},
		SASTGapFocus:             []string{"dependency_framework_interaction", "semantic_sanitizer_gap"},
		WhyStaticAnalysisMayMiss: "Dependency internals and framework adapters may not be modeled, so taint can survive across calls that look safe locally.",
		Rationale:                "Decode, normalize, template, ORM, logging, mapper, and serializer wrappers are high-value graph expansion points.",
		Queries:                  []string{"decode|encode|normalize|canonical|absolute|escape|sanitize|validate", "ObjectMapper|fromJson|toJson|serialize|deserialize|Template|process\\(|render|ORM|Query|Mapper|Builder|ResourceLoader|getResource"},
		Status:                   model.BlockPending,
		DoneCondition:            "Wrapper/helper boundaries that can preserve or transform taint have been emitted as seeds.",
	})
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Dangerous sinks and indirect execution paths",
		Scope:                    rootScope,
		Focus:                    []string{"sink", "unresolved_call", "reflection"},
		SASTGapFocus:             []string{"unresolved_call_flow", "approximation_limit"},
		WhyStaticAnalysisMayMiss: "Reflection, script engines, process builders, SQL builders, and file path construction often break precise call and alias analysis.",
		Rationale:                "These nodes are valuable sink or late-stage propagation anchors for later graph expansion.",
		Queries:                  []string{"Runtime\\.getRuntime\\(\\)\\.exec|ProcessBuilder|ScriptEngine|eval\\(|Method\\.invoke|Class\\.forName", "executeQuery|executeUpdate|createStatement|new File\\(|Paths\\.get|Files\\.|FileInputStream|Path\\.resolve|getInputStream|template\\.process|ObjectInputStream"},
		Status:                   model.BlockPending,
		DoneCondition:            "Dangerous sinks and indirect dispatch points have been reviewed and emitted where relevant.",
	})
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Archive extraction and dynamic sandbox boundaries",
		Scope:                    rootScope,
		Focus:                    []string{"source", "sink", "propagation_hop", "control_point"},
		SASTGapFocus:             []string{"dependency_framework_interaction", "unresolved_call_flow", "semantic_sanitizer_gap", "approximation_limit"},
		WhyStaticAnalysisMayMiss: "Archive entry names and dynamic sandbox hooks cross parser, filesystem, reflection, and allowlist boundaries that static tools often model only approximately.",
		Rationale:                "Uploaded packages, archive extraction helpers, reflective constructors, proxy dispatch, and sandbox allowlists are high-value propagation or guard anchors.",
		Queries:                  []string{"ZipInputStream|ZipFile|ZipEntry|JarEntry|TarArchiveEntry|getNextEntry|entries\\(|getName\\(|unzip|extract|archive|package", "FileOutputStream|Files\\.copy|Files\\.write|new File\\(|Path\\.resolve|createTempFile|mkdirs\\(", "Constructor|newInstance|getDeclaredConstructors|Proxy|Interceptor|sandbox|allowlist|whitelist|denylist|permits[A-Za-z]*|reject[A-Za-z]*"},
		Status:                   model.BlockPending,
		DoneCondition:            "Archive extraction paths and dynamic sandbox or constructor boundaries have been inspected for seed-worthy anchors.",
	})
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Semantic validation, authorization, and business control points",
		Scope:                    rootScope,
		Focus:                    []string{"sanitizer", "control_point", "business_logic"},
		SASTGapFocus:             []string{"semantic_business_logic", "semantic_sanitizer_gap", "external_runtime_validation"},
		WhyStaticAnalysisMayMiss: "Static tools can see a check call without proving that it constrains the right value, in the right order, for the downstream sink semantics.",
		Rationale:                "Validators, allowlists, auth checks, workflow gates, and state transitions decide whether propagation should continue.",
		Queries:                  []string{"validate|sanitize|escape|allowlist|whitelist|blacklist|checkAuth|authorize|hasPermission|isAllowed", "canonical|normalize|startsWith|endsWith|matches\\(|contains\\(\"\\.\\.\"|contains\\(\"/\"|status|state|workflow|transition|approved|role|permission|policy"},
		Status:                   model.BlockPending,
		DoneCondition:            "Semantic checks and control points have been marked for downstream verification.",
	})
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Cross-boundary inputs, configuration, and external state",
		Scope:                    rootScope,
		Focus:                    []string{"source", "control_point", "cross_boundary"},
		SASTGapFocus:             []string{"cross_boundary_flow", "external_runtime_validation"},
		WhyStaticAnalysisMayMiss: "Inputs from messages, configuration, databases, caches, and external clients may be only partially visible inside one repository.",
		Rationale:                "Boundary nodes are useful seed points even when the full upstream or downstream service is outside this repo.",
		Queries:                  []string{"System\\.getenv|getProperty|@Value|ConfigurationProperties|Kafka|Rabbit|JmsListener|MessageMapping|Scheduled", "RestTemplate|WebClient|HttpClient|Feign|Redis|Cache|Repository|DAO|DataSource"},
		Status:                   model.BlockPending,
		DoneCondition:            "Cross-boundary source/control seeds have been emitted with uncertainty captured.",
	})
	blocks = append(blocks, model.ScanBlock{
		ID:                       nextID(len(blocks)),
		Title:                    "Complex propagation wrappers, builders, and mappers",
		Scope:                    rootScope,
		Focus:                    []string{"propagation_hop", "approximation_limit"},
		SASTGapFocus:             []string{"approximation_limit", "novel_or_custom_construct"},
		WhyStaticAnalysisMayMiss: "Builder chains, DTO mappers, aliasing, and nested object mutation can force static tools to simplify or drop paths.",
		Rationale:                "These nodes are valuable expansion hops for the later taint graph stage.",
		Queries:                  []string{"Builder|builder\\(|Mapper|map\\(|copy|clone|with[A-Z]|set[A-Z]|put\\(|add\\(", "DTO|Request|Response|Entity|Model|Wrapper|Adapter|Facade|Helper"},
		Status:                   model.BlockPending,
		DoneCondition:            "Propagation wrappers and mapper-like nodes have been inspected and relevant hops emitted.",
	})
	return model.Plan{CreatedAt: time.Now().UTC(), Blocks: blocks}
}

func withGlobs(scope model.Scope, globs []string) model.Scope {
	scope.Globs = append([]string(nil), globs...)
	return scope
}

func defaultScope(inv model.Inventory) model.Scope {
	if len(inv.Modules) == 0 {
		return model.Scope{Paths: []string{""}}
	}
	paths := make([]string, 0, len(inv.Modules))
	for _, m := range inv.Modules {
		for _, p := range m.Paths {
			paths = append(paths, p)
		}
	}
	return model.Scope{Paths: uniqueNonEmptyOrRoot(paths)}
}

func scopeFor(inv model.Inventory, preferredPaths, globs []string) model.Scope {
	paths := make([]string, 0, len(preferredPaths))
	modulePaths := map[string]bool{}
	for _, m := range inv.Modules {
		for _, p := range m.Paths {
			modulePaths[p] = true
		}
	}
	for _, p := range preferredPaths {
		if modulePaths[p] {
			paths = append(paths, p)
		}
	}
	if len(paths) == 0 {
		return defaultScope(inv)
	}
	return model.Scope{Paths: uniqueNonEmptyOrRoot(paths), Globs: globs}
}

func nextID(n int) string { return fmt.Sprintf("block-%03d", n+1) }

func contains(values []string, want string) bool {
	for _, v := range values {
		if strings.EqualFold(v, want) {
			return true
		}
	}
	return false
}

func containsAny(values []string, wants []string) bool {
	for _, want := range wants {
		if contains(values, want) {
			return true
		}
	}
	return false
}

func uniqueNonEmptyOrRoot(values []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(values))
	for _, v := range values {
		v = strings.Trim(strings.TrimSpace(v), "/")
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return []string{""}
	}
	return out
}
