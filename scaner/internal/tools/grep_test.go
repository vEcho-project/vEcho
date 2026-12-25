package tools

import "testing"

func TestJavaTypeIsCodeOnly(t *testing.T) {
	if !matchesType("java", "src/main/java/App.java") {
		t.Fatal("java type should include .java")
	}
	if !matchesType("java", "src/main/webapp/index.jsp") {
		t.Fatal("java type should include JSP entrypoints")
	}
	if matchesType("java", "src/main/resources/messages.properties") {
		t.Fatal("java type should not include resource bundles")
	}
	globs := typeGlobs("java")
	for _, banned := range []string{"*.properties", "*.xml"} {
		for _, glob := range globs {
			if glob == banned {
				t.Fatalf("java ripgrep globs include low-signal resource glob %q", banned)
			}
		}
	}
}

func TestGrepInputNormalizeAliases(t *testing.T) {
	in := GrepInput{Output: "snippet", OutputCtx: true}
	in.normalize()
	if in.OutputMode != "content" {
		t.Fatalf("OutputMode=%q, want content", in.OutputMode)
	}
	if in.Context != 2 {
		t.Fatalf("Context=%d, want 2", in.Context)
	}
}
