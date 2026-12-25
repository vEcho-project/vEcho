package tools

import "testing"

func TestMatchGlobDoubleStar(t *testing.T) {
	cases := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"**/*.java", "src/main/java/App.java", true},
		{"src/**/*.java", "src/App.java", true},
		{"src/**/*.java", "src/main/java/App.java", true},
		{"**/*Controller.java", "src/UserController.java", true},
		{"**/*Controller.java", "src/UserService.java", false},
	}
	for _, tc := range cases {
		got, err := matchGlob(tc.pattern, tc.path)
		if err != nil {
			t.Fatalf("matchGlob(%q, %q): %v", tc.pattern, tc.path, err)
		}
		if got != tc.want {
			t.Fatalf("matchGlob(%q, %q)=%v want %v", tc.pattern, tc.path, got, tc.want)
		}
	}
}
