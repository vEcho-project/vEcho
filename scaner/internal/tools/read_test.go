package tools

import "testing"

func TestReadInputNormalizeFileAlias(t *testing.T) {
	in := ReadInput{File: "src/App.java"}
	in.normalize()
	if in.FilePath != "src/App.java" {
		t.Fatalf("FilePath=%q, want alias value", in.FilePath)
	}
}
