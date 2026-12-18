package repopath

import "testing"

func TestValidateAcceptsOrdinaryRepositoryPaths(t *testing.T) {
	for _, path := range []string{"README.md", "src/main.go", "internal/policy/policy_test.go", ".github/workflows/ci.yml", "assets/my icon.svg"} {
		if err := Validate(path); err != nil {
			t.Errorf("Validate(%q): %v", path, err)
		}
	}
}

func TestValidateRejectsUnsafeOrAmbiguousPaths(t *testing.T) {
	paths := []string{
		"", "/etc/passwd", "../secret", "src/../secret", "./main.go", "src//main.go",
		"src\\main.go", "C:/Windows/system.ini", "src/file:stream", "folder/CON.txt",
		"folder/nul", "CON .txt", "name.", "name ", " leading/file", "file\x00name", "目录/main.go",
	}
	for _, path := range paths {
		if err := Validate(path); err == nil {
			t.Errorf("Validate(%q) unexpectedly succeeded", path)
		}
	}
}

func TestValidateSetRejectsAliasesAndPrefixConflicts(t *testing.T) {
	cases := [][]string{
		{"src/main.go", "src/MAIN.go"},
		{"src", "src/main.go"},
		{"src/main.go", "src/main.go"},
	}
	for _, paths := range cases {
		if err := ValidateSet(paths); err == nil {
			t.Errorf("ValidateSet(%q) unexpectedly succeeded", paths)
		}
	}
}

func FuzzValidate(f *testing.F) {
	for _, seed := range []string{"README.md", "../escape", "src/main.go", "/tmp/x", "a\\b", "CON.txt", "a//b"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, path string) {
		_ = Validate(path)
	})
}
