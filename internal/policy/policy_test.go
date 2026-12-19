package policy

import "testing"

func TestEvaluateClassifiesProtectedAndSensitiveChanges(t *testing.T) {
	cases := []struct {
		path string
		want Decision
	}{
		{".github/workflows/ci.yml", Deny},
		{".aegis/policy/default.json", Deny},
		{".env.production", Deny},
		{"id_ed25519", Deny},
		{"go.mod", RequireApproval},
		{"internal/auth/session.go", RequireApproval},
		{"db/migrations/001.sql", RequireApproval},
		{"README.md", Allow},
		{"internal/manifest/manifest.go", Allow},
		{".gitmodules", RequireApproval},
		{".gitlab-ci.yml", RequireApproval},
		{".husky/pre-commit", RequireApproval},
		{".npmrc", Deny},
		{".aws/credentials", Deny},
		{"private/secrets/example.go", Deny},
	}
	for _, test := range cases {
		got, err := Evaluate([]Change{{Path: test.path, Operation: "modify", GitMode: "100644", Bytes: 10}})
		if err != nil {
			t.Fatalf("%s: %v", test.path, err)
		}
		if got.Decision != test.want {
			t.Errorf("%s: got %s, want %s", test.path, got.Decision, test.want)
		}
	}
}

func TestDeleteRequiresApproval(t *testing.T) {
	result, err := Evaluate([]Change{{Path: "README.md", Operation: "delete"}})
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != RequireApproval {
		t.Fatalf("got %s", result.Decision)
	}
}

func TestDeniedChangeDominatesApproval(t *testing.T) {
	result, err := Evaluate([]Change{
		{Path: "go.mod", Operation: "modify", GitMode: "100644", Bytes: 10},
		{Path: ".github/workflows/ci.yml", Operation: "modify", GitMode: "100644", Bytes: 10},
	})
	if err != nil {
		t.Fatal(err)
	}
	if result.Decision != Deny {
		t.Fatalf("got %s", result.Decision)
	}
}

func TestEvaluateEnforcesLimitsAndRejectsUnknownOperations(t *testing.T) {
	if _, err := Evaluate([]Change{{Path: "x.go", Operation: "execute", Bytes: 1}}); err == nil {
		t.Fatal("unknown operation accepted")
	}
	if _, err := Evaluate([]Change{{Path: "x.go", Operation: "modify", GitMode: "100644", Bytes: 600 << 10}}); err == nil {
		t.Fatal("oversized file accepted")
	}
	for _, mode := range []string{"120000", "160000", "100664", ""} {
		if _, err := Evaluate([]Change{{Path: "x.go", Operation: "modify", GitMode: mode, Bytes: 1}}); err == nil {
			t.Errorf("unsupported Git mode %q accepted", mode)
		}
	}
	if _, err := Evaluate([]Change{{Path: "x.go", Operation: "delete", Bytes: 1}}); err == nil {
		t.Fatal("delete with content bytes accepted")
	}
}
