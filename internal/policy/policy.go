// Package policy classifies proposed repository changes before any worker applies them.
package policy

import (
	"fmt"
	"path"
	"strings"

	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

type Decision string

const (
	Allow           Decision = "allow"
	RequireApproval Decision = "require_approval"
	Deny            Decision = "deny"
)

const (
	maxFiles      = 100
	maxFileBytes  = 512 << 10
	maxTotalBytes = 2 << 20
)

type Change struct {
	Path      string
	Operation string // create, modify or delete
	GitMode   string // 100644 or 100755 for create/modify; empty for delete
	Bytes     int64  // proposed new content bytes; zero for delete
}

type Result struct {
	Decision   Decision
	Reasons    []string
	FileCount  int
	TotalBytes int64
}

// Evaluate classifies a proposed file-change set. It does not authenticate the tenant
// or authorize the human who requested the change.
func Evaluate(changes []Change) (Result, error) {
	if len(changes) == 0 || len(changes) > maxFiles {
		return Result{}, fmt.Errorf("change count must be between 1 and %d", maxFiles)
	}
	paths := make([]string, 0, len(changes))
	var total int64
	decision := Allow
	reasons := make([]string, 0)

	for _, change := range changes {
		paths = append(paths, change.Path)
		if change.Operation != "create" && change.Operation != "modify" && change.Operation != "delete" {
			return Result{}, fmt.Errorf("%q: unsupported operation %q", change.Path, change.Operation)
		}
		if change.Bytes < 0 || change.Bytes > maxFileBytes {
			return Result{}, fmt.Errorf("%q: change exceeds per-file limit", change.Path)
		}
		if change.Operation == "delete" {
			if change.Bytes != 0 || change.GitMode != "" {
				return Result{}, fmt.Errorf("%q: delete must have zero content bytes and no Git mode", change.Path)
			}
		} else if change.GitMode != "100644" && change.GitMode != "100755" {
			return Result{}, fmt.Errorf("%q: unsupported Git object mode %q", change.Path, change.GitMode)
		}
		total += change.Bytes
		if total > maxTotalBytes {
			return Result{}, fmt.Errorf("change set exceeds %d bytes", maxTotalBytes)
		}
	}
	if err := repopath.ValidateSet(paths); err != nil {
		return Result{}, err
	}

	for _, change := range changes {
		class, reason := classify(change.Path)
		if change.Operation == "delete" && class == Allow {
			class, reason = RequireApproval, "deletions require independent human approval"
		}
		if class == Deny {
			decision = Deny
			reasons = append(reasons, change.Path+": "+reason)
		} else if class == RequireApproval && decision != Deny {
			decision = RequireApproval
			reasons = append(reasons, change.Path+": "+reason)
		}
	}
	return Result{Decision: decision, Reasons: reasons, FileCount: len(changes), TotalBytes: total}, nil
}

func classify(repositoryPath string) (Decision, string) {
	lower := strings.ToLower(repositoryPath)
	segments := strings.Split(lower, "/")
	base := segments[len(segments)-1]

	for _, segment := range segments {
		if segment == ".git" {
			return Deny, "Git metadata is never patchable"
		}
	}
	if strings.HasPrefix(lower, ".github/workflows/") || strings.HasPrefix(lower, ".github/actions/") {
		return Deny, "automation workflows and actions are protected from agent-authored changes"
	}
	if lower == ".aegis" || strings.HasPrefix(lower, ".aegis/") {
		return Deny, "Aegis control-plane policy, keys and tenant metadata are protected"
	}
	if base == ".env" || strings.HasPrefix(base, ".env.") || base == ".git-credentials" ||
		base == ".netrc" || base == ".npmrc" || base == ".pypirc" ||
		base == "id_rsa" || base == "id_ed25519" || base == "credentials" ||
		base == "secrets" || strings.HasPrefix(base, "secrets.") {
		return Deny, "credential and secret files are not patchable"
	}
	for _, extension := range []string{".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".keystore", ".kubeconfig", ".tfstate", ".asc", ".gpg", ".pgp"} {
		if strings.HasSuffix(base, extension) {
			return Deny, "credential, private-key or state files are not patchable"
		}
	}
	if base == "codeowners" || base == "agents.md" || base == "security.md" {
		return RequireApproval, "repository governance and agent-instruction files require independent approval"
	}
	if strings.HasPrefix(lower, ".github/") || strings.HasPrefix(lower, ".circleci/") || strings.HasPrefix(lower, ".buildkite/") {
		return RequireApproval, "CI/CD configuration changes require independent approval"
	}
	switch base {
	case ".gitmodules", ".gitlab-ci.yml", ".travis.yml", "azure-pipelines.yml",
		"bitbucket-pipelines.yml", "jenkinsfile", "go.mod", "go.sum", "package.json", "package-lock.json", "pnpm-lock.yaml",
		"yarn.lock", "cargo.toml", "cargo.lock", "pyproject.toml", "requirements.txt",
		"poetry.lock", "uv.lock", "gemfile", "gemfile.lock", "dockerfile", "makefile":
		return RequireApproval, "dependency, build or execution configuration changes require independent approval"
	}
	for _, segment := range segments {
		switch segment {
		case "secrets", "secret", "credentials", ".aws", ".azure", ".docker", ".kube", ".gcloud":
			return Deny, "credential stores and secret directories are not patchable"
		case ".husky":
			return RequireApproval, "Git hook scripts require independent approval"
		case "auth", "authn", "authz", "authorization", "security", "crypto",
			"migrations", "migration", "infra", "infrastructure", "terraform",
			"k8s", "kubernetes", "helm", "deploy", "deployment":
			return RequireApproval, "security, identity, migration or infrastructure changes require independent approval"
		}
	}
	if path.Ext(base) == ".sql" {
		return RequireApproval, "SQL changes require independent review"
	}
	return Allow, ""
}
