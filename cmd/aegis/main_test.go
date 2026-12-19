package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/abhijeetjain4075/aegis-evolve/internal/githubsource"
	"github.com/abhijeetjain4075/aegis-evolve/internal/manifest"
)

type fakeSnapshotFetcher struct {
	snapshot githubsource.Snapshot
	err      error
	calls    int
	owner    string
	repo     string
}

func (f *fakeSnapshotFetcher) FetchDefaultBranch(_ context.Context, owner, repository string) (githubsource.Snapshot, error) {
	f.calls++
	f.owner, f.repo = owner, repository
	return f.snapshot, f.err
}

func validFakeSnapshot(t *testing.T) githubsource.Snapshot {
	t.Helper()
	files := []manifest.InputFile{
		{Path: "README.md", Mode: "100644", Content: []byte("THIS CONTENT MUST NOT BE PRINTED")},
		{Path: "src/main.go", Mode: "100644", Content: []byte("package main")},
	}
	m, err := manifest.Build("1502294273", "0123456789abcdef0123456789abcdef01234567", files)
	if err != nil {
		t.Fatal(err)
	}
	return githubsource.Snapshot{
		RepositoryID: "1502294273",
		FullName:     "acme/private-project",
		Private:      true,
		Branch:       "main",
		CommitSHA:    m.CommitSHA,
		TreeSHA:      "1123456789abcdef0123456789abcdef01234567",
		Files:        files,
		Manifest:     m,
	}
}

func TestRunVersion(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"version"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit = %d, want 0", got)
	}
	if strings.TrimSpace(stdout.String()) != version {
		t.Fatalf("stdout = %q, want %q", stdout.String(), version)
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestRunValidatePath(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"validate-path", "src/main.go"}, &stdout, &stderr); got != 0 {
		t.Fatalf("exit = %d, want 0: %s", got, stderr.String())
	}
	if !strings.Contains(stdout.String(), "accepted: src/main.go") {
		t.Fatalf("unexpected stdout: %q", stdout.String())
	}
	stdout.Reset()
	stderr.Reset()
	if got := run([]string{"validate-path", "../escape"}, &stdout, &stderr); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if !strings.Contains(stderr.String(), "rejected:") {
		t.Fatalf("unexpected stderr: %q", stderr.String())
	}
}

func TestRunSnapshotPrintsMetadataOnly(t *testing.T) {
	fetcher := &fakeSnapshotFetcher{snapshot: validFakeSnapshot(t)}
	var stdout, stderr bytes.Buffer
	if got := runWithSnapshotFactory([]string{"snapshot", "acme", "private-project"}, &stdout, &stderr,
		func() (snapshotFetcher, error) { return fetcher, nil }); got != 0 {
		t.Fatalf("exit = %d, stderr = %s", got, stderr.String())
	}
	if fetcher.calls != 1 || fetcher.owner != "acme" || fetcher.repo != "private-project" {
		t.Fatalf("unexpected fetch request: %+v", fetcher)
	}
	for _, want := range []string{
		"verified repository snapshot",
		"Repository: acme/private-project (private)",
		"Default branch: main",
		"Pinned commit: " + fetcher.snapshot.CommitSHA,
		"Files: 2",
		"Manifest SHA-256: " + fetcher.snapshot.Manifest.Digest,
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("snapshot output missing %q: %s", want, stdout.String())
		}
	}
	if strings.Contains(stdout.String(), "THIS CONTENT MUST NOT BE PRINTED") ||
		strings.Contains(stdout.String(), "package main") {
		t.Fatal("snapshot command exposed source contents")
	}
	if stderr.Len() != 0 {
		t.Fatalf("unexpected stderr: %s", stderr.String())
	}
}

func TestRunSnapshotFailsClosedOnBadManifest(t *testing.T) {
	snapshot := validFakeSnapshot(t)
	snapshot.Files[0].Content = []byte("tampered")
	fetcher := &fakeSnapshotFetcher{snapshot: snapshot}
	var stdout, stderr bytes.Buffer
	if got := runWithSnapshotFactory([]string{"snapshot", "acme", "private-project"}, &stdout, &stderr,
		func() (snapshotFetcher, error) { return fetcher, nil }); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "manifest verification failed") {
		t.Fatalf("unexpected failure output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunSnapshotRejectsMismatchedRepositoryAndTreeIdentity(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*githubsource.Snapshot)
	}{
		{name: "repository mismatch", mutate: func(s *githubsource.Snapshot) { s.FullName = "attacker/other" }},
		{name: "invalid tree id", mutate: func(s *githubsource.Snapshot) { s.TreeSHA = "not-a-git-object-id" }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			snapshot := validFakeSnapshot(t)
			test.mutate(&snapshot)
			fetcher := &fakeSnapshotFetcher{snapshot: snapshot}
			var stdout, stderr bytes.Buffer
			if got := runWithSnapshotFactory([]string{"snapshot", "acme", "private-project"}, &stdout, &stderr,
				func() (snapshotFetcher, error) { return fetcher, nil }); got != 1 {
				t.Fatalf("exit = %d, want 1", got)
			}
			if stdout.Len() != 0 || !strings.Contains(stderr.String(), "identity metadata is incomplete") {
				t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
			}
		})
	}
}

func TestRunSnapshotReadsAppRuntimeSecretsAndFailsClosedWhenMissing(t *testing.T) {
	t.Setenv("AEGIS_GITHUB_APP_ISSUER", "")
	t.Setenv("AEGIS_GITHUB_INSTALLATION_ID", "")
	t.Setenv("AEGIS_GITHUB_APP_PRIVATE_KEY_PEM", "")
	var stdout, stderr bytes.Buffer
	if got := run([]string{"snapshot", "acme", "private-project"}, &stdout, &stderr); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "snapshot configuration failed") {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunSnapshotHandlesFetcherError(t *testing.T) {
	fetcher := &fakeSnapshotFetcher{err: errors.New("mock request failed")}
	var stdout, stderr bytes.Buffer
	if got := runWithSnapshotFactory([]string{"snapshot", "acme", "private-project"}, &stdout, &stderr,
		func() (snapshotFetcher, error) { return fetcher, nil }); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "snapshot acquisition failed") {
		t.Fatalf("unexpected error output: %q / %q", stdout.String(), stderr.String())
	}
}

func TestRunSnapshotRejectsInvalidSelectorsBeforeFactory(t *testing.T) {
	cases := [][]string{
		{"snapshot", "../acme", "repo"},
		{"snapshot", "acme", "../repo"},
		{"snapshot", "bad owner", "repo"},
		{"snapshot", "acme", "repo/name"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		called := false
		if got := runWithSnapshotFactory(args, &stdout, &stderr, func() (snapshotFetcher, error) {
			called = true
			return nil, errors.New("factory should not be called")
		}); got != 1 {
			t.Errorf("run(%q) exit = %d, want 1", args, got)
		}
		if called {
			t.Errorf("fetcher factory called for invalid selector %q", args)
		}
	}
}

func TestRunSnapshotDoesNotLoadCredentialsForBadArguments(t *testing.T) {
	cases := [][]string{
		{"snapshot"},
		{"snapshot", "acme"},
		{"snapshot", "acme", "repo", "extra"},
	}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		called := false
		if got := runWithSnapshotFactory(args, &stdout, &stderr, func() (snapshotFetcher, error) {
			called = true
			return nil, nil
		}); got != 2 {
			t.Errorf("run(%q) exit = %d, want 2", args, got)
		}
		if called {
			t.Errorf("credentials factory called for invalid argument list %q", args)
		}
	}
}

func TestRunSnapshotFactoryFailureIsReportedWithoutPanic(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := runWithSnapshotFactory([]string{"snapshot", "acme", "repo"}, &stdout, &stderr,
		func() (snapshotFetcher, error) { return nil, errors.New("runtime secrets missing") }); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "snapshot configuration failed") {
		t.Fatalf("unexpected configuration failure output: %q / %q", stdout.String(), stderr.String())
	}
}

func TestRunRejectsBadArgumentsAndUnknownCommand(t *testing.T) {
	cases := [][]string{nil, {"version", "extra"}, {"validate-path"}, {"unknown"}}
	for _, args := range cases {
		var stdout, stderr bytes.Buffer
		if got := run(args, &stdout, &stderr); got != 2 {
			t.Errorf("run(%q) exit = %d, want 2", args, got)
		}
		if !strings.Contains(stderr.String(), "usage:") {
			t.Errorf("run(%q) did not print usage", args)
		}
	}
}

func TestRunMigrateRequiresDatabaseURLWithoutLeakingIt(t *testing.T) {
	t.Setenv("AEGIS_DATABASE_URL", "")
	var stdout, stderr bytes.Buffer
	if got := run([]string{"migrate", "status"}, &stdout, &stderr); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "AEGIS_DATABASE_URL is not configured") {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}

func TestRunMigrateRejectsUnknownAction(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"migrate", "drop"}, &stdout, &stderr); got != 2 {
		t.Fatalf("exit = %d, want 2", got)
	}
	if !strings.Contains(stderr.String(), "usage:") {
		t.Fatalf("usage missing from stderr: %q", stderr.String())
	}
}

func TestRunServeRequiresDatabaseAndWebhookSecret(t *testing.T) {
	t.Setenv("AEGIS_DATABASE_URL", "")
	t.Setenv("AEGIS_GITHUB_WEBHOOK_SECRET", "")
	var stdout, stderr bytes.Buffer
	if got := run([]string{"serve"}, &stdout, &stderr); got != 1 {
		t.Fatalf("exit = %d, want 1", got)
	}
	if stdout.Len() != 0 || !strings.Contains(stderr.String(), "AEGIS_DATABASE_URL is not configured") {
		t.Fatalf("unexpected output: stdout=%q stderr=%q", stdout.String(), stderr.String())
	}
}
