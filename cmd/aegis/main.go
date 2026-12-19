package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/abhijeetjain4075/aegis-evolve/internal/githubapp"
	"github.com/abhijeetjain4075/aegis-evolve/internal/githubsource"
	"github.com/abhijeetjain4075/aegis-evolve/internal/httpapi"
	"github.com/abhijeetjain4075/aegis-evolve/internal/manifest"
	"github.com/abhijeetjain4075/aegis-evolve/internal/migrate"
	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

const (
	version       = "0.2.0-dev"
	gitHubAPIBase = "https://api.github.com"
)

type snapshotFetcher interface {
	FetchDefaultBranch(ctx context.Context, owner, repository string) (githubsource.Snapshot, error)
}

type snapshotFetcherFactory func() (snapshotFetcher, error)

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  aegis version")
	fmt.Fprintln(w, "  aegis validate-path <repository-relative-path>")
	fmt.Fprintln(w, "  aegis snapshot <github-owner> <repository>")
	fmt.Fprintln(w, "  aegis migrate <status|up>")
	fmt.Fprintln(w, "  aegis serve")
}

func newSnapshotFetcher() (snapshotFetcher, error) {
	tokens, err := githubapp.NewFromEnvironment(nil, "")
	if err != nil {
		return nil, fmt.Errorf("GitHub App runtime configuration: %w", err)
	}
	client, err := githubsource.New(gitHubAPIBase, nil, tokens, githubsource.DefaultLimits())
	if err != nil {
		return nil, fmt.Errorf("GitHub snapshot client configuration: %w", err)
	}
	return client, nil
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithSnapshotFactory(args, stdout, stderr, newSnapshotFetcher)
}

func runWithSnapshotFactory(args []string, stdout, stderr io.Writer, factory snapshotFetcherFactory) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
	case "serve":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		return runServer(stdout, stderr)

	case "migrate":
		if len(args) != 2 || (args[1] != "status" && args[1] != "up") {
			usage(stderr)
			return 2
		}
		return runMigrations(args[1], stdout, stderr)

	case "version":
		if len(args) != 1 {
			usage(stderr)
			return 2
		}
		fmt.Fprintln(stdout, version)
		return 0

	case "validate-path":
		if len(args) != 2 {
			usage(stderr)
			return 2
		}
		if err := repopath.Validate(args[1]); err != nil {
			fmt.Fprintln(stderr, "rejected:", err)
			return 1
		}
		fmt.Fprintln(stdout, "accepted:", args[1])
		return 0

	case "snapshot":
		if len(args) != 3 {
			usage(stderr)
			return 2
		}
		if !validGitHubSelector(args[1], args[2]) {
			fmt.Fprintln(stderr, "rejected: invalid GitHub owner or repository selector")
			return 1
		}
		fetcher, err := factory()
		if err != nil {
			fmt.Fprintln(stderr, "snapshot configuration failed:", err)
			return 1
		}
		return runSnapshot(context.Background(), args[1], args[2], fetcher, stdout, stderr)

	default:
		usage(stderr)
		return 2
	}
}

func runServer(stdout, stderr io.Writer) int {
	dsn := strings.TrimSpace(os.Getenv("AEGIS_DATABASE_URL"))
	if dsn == "" {
		fmt.Fprintln(stderr, "server configuration failed: AEGIS_DATABASE_URL is not configured")
		return 1
	}
	secret := []byte(os.Getenv("AEGIS_GITHUB_WEBHOOK_SECRET"))
	if len(secret) < 32 {
		fmt.Fprintln(stderr, "server configuration failed: AEGIS_GITHUB_WEBHOOK_SECRET must contain at least 32 bytes")
		return 1
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintln(stderr, "server database configuration failed")
		return 1
	}
	defer db.Close()
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(30 * time.Minute)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := db.PingContext(ctx); err != nil {
		cancel()
		fmt.Fprintln(stderr, "server database connection failed")
		return 1
	}
	cancel()
	api, err := httpapi.New(db, secret)
	if err != nil {
		fmt.Fprintln(stderr, "server initialization failed:", err)
		return 1
	}
	addr := strings.TrimSpace(os.Getenv("AEGIS_LISTEN_ADDR"))
	if addr == "" {
		addr = "127.0.0.1:8080"
	}
	server := httpapi.HTTPServer(addr, api.Handler())
	shutdownCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ListenAndServe() }()
	fmt.Fprintln(stdout, "Aegis HTTP server listening on", addr)
	select {
	case err := <-serveErr:
		if err != nil && err != http.ErrServerClosed {
			fmt.Fprintln(stderr, "HTTP server stopped:", err)
			return 1
		}
		return 0
	case <-shutdownCtx.Done():
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(ctx); err != nil {
			fmt.Fprintln(stderr, "HTTP server graceful shutdown failed:", err)
			return 1
		}
		return 0
	}
}

func runMigrations(action string, stdout, stderr io.Writer) int {
	dsn := strings.TrimSpace(os.Getenv("AEGIS_DATABASE_URL"))
	if dsn == "" {
		fmt.Fprintln(stderr, "migration configuration failed: AEGIS_DATABASE_URL is not configured")
		return 1
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintln(stderr, "migration database configuration failed")
		return 1
	}
	defer db.Close()
	db.SetMaxOpenConns(2)
	db.SetMaxIdleConns(1)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		fmt.Fprintln(stderr, "migration database connection failed")
		return 1
	}
	var statuses []migrate.MigrationStatus
	if action == "up" {
		statuses, err = migrate.Apply(ctx, db)
	} else {
		statuses, err = migrate.Status(ctx, db)
	}
	if err != nil {
		fmt.Fprintln(stderr, "migration operation failed:", err)
		return 1
	}
	pending := 0
	for _, status := range statuses {
		state := "pending"
		if status.Applied {
			state = "applied"
		} else {
			pending++
		}
		fmt.Fprintf(stdout, "%s %s %s\n", state, status.Version, status.Checksum)
	}
	if action == "up" {
		fmt.Fprintf(stdout, "migration complete: %d applied, %d pending\n", len(statuses)-pending, pending)
	} else {
		fmt.Fprintf(stdout, "migration status: %d applied, %d pending\n", len(statuses)-pending, pending)
	}
	return 0
}

func validGitHubSelector(owner, repository string) bool {
	if owner == "" || repository == "" || len(owner) > 39 || len(repository) > 100 {
		return false
	}
	for i := 0; i < len(owner); i++ {
		b := owner[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-') {
			return false
		}
	}
	if owner[0] == '-' || owner[len(owner)-1] == '-' {
		return false
	}
	for i := 1; i < len(owner); i++ {
		if owner[i] == '-' && owner[i-1] == '-' {
			return false
		}
	}
	for i := 0; i < len(repository); i++ {
		b := repository[i]
		if !((b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
			(b >= '0' && b <= '9') || b == '-' || b == '_' || b == '.') {
			return false
		}
	}
	return repository != "." && repository != ".." && repository[len(repository)-1] != '.'
}

func validGitObjectID(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func runSnapshot(ctx context.Context, owner, repository string, fetcher snapshotFetcher, stdout, stderr io.Writer) int {
	snapshot, err := fetcher.FetchDefaultBranch(ctx, owner, repository)
	if err != nil {
		fmt.Fprintln(stderr, "snapshot acquisition failed:", err)
		return 1
	}
	if !strings.EqualFold(snapshot.FullName, owner+"/"+repository) ||
		snapshot.RepositoryID == "" || snapshot.CommitSHA == "" ||
		!validGitObjectID(snapshot.TreeSHA) || snapshot.Branch == "" {
		fmt.Fprintln(stderr, "snapshot rejected: repository identity metadata is incomplete")
		return 1
	}
	if err := manifest.VerifyFiles(snapshot.Manifest, snapshot.Files); err != nil {
		fmt.Fprintln(stderr, "snapshot rejected: manifest verification failed")
		return 1
	}
	if snapshot.Manifest.RepositoryID != snapshot.RepositoryID ||
		snapshot.Manifest.CommitSHA != snapshot.CommitSHA {
		fmt.Fprintln(stderr, "snapshot rejected: manifest identity does not match the snapshot")
		return 1
	}

	var totalBytes int64
	for _, file := range snapshot.Files {
		totalBytes += int64(len(file.Content))
	}
	visibility := "public"
	if snapshot.Private {
		visibility = "private"
	}

	fmt.Fprintln(stdout, "Aegis-Evolve verified repository snapshot")
	fmt.Fprintf(stdout, "Repository: %s (%s)\n", snapshot.FullName, visibility)
	fmt.Fprintf(stdout, "Default branch: %s\n", snapshot.Branch)
	fmt.Fprintf(stdout, "Pinned commit: %s\n", snapshot.CommitSHA)
	fmt.Fprintf(stdout, "Git tree: %s\n", snapshot.TreeSHA)
	fmt.Fprintf(stdout, "Files: %d\n", len(snapshot.Files))
	fmt.Fprintf(stdout, "Content bytes: %d\n", totalBytes)
	fmt.Fprintf(stdout, "Manifest SHA-256: %s\n", snapshot.Manifest.Digest)
	return 0
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
