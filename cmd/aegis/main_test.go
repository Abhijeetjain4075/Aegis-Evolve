package main

import (
	"bytes"
	"strings"
	"testing"
)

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
