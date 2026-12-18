package main

import (
	"fmt"
	"io"
	"os"

	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

const version = "0.1.0-dev"

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  aegis version")
	fmt.Fprintln(w, "  aegis validate-path <repository-relative-path>")
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}

	switch args[0] {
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
	default:
		usage(stderr)
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}
