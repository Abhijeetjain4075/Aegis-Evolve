// Package repopath validates repository-relative paths before policy or manifest use.
package repopath

import (
	"fmt"
	"sort"
	"strings"
)

const (
	maxPathBytes    = 1024
	maxSegmentBytes = 255
)

// Validate applies a conservative, cross-platform path policy.
// The first release accepts printable ASCII paths only; Unicode paths are deferred
// for explicit review until normalization and filesystem-equivalence handling exist.
func Validate(raw string) error {
	if raw == "" {
		return fmt.Errorf("path is empty")
	}
	if len(raw) > maxPathBytes {
		return fmt.Errorf("path exceeds %d bytes", maxPathBytes)
	}
	if strings.HasPrefix(raw, "/") || strings.Contains(raw, "\\") {
		return fmt.Errorf("absolute paths and backslashes are not allowed")
	}
	if len(raw) >= 2 && isASCIIAlpha(raw[0]) && raw[1] == ':' {
		return fmt.Errorf("drive-prefixed paths are not allowed")
	}

	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] > 0x7e {
			return fmt.Errorf("path must contain printable ASCII characters only")
		}
	}

	parts := strings.Split(raw, "/")
	for _, part := range parts {
		if part == "" || part == "." || part == ".." {
			return fmt.Errorf("empty, current-directory and parent-directory segments are not allowed")
		}
		if len(part) > maxSegmentBytes {
			return fmt.Errorf("path segment exceeds %d bytes", maxSegmentBytes)
		}
		if strings.TrimSpace(part) != part {
			return fmt.Errorf("leading or trailing whitespace in a path segment is not allowed")
		}
		if strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return fmt.Errorf("path segments ending in dot or space are not portable")
		}
		if strings.ContainsAny(part, `<>:"|?*`) {
			return fmt.Errorf("path segment contains a reserved cross-platform character")
		}
		if isWindowsDeviceName(part) {
			return fmt.Errorf("Windows device names are not allowed")
		}
	}
	return nil
}

// ValidateSet rejects exact/case-insensitive aliases and file/directory prefix conflicts.
func ValidateSet(paths []string) error {
	ordered := append([]string(nil), paths...)
	sort.Strings(ordered)
	seen := make(map[string]string, len(paths))
	for _, path := range ordered {
		if err := Validate(path); err != nil {
			return fmt.Errorf("%q: %w", path, err)
		}
		key := strings.ToLower(path)
		if previous, ok := seen[key]; ok {
			return fmt.Errorf("path collision: %q aliases %q", path, previous)
		}
		seen[key] = path
	}

	keys := make([]string, 0, len(seen))
	for key := range seen {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, path := range keys {
		parts := strings.Split(path, "/")
		for i := 1; i < len(parts); i++ {
			parent := strings.Join(parts[:i], "/")
			if previous, ok := seen[parent]; ok {
				return fmt.Errorf("file/directory prefix conflict: %q is an ancestor of %q", previous, path)
			}
		}
	}
	return nil
}

func isASCIIAlpha(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}

func isWindowsDeviceName(segment string) bool {
	base := strings.ToUpper(strings.TrimRight(strings.SplitN(segment, ".", 2)[0], " ."))
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		return base[3] >= '1' && base[3] <= '9'
	}
	return false
}
