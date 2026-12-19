// Package migrations exposes the versioned SQL migration sources embedded in
// the Aegis binary. Migration files are immutable once applied; checksum drift
// is a hard error.
package migrations

import "embed"

// Files contains the ordered SQL migration sources.
//
//go:embed *.sql
var Files embed.FS
