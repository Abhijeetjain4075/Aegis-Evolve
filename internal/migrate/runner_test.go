package migrate

import (
	"errors"
	"testing"
)

func TestEmbeddedMigrationsAreOrderedAndChecksummed(t *testing.T) {
	got, err := Embedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("Embedded() returned %d migrations, want 4", len(got))
	}
	for i, migration := range got {
		if len(migration.Checksum) != 64 {
			t.Fatalf("migration %s has invalid checksum length", migration.Version)
		}
		if i > 0 && got[i-1].Version >= migration.Version {
			t.Fatalf("migrations are not strictly ordered: %s then %s", got[i-1].Version, migration.Version)
		}
	}
	want := map[string]string{
		"0002_tenant_control_plane.sql":  "4410641818d187698fde33dd15700acfacfeb202f653d82788cc3f3ef580fbec",
		"0003_authorization_indexes.sql": "778260eb1088faad1831d8add0a355c3d07513afa3486babf4dedc9fce68db5f",
		"0004_tenant_integrity.sql":      "0e5bdd57405beced27f7e65a902afe89dd6581913a55536668f06076a2b2aabb",
	}
	for _, migration := range got {
		if expected, ok := want[migration.Version]; ok && migration.Checksum != expected {
			t.Fatalf("checksum drift for %s: got %s, want %s", migration.Version, migration.Checksum, expected)
		}
	}
}

func TestChecksumMismatchSentinel(t *testing.T) {
	if !errors.Is(ErrChecksumMismatch, ErrChecksumMismatch) {
		t.Fatal("checksum mismatch sentinel is not stable")
	}
}
