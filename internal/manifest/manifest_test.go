package manifest

import "testing"

const testCommit = "0123456789abcdef0123456789abcdef01234567"

func TestBuildIsDeterministicAcrossInputOrder(t *testing.T) {
	first := []InputFile{
		{Path: "z.txt", Mode: "100644", Content: []byte("z")},
		{Path: "a.txt", Mode: "100644", Content: []byte("a")},
	}
	second := []InputFile{first[1], first[0]}
	m1, err := Build("12345", testCommit, first)
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Build("12345", testCommit, second)
	if err != nil {
		t.Fatal(err)
	}
	if m1.Digest != m2.Digest {
		t.Fatalf("digest differs: %s != %s", m1.Digest, m2.Digest)
	}
	if err := Verify(m1); err != nil {
		t.Fatal(err)
	}
}

func TestContentMutationChangesRootDigest(t *testing.T) {
	m1, err := Build("12345", testCommit, []InputFile{{Path: "a.txt", Mode: "100644", Content: []byte("before")}})
	if err != nil {
		t.Fatal(err)
	}
	m2, err := Build("12345", testCommit, []InputFile{{Path: "a.txt", Mode: "100644", Content: []byte("after")}})
	if err != nil {
		t.Fatal(err)
	}
	if m1.Digest == m2.Digest {
		t.Fatal("content mutation did not change root digest")
	}
}

func TestBuildRejectsUnsupportedGitObjects(t *testing.T) {
	cases := []InputFile{
		{Path: "link", Mode: "120000", Content: []byte("../target")},
		{Path: "module", Mode: "160000", Content: []byte("submodule")},
		{Path: "asset.bin", Mode: "100644", Content: []byte("version https://git-lfs.github.com/spec/v1\noid sha256:abc\nsize 3\n")},
		{Path: "asset-crlf.bin", Mode: "100644", Content: []byte("version https://git-lfs.github.com/spec/v1\r\noid sha256:abc\r\nsize 3\r\n")},
	}
	for _, file := range cases {
		if _, err := Build("12345", testCommit, []InputFile{file}); err == nil {
			t.Errorf("Build accepted unsupported file %q", file.Path)
		}
	}
}

func TestVerifyDetectsTampering(t *testing.T) {
	m, err := Build("12345", testCommit, []InputFile{{Path: "a.txt", Mode: "100644", Content: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	m.Entries[0].Size++
	if err := Verify(m); err == nil {
		t.Fatal("Verify accepted changed manifest metadata")
	}
}

func TestVerifyFilesBindsManifestToActualSnapshotBytes(t *testing.T) {
	files := []InputFile{{Path: "src/main.go", Mode: "100644", Content: []byte("original")}}
	m, err := Build("12345", testCommit, files)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyFiles(m, files); err != nil {
		t.Fatal(err)
	}
	changed := []InputFile{{Path: "src/main.go", Mode: "100644", Content: []byte("tampered")}}
	if err := VerifyFiles(m, changed); err == nil {
		t.Fatal("changed bytes matched manifest")
	}
	if err := VerifyFiles(m, nil); err == nil {
		t.Fatal("missing snapshot files matched manifest")
	}
}

func TestBuildRejectsAliasesAndBadIdentity(t *testing.T) {
	_, err := Build("12345", testCommit, []InputFile{
		{Path: "src/Main.go", Mode: "100644", Content: []byte("a")},
		{Path: "src/main.go", Mode: "100644", Content: []byte("b")},
	})
	if err == nil {
		t.Fatal("Build accepted case-colliding paths")
	}
	if _, err := Build("not-an-id", testCommit, []InputFile{{Path: "a", Mode: "100644"}}); err == nil {
		t.Fatal("Build accepted invalid repository ID")
	}
	for _, id := range []string{"+123", "0123", "12a", "18446744073709551616"} {
		if _, err := Build(id, testCommit, []InputFile{{Path: "a", Mode: "100644"}}); err == nil {
			t.Errorf("Build accepted non-canonical repository ID %q", id)
		}
	}
}
