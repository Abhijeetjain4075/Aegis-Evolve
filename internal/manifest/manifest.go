// Package manifest builds deterministic, content-derived repository snapshot manifests.
package manifest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/abhijeetjain4075/aegis-evolve/internal/repopath"
)

const (
	manifestVersion = 1
	maxFiles        = 50000
	maxFileBytes    = 64 << 20
	maxTotalBytes   = 512 << 20
)

type InputFile struct {
	Path    string
	Mode    string
	Content []byte
}

type Entry struct {
	Path   string `json:"path"`
	Mode   string `json:"mode"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type Manifest struct {
	Version      int     `json:"version"`
	RepositoryID string  `json:"repository_id"`
	CommitSHA    string  `json:"commit_sha"`
	Entries      []Entry `json:"entries"`
	Digest       string  `json:"digest"`
}

type digestPayload struct {
	Version      int     `json:"version"`
	RepositoryID string  `json:"repository_id"`
	CommitSHA    string  `json:"commit_sha"`
	Entries      []Entry `json:"entries"`
}

func Build(repositoryID, commitSHA string, files []InputFile) (Manifest, error) {
	if !validRepositoryID(repositoryID) {
		return Manifest{}, fmt.Errorf("repository ID must be a non-empty decimal identifier")
	}
	if !validCommitSHA(commitSHA) {
		return Manifest{}, fmt.Errorf("commit SHA must be 40 or 64 hexadecimal characters")
	}
	if len(files) == 0 || len(files) > maxFiles {
		return Manifest{}, fmt.Errorf("file count must be between 1 and %d", maxFiles)
	}

	paths := make([]string, 0, len(files))
	for _, file := range files {
		paths = append(paths, file.Path)
	}
	if err := repopath.ValidateSet(paths); err != nil {
		return Manifest{}, err
	}

	entries := make([]Entry, 0, len(files))
	var total int64
	for _, file := range files {
		if file.Mode != "100644" && file.Mode != "100755" {
			return Manifest{}, fmt.Errorf("%q: unsupported Git mode %q (symlinks and submodules are not accepted)", file.Path, file.Mode)
		}
		if len(file.Content) > maxFileBytes {
			return Manifest{}, fmt.Errorf("%q: file exceeds %d bytes", file.Path, maxFileBytes)
		}
		total += int64(len(file.Content))
		if total > maxTotalBytes {
			return Manifest{}, fmt.Errorf("snapshot exceeds %d bytes", maxTotalBytes)
		}
		if isGitLFSPointer(file.Content) {
			return Manifest{}, fmt.Errorf("%q: Git LFS pointer must be hydrated before snapshotting", file.Path)
		}
		digest := sha256.Sum256(file.Content)
		entries = append(entries, Entry{
			Path: file.Path, Mode: file.Mode, Size: int64(len(file.Content)), SHA256: hex.EncodeToString(digest[:]),
		})
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })

	m := Manifest{Version: manifestVersion, RepositoryID: repositoryID, CommitSHA: strings.ToLower(commitSHA), Entries: entries}
	digest, err := calculateDigest(m)
	if err != nil {
		return Manifest{}, err
	}
	m.Digest = digest
	return m, nil
}

func Verify(m Manifest) error {
	if m.Version != manifestVersion {
		return fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	if !validRepositoryID(m.RepositoryID) || !validCommitSHA(m.CommitSHA) || m.CommitSHA != strings.ToLower(m.CommitSHA) {
		return fmt.Errorf("invalid repository or commit identity")
	}
	if len(m.Entries) == 0 || len(m.Entries) > maxFiles {
		return fmt.Errorf("invalid manifest entry count")
	}
	paths := make([]string, 0, len(m.Entries))
	var total int64
	for _, entry := range m.Entries {
		paths = append(paths, entry.Path)
		if entry.Mode != "100644" && entry.Mode != "100755" {
			return fmt.Errorf("%q: unsupported Git mode %q", entry.Path, entry.Mode)
		}
		if entry.Size < 0 || entry.Size > maxFileBytes {
			return fmt.Errorf("%q: invalid file size", entry.Path)
		}
		total += entry.Size
		if total > maxTotalBytes {
			return fmt.Errorf("snapshot exceeds %d bytes", maxTotalBytes)
		}
		if !validSHA256(entry.SHA256) {
			return fmt.Errorf("%q: invalid content digest", entry.Path)
		}
	}
	if err := repopath.ValidateSet(paths); err != nil {
		return err
	}
	for i := 1; i < len(m.Entries); i++ {
		if m.Entries[i-1].Path >= m.Entries[i].Path {
			return fmt.Errorf("manifest entries are not strictly sorted")
		}
	}
	want, err := calculateDigest(m)
	if err != nil {
		return err
	}
	if want != m.Digest || m.Digest != strings.ToLower(m.Digest) {
		return fmt.Errorf("manifest root digest mismatch")
	}
	return nil
}

func calculateDigest(m Manifest) (string, error) {
	payload := digestPayload{Version: m.Version, RepositoryID: m.RepositoryID, CommitSHA: m.CommitSHA, Entries: m.Entries}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func validRepositoryID(value string) bool {
	if len(value) == 0 || len(value) > 32 || value[0] == '0' {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}

// VerifyFiles recomputes the manifest from supplied bytes, binding the digest to
// the actual snapshot rather than only to self-consistent metadata.
func VerifyFiles(m Manifest, files []InputFile) error {
	if err := Verify(m); err != nil {
		return err
	}
	actual, err := Build(m.RepositoryID, m.CommitSHA, files)
	if err != nil {
		return err
	}
	if actual.Digest != m.Digest {
		return fmt.Errorf("snapshot contents do not match manifest root digest")
	}
	return nil
}

func validCommitSHA(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func validSHA256(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}

func isGitLFSPointer(content []byte) bool {
	firstLine := content
	if newline := bytes.IndexByte(content, 10); newline >= 0 {
		firstLine = content[:newline]
	}
	firstLine = bytes.TrimSuffix(firstLine, []byte{13})
	return bytes.Equal(firstLine, []byte("version https://git-lfs.github.com/spec/v1"))
}
