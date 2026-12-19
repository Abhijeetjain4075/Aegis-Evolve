// Package ledger constructs verifiable hash-chained audit records.
package ledger

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

type Event struct {
	Timestamp     int64  `json:"timestamp"`
	ActorID       string `json:"actor_id"`
	Type          string `json:"type"`
	TenantID      string `json:"tenant_id"`
	RepositoryID  string `json:"repository_id"`
	Subject       string `json:"subject"`
	PayloadSHA256 string `json:"payload_sha256,omitempty"`
}

type Record struct {
	Sequence     uint64 `json:"sequence"`
	PreviousHash string `json:"previous_hash"`
	Event        Event  `json:"event"`
	Hash         string `json:"hash"`
}

type hashPayload struct {
	Sequence     uint64 `json:"sequence"`
	PreviousHash string `json:"previous_hash"`
	Event        Event  `json:"event"`
}

func NewRecord(sequence uint64, previousHash string, event Event) (Record, error) {
	if sequence == 0 {
		return Record{}, fmt.Errorf("sequence must start at 1")
	}
	if sequence == 1 && previousHash != "" {
		return Record{}, fmt.Errorf("first record must not have a previous hash")
	}
	if sequence > 1 && !validDigest(previousHash) {
		return Record{}, fmt.Errorf("non-initial record requires a valid previous hash")
	}
	if err := validateEvent(event); err != nil {
		return Record{}, err
	}
	record := Record{Sequence: sequence, PreviousHash: previousHash, Event: event}
	hash, err := calculateHash(record)
	if err != nil {
		return Record{}, err
	}
	record.Hash = hash
	return record, nil
}

func Verify(records []Record) error {
	previous := ""
	previousTimestamp := int64(0)
	for i, record := range records {
		wantSequence := uint64(i + 1)
		if record.Sequence != wantSequence {
			return fmt.Errorf("record %d: sequence mismatch", wantSequence)
		}
		if record.PreviousHash != previous {
			return fmt.Errorf("record %d: previous hash mismatch", wantSequence)
		}
		if err := validateEvent(record.Event); err != nil {
			return fmt.Errorf("record %d: %w", wantSequence, err)
		}
		if record.Event.Timestamp < previousTimestamp {
			return fmt.Errorf("record %d: timestamp moved backwards", wantSequence)
		}
		previousTimestamp = record.Event.Timestamp
		want, err := calculateHash(record)
		if err != nil {
			return err
		}
		if !validDigest(record.Hash) || record.Hash != want {
			return fmt.Errorf("record %d: hash mismatch", wantSequence)
		}
		previous = record.Hash
	}
	return nil
}

// VerifyAnchor compares the observed tail to a checkpoint stored outside mutable ledger storage.
// Without such an anchor, tail truncation is invisible.
func VerifyAnchor(records []Record, expectedSequence uint64, expectedHash string) error {
	if err := Verify(records); err != nil {
		return err
	}
	if expectedSequence == 0 {
		if expectedHash != "" || len(records) != 0 {
			return fmt.Errorf("empty checkpoint mismatch")
		}
		return nil
	}
	if !validDigest(expectedHash) || uint64(len(records)) != expectedSequence {
		return fmt.Errorf("ledger tail does not match trusted checkpoint sequence")
	}
	if records[len(records)-1].Hash != expectedHash {
		return fmt.Errorf("ledger tail does not match trusted checkpoint hash")
	}
	return nil
}

func calculateHash(record Record) (string, error) {
	payload := hashPayload{Sequence: record.Sequence, PreviousHash: record.PreviousHash, Event: record.Event}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(encoded)
	return hex.EncodeToString(digest[:]), nil
}

func validateEvent(event Event) error {
	if event.Timestamp <= 0 || !validText(event.ActorID, 128) || !validText(event.Type, 128) ||
		!validText(event.TenantID, 128) || !validRepositoryID(event.RepositoryID) ||
		!validText(event.Subject, 256) {
		return fmt.Errorf("invalid audit event metadata")
	}
	if event.PayloadSHA256 != "" && !validDigest(event.PayloadSHA256) {
		return fmt.Errorf("invalid payload digest")
	}
	return nil
}

func validText(value string, max int) bool {
	if value == "" || len(value) > max || strings.TrimSpace(value) != value {
		return false
	}
	for i := 0; i < len(value); i++ {
		if value[i] < 0x21 || value[i] > 0x7e {
			return false
		}
	}
	return true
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

func validDigest(value string) bool {
	if len(value) != 64 || value != strings.ToLower(value) {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil
}
