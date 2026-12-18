package ledger

import "testing"

func event(subject string, timestamp int64) Event {
	return Event{Timestamp: timestamp, ActorID: "worker-17", Type: "patch.proposed",
		TenantID: "tenant-1", RepositoryID: "1502294273", Subject: subject}
}

func TestChainVerifiesAndMatchesExternalAnchor(t *testing.T) {
	first, err := NewRecord(1, "", event("proposal-1", 100))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRecord(2, first.Hash, event("verification-1", 101))
	if err != nil {
		t.Fatal(err)
	}
	records := []Record{first, second}
	if err := Verify(records); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAnchor(records, 2, second.Hash); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyDetectsMutationAndReordering(t *testing.T) {
	first, _ := NewRecord(1, "", event("proposal-1", 100))
	second, _ := NewRecord(2, first.Hash, event("verification-1", 101))
	mutated := []Record{first, second}
	mutated[1].Event.Subject = "forged"
	if err := Verify(mutated); err == nil {
		t.Fatal("mutated record accepted")
	}
	if err := Verify([]Record{second, first}); err == nil {
		t.Fatal("reordered records accepted")
	}
}

func TestAnchorDetectsTailTruncation(t *testing.T) {
	first, _ := NewRecord(1, "", event("proposal-1", 100))
	second, _ := NewRecord(2, first.Hash, event("verification-1", 101))
	if err := Verify([]Record{first}); err != nil {
		t.Fatalf("prefix should remain internally valid: %v", err)
	}
	if err := VerifyAnchor([]Record{first}, 2, second.Hash); err == nil {
		t.Fatal("trusted checkpoint did not detect tail truncation")
	}
}

func TestVerifyRejectsBackwardsTimestamps(t *testing.T) {
	first, err := NewRecord(1, "", event("first", 200))
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRecord(2, first.Hash, event("earlier", 199))
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify([]Record{first, second}); err == nil {
		t.Fatal("backwards audit timestamp accepted")
	}
}

func TestNewRecordRejectsBrokenLinkAndInvalidEvent(t *testing.T) {
	if _, err := NewRecord(2, "bad", event("x", 100)); err == nil {
		t.Fatal("bad previous hash accepted")
	}
	bad := event("x", 0)
	if _, err := NewRecord(1, "", bad); err == nil {
		t.Fatal("invalid event accepted")
	}
}
