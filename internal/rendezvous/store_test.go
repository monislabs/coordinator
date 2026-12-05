package rendezvous_test

import (
	"bytes"
	"fmt"
	"testing"
	"time"

	"github.com/monislabs/coordinator/internal/rendezvous"
)

func TestRendezvousStoreLifecycleAndHostIsolation(t *testing.T) {
	store := rendezvous.NewStore()
	now := time.Unix(1900000000, 0)
	hostA := "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	hostB := "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	rid := "0123456789abcdef0123456789abcdef"
	payload := bytes.Repeat([]byte{0x5a}, 96)

	exp, code := store.Publish(hostA, rid, payload, 120, now)
	if code != "" {
		t.Fatalf("Publish failed: %s", code)
	}
	if exp.Sub(now) != 120*time.Second {
		t.Fatalf("unexpected expiry %v", exp)
	}

	got, gotExp, code := store.Lookup(rid, now.Add(10*time.Second))
	if code != "" || !bytes.Equal(got, payload) || gotExp != exp.Unix() {
		t.Fatalf("Lookup mismatch: code=%q exp=%d", code, gotExp)
	}

	// Host B must not be able to withdraw Host A's rendezvous.
	if code := store.Withdraw(hostB, rid); code != "" {
		t.Fatalf("unexpected withdraw error code: %s", code)
	}
	gotAfterOtherHost, _, _ := store.Lookup(rid, now.Add(15*time.Second))
	if !bytes.Equal(gotAfterOtherHost, payload) {
		t.Fatal("Host B was able to delete Host A's rendezvous entry")
	}

	// Host A withdraws cleanly.
	if code := store.Withdraw(hostA, rid); code != "" {
		t.Fatalf("Host A withdraw failed: %s", code)
	}
	gotWithdrawn, _, _ := store.Lookup(rid, now.Add(20*time.Second))
	if gotWithdrawn != nil {
		t.Fatal("expected nil payload after owner withdraw")
	}

	// Publishing > 4 entries per host evicts that host's earliest-expiring entry.
	for i := 0; i < 5; i++ {
		id := fmt.Sprintf("%032x", i+1)
		if _, c := store.Publish(hostA, id, payload, uint64(30+i*10), now); c != "" {
			t.Fatalf("publish %d failed: %s", i, c)
		}
	}
	firstPayload, _, _ := store.Lookup(fmt.Sprintf("%032x", 1), now)
	if firstPayload != nil {
		t.Fatal("expected oldest per-host rendezvous entry to be evicted on 5th publish")
	}
	fifthPayload, _, _ := store.Lookup(fmt.Sprintf("%032x", 5), now)
	if !bytes.Equal(fifthPayload, payload) {
		t.Fatal("expected newest per-host rendezvous entry to remain active")
	}
}
