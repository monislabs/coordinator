// Package rendezvous provides a bounded, in-memory ephemeral store for AEAD-sealed
// optical and short-code pairing rendezvous blobs. The coordinator never receives
// the optical key and cannot decrypt the sealed payload.
package rendezvous

import (
	"sync"
	"time"

	"github.com/monislabs/coordinator/internal/protocol"
)

const (
	// DefaultMaxEntries bounds total concurrent rendezvous blobs in memory.
	DefaultMaxEntries = 2048
	// DefaultMaxPerHost bounds concurrent rendezvous blobs published by a single host.
	DefaultMaxPerHost = 4
)

type entry struct {
	hostID        string
	sealedPayload []byte
	expiresAt     time.Time
}

// Store manages short-lived zero-knowledge pairing rendezvous entries.
type Store struct {
	mu         sync.Mutex
	entries    map[string]*entry
	maxEntries int
	maxPerHost int
}

// NewStore creates a bounded rendezvous Store.
func NewStore() *Store {
	return &Store{
		entries:    make(map[string]*entry),
		maxEntries: DefaultMaxEntries,
		maxPerHost: DefaultMaxPerHost,
	}
}

// Publish stores or updates an AEAD-sealed rendezvous blob owned by hostID.
// When a host exceeds DefaultMaxPerHost active entries, its earliest-expiring entry is evicted.
func (s *Store) Publish(hostID, rendezvousID string, sealedPayload []byte, ttlSeconds uint64, now time.Time) (time.Time, string) {
	if hostID == "" || !protocol.IsHexLen(rendezvousID, 32) ||
		len(sealedPayload) < 48 || len(sealedPayload) > 1024 ||
		ttlSeconds < 10 || ttlSeconds > 300 {
		return time.Time{}, "invalid_rendezvous"
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.sweepLocked(now)

	hostCount := 0
	for rid, existing := range s.entries {
		if existing.hostID == hostID && rid != rendezvousID {
			hostCount++
		}
	}
	if hostCount >= s.maxPerHost {
		var oldestID string
		var oldestExp time.Time
		for rid, existing := range s.entries {
			if existing.hostID == hostID && (oldestID == "" || existing.expiresAt.Before(oldestExp)) {
				oldestID = rid
				oldestExp = existing.expiresAt
			}
		}
		if oldestID != "" {
			delete(s.entries, oldestID)
		}
	}
	if _, exists := s.entries[rendezvousID]; !exists && len(s.entries) >= s.maxEntries {
		return time.Time{}, "rendezvous_capacity"
	}

	exp := now.Add(time.Duration(ttlSeconds) * time.Second)
	s.entries[rendezvousID] = &entry{
		hostID:        hostID,
		sealedPayload: append([]byte(nil), sealedPayload...),
		expiresAt:     exp,
	}
	return exp, ""
}

// Withdraw removes a rendezvous entry if and only if it is owned by hostID.
func (s *Store) Withdraw(hostID, rendezvousID string) string {
	if hostID == "" || !protocol.IsHexLen(rendezvousID, 32) {
		return "invalid_rendezvous"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing := s.entries[rendezvousID]; existing != nil && existing.hostID == hostID {
		delete(s.entries, rendezvousID)
	}
	return ""
}

// Lookup resolves a rendezvousID, returning a defensive copy of its sealed payload
// and Unix expiry timestamp if active, or nil/0 if unknown or expired.
func (s *Store) Lookup(rendezvousID string, now time.Time) ([]byte, int64, string) {
	if !protocol.IsHexLen(rendezvousID, 32) {
		return nil, 0, "invalid_rendezvous"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
	if existing := s.entries[rendezvousID]; existing != nil && now.Before(existing.expiresAt) {
		return append([]byte(nil), existing.sealedPayload...), existing.expiresAt.Unix(), ""
	}
	return nil, 0, ""
}

// Sweep evicts all expired entries at now.
func (s *Store) Sweep(now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweepLocked(now)
}

func (s *Store) sweepLocked(now time.Time) {
	for id, existing := range s.entries {
		if !now.Before(existing.expiresAt) {
			delete(s.entries, id)
		}
	}
}
