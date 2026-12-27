package attest

import (
	"context"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"
)

type promptEntry struct {
	prompt    string
	expiresAt time.Time
}

// PromptStoreOption configures a PromptStore.
type PromptStoreOption func(*PromptStore)

// WithPromptClock overrides the time source used by PromptStore.
func WithPromptClock(fn func() time.Time) PromptStoreOption {
	return func(s *PromptStore) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithPromptMaxEntries overrides the maximum number of live prompts held in RAM.
func WithPromptMaxEntries(n int) PromptStoreOption {
	return func(s *PromptStore) {
		if n > 0 {
			s.maxEntries = n
		}
	}
}

// PromptStore holds verified user prompts purely in RAM keyed by
// NetworkAccessRequest UID while a request is in PendingReview.
// Prompts are never logged or persisted to disk/Kubernetes objects.
type PromptStore struct {
	mu         sync.Mutex
	maxEntries int
	now        func() time.Time
	entries    map[types.UID]promptEntry
}

// NewPromptStore creates a RAM-only PromptStore.
func NewPromptStore(opts ...PromptStoreOption) *PromptStore {
	s := &PromptStore{
		maxEntries: DefaultMaxEntries,
		now:        time.Now,
		entries:    make(map[types.UID]promptEntry),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// StartJanitor launches a background goroutine that periodically purges expired
// prompts until ctx is canceled.
func (s *PromptStore) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.mu.Lock()
				s.purgeExpiredLocked(s.now())
				s.mu.Unlock()
			}
		}
	}()
}

// Put stores prompt in RAM for narUID until now+ttl. Empty narUID, empty
// prompt, or non-positive ttl are ignored fail-closed.
func (s *PromptStore) Put(narUID types.UID, prompt string, ttl time.Duration) {
	if narUID == "" || prompt == "" || ttl <= 0 {
		return
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	if _, exists := s.entries[narUID]; !exists && len(s.entries) >= s.maxEntries {
		// Evict the entry expiring soonest to stay bounded.
		var oldestUID types.UID
		var oldestExp time.Time
		for uid, e := range s.entries {
			if oldestUID == "" || e.expiresAt.Before(oldestExp) {
				oldestUID = uid
				oldestExp = e.expiresAt
			}
		}
		if oldestUID != "" {
			delete(s.entries, oldestUID)
		}
	}

	s.entries[narUID] = promptEntry{
		prompt:    prompt,
		expiresAt: now.Add(ttl),
	}
}

// Get returns the in-memory prompt for narUID if present and unexpired.
func (s *PromptStore) Get(narUID types.UID) (string, bool) {
	if narUID == "" {
		return "", false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[narUID]
	if !ok {
		return "", false
	}
	if !entry.expiresAt.After(s.now()) {
		delete(s.entries, narUID)
		return "", false
	}
	return entry.prompt, true
}

// Delete immediately wipes the in-memory prompt for narUID.
func (s *PromptStore) Delete(narUID types.UID) {
	if narUID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry, ok := s.entries[narUID]; ok {
		entry.prompt = ""
		delete(s.entries, narUID)
	}
}

func (s *PromptStore) purgeExpiredLocked(now time.Time) {
	for uid, entry := range s.entries {
		if !entry.expiresAt.After(now) {
			entry.prompt = ""
			delete(s.entries, uid)
		}
	}
}
