package attest

import (
	"context"
	"errors"
	"sync"
	"time"
	"unicode"

	"k8s.io/apimachinery/pkg/types"
)

var (
	// ErrPromptStoreCapacity is returned by Put/PutWithTrust when the store is
	// already at its configured maximum after purging expired entries. A live
	// prompt belongs to an in-flight PendingReview NAR, so capacity exhaustion
	// MUST fail closed instead of evicting live evidence (PLAN.md 3.7, ADR 0016).
	ErrPromptStoreCapacity = errors.New("prompt store at capacity")

	// ErrPromptStoreInvalidInput is returned by Put/PutWithTrust for empty
	// narUID, prompts without visible content, non-positive ttl, or invalid
	// prompt trust stamps. Nothing is stored for these inputs (fail-closed).
	ErrPromptStoreInvalidInput = errors.New("prompt store invalid input")
)

// HasVisiblePromptContent reports whether s contains at least one rune that is
// not NUL, Unicode line/paragraph separator (U+2028/U+2029), whitespace,
// control, or Unicode Cf format character (ADR 0018).
func HasVisiblePromptContent(s string) bool {
	for _, r := range s {
		if r == 0 || r == '\u2028' || r == '\u2029' ||
			unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			continue
		}
		return true
	}
	return false
}

type promptEntry struct {
	prompt    string
	trust     PromptTrust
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

// PromptStore holds captured user prompts and their server-derived provenance
// trust purely in RAM keyed by NetworkAccessRequest UID while a request is in
// PendingReview. Prompts are never logged or persisted to disk/Kubernetes objects.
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

// Put stores prompt in RAM for narUID until now+ttl with an empty (legacy)
// trust stamp, delegating to PutWithTrust (never upgrading trust).
func (s *PromptStore) Put(narUID types.UID, prompt string, ttl time.Duration) error {
	return s.PutWithTrust(narUID, prompt, "", ttl)
}

// PutWithTrust stores prompt and its server-derived PromptTrust in RAM for
// narUID until now+ttl, returning a typed error on fail-closed rejection.
// Empty narUID, prompts lacking visible content, non-positive ttl,
// PromptTrustMissing, or any non-empty trust outside {Unverified, Verified}
// return ErrPromptStoreInvalidInput with nothing stored. At capacity the store
// FIRST purges expired entries and THEN returns ErrPromptStoreCapacity without
// storing anything: it NEVER evicts an unexpired entry, because a live prompt
// belongs to an in-flight PendingReview NAR (PLAN.md 3.7, ADR 0016, ADR 0018).
func (s *PromptStore) PutWithTrust(narUID types.UID, prompt string, trust PromptTrust, ttl time.Duration) error {
	if narUID == "" || !HasVisiblePromptContent(prompt) || ttl <= 0 {
		return ErrPromptStoreInvalidInput
	}
	switch trust {
	case "", PromptTrustUnverified, PromptTrustVerified:
	default:
		return ErrPromptStoreInvalidInput
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	if _, exists := s.entries[narUID]; !exists && len(s.entries) >= s.maxEntries {
		// Fail closed: never evict live evidence to admit a newcomer.
		return ErrPromptStoreCapacity
	}

	s.entries[narUID] = promptEntry{
		prompt:    prompt,
		trust:     trust,
		expiresAt: now.Add(ttl),
	}
	return nil
}

// Get returns the in-memory prompt for narUID if present and unexpired.
func (s *PromptStore) Get(narUID types.UID) (string, bool) {
	prompt, _, ok := s.GetWithTrust(narUID)
	return prompt, ok
}

// GetWithTrust returns the in-memory prompt and its stored PromptTrust for
// narUID if present and unexpired.
func (s *PromptStore) GetWithTrust(narUID types.UID) (string, PromptTrust, bool) {
	if narUID == "" {
		return "", "", false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	entry, ok := s.entries[narUID]
	if !ok {
		return "", "", false
	}
	if !entry.expiresAt.After(s.now()) {
		entry.prompt = ""
		delete(s.entries, narUID)
		return "", "", false
	}
	return entry.prompt, entry.trust, true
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
