package attest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/logging"
)

const (
	// DefaultTTL is the default single-use attestation lifetime (PLAN.md §2.2.2).
	DefaultTTL = 15 * time.Second
	// DefaultMaxEntries bounds RAM consumption against attestation floods.
	DefaultMaxEntries  = 10000
	attestationIDBytes = 16 // 128-bit CSPRNG ID
)

var (
	// ErrNotFound indicates no matching unexpired attestation exists.
	ErrNotFound = errors.New("attestation not found or expired")
	// ErrHashCollision indicates >= 2 unconsumed valid attestations from
	// different PodUIDs matched the same (toolName, canonicalInputHash).
	ErrHashCollision = errors.New("ambiguous cross-pod attestation hash collision")
	// ErrInputMismatch indicates an exact _attestation_id matched a stored
	// record whose toolName or canonicalInputHash did not match.
	ErrInputMismatch = errors.New("attestation tool or input hash mismatch")
	// ErrDuplicateID indicates an attestation ID already exists in the store.
	ErrDuplicateID = errors.New("duplicate attestation ID")
	// ErrStoreFull indicates the in-memory store reached its safety capacity.
	ErrStoreFull = errors.New("attestation store capacity exceeded")
)

// Record holds a single-use verified hook attestation in RAM.
type Record struct {
	ID                 string    `json:"id"`
	ToolName           string    `json:"tool_name"`
	CanonicalInputHash string    `json:"canonical_input_hash"`
	Namespace          string    `json:"namespace"`
	PodName            string    `json:"pod_name"`
	PodUID             types.UID `json:"pod_uid"`
	PodID              string    `json:"pod_id"`
	ServiceAccount     string    `json:"service_account"`
	SessionID          string    `json:"session_id"`
	UserPrompt         string    `json:"user_prompt,omitempty"`
	// PromptTrust is the server-derived prompt-provenance trust level stamped
	// by HandleAttest (ADR 0014 §2). It is not secret (only the prompt text is)
	// and crosses the peer mesh on the record wire payload so trust always
	// follows the evidence; consumers fail closed on absence or mismatch.
	PromptTrust PromptTrust `json:"prompt_trust"`
	ExpiresAt   time.Time   `json:"expires_at"`
}

// LogValue implements slog.LogValuer so UserPrompt is never emitted to logs.
func (r Record) LogValue() slog.Value {
	promptVal := ""
	if r.UserPrompt != "" {
		promptVal = logging.RedactedValue
	}
	return slog.GroupValue(
		slog.String("id", r.ID),
		slog.String("tool_name", r.ToolName),
		slog.String("canonical_input_hash", r.CanonicalInputHash),
		slog.String("namespace", r.Namespace),
		slog.String("pod_name", r.PodName),
		slog.String("pod_uid", string(r.PodUID)),
		slog.String("pod_id", r.PodID),
		slog.String("service_account", r.ServiceAccount),
		slog.String("session_id", r.SessionID),
		slog.String("user_prompt", promptVal),
		slog.String("prompt_trust", string(r.PromptTrust)),
		slog.Time("expires_at", r.ExpiresAt),
	)
}

// String implements fmt.Stringer with UserPrompt redacted. The prompt
// provenance trust level is not secret and MAY be rendered.
func (r Record) String() string {
	return fmt.Sprintf("Record{id=%s tool=%s ns=%s pod=%s uid=%s session=%s userPrompt=%s promptTrust=%s}",
		r.ID, r.ToolName, r.Namespace, r.PodName, r.PodUID, r.SessionID, logging.RedactedValue, r.PromptTrust)
}

// GoString implements fmt.GoStringer so %#v formatting never leaks UserPrompt.
func (r Record) GoString() string {
	return r.String()
}

// HashCandidate is a non-sensitive summary of an unconsumed valid attestation
// matching (toolName, canonicalInputHash), returned without deleting the record
// or exposing UserPrompt.
type HashCandidate struct {
	ID        string    `json:"id"`
	PodUID    types.UID `json:"pod_uid"`
	ExpiresAt time.Time `json:"expires_at"`
	Seq       uint64    `json:"seq"`
}

// HashInspector allows non-destructive inspection of unconsumed attestations
// matching a canonical input hash for multi-replica collision detection.
type HashInspector interface {
	InspectByInputHash(ctx context.Context, toolName, canonicalInputHash string) ([]HashCandidate, error)
}

// Store is the pluggable single-use attestation storage interface (PLAN.md §2.2.2).
type Store interface {
	Put(ctx context.Context, rec Record) error
	PopByID(ctx context.Context, id, toolName, canonicalInputHash string) (*Record, error)
	PopByInputHash(ctx context.Context, toolName, canonicalInputHash string) (*Record, error)
}

// NewID generates a cryptographically random 128-bit lowercase hex attestation ID.
func NewID() (string, error) {
	var raw [attestationIDBytes]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate attestation ID: %w", err)
	}
	return hex.EncodeToString(raw[:]), nil
}

type storedRecord struct {
	rec Record
	seq uint64
}

type hashKey struct {
	toolName string
	hash     string
}

// MemoryStoreOption configures a MemoryStore.
type MemoryStoreOption func(*MemoryStore)

// WithClock overrides the time source used by MemoryStore (for deterministic tests).
func WithClock(fn func() time.Time) MemoryStoreOption {
	return func(s *MemoryStore) {
		if fn != nil {
			s.now = fn
		}
	}
}

// WithMaxEntries overrides the maximum number of live attestations held in RAM.
func WithMaxEntries(n int) MemoryStoreOption {
	return func(s *MemoryStore) {
		if n > 0 {
			s.maxEntries = n
		}
	}
}

// MemoryStore is a thread-safe, single-use, RAM-only implementation of Store.
type MemoryStore struct {
	mu         sync.Mutex
	defaultTTL time.Duration
	maxEntries int
	now        func() time.Time
	seq        uint64
	byID       map[string]*storedRecord
	byHash     map[hashKey][]*storedRecord
}

// NewMemoryStore constructs a MemoryStore enforcing ttl (defaulting to 15s if <= 0).
func NewMemoryStore(ttl time.Duration, opts ...MemoryStoreOption) *MemoryStore {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	s := &MemoryStore{
		defaultTTL: ttl,
		maxEntries: DefaultMaxEntries,
		now:        time.Now,
		byID:       make(map[string]*storedRecord),
		byHash:     make(map[hashKey][]*storedRecord),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// StartJanitor launches a background goroutine that periodically purges expired
// attestations until ctx is canceled.
func (s *MemoryStore) StartJanitor(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = max(s.defaultTTL/2, time.Second)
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

// Put stores a single-use attestation in RAM.
func (s *MemoryStore) Put(ctx context.Context, rec Record) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if rec.ID == "" || rec.ToolName == "" || rec.CanonicalInputHash == "" || rec.PodUID == "" {
		return fmt.Errorf("%w: attestation record missing required fields", ErrInvalidInput)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	if rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = now.Add(s.defaultTTL)
	}
	if !rec.ExpiresAt.After(now) {
		return fmt.Errorf("%w: attestation expiresAt is not in the future", ErrInvalidInput)
	}
	if _, exists := s.byID[rec.ID]; exists {
		return ErrDuplicateID
	}
	if len(s.byID) >= s.maxEntries {
		return ErrStoreFull
	}

	s.seq++
	entry := &storedRecord{
		rec: rec,
		seq: s.seq,
	}
	s.byID[rec.ID] = entry
	key := hashKey{toolName: rec.ToolName, hash: rec.CanonicalInputHash}
	s.byHash[key] = append(s.byHash[key], entry)
	return nil
}

// PopByID atomically consumes the attestation identified by id if and only if
// it has not expired and matches toolName and canonicalInputHash. On tool/hash
// mismatch, the record is burned and ErrInputMismatch is returned fail-closed.
func (s *MemoryStore) PopByID(ctx context.Context, id, toolName, canonicalInputHash string) (*Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if id == "" || toolName == "" || canonicalInputHash == "" {
		return nil, ErrNotFound
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	entry, ok := s.byID[id]
	if !ok {
		return nil, ErrNotFound
	}

	// Copy before removing & wiping internal storage.
	matched := entry.rec
	s.deleteEntryLocked(entry)

	if matched.ToolName != toolName || matched.CanonicalInputHash != canonicalInputHash {
		matched.UserPrompt = ""
		return nil, ErrInputMismatch
	}
	return &matched, nil
}

// PopByInputHash atomically consumes the oldest unexpired attestation matching
// (toolName, canonicalInputHash). If >= 2 unconsumed valid attestations from
// different PodUIDs match, it fails closed with ErrHashCollision without
// guessing or consuming either entry.
func (s *MemoryStore) PopByInputHash(ctx context.Context, toolName, canonicalInputHash string) (*Record, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if toolName == "" || canonicalInputHash == "" {
		return nil, ErrNotFound
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	s.purgeExpiredLocked(now)

	key := hashKey{toolName: toolName, hash: canonicalInputHash}
	entries := s.byHash[key]
	if len(entries) == 0 {
		return nil, ErrNotFound
	}

	firstUID := entries[0].rec.PodUID
	for _, e := range entries[1:] {
		if e.rec.PodUID != firstUID {
			return nil, ErrHashCollision
		}
	}

	// All matching entries belong to the same PodUID: consume FIFO (lowest seq).
	oldest := entries[0]
	for _, e := range entries[1:] {
		if e.seq < oldest.seq {
			oldest = e
		}
	}

	matched := oldest.rec
	s.deleteEntryLocked(oldest)
	return &matched, nil
}

// InspectByInputHash returns all unexpired attestation candidates matching
// (toolName, canonicalInputHash) ordered FIFO without deleting any record or
// exposing UserPrompt.
func (s *MemoryStore) InspectByInputHash(ctx context.Context, toolName, canonicalInputHash string) ([]HashCandidate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if toolName == "" || canonicalInputHash == "" {
		return nil, nil
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.purgeExpiredLocked(s.now())

	key := hashKey{toolName: toolName, hash: canonicalInputHash}
	entries := s.byHash[key]
	if len(entries) == 0 {
		return nil, nil
	}

	candidates := make([]HashCandidate, len(entries))
	for i, e := range entries {
		candidates[i] = HashCandidate{
			ID:        e.rec.ID,
			PodUID:    e.rec.PodUID,
			ExpiresAt: e.rec.ExpiresAt,
			Seq:       e.seq,
		}
	}
	return candidates, nil
}

var (
	_ Store         = (*MemoryStore)(nil)
	_ HashInspector = (*MemoryStore)(nil)
)

func (s *MemoryStore) deleteEntryLocked(target *storedRecord) {
	key := hashKey{toolName: target.rec.ToolName, hash: target.rec.CanonicalInputHash}
	delete(s.byID, target.rec.ID)

	if list := s.byHash[key]; len(list) > 0 {
		out := list[:0]
		for _, e := range list {
			if e != target {
				out = append(out, e)
			}
		}
		// Zero trailing pointer slots for GC.
		for i := len(out); i < len(list); i++ {
			list[i] = nil
		}
		if len(out) == 0 {
			delete(s.byHash, key)
		} else {
			s.byHash[key] = out
		}
	}

	// Wipe sensitive prompt string from deleted record.
	target.rec.UserPrompt = ""
}

func (s *MemoryStore) purgeExpiredLocked(now time.Time) {
	for _, entry := range s.byID {
		if !entry.rec.ExpiresAt.After(now) {
			s.deleteEntryLocked(entry)
		}
	}
}
