package attest_test

// =============================================================================
// CONTRACT: PromptStore capacity fails closed; prompts stay RAM-only (PLAN.md
// §3.7 items 5-6 and 9, ADR 0016 §5). Pins the Stage E production API
// (PLAN §1.1); the 'hardening' build tag was removed when Stage E landed and
// these tests now run in the default suite.
//
// Proposed production API under test:
//
//   var ErrPromptStoreCapacity = errors.New(...)   // [PROPOSED] typed sentinel
//
//   func (s *PromptStore) Put(narUID types.UID, prompt string, ttl time.Duration) error  [PROPOSED]
//     - Purges expired entries, THEN fails with the typed ErrPromptStoreCapacity
//       when still at capacity. It NEVER evicts an unexpired entry (a live
//       prompt belongs to an in-flight PendingReview NAR).
//     - A failed Put stores nothing: no partial entry, no displaced evidence.
//     - Empty narUID, empty prompt or non-positive ttl remain fail-closed
//       rejections (nothing stored). A typed invalid-input error is RECOMMENDED
//       so call sites can distinguish causes; this suite only asserts that
//       nothing is stored for those inputs.
//
//   mcpserver coordination (documented interface, asserted in
//   internal/mcpserver/trust_routing_hardening_test.go::
//   TestPromptStorePutFailureNoPendingReview): runHumanReview treats a Put
//   failure as fail-closed — it cleanly removes the untransitioned empty-phase
//   NAR and returns a static deny. NO PendingReview is ever created without
//   its prompt evidence stored in RAM, and no evidence-less PendingReview can
//   exist. The store-level contract tested here (typed error + no partial
//   state) is exactly what makes that server-side guarantee possible.
//
//   Zero-persistence invariant (AGENTS.md rule 2, PLAN 3.7 item 9): PromptStore
//   is RAM-only. Beyond Get, no export/serialize surface may expose prompt
//   contents (no Snapshot/Dump/Export/Marshal methods, no exported fields);
//   prompts never reach CRs, Events, logs, Secrets, ConfigMaps or notifier
//   payloads.
// =============================================================================

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
)

const promptContractMarker = "SYNTHETIC_PROMPT_STORE_CONTRACT_MARKER_91"

// TestPromptStorePutReturnsTypedCapacityError covers PLAN 3.7 items 1-2 +
// ADR 0016 §5: a store at capacity rejects a new prompt with the typed
// ErrPromptStoreCapacity after purging expired entries; it never evicts an
// unexpired prompt; every existing pending-review prompt remains retrievable;
// and a failed Put leaves no partial entry.
func TestPromptStorePutReturnsTypedCapacityError(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	now, _ := newCapacityTestClock(base)
	ps := attest.NewPromptStore(attest.WithPromptMaxEntries(2), attest.WithPromptClock(now))

	// Fill to capacity with live long-TTL evidence entries.
	if err := ps.Put(types.UID("uid-live-1"), "LIVE_PROMPT_ONE", time.Hour); err != nil {
		t.Fatalf("Put live-1: %v", err)
	}
	if err := ps.Put(types.UID("uid-live-2"), "LIVE_PROMPT_TWO", time.Hour); err != nil {
		t.Fatalf("Put live-2: %v", err)
	}

	// One more prompt arrives while at capacity: typed fail-closed error.
	err := ps.Put(types.UID("uid-newcomer"), promptContractMarker, time.Minute)
	if err == nil {
		t.Fatal("Put at capacity returned nil error; want typed ErrPromptStoreCapacity")
	}
	if !errors.Is(err, attest.ErrPromptStoreCapacity) {
		t.Errorf("Put error = %v, want errors.Is(err, ErrPromptStoreCapacity)", err)
	}

	// SECURITY: no unexpired evidence was evicted or displaced.
	if got, ok := ps.Get(types.UID("uid-live-1")); !ok || got != "LIVE_PROMPT_ONE" {
		t.Errorf("live-1 prompt lost at capacity: Get=(%q,%v)", got, ok)
	}
	if got, ok := ps.Get(types.UID("uid-live-2")); !ok || got != "LIVE_PROMPT_TWO" {
		t.Errorf("live-2 prompt lost at capacity: Get=(%q,%v)", got, ok)
	}
	// The failed Put stored nothing (no partial entry).
	if _, ok := ps.Get(types.UID("uid-newcomer")); ok {
		t.Error("failed Put left a partial entry retrievable")
	}

	// Expired entries are purged first and their capacity becomes reusable.
	now2, advance2 := newCapacityTestClock(base)
	ps2 := attest.NewPromptStore(attest.WithPromptMaxEntries(1), attest.WithPromptClock(now2))
	if err := ps2.Put(types.UID("uid-short"), "SHORT_PROMPT", 10*time.Second); err != nil {
		t.Fatalf("Put short: %v", err)
	}
	advance2(11 * time.Second)
	if err := ps2.Put(types.UID("uid-after-purge"), "AFTER_PURGE_PROMPT", time.Hour); err != nil {
		t.Errorf("Put after expiry purge: %v, want success (capacity reused)", err)
	}
	if got, ok := ps2.Get(types.UID("uid-after-purge")); !ok || got != "AFTER_PURGE_PROMPT" {
		t.Errorf("post-purge Get=(%q,%v), want (AFTER_PURGE_PROMPT,true)", got, ok)
	}
}

// TestPromptStoreConcurrentPutFailureKeepsEvidence covers PLAN 3.7 item 4
// against the typed-error contract: concurrent puts at capacity all fail with
// the typed capacity error, never exceed the maximum, and never evict live
// entries.
func TestPromptStoreConcurrentPutFailureKeepsEvidence(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	now, _ := newCapacityTestClock(base)
	const maxEntries = 3
	ps := attest.NewPromptStore(attest.WithPromptMaxEntries(maxEntries), attest.WithPromptClock(now))

	originals := make([]types.UID, 0, maxEntries)
	for i := range maxEntries {
		uid := types.UID(fmt.Sprintf("uid-orig-%d", i))
		originals = append(originals, uid)
		if err := ps.Put(uid, fmt.Sprintf("ORIGINAL_PROMPT_%d", i), time.Hour); err != nil {
			t.Fatalf("Put original %d: %v", i, err)
		}
	}

	const workers = 16
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(n int) {
			defer wg.Done()
			errCh <- ps.Put(types.UID(fmt.Sprintf("uid-racer-%d", n)), fmt.Sprintf("RACER_PROMPT_%d", n), 30*time.Minute)
		}(i)
	}
	wg.Wait()
	close(errCh)

	for err := range errCh {
		if err == nil {
			t.Error("concurrent Put at capacity returned nil error")
			continue
		}
		if !errors.Is(err, attest.ErrPromptStoreCapacity) {
			t.Errorf("concurrent Put error = %v, want ErrPromptStoreCapacity", err)
		}
	}

	for i, uid := range originals {
		if got, ok := ps.Get(uid); !ok || got != fmt.Sprintf("ORIGINAL_PROMPT_%d", i) {
			t.Errorf("live original %s lost under concurrent capacity pressure: Get=(%q,%v)", uid, got, ok)
		}
	}
}

// TestPromptStorePutFailurePreventsPendingReviewTransition documents the
// store-level half of the PLAN 3.7 item 5 coordination: a failed Put leaves NO
// retrievable evidence and NO partial state, which is exactly the precondition
// for the mcpserver-side guarantee (asserted in
// internal/mcpserver/trust_routing_hardening_test.go::
// TestPromptStorePutFailureNoPendingReview) that a Put failure prevents the
// PendingReview transition and produces a static fail-closed deny instead of
// an evidence-less PendingReview.
func TestPromptStorePutFailurePreventsPendingReviewTransition(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	now, _ := newCapacityTestClock(base)
	ps := attest.NewPromptStore(attest.WithPromptMaxEntries(1), attest.WithPromptClock(now))

	if err := ps.Put(types.UID("uid-pending-owner"), "PENDING_OWNER_PROMPT", time.Hour); err != nil {
		t.Fatalf("Put owner: %v", err)
	}

	// The would-be review's Put fails: the server MUST treat this as fail-closed.
	err := ps.Put(types.UID("uid-would-be-pending"), promptContractMarker, time.Hour)
	if !errors.Is(err, attest.ErrPromptStoreCapacity) {
		t.Fatalf("Put at capacity err = %v, want ErrPromptStoreCapacity", err)
	}
	// No retrievable evidence for the failed UID: there is no way for a reviewer
	// or human card to render a prompt that was never stored.
	if got, ok := ps.Get(types.UID("uid-would-be-pending")); ok {
		t.Errorf("failed Put left retrievable evidence %q", got)
	}
	// The pending owner's evidence is untouched.
	if got, ok := ps.Get(types.UID("uid-pending-owner")); !ok || got != "PENDING_OWNER_PROMPT" {
		t.Errorf("pending owner evidence lost: Get=(%q,%v)", got, ok)
	}

	// Fail-closed input rejection: empty/missing inputs store nothing (typed
	// invalid-input error recommended; non-storage is the asserted invariant).
	if err := ps.Put("", "SOME_PROMPT", time.Hour); err == nil {
		if _, ok := ps.Get(""); ok {
			t.Error("empty narUID stored a prompt")
		}
	}
	if err := ps.Put(types.UID("uid-empty-prompt"), "", time.Hour); err == nil {
		if _, ok := ps.Get(types.UID("uid-empty-prompt")); ok {
			t.Error("empty prompt stored an entry")
		}
	}
	if err := ps.Put(types.UID("uid-zero-ttl"), "SOME_PROMPT", 0); err == nil {
		if _, ok := ps.Get(types.UID("uid-zero-ttl")); ok {
			t.Error("non-positive ttl stored an entry")
		}
	}
}

// TestPromptStoreNoExportOrSerializeSurface covers PLAN 3.7 item 9 + the
// zero-persistence invariant structurally: PromptStore exposes no surface
// beyond Get/Put/Delete/StartJanitor — no Snapshot/Dump/Export/Marshal method
// and no exported field that could carry prompt bytes into a CR, Event, log,
// Secret, ConfigMap, metrics label or notifier payload. Any future addition to
// this surface MUST pass a zero-persistence review (AGENTS.md rule 2).
func TestPromptStoreNoExportOrSerializeSurface(t *testing.T) {
	t.Parallel()

	ps := attest.NewPromptStore()
	tp := reflect.TypeOf(ps)

	// PutWithTrust and GetWithTrust are RAM-only provenance-carrying
	// counterparts of Put/Get (ADR 0018); they add zero export/serialization surface.
	allowed := map[string]bool{
		"Get":          true,
		"GetWithTrust": true,
		"Put":          true,
		"PutWithTrust": true,
		"Delete":       true,
		"StartJanitor": true,
	}
	for i := range tp.NumMethod() {
		name := tp.Method(i).Name
		if !allowed[name] {
			t.Errorf("PromptStore exposes unexpected method %q (zero-persistence invariant)", name)
		}
	}

	elem := tp.Elem()
	for i := range elem.NumField() {
		field := elem.Field(i)
		if field.PkgPath == "" {
			t.Errorf("PromptStore has exported field %q (zero-persistence invariant)", field.Name)
		}
	}

	var anyStore any = ps
	if _, ok := anyStore.(json.Marshaler); ok {
		t.Error("PromptStore implements encoding/json.Marshaler (serialization surface)")
	}
	if _, ok := anyStore.(encoding.TextMarshaler); ok {
		t.Error("PromptStore implements encoding.TextMarshaler (serialization surface)")
	}
}
