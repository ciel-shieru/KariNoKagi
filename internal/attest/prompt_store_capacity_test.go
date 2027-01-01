package attest_test

// PLAN.md Section 3.7 (Stage B) — PromptStore capacity contract. A live prompt
// belongs to an in-flight PendingReview NAR: capacity exhaustion MUST NOT evict
// it. Tests marked [INTENDED-FAILURE] encode that requirement and fail against
// the current evict-soonest-expiring implementation (Phase P2 makes Put fail
// closed instead). [REGRESSION] cases pass today and must keep passing.

import (
	"fmt"
	"sync"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
)

// newCapacityTestClock returns a mutex-guarded clock so concurrent tests stay
// race-free under -race.
func newCapacityTestClock(start time.Time) (func() time.Time, func(time.Duration)) {
	var mu sync.Mutex
	cur := start
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return cur
	}
	advance := func(d time.Duration) {
		mu.Lock()
		cur = cur.Add(d)
		mu.Unlock()
	}
	return now, advance
}

// TestPromptStoreCapacityPreservesLiveEvidence covers PLAN 3.7 items 1-2.
func TestPromptStoreCapacityPreservesLiveEvidence(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)

	t.Run("soonest-expiring live entry survives insertion at capacity", func(t *testing.T) {
		now, _ := newCapacityTestClock(base)
		ps := attest.NewPromptStore(attest.WithPromptMaxEntries(3), attest.WithPromptClock(now))

		// Distinct staggered expiries; store becomes exactly full (3/3).
		_ = ps.Put(types.UID("uid-soonest"), "PROMPT_A", 10*time.Minute)
		_ = ps.Put(types.UID("uid-middle"), "PROMPT_B", 20*time.Minute)
		_ = ps.Put(types.UID("uid-latest"), "PROMPT_C", 30*time.Minute)

		// One more prompt arrives while the store is at capacity.
		_ = ps.Put(types.UID("uid-newcomer"), "PROMPT_D", 5*time.Minute)

		// The soonest-expiring LIVE prompt belongs to a PendingReview NAR and
		// MUST remain retrievable; it must not be sacrificed for the newcomer.
		if got, ok := ps.Get(types.UID("uid-soonest")); !ok || got != "PROMPT_A" {
			t.Errorf("[INTENDED-FAILURE] soonest-expiring live prompt evicted at capacity: Get=(%q,%v), want (PROMPT_A,true)", got, ok)
		}
		for uid, want := range map[types.UID]string{
			"uid-middle": "PROMPT_B",
			"uid-latest": "PROMPT_C",
		} {
			if got, ok := ps.Get(uid); !ok || got != want {
				t.Errorf("[INTENDED-FAILURE] live prompt %s lost at capacity: Get=(%q,%v), want (%s,true)", uid, got, ok, want)
			}
		}
	})

	t.Run("every existing pending prompt remains retrievable after capacity reached", func(t *testing.T) {
		now, _ := newCapacityTestClock(base)
		ps := attest.NewPromptStore(attest.WithPromptMaxEntries(2), attest.WithPromptClock(now))

		_ = ps.Put(types.UID("uid-pending-1"), "PENDING_PROMPT_ONE", 15*time.Minute)
		_ = ps.Put(types.UID("uid-pending-2"), "PENDING_PROMPT_TWO", 25*time.Minute)

		// Burst of newcomers must never displace pending review evidence.
		for i := range 5 {
			_ = ps.Put(types.UID(fmt.Sprintf("uid-new-%d", i)), fmt.Sprintf("NEW_PROMPT_%d", i), 5*time.Minute)
		}

		for uid, want := range map[types.UID]string{
			"uid-pending-1": "PENDING_PROMPT_ONE",
			"uid-pending-2": "PENDING_PROMPT_TWO",
		} {
			if got, ok := ps.Get(uid); !ok || got != want {
				t.Errorf("[INTENDED-FAILURE] pending prompt %s no longer retrievable after capacity: Get=(%q,%v), want (%s,true)", uid, got, ok, want)
			}
		}

		// Bound invariant: live retrievable entries never exceed maxEntries.
		known := []types.UID{"uid-pending-1", "uid-pending-2", "uid-new-0", "uid-new-1", "uid-new-2", "uid-new-3", "uid-new-4"}
		live := 0
		for _, uid := range known {
			if _, ok := ps.Get(uid); ok {
				live++
			}
		}
		if live > 2 {
			t.Errorf("[REGRESSION] live entries = %d, want <= 2 (maxEntries bound violated)", live)
		}
	})
}

// TestPromptStoreExpiredCapacityReuse covers PLAN 3.7 item 3: expired entries
// are purged and their capacity reused. [REGRESSION] — passes today.
func TestPromptStoreExpiredCapacityReuse(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	now, advance := newCapacityTestClock(base)
	ps := attest.NewPromptStore(attest.WithPromptMaxEntries(2), attest.WithPromptClock(now))

	_ = ps.Put(types.UID("uid-old-1"), "OLD_PROMPT_1", 10*time.Second)
	_ = ps.Put(types.UID("uid-old-2"), "OLD_PROMPT_2", 10*time.Second)

	// Both entries expire; capacity must become reusable without eviction loss.
	advance(11 * time.Second)
	_ = ps.Put(types.UID("uid-fresh"), "FRESH_PROMPT", 10*time.Minute)

	if got, ok := ps.Get(types.UID("uid-fresh")); !ok || got != "FRESH_PROMPT" {
		t.Errorf("[REGRESSION] fresh prompt after expiry purge: Get=(%q,%v), want (FRESH_PROMPT,true)", got, ok)
	}
	for _, uid := range []types.UID{"uid-old-1", "uid-old-2"} {
		if _, ok := ps.Get(uid); ok {
			t.Errorf("[REGRESSION] expired prompt %s still retrievable", uid)
		}
	}
}

// TestPromptStoreConcurrentCapacityNoEviction covers PLAN 3.7 item 4: concurrent
// puts at capacity cannot exceed the configured maximum and cannot evict live
// entries. [INTENDED-FAILURE] today: concurrent evictions drop live prompts.
func TestPromptStoreConcurrentCapacityNoEviction(t *testing.T) {
	t.Parallel()

	base := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	now, _ := newCapacityTestClock(base)
	const maxEntries = 4
	ps := attest.NewPromptStore(attest.WithPromptMaxEntries(maxEntries), attest.WithPromptClock(now))

	// Pre-fill with live long-TTL evidence entries (clock is fixed: none expire).
	originals := make([]types.UID, 0, maxEntries)
	for i := range maxEntries {
		uid := types.UID(fmt.Sprintf("uid-original-%d", i))
		originals = append(originals, uid)
		_ = ps.Put(uid, fmt.Sprintf("ORIGINAL_PROMPT_%d", i), time.Hour)
	}

	// Hammer the full store with concurrent newcomers.
	const workers = 24
	newcomers := make([]types.UID, 0, workers)
	for i := range workers {
		newcomers = append(newcomers, types.UID(fmt.Sprintf("uid-racer-%d", i)))
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	for i := range workers {
		go func(n int) {
			defer wg.Done()
			_ = ps.Put(newcomers[n], fmt.Sprintf("RACER_PROMPT_%d", n), 30*time.Minute)
		}(i)
	}
	wg.Wait()

	// SECURITY: every original live prompt must still be retrievable.
	for i, uid := range originals {
		if got, ok := ps.Get(uid); !ok || got != fmt.Sprintf("ORIGINAL_PROMPT_%d", i) {
			t.Errorf("[INTENDED-FAILURE] live original %s evicted by concurrent puts at capacity: Get=(%q,%v)", uid, got, ok)
		}
	}

	// BOUND: total live retrievable entries must never exceed maxEntries.
	live := 0
	for _, uid := range append(append([]types.UID{}, originals...), newcomers...) {
		if _, ok := ps.Get(uid); ok {
			live++
		}
	}
	if live > maxEntries {
		t.Errorf("[REGRESSION] live entries = %d, want <= %d (concurrent capacity bound violated)", live, maxEntries)
	}
}
