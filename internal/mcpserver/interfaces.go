// Package mcpserver implements KariNoKagi's stateless Streamable-HTTP MCP
// server (/mcp) exposing KariNoKagi's 5 egress-control tools and the
// turn-end / session-end lifecycle revocation HTTP endpoints.
package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/watch"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/peer"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/validation"
)

const (
	defaultWatchPollInterval = 250 * time.Millisecond
)

// ErrRequestDeleted is returned by NARWatcher.WaitForChange when a
// NetworkAccessRequest CR is deleted before satisfying the wait predicate.
var ErrRequestDeleted = errors.New("network access request deleted while waiting")

// Revoker abstracts single-request and session-scoped grant revocation so
// internal/mcpserver has zero import coupling to internal/controller.
type Revoker interface {
	RevokeRequest(ctx context.Context, namespace string, podUID types.UID, requestName string, reason v1alpha1.TerminationReason) (*v1alpha1.NetworkAccessRequest, error)
	RevokeSession(ctx context.Context, namespace string, podUID types.UID, sessionID string, mode v1alpha1.ValidityMode) (int, error)
}

// PromptCleaner abstracts cluster-wide RAM prompt deletion across local and
// sibling peer replicas.
type PromptCleaner interface {
	DeletePromptAll(ctx context.Context, narUID types.UID)
}

// NARWatcher waits for a NetworkAccessRequest CR to satisfy a state predicate
// (such as PhaseApproved && PolicyApplied or a terminal phase).
type NARWatcher interface {
	WaitForChange(ctx context.Context, key client.ObjectKey, predicate func(*v1alpha1.NetworkAccessRequest) bool) (*v1alpha1.NetworkAccessRequest, error)
}

// RequestValidator abstracts deterministic pre-review validation Stages 1–5.
type RequestValidator interface {
	Validate(ctx context.Context, nar *v1alpha1.NetworkAccessRequest) error
}

// LLMReviewer abstracts the OpenAI-compatible auto-reviewer.
type LLMReviewer interface {
	Review(ctx context.Context, input llm.ReviewInput) llm.Decision
}

var (
	_ PromptCleaner    = (*peer.Client)(nil)
	_ RequestValidator = (*validation.Validator)(nil)
	_ LLMReviewer      = (*llm.Reviewer)(nil)
	_ NARWatcher       = (*ClientNARWatcher)(nil)
)

// WatcherOption configures ClientNARWatcher.
type WatcherOption func(*ClientNARWatcher)

// WithPollInterval overrides the bounded polling fallback interval for
// ClientNARWatcher.
func WithPollInterval(d time.Duration) WatcherOption {
	return func(w *ClientNARWatcher) {
		if d > 0 {
			w.pollInterval = d
		}
	}
}

// ClientNARWatcher implements NARWatcher using in-process informer event
// notifications (via Notify), an optional Kubernetes watch stream when the
// client implements client.WithWatch, and a bounded polling fallback so it
// works reliably with both real clusters and controller-runtime fake clients.
type ClientNARWatcher struct {
	client       client.Client
	pollInterval time.Duration

	mu      sync.Mutex
	nextID  uint64
	waiters map[client.ObjectKey]map[uint64]chan struct{}
}

// NewClientNARWatcher constructs a ClientNARWatcher backed by k8sClient.
func NewClientNARWatcher(k8sClient client.Client, opts ...WatcherOption) *ClientNARWatcher {
	w := &ClientNARWatcher{
		client:       k8sClient,
		pollInterval: defaultWatchPollInterval,
		waiters:      make(map[client.ObjectKey]map[uint64]chan struct{}),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}
	return w
}

// Notify wakes all active waiters observing key. Intended to be wired to a
// shared informer event handler in Active-Active multi-replica deployments.
func (w *ClientNARWatcher) Notify(key client.ObjectKey) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, ch := range w.waiters[key] {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
}

func (w *ClientNARWatcher) subscribe(key client.ObjectKey) (ch chan struct{}, unsubscribe func()) {
	ch = make(chan struct{}, 1)
	w.mu.Lock()
	if w.waiters == nil {
		w.waiters = make(map[client.ObjectKey]map[uint64]chan struct{})
	}
	w.nextID++
	id := w.nextID
	if w.waiters[key] == nil {
		w.waiters[key] = make(map[uint64]chan struct{})
	}
	w.waiters[key][id] = ch
	w.mu.Unlock()

	return ch, func() {
		w.mu.Lock()
		if subs := w.waiters[key]; subs != nil {
			delete(subs, id)
			if len(subs) == 0 {
				delete(w.waiters, key)
			}
		}
		w.mu.Unlock()
	}
}

// WaitForChange blocks until the NetworkAccessRequest identified by key
// satisfies predicate, the object is deleted, or ctx is canceled/expired.
func (w *ClientNARWatcher) WaitForChange(
	ctx context.Context,
	key client.ObjectKey,
	predicate func(*v1alpha1.NetworkAccessRequest) bool,
) (*v1alpha1.NetworkAccessRequest, error) {
	if w == nil || w.client == nil {
		return nil, errors.New("nar watcher: kubernetes client is nil")
	}
	if predicate == nil {
		return nil, errors.New("nar watcher: predicate is nil")
	}

	// Subscribe before the initial Get so no concurrent transition is missed.
	notifyCh, unsubscribe := w.subscribe(key)
	defer unsubscribe()

	check := func() (*v1alpha1.NetworkAccessRequest, bool, error) {
		var nar v1alpha1.NetworkAccessRequest
		if err := w.client.Get(ctx, key, &nar); err != nil {
			if apierrors.IsNotFound(err) {
				return nil, false, fmt.Errorf("%w: %s", ErrRequestDeleted, key)
			}
			return nil, false, err
		}
		if predicate(&nar) {
			return &nar, true, nil
		}
		return nil, false, nil
	}

	if nar, matched, err := check(); err != nil {
		return nil, err
	} else if matched {
		return nar, nil
	}

	var (
		watchInt watch.Interface
		watchCh  <-chan watch.Event
	)
	if watchClient, ok := w.client.(client.WithWatch); ok {
		var list v1alpha1.NetworkAccessRequestList
		if wi, err := watchClient.Watch(ctx, &list, client.InNamespace(key.Namespace)); err == nil && wi != nil {
			watchInt = wi
			watchCh = wi.ResultChan()
			defer watchInt.Stop()
		}
	}

	pollInterval := w.pollInterval
	if pollInterval <= 0 {
		pollInterval = defaultWatchPollInterval
	}
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()

		case <-notifyCh:
			nar, matched, err := check()
			if err != nil {
				if errors.Is(err, ErrRequestDeleted) || ctx.Err() != nil {
					return nil, err
				}
				continue
			}
			if matched {
				return nar, nil
			}

		case ev, ok := <-watchCh:
			if !ok {
				// Watch stream closed; fall back cleanly to Notify + bounded ticker.
				watchCh = nil
				continue
			}
			if ev.Type == watch.Error {
				continue
			}
			evNAR, isNAR := ev.Object.(*v1alpha1.NetworkAccessRequest)
			if !isNAR || evNAR == nil || evNAR.Name != key.Name || evNAR.Namespace != key.Namespace {
				continue
			}
			if ev.Type == watch.Deleted {
				return nil, fmt.Errorf("%w: %s", ErrRequestDeleted, key)
			}
			if predicate(evNAR) {
				return evNAR.DeepCopy(), nil
			}

		case <-ticker.C:
			nar, matched, err := check()
			if err != nil {
				if errors.Is(err, ErrRequestDeleted) || ctx.Err() != nil {
					return nil, err
				}
				continue
			}
			if matched {
				return nar, nil
			}
		}
	}
}
