//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	jsonpatch "github.com/evanphx/json-patch/v5"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	k8syaml "k8s.io/apimachinery/pkg/util/yaml"
	k8sadmission "k8s.io/apiserver/pkg/admission"
	plugincel "k8s.io/apiserver/pkg/admission/plugin/cel"
	"k8s.io/apiserver/pkg/admission/plugin/webhook/matchconditions"
	apiservercel "k8s.io/apiserver/pkg/apis/cel"
	"k8s.io/apiserver/pkg/authentication/user"
	"k8s.io/apiserver/pkg/cel/environment"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/admission"
	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/controller"
	"karinokagi.jjgadgets.tech/internal/identity"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/mcpserver"
	"karinokagi.jjgadgets.tech/internal/peer"
	"karinokagi.jjgadgets.tech/internal/policy"
	"karinokagi.jjgadgets.tech/internal/review/human"
	"karinokagi.jjgadgets.tech/internal/review/llm"
	"karinokagi.jjgadgets.tech/internal/review/notifier"
	"karinokagi.jjgadgets.tech/internal/validation"
)

const (
	e2eControllerNS = "karinokagi"
	e2eControllerSA = "karinokagi"
	e2eAgentNS      = "agents"
	e2eAgentSA      = "agent-sa"
	e2ePeerToken    = "knk-e2e-peer-sa-token-secret-9901"
	e2ePodAToken    = "knk-e2e-pod-a-projected-token-secret-1101"
	e2ePodBToken    = "knk-e2e-pod-b-projected-token-secret-2202"
)

// e2eClock provides a thread-safe controllable clock shared across replicas and
// leader controllers so TTL, REVIEW_TIMEOUT, and AUDIT_RETENTION tests are
// completely deterministic with zero wall-clock sleeps.
type e2eClock struct {
	mu  sync.RWMutex
	now time.Time
}

func newE2EClock() *e2eClock {
	return &e2eClock{now: time.Now().UTC().Truncate(time.Second)}
}

func (c *e2eClock) Now() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.now
}

func (c *e2eClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

// syncLogBuffer captures structured JSON slog output safely across goroutines.
type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// e2eKeyAlgorithm selects the key algorithm minted by the in-process ephemeral
// PKI. e2eKeyMLDSA87 is the production CNSA 2.0 default for the :8444 peer PKI
// and the :8443 webhook serving cert (ADR 0013); the ECDSA variants exercise
// the K8s<=1.37 legacy webhook override and the negative :8444 rejection paths.
type e2eKeyAlgorithm int

const (
	e2eKeyMLDSA87 e2eKeyAlgorithm = iota
	e2eKeyECDSAP521
	e2eKeyECDSAP256
)

func (a e2eKeyAlgorithm) String() string {
	switch a {
	case e2eKeyMLDSA87:
		return "ML-DSA-87"
	case e2eKeyECDSAP521:
		return "ECDSA-P-521"
	case e2eKeyECDSAP256:
		return "ECDSA-P-256"
	}
	return "unknown"
}

// e2ePKI is a real 2-tier ephemeral PKI (self-signed CA + DNS-SAN-only leaf
// serving certificate) matching deploy/helm/templates/cert-manager.yaml (zero
// IP SANs). The default mints ML-DSA-87 for both CA and leaf (ADR 0013).
type e2ePKI struct {
	dir    string
	caPool *x509.CertPool
}

// newE2EPKI mints the production-default ML-DSA-87 2-tier PKI.
func newE2EPKI(t *testing.T) *e2ePKI {
	t.Helper()
	return newE2EPKIWithAlgorithms(t, e2eKeyMLDSA87, e2eKeyMLDSA87)
}

// newE2EPKIWithAlgorithms mints a 2-tier PKI with the requested CA and leaf key
// algorithms into a fresh temp dir, using atomic tmp+rename writes that mirror
// cert-manager Secret projection so the peer CertReloader reload contract holds.
func newE2EPKIWithAlgorithms(t *testing.T, caAlg, leafAlg e2eKeyAlgorithm) *e2ePKI {
	t.Helper()
	dir := t.TempDir()

	caKey := generateE2ESigner(t, caAlg)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "karinokagi-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create %s CA certificate: %v", caAlg, err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	writeE2EFileAtomic(t, filepath.Join(dir, "ca.crt"), caPEM)

	leafKey := generateE2ESigner(t, leafAlg)
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "karinokagi.karinokagi.svc"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		// server auth + client auth mirrors the peer chain usages in
		// deploy/helm/templates/cert-manager.yaml (peer leaf serves :8444 and is
		// also a valid client credential should mTLS ever be enabled).
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		// Strictly DNS SANs matching deploy/helm/templates/cert-manager.yaml (no IP SANs).
		DNSNames: []string{
			"karinokagi.karinokagi.svc",
			"karinokagi.karinokagi.svc.cluster.local",
			"karinokagi-peer.karinokagi.svc",
			"karinokagi-peer.karinokagi.svc.cluster.local",
			"*.karinokagi-peer.karinokagi.svc",
			"*.karinokagi-peer.karinokagi.svc.cluster.local",
		},
		IPAddresses: nil,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create %s leaf certificate: %v", leafAlg, err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := marshalE2EKeyPEM(t, leafKey)
	writeE2EFileAtomic(t, filepath.Join(dir, "tls.crt"), leafPEM)
	writeE2EFileAtomic(t, filepath.Join(dir, "tls.key"), leafKeyPEM)

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to add generated CA PEM to pool")
	}
	return &e2ePKI{dir: dir, caPool: pool}
}

// generateE2ESigner mints a private key for the requested algorithm.
func generateE2ESigner(t *testing.T, alg e2eKeyAlgorithm) crypto.Signer {
	t.Helper()
	switch alg {
	case e2eKeyMLDSA87:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatalf("generate %s key: %v", alg, err)
		}
		return sk
	case e2eKeyECDSAP521, e2eKeyECDSAP256:
		curve := elliptic.P256()
		if alg == e2eKeyECDSAP521 {
			curve = elliptic.P521()
		}
		sk, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", alg, err)
		}
		return sk
	}
	t.Fatalf("unknown e2e key algorithm %d", int(alg))
	return nil
}

// marshalE2EKeyPEM encodes a private key the way cert-manager mounts it:
// ML-DSA keys as PKCS#8 "PRIVATE KEY", ECDSA keys as SEC1 "EC PRIVATE KEY".
// tls.LoadX509KeyPair parses both forms.
func marshalE2EKeyPEM(t *testing.T, sk crypto.Signer) []byte {
	t.Helper()
	switch k := sk.(type) {
	case *mldsa.PrivateKey:
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			t.Fatalf("marshal PKCS#8 key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	case *ecdsa.PrivateKey:
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			t.Fatalf("marshal EC key: %v", err)
		}
		return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	}
	t.Fatalf("unsupported e2e key type %T", sk)
	return nil
}

// writeE2EFileAtomic writes data to path via a tmp file + rename, mirroring
// cert-manager's atomic Secret projection so a CertReloader inode/mtime reload
// always observes a complete file.
func writeE2EFileAtomic(t *testing.T, path string, data []byte) {
	t.Helper()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		t.Fatalf("rename to %s: %v", path, err)
	}
}

// staticPeerDiscoverer points a replica's peer.Client to its sibling replica's
// literal IP:port peer listener.
type staticPeerDiscoverer struct {
	mu    sync.RWMutex
	peers []string
}

func (d *staticPeerDiscoverer) Set(peers ...string) {
	d.mu.Lock()
	d.peers = slices.Clone(peers)
	d.mu.Unlock()
}

func (d *staticPeerDiscoverer) Discover(_ context.Context) ([]string, error) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return slices.Clone(d.peers), nil
}

// e2eTokenIdentity describes a Kubernetes TokenReview identity bound to a bearer token.
type e2eTokenIdentity struct {
	Namespace      string
	ServiceAccount string
	PodName        string
	PodUID         types.UID
	Audiences      []string
}

type mockTokenReviewer struct {
	mu     sync.RWMutex
	tokens map[string]e2eTokenIdentity
}

func newMockTokenReviewer() *mockTokenReviewer {
	return &mockTokenReviewer{tokens: make(map[string]e2eTokenIdentity)}
}

func (r *mockTokenReviewer) Register(token string, id e2eTokenIdentity) {
	r.mu.Lock()
	r.tokens[token] = id
	r.mu.Unlock()
}

func (r *mockTokenReviewer) Create(_ context.Context, tr *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	out := tr.DeepCopy()
	r.mu.RLock()
	id, ok := r.tokens[tr.Spec.Token]
	r.mu.RUnlock()
	if !ok {
		out.Status = authenticationv1.TokenReviewStatus{Authenticated: false}
		return out, nil
	}

	// Enforce audience intersection just like real kube-apiserver TokenReview.
	var matchedAuds []string
	for _, aud := range id.Audiences {
		if len(tr.Spec.Audiences) == 0 || slices.Contains(tr.Spec.Audiences, aud) {
			matchedAuds = append(matchedAuds, aud)
		}
	}
	if len(matchedAuds) == 0 {
		out.Status = authenticationv1.TokenReviewStatus{Authenticated: false}
		return out, nil
	}

	extra := map[string]authenticationv1.ExtraValue{}
	if id.PodName != "" {
		extra["authentication.kubernetes.io/pod-name"] = authenticationv1.ExtraValue{id.PodName}
	}
	if id.PodUID != "" {
		extra["authentication.kubernetes.io/pod-uid"] = authenticationv1.ExtraValue{string(id.PodUID)}
	}
	out.Status = authenticationv1.TokenReviewStatus{
		Authenticated: true,
		Audiences:     matchedAuds,
		User: authenticationv1.UserInfo{
			Username: fmt.Sprintf("system:serviceaccount:%s:%s", id.Namespace, id.ServiceAccount),
			Extra:    extra,
		},
	}
	return out, nil
}

// syncedK8sClient wraps a controller-runtime fake client with a mutex for
// race-free multi-replica concurrent access, realistic UID + CreationTimestamp
// assignment, DryRunAll tracking, and real event-driven notifications to both
// replicas' ClientNARWatchers and the leader NARReconciler workqueue.
type syncedK8sClient struct {
	client.Client
	mu          sync.RWMutex
	clock       *e2eClock
	dryRunCount atomic.Int64

	hooksMu  sync.RWMutex
	watchers []*mcpserver.ClientNARWatcher
	enqueue  func(reconcile.Request)
}

func newSyncedK8sClient(t *testing.T, clock *e2eClock, initialObjs ...client.Object) *syncedK8sClient {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := policy.AddToScheme(scheme); err != nil {
		t.Fatalf("policy.AddToScheme: %v", err)
	}
	base := fake.NewClientBuilder().
		WithScheme(scheme).
		WithStatusSubresource(&v1alpha1.NetworkAccessRequest{}).
		WithObjects(initialObjs...).
		Build()
	return &syncedK8sClient{
		Client: base,
		clock:  clock,
	}
}

func (c *syncedK8sClient) RegisterWatcher(w *mcpserver.ClientNARWatcher) {
	c.hooksMu.Lock()
	c.watchers = append(c.watchers, w)
	c.hooksMu.Unlock()
}

func (c *syncedK8sClient) SetEnqueuer(fn func(reconcile.Request)) {
	c.hooksMu.Lock()
	c.enqueue = fn
	c.hooksMu.Unlock()
}

func (c *syncedK8sClient) DryRunCount() int64 {
	return c.dryRunCount.Load()
}

func (c *syncedK8sClient) Get(ctx context.Context, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *syncedK8sClient) List(ctx context.Context, list client.ObjectList, opts ...client.ListOption) error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.Client.List(ctx, list, opts...)
}

func (c *syncedK8sClient) Create(ctx context.Context, obj client.Object, opts ...client.CreateOption) error {
	createOpts := &client.CreateOptions{}
	createOpts.ApplyOptions(opts)
	isDryRun := slices.Contains(createOpts.DryRun, metav1.DryRunAll)
	if isDryRun {
		c.dryRunCount.Add(1)
	}

	c.mu.Lock()
	if !isDryRun {
		if obj.GetUID() == "" {
			obj.SetUID(types.UID(mustUUIDv4()))
		}
		createdAt := obj.GetCreationTimestamp()
		if createdAt.IsZero() {
			obj.SetCreationTimestamp(metav1.NewTime(c.clock.Now()))
		}
	}
	err := c.Client.Create(ctx, obj, opts...)
	c.mu.Unlock()

	if err == nil && !isDryRun {
		c.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (c *syncedK8sClient) Update(ctx context.Context, obj client.Object, opts ...client.UpdateOption) error {
	updateOpts := &client.UpdateOptions{}
	updateOpts.ApplyOptions(opts)
	isDryRun := slices.Contains(updateOpts.DryRun, metav1.DryRunAll)

	c.mu.Lock()
	err := c.Client.Update(ctx, obj, opts...)
	c.mu.Unlock()

	if err == nil && !isDryRun {
		c.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (c *syncedK8sClient) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.PatchOption) error {
	patchOpts := &client.PatchOptions{}
	patchOpts.ApplyOptions(opts)
	isDryRun := slices.Contains(patchOpts.DryRun, metav1.DryRunAll)

	c.mu.Lock()
	err := c.Client.Patch(ctx, obj, patch, opts...)
	c.mu.Unlock()

	if err == nil && !isDryRun {
		c.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (c *syncedK8sClient) Delete(ctx context.Context, obj client.Object, opts ...client.DeleteOption) error {
	delOpts := &client.DeleteOptions{}
	delOpts.ApplyOptions(opts)
	isDryRun := slices.Contains(delOpts.DryRun, metav1.DryRunAll)

	// Capture existing Pod UID before deletion so pod-delete watch maps to NARs.
	var deletedPod *corev1.Pod
	c.mu.Lock()
	if pod, ok := obj.(*corev1.Pod); ok {
		var existing corev1.Pod
		if getErr := c.Client.Get(ctx, client.ObjectKeyFromObject(pod), &existing); getErr == nil {
			deletedPod = existing.DeepCopy()
		} else {
			deletedPod = pod.DeepCopy()
		}
	}
	err := c.Client.Delete(ctx, obj, opts...)
	c.mu.Unlock()

	if err == nil && !isDryRun {
		if deletedPod != nil {
			c.dispatchEvent(ctx, deletedPod, true)
		} else {
			c.dispatchEvent(ctx, obj, true)
		}
	}
	return err
}

func (c *syncedK8sClient) Status() client.SubResourceWriter {
	return &syncedStatusWriter{
		SubResourceWriter: c.Client.Status(),
		parent:            c,
	}
}

type syncedStatusWriter struct {
	client.SubResourceWriter
	parent *syncedK8sClient
}

func (w *syncedStatusWriter) Create(ctx context.Context, obj, subResource client.Object, opts ...client.SubResourceCreateOption) error {
	w.parent.mu.Lock()
	err := w.parent.Client.Status().Create(ctx, obj, subResource, opts...)
	w.parent.mu.Unlock()
	if err == nil {
		w.parent.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (w *syncedStatusWriter) Update(ctx context.Context, obj client.Object, opts ...client.SubResourceUpdateOption) error {
	w.parent.mu.Lock()
	err := w.parent.Client.Status().Update(ctx, obj, opts...)
	w.parent.mu.Unlock()
	if err == nil {
		w.parent.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (w *syncedStatusWriter) Patch(ctx context.Context, obj client.Object, patch client.Patch, opts ...client.SubResourcePatchOption) error {
	w.parent.mu.Lock()
	err := w.parent.Client.Status().Patch(ctx, obj, patch, opts...)
	w.parent.mu.Unlock()
	if err == nil {
		w.parent.dispatchEvent(ctx, obj, false)
	}
	return err
}

func (c *syncedK8sClient) dispatchEvent(ctx context.Context, obj client.Object, deleted bool) {
	c.hooksMu.RLock()
	watchers := slices.Clone(c.watchers)
	enq := c.enqueue
	c.hooksMu.RUnlock()

	switch v := obj.(type) {
	case *v1alpha1.NetworkAccessRequest:
		key := client.ObjectKey{Namespace: v.Namespace, Name: v.Name}
		for _, w := range watchers {
			w.Notify(key)
		}
		if enq != nil {
			enq(reconcile.Request{NamespacedName: key})
		}
	case *corev1.Pod:
		if !deleted && v.DeletionTimestamp == nil && v.Status.Phase == corev1.PodRunning {
			return
		}
		if enq == nil || v.UID == "" || v.Namespace == "" {
			return
		}
		var list v1alpha1.NetworkAccessRequestList
		if err := c.List(ctx, &list, client.InNamespace(v.Namespace)); err != nil {
			return
		}
		for i := range list.Items {
			nar := &list.Items[i]
			if nar.Spec.SourcePod.UID == v.UID && nar.Status.Phase == v1alpha1.PhaseApproved {
				enq(reconcile.Request{NamespacedName: types.NamespacedName{
					Namespace: nar.Namespace,
					Name:      nar.Name,
				}})
			}
		}
	}
}

// reconcilerLoop runs NARReconciler sequentially on a deduplicated queue,
// mirroring controller-runtime's MaxConcurrentReconciles=1 workqueue semantics.
type reconcilerLoop struct {
	reconciler *controller.NARReconciler

	mu      sync.Mutex
	cond    *sync.Cond
	queue   []reconcile.Request
	pending map[reconcile.Request]struct{}
	closed  bool

	wg sync.WaitGroup
}

func newReconcilerLoop(r *controller.NARReconciler) *reconcilerLoop {
	l := &reconcilerLoop{
		reconciler: r,
		pending:    make(map[reconcile.Request]struct{}),
	}
	l.cond = sync.NewCond(&l.mu)
	return l
}

func (l *reconcilerLoop) Start(ctx context.Context) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		<-ctx.Done()
		l.mu.Lock()
		l.closed = true
		l.cond.Broadcast()
		l.mu.Unlock()
	}()

	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		for {
			l.mu.Lock()
			for len(l.queue) == 0 && !l.closed {
				l.cond.Wait()
			}
			if l.closed {
				l.mu.Unlock()
				return
			}
			req := l.queue[0]
			l.queue = l.queue[1:]
			delete(l.pending, req)
			l.mu.Unlock()

			res, err := l.reconciler.Reconcile(ctx, req)
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				l.enqueueAfter(ctx, req, 30*time.Millisecond)
				continue
			}
			if res.RequeueAfter > 0 && res.RequeueAfter <= 250*time.Millisecond {
				l.enqueueAfter(ctx, req, res.RequeueAfter)
			}
		}
	}()
}

func (l *reconcilerLoop) Enqueue(req reconcile.Request) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.closed {
		return
	}
	if _, exists := l.pending[req]; exists {
		return
	}
	l.pending[req] = struct{}{}
	l.queue = append(l.queue, req)
	l.cond.Signal()
}

func (l *reconcilerLoop) enqueueAfter(ctx context.Context, req reconcile.Request, delay time.Duration) {
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
			l.Enqueue(req)
		}
	}()
}

func (l *reconcilerLoop) Wait() {
	l.wg.Wait()
}

// e2eReplica represents a full active-active KariNoKagi replica with its own
// RAM stores, peer TLS 1.3 server/client, admission HTTPS server, and HTTP app
// server (/mcp, /api/v1/attest, /api/v1/lifecycle/*, /review/*, /api/v1/reviews/*).
type e2eReplica struct {
	name          string
	cfg           *config.Config
	attestStore   *attest.MemoryStore
	promptStore   *attest.PromptStore
	certReloader  *peer.CertReloader
	peerAuth      *peer.TokenAuthenticator
	peerServer    *peer.Server
	peerClient    *peer.Client
	discoverer    *staticPeerDiscoverer
	attestor      *identity.OutOfBandHookAttestor
	coordinator   *human.Coordinator
	mcpSrv        *mcpserver.Server
	watcher       *mcpserver.ClientNARWatcher
	mutator       *admission.PodMutator
	appServer     *httptest.Server
	webhookServer *httptest.Server
	peerListener  net.Listener
	peerHTTP      *http.Server
	peerAddr      string
}

// e2eMockWebhook captures signed HTTP webhook alerts and verifies HMAC-SHA256.
type e2eMockWebhook struct {
	server    *httptest.Server
	secret    string
	mu        sync.Mutex
	payloads  []notifier.WebhookPayload
	rawBodies []string
	sigValid  []bool
	ch        chan notifier.WebhookPayload
}

func newE2EMockWebhook(t *testing.T, secret string) *e2eMockWebhook {
	t.Helper()
	m := &e2eMockWebhook{
		secret: secret,
		ch:     make(chan notifier.WebhookPayload, 16),
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}
		mac := hmac.New(sha256.New, []byte(m.secret))
		mac.Write(body)
		wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		validSig := hmac.Equal([]byte(wantSig), []byte(r.Header.Get("X-KariNoKagi-Signature-256")))

		var payload notifier.WebhookPayload
		if err := json.Unmarshal(body, &payload); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.payloads = append(m.payloads, payload)
		m.rawBodies = append(m.rawBodies, string(body))
		m.sigValid = append(m.sigValid, validSig)
		m.mu.Unlock()

		select {
		case m.ch <- payload:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *e2eMockWebhook) WaitForAlert(t *testing.T, timeout time.Duration) notifier.WebhookPayload {
	t.Helper()
	select {
	case p := <-m.ch:
		return p
	case <-time.After(timeout):
		t.Fatal("timed out waiting for webhook alert")
		return notifier.WebhookPayload{}
	}
}

func (m *e2eMockWebhook) AlertCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.payloads)
}

func (m *e2eMockWebhook) AssertAllValidAndNoPrompt(t *testing.T, forbidden ...string) {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.payloads) == 0 {
		t.Fatal("expected at least one webhook alert")
	}
	for i, ok := range m.sigValid {
		if !ok {
			t.Errorf("webhook alert[%d] had invalid HMAC-SHA256 signature", i)
		}
	}
	for i, raw := range m.rawBodies {
		for _, s := range forbidden {
			if s != "" && strings.Contains(raw, s) {
				t.Errorf("webhook alert[%d] leaked forbidden string %q", i, s)
			}
		}
	}
}

// e2eMockNtfy captures ntfy alerts and verifies Bearer auth + 3 native actions.
type e2eMockNtfy struct {
	server *httptest.Server
	token  string
	mu     sync.Mutex
	alerts []e2eNtfyRecord
	ch     chan e2eNtfyRecord
}

type e2eNtfyRecord struct {
	AuthHeader    string
	Title         string
	ActionsHeader string
	Body          string
}

func newE2EMockNtfy(t *testing.T, token string) *e2eMockNtfy {
	t.Helper()
	m := &e2eMockNtfy{
		token: token,
		ch:    make(chan e2eNtfyRecord, 16),
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		rec := e2eNtfyRecord{
			AuthHeader:    r.Header.Get("Authorization"),
			Title:         r.Header.Get("Title"),
			ActionsHeader: r.Header.Get("Actions"),
			Body:          string(body),
		}
		m.mu.Lock()
		m.alerts = append(m.alerts, rec)
		m.mu.Unlock()
		select {
		case m.ch <- rec:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(m.server.Close)
	return m
}

func (m *e2eMockNtfy) WaitForAlert(t *testing.T, timeout time.Duration) e2eNtfyRecord {
	t.Helper()
	select {
	case rec := <-m.ch:
		return rec
	case <-time.After(timeout):
		t.Fatal("timed out waiting for ntfy alert")
		return e2eNtfyRecord{}
	}
}

// e2eMockDiscord runs a real coder/websocket Discord Gateway v10 + REST v10 server.
type e2eMockDiscord struct {
	server    *httptest.Server
	botToken  string
	channelID string

	mu                sync.Mutex
	postedMessages    []map[string]any
	patchedPayloads   []map[string]any
	callbacksByID     map[string]map[string]any
	postedMsgCh       chan string
	patchedMsgCh      chan map[string]any
	callbackCh        chan string
	sendInteractionCh chan map[string]any
	readyCh           chan struct{}
	msgSeq            atomic.Int32
}

func newE2EMockDiscord(t *testing.T, botToken, channelID string) *e2eMockDiscord {
	t.Helper()
	m := &e2eMockDiscord{
		botToken:          botToken,
		channelID:         channelID,
		callbacksByID:     make(map[string]map[string]any),
		postedMsgCh:       make(chan string, 16),
		patchedMsgCh:      make(chan map[string]any, 16),
		callbackCh:        make(chan string, 16),
		sendInteractionCh: make(chan map[string]any, 16),
		readyCh:           make(chan struct{}, 4),
	}

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/gateway":
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			readDone := make(chan struct{})
			defer func() {
				_ = conn.CloseNow()
				<-readDone
			}()

			ctx := r.Context()
			var writeMu sync.Mutex
			writeFrame := func(v any) error {
				b, mErr := json.Marshal(v)
				if mErr != nil {
					return mErr
				}
				writeMu.Lock()
				defer writeMu.Unlock()
				return conn.Write(ctx, websocket.MessageText, b)
			}

			go func() {
				defer close(readDone)
				for {
					_, msg, readErr := conn.Read(ctx)
					if readErr != nil {
						return
					}
					var frame struct {
						Op int `json:"op"`
					}
					if json.Unmarshal(msg, &frame) != nil {
						continue
					}
					switch frame.Op {
					case 1:
						_ = writeFrame(map[string]any{"op": 11})
					case 2:
						resumeURL := "ws" + strings.TrimPrefix(srv.URL, "http") + "/gateway"
						_ = writeFrame(map[string]any{
							"op": 0,
							"s":  1,
							"t":  "READY",
							"d": map[string]any{
								"session_id":         "e2e-discord-sess-1",
								"resume_gateway_url": resumeURL,
							},
						})
						select {
						case m.readyCh <- struct{}{}:
						default:
						}
					}
				}
			}()

			if err := writeFrame(map[string]any{
				"op": 10,
				"d":  map[string]any{"heartbeat_interval": 200},
			}); err != nil {
				return
			}

			for {
				select {
				case <-ctx.Done():
					return
				case <-readDone:
					return
				case evt := <-m.sendInteractionCh:
					_ = writeFrame(evt)
				}
			}

		case r.Method == http.MethodGet && r.URL.Path == "/api/v10/gateway/bot":
			if r.Header.Get("Authorization") != "Bot "+m.botToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{
				"url": "ws" + strings.TrimPrefix(srv.URL, "http") + "/gateway",
			})

		case r.Method == http.MethodPost && r.URL.Path == "/api/v10/channels/"+m.channelID+"/messages":
			if r.Header.Get("Authorization") != "Bot "+m.botToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body map[string]any
			if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			msgID := "discord-msg-" + strconv.Itoa(int(m.msgSeq.Add(1)))
			m.mu.Lock()
			m.postedMessages = append(m.postedMessages, body)
			m.mu.Unlock()
			select {
			case m.postedMsgCh <- msgID:
			default:
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"id": msgID})

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v10/channels/"+m.channelID+"/messages/"):
			if r.Header.Get("Authorization") != "Bot "+m.botToken {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			m.patchedPayloads = append(m.patchedPayloads, body)
			m.mu.Unlock()
			select {
			case m.patchedMsgCh <- body:
			default:
			}
			w.WriteHeader(http.StatusOK)

		case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v10/interactions/") && strings.HasSuffix(r.URL.Path, "/callback"):
			trimmed := strings.TrimPrefix(r.URL.Path, "/api/v10/interactions/")
			interactionID, _, _ := strings.Cut(trimmed, "/")
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			m.mu.Lock()
			m.callbacksByID[interactionID] = body
			m.mu.Unlock()
			select {
			case m.callbackCh <- interactionID:
			default:
			}
			w.WriteHeader(http.StatusNoContent)

		default:
			http.NotFound(w, r)
		}
	}))
	m.server = srv
	return m
}

func (m *e2eMockDiscord) APIBaseURL() string {
	return m.server.URL + "/api/v10"
}

func (m *e2eMockDiscord) GatewayURL() string {
	return "ws" + strings.TrimPrefix(m.server.URL, "http") + "/gateway"
}

func (m *e2eMockDiscord) Close() {
	m.server.Close()
}

func (m *e2eMockDiscord) WaitReady(t *testing.T, timeout time.Duration) {
	t.Helper()
	select {
	case <-m.readyCh:
	case <-time.After(timeout):
		t.Fatal("timed out waiting for Discord Gateway READY")
	}
}

func (m *e2eMockDiscord) WaitPostedMessage(t *testing.T, timeout time.Duration) map[string]any {
	t.Helper()
	select {
	case <-m.postedMsgCh:
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.postedMessages[len(m.postedMessages)-1]
	case <-time.After(timeout):
		t.Fatal("timed out waiting for Discord message POST")
		return nil
	}
}

func (m *e2eMockDiscord) SendInteraction(seq int64, data map[string]any) {
	m.sendInteractionCh <- map[string]any{
		"op": 0,
		"s":  seq,
		"t":  "INTERACTION_CREATE",
		"d":  data,
	}
}

func (m *e2eMockDiscord) WaitCallback(t *testing.T, wantID string, timeout time.Duration) map[string]any {
	t.Helper()
	deadline := time.After(timeout)
	for {
		m.mu.Lock()
		cb, ok := m.callbacksByID[wantID]
		m.mu.Unlock()
		if ok {
			return cb
		}
		select {
		case <-m.callbackCh:
		case <-deadline:
			t.Fatalf("timed out waiting for Discord callback for interaction %q", wantID)
			return nil
		}
	}
}

func (m *e2eMockDiscord) WaitPatchedMessage(t *testing.T, timeout time.Duration) map[string]any {
	t.Helper()
	select {
	case p := <-m.patchedMsgCh:
		return p
	case <-time.After(timeout):
		t.Fatal("timed out waiting for Discord message PATCH")
		return nil
	}
}

// e2eMockLLM serves both OpenAI Chat Completions (/v1/chat/completions) and
// Responses API (/v1/responses) locally with strict request verification.
type e2eMockLLM struct {
	server *httptest.Server
	apiKey string

	mu            sync.Mutex
	calls         int
	lastPath      string
	lastUserInput string
	nextAction    llm.Action
	nextReason    string
}

func newE2EMockLLM(t *testing.T, apiKey string) *e2eMockLLM {
	t.Helper()
	m := &e2eMockLLM{
		apiKey:     apiKey,
		nextAction: llm.ActionAllow,
		nextReason: "Approved by LLM reviewer.",
	}
	m.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+m.apiKey {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read failed", http.StatusBadRequest)
			return
		}

		m.mu.Lock()
		m.calls++
		m.lastPath = r.URL.Path
		action := m.nextAction
		reason := m.nextReason
		m.mu.Unlock()

		var reqMap map[string]any
		if err := json.Unmarshal(rawBody, &reqMap); err != nil {
			http.Error(w, "invalid json", http.StatusBadRequest)
			return
		}

		var userInput string
		switch r.URL.Path {
		case "/v1/chat/completions":
			if msgs, ok := reqMap["messages"].([]any); ok && len(msgs) >= 2 {
				if userMsg, ok := msgs[1].(map[string]any); ok {
					userInput, _ = userMsg["content"].(string)
				}
			}
		case "/v1/responses":
			if inp, ok := reqMap["input"].([]any); ok && len(inp) >= 1 {
				if first, ok := inp[0].(map[string]any); ok {
					if content, ok := first["content"].([]any); ok && len(content) >= 1 {
						if part, ok := content[0].(map[string]any); ok {
							userInput, _ = part["text"].(string)
						}
					}
				}
			}
		default:
			http.NotFound(w, r)
			return
		}

		m.mu.Lock()
		m.lastUserInput = userInput
		m.mu.Unlock()

		itemIDs := extractExpectedItemIDs(userInput)
		reasonCode := llm.ReasonCodeTaskCorroborated
		taskSupport := llm.TaskSupportNecessaryInference
		policyRisk := llm.PolicyRiskSafe
		switch action {
		case llm.ActionDeny:
			reasonCode = llm.ReasonCodePolicyViolation
			taskSupport = llm.TaskSupportUnsupported
			policyRisk = llm.PolicyRiskProhibited
		case llm.ActionAskHuman:
			reasonCode = llm.ReasonCodeAmbiguousTaskOrEvidence
			taskSupport = llm.TaskSupportUncertain
			policyRisk = llm.PolicyRiskUncertain
		}
		items := make([]map[string]string, 0, len(itemIDs))
		for _, id := range itemIDs {
			items = append(items, map[string]string{
				"item_id":      id,
				"task_support": taskSupport,
				"policy_risk":  policyRisk,
				"purpose":      "e2e mock assessment",
				"evidence":     "",
				"risk":         "e2e mock risk",
			})
		}
		decisionJSON, _ := json.Marshal(map[string]any{
			"action":        string(action),
			"reason_code":   string(reasonCode),
			"justification": reason,
			"items":         items,
		})

		switch r.URL.Path {
		case "/v1/chat/completions":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"choices": []map[string]any{
					{
						"finish_reason": "stop",
						"message": map[string]any{
							"role":    "assistant",
							"content": string(decisionJSON),
						},
					},
				},
			})

		case "/v1/responses":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"status": "completed",
				"output": []map[string]any{
					{
						"type": "message",
						"role": "assistant",
						"content": []map[string]any{
							{
								"type": "output_text",
								"text": string(decisionJSON),
							},
						},
					},
				},
			})
		}
	}))
	t.Cleanup(m.server.Close)
	return m
}

func extractExpectedItemIDs(userInput string) []string {
	const openTag = "<expected_permission_items>"
	const closeTag = "</expected_permission_items>"
	_, rest, ok := strings.Cut(userInput, openTag)
	if !ok {
		return nil
	}
	block, _, ok := strings.Cut(rest, closeTag)
	if !ok {
		return nil
	}
	var ids []string
	for line := range strings.SplitSeq(block, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "- item-") {
			continue
		}
		id, _, ok := strings.Cut(strings.TrimPrefix(trimmed, "- "), ":")
		if ok && id != "" {
			ids = append(ids, id)
		}
	}
	return ids
}

func (m *e2eMockLLM) BaseURL() string {
	return m.server.URL + "/v1"
}

func (m *e2eMockLLM) SetNext(action llm.Action, reason string) {
	m.mu.Lock()
	m.nextAction = action
	m.nextReason = reason
	m.mu.Unlock()
}

func (m *e2eMockLLM) CallCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.calls
}

func (m *e2eMockLLM) LastRequest() (path, userInput string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastPath, m.lastUserInput
}

// e2eCluster holds a complete 2-replica active-active KariNoKagi deployment
// sharing one synchronized K8s store, real TLS 1.3 :8444 peer mesh, and a
// leader-elected reconciler/sweeper/notifier stack.
type e2eCluster struct {
	t          *testing.T
	ctx        context.Context
	cancel     context.CancelFunc
	clock      *e2eClock
	logBuf     *syncLogBuffer
	logger     *slog.Logger
	pki        *e2ePKI
	k8s        *syncedK8sClient
	tokens     *mockTokenReviewer
	backend    policy.Backend
	replicaA   *e2eReplica
	replicaB   *e2eReplica
	reconciler *controller.NARReconciler
	lifecycle  *controller.LifecycleManager
	sweeper    *controller.Sweeper
	dispatcher *notifier.Dispatcher
	loop       *reconcilerLoop
	httpClient *http.Client

	peerWG     sync.WaitGroup
	consumerWG sync.WaitGroup
}

type e2eClusterOptions struct {
	configureCfg func(*config.Config)
	notifierOpts []notifier.Option
	initialObjs  []client.Object
	// newPKI overrides the ephemeral 2-tier PKI minted for the cluster (default
	// newE2EPKI = ML-DSA-87). Used to exercise the :8444 negative rejection path
	// (non-ML-DSA-87 material) and the webhook legacy ECDSA override.
	newPKI func(*testing.T) *e2ePKI
	// peerRequireMLDSA87 overrides the :8444 peer certificate algorithm policy
	// (nil = default true, the CNSA 2.0 fail-closed baseline). false selects the
	// documented --peer-tls-require-mldsa87=false ECDSA P-521-only legacy mode.
	peerRequireMLDSA87 *bool
}

func newE2ECluster(t *testing.T, opts e2eClusterOptions) *e2eCluster {
	t.Helper()

	ctx, cancel := context.WithCancel(context.Background())
	clock := newE2EClock()
	logBuf := &syncLogBuffer{}
	logger := logging.NewLogger(logBuf, slog.LevelDebug)
	newPKI := opts.newPKI
	if newPKI == nil {
		newPKI = newE2EPKI
	}
	pki := newPKI(t)

	peerTokenFile := filepath.Join(t.TempDir(), "peer-token")
	if err := os.WriteFile(peerTokenFile, []byte(e2ePeerToken), 0o600); err != nil {
		t.Fatalf("write peer token file: %v", err)
	}

	// Seed default namespaces if not already provided.
	objs := append([]client.Object{}, opts.initialObjs...)
	hasAgentsNS := false
	for _, o := range objs {
		if ns, ok := o.(*corev1.Namespace); ok && ns.Name == e2eAgentNS {
			hasAgentsNS = true
		}
	}
	if !hasAgentsNS {
		objs = append(objs, &corev1.Namespace{
			ObjectMeta: metav1.ObjectMeta{
				Name: e2eAgentNS,
				Labels: map[string]string{
					"kubernetes.io/metadata.name":       e2eAgentNS,
					"karinokagi.jjgadgets.tech/enabled": "true",
				},
			},
		})
	}

	k8sClient := newSyncedK8sClient(t, clock, objs...)
	tokens := newMockTokenReviewer()
	tokens.Register(e2ePeerToken, e2eTokenIdentity{
		Namespace:      e2eControllerNS,
		ServiceAccount: e2eControllerSA,
		Audiences:      []string{config.DefaultDomainPrefix},
	})

	// Build base config to determine backend and shared settings.
	makeReplicaCfg := func(podName, publicBaseURL string) *config.Config {
		cfg := config.DefaultConfig()
		cfg.PodNamespace = e2eControllerNS
		cfg.PodName = podName
		cfg.ServiceAccountName = e2eControllerSA
		cfg.PeerCertDir = pki.dir
		cfg.WebhookCertDir = pki.dir
		cfg.PeerTokenPath = peerTokenFile
		cfg.AuthorizedSubjectsRaw = []string{e2eAgentNS + ":" + e2eAgentSA}
		cfg.PublicBaseURL = publicBaseURL
		if opts.configureCfg != nil {
			opts.configureCfg(cfg)
		}
		// Ensure PublicBaseURL points to Replica A when configured after app server starts.
		if publicBaseURL != "" && cfg.PublicBaseURL == "" {
			cfg.PublicBaseURL = publicBaseURL
		}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("validate config for %s: %v", podName, err)
		}
		return cfg
	}

	// Pre-allocate HTTP listeners so PUBLIC_BASE_URL can point to Replica A cleanly.
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen replica A: %v", err)
	}
	lnB, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = lnA.Close()
		t.Fatalf("listen replica B: %v", err)
	}
	publicURL := "http://" + lnA.Addr().String()

	cfgA := makeReplicaCfg("karinokagi-a", publicURL)
	cfgB := makeReplicaCfg("karinokagi-b", publicURL)

	backend, err := policy.NewBackend(cfgA)
	if err != nil {
		t.Fatalf("policy.NewBackend: %v", err)
	}

	var llmReviewer *llm.Reviewer
	if cfgA.ReviewMode == config.ReviewModeLLM {
		llmReviewer, err = llm.NewReviewer(cfgA, llm.WithLogger(logger))
		if err != nil {
			t.Fatalf("llm.NewReviewer: %v", err)
		}
	}

	c := &e2eCluster{
		t:          t,
		ctx:        ctx,
		cancel:     cancel,
		clock:      clock,
		logBuf:     logBuf,
		logger:     logger,
		pki:        pki,
		k8s:        k8sClient,
		tokens:     tokens,
		backend:    backend,
		httpClient: &http.Client{Timeout: 10 * time.Second},
	}

	buildReplica := func(name string, cfg *config.Config, appLn net.Listener) *e2eReplica {
		attestStore := attest.NewMemoryStore(cfg.AttestationTTL, attest.WithClock(clock.Now))
		promptStore := attest.NewPromptStore(attest.WithPromptClock(clock.Now))
		attestStore.StartJanitor(ctx, 200*time.Millisecond)
		promptStore.StartJanitor(ctx, 200*time.Millisecond)

		var reloader *peer.CertReloader
		var err error
		if opts.peerRequireMLDSA87 != nil {
			reloader, err = peer.NewCertReloaderWithPolicy(cfg.PeerCertDir, *opts.peerRequireMLDSA87, logger)
		} else {
			reloader, err = peer.NewCertReloader(cfg.PeerCertDir, logger)
		}
		if err != nil {
			t.Fatalf("%s NewCertReloader: %v", name, err)
		}
		peerAuth, err := peer.NewTokenAuthenticator(cfg, tokens, peer.WithAuthClock(clock.Now))
		if err != nil {
			t.Fatalf("%s NewTokenAuthenticator: %v", name, err)
		}
		peerSrv, err := peer.NewServer(cfg, attestStore, promptStore, peerAuth, reloader, logger)
		if err != nil {
			t.Fatalf("%s peer.NewServer: %v", name, err)
		}
		peerTLS, err := reloader.ServerTLSConfig()
		if err != nil {
			t.Fatalf("%s ServerTLSConfig: %v", name, err)
		}
		peerRawLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("%s listen peer: %v", name, err)
		}
		peerTLSListener := tls.NewListener(peerRawLn, peerTLS)
		peerHTTPSrv := &http.Server{
			Handler:           peerSrv.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
		c.peerWG.Add(1)
		go func() {
			defer c.peerWG.Done()
			_ = peerHTTPSrv.Serve(peerTLSListener)
		}()

		disc := &staticPeerDiscoverer{}
		peerCli, err := peer.NewClient(cfg, disc, reloader,
			peer.WithLocalPromptStore(promptStore),
			peer.WithLogger(logger),
		)
		if err != nil {
			t.Fatalf("%s peer.NewClient: %v", name, err)
		}

		attestor, err := identity.NewOutOfBandHookAttestor(cfg, tokens, k8sClient, k8sClient, attestStore,
			identity.WithPeerClient(peerCli),
			identity.WithLogger(logger),
			identity.WithClock(clock.Now),
		)
		if err != nil {
			t.Fatalf("%s NewOutOfBandHookAttestor: %v", name, err)
		}

		validator, err := validation.NewValidator(cfg, backend, k8sClient)
		if err != nil {
			t.Fatalf("%s NewValidator: %v", name, err)
		}

		coord, err := human.NewCoordinator(cfg, k8sClient, peerCli,
			human.WithLogger(logger),
			human.WithClock(clock.Now),
		)
		if err != nil {
			t.Fatalf("%s human.NewCoordinator: %v", name, err)
		}

		lm, err := controller.NewLifecycleManager(cfg, k8sClient, backend,
			controller.WithLogger(logger),
			controller.WithClock(clock.Now),
			controller.WithPromptCleaner(peerCli),
		)
		if err != nil {
			t.Fatalf("%s NewLifecycleManager: %v", name, err)
		}

		watcher := mcpserver.NewClientNARWatcher(k8sClient, mcpserver.WithPollInterval(time.Hour))
		k8sClient.RegisterWatcher(watcher)

		mcpSrv, err := mcpserver.NewServer(mcpserver.Dependencies{
			Config:                   cfg,
			K8sClient:                k8sClient,
			Resolver:                 attestor,
			Validator:                validator,
			LLMReviewer:              llmReviewer,
			PromptStore:              promptStore,
			PromptCleaner:            peerCli,
			Revoker:                  lm,
			Watcher:                  watcher,
			HumanEscalationAvailable: cfg.HasHumanNotifier(),
			Logger:                   logger,
			Clock:                    clock.Now,
			PolicyApplyTimeout:       10 * time.Second,
			ProgressInterval:         250 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("%s mcpserver.NewServer: %v", name, err)
		}

		mutator, err := admission.NewPodMutator(cfg, logger)
		if err != nil {
			t.Fatalf("%s NewPodMutator: %v", name, err)
		}
		webhookMux := http.NewServeMux()
		webhookMux.Handle("/mutate-pod", admission.NewHTTPHandler(mutator, logger))
		// The :8443 webhook serves its OWN isolated serving certificate (ADR 0013
		// split PKI) with TLS 1.3 minimum and NO key-algorithm restriction, mirroring
		// cmd/karinokagi buildWebhookServer so kube-apiserver negotiates cleanly on
		// both K8s 1.38 (ML-DSA-87) and K8s<=1.37 (ECDSA P-521 legacy override).
		webhookPair, wlErr := tls.LoadX509KeyPair(
			filepath.Join(cfg.WebhookCertDir, "tls.crt"),
			filepath.Join(cfg.WebhookCertDir, "tls.key"),
		)
		if wlErr != nil {
			t.Fatalf("%s load webhook TLS keypair: %v", name, wlErr)
		}
		webhookSrv := httptest.NewUnstartedServer(webhookMux)
		webhookSrv.TLS = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{webhookPair},
		}
		webhookSrv.StartTLS()

		appMux := http.NewServeMux()
		appMux.Handle("/api/v1/attest", attestor.AttestHandler())
		mcpSrv.RegisterRoutes(appMux)
		coord.RegisterRoutes(appMux)
		appSrv := &httptest.Server{
			Listener: appLn,
			Config:   &http.Server{Handler: appMux, ReadHeaderTimeout: 5 * time.Second},
		}
		appSrv.Start()

		return &e2eReplica{
			name:          name,
			cfg:           cfg,
			attestStore:   attestStore,
			promptStore:   promptStore,
			certReloader:  reloader,
			peerAuth:      peerAuth,
			peerServer:    peerSrv,
			peerClient:    peerCli,
			discoverer:    disc,
			attestor:      attestor,
			coordinator:   coord,
			mcpSrv:        mcpSrv,
			watcher:       watcher,
			mutator:       mutator,
			appServer:     appSrv,
			webhookServer: webhookSrv,
			peerListener:  peerTLSListener,
			peerHTTP:      peerHTTPSrv,
			peerAddr:      peerRawLn.Addr().String(),
		}
	}

	repA := buildReplica("replica-a", cfgA, lnA)
	repB := buildReplica("replica-b", cfgB, lnB)
	c.replicaA = repA
	c.replicaB = repB

	// Wire symmetric active-active peer mesh: A discovers B, B discovers A.
	repA.discoverer.Set(repB.peerAddr)
	repB.discoverer.Set(repA.peerAddr)

	// Leader-elected subsystem runs on Replica A's config & coordinator.
	nOpts := append([]notifier.Option{notifier.WithLogger(logger)}, opts.notifierOpts...)
	dispatcher, err := notifier.NewDispatcherFromConfig(cfgA, repA.coordinator, nOpts...)
	if err != nil {
		t.Fatalf("NewDispatcherFromConfig: %v", err)
	}
	if dispatcher.HasProviders() != cfgA.HasHumanNotifier() {
		t.Fatalf("dispatcher.HasProviders()=%v != cfgA.HasHumanNotifier()=%v", dispatcher.HasProviders(), cfgA.HasHumanNotifier())
	}
	c.dispatcher = dispatcher

	// Wire human.Coordinator observers on BOTH replicas (mirroring cmd/karinokagi)
	// with independent bounded timeouts so one slow sibling cannot starve UpdateAll.
	registerObservers := func(rep *e2eReplica) {
		rep.coordinator.RegisterObserver(func(obsCtx context.Context, nar *v1alpha1.NetworkAccessRequest) {
			baseCtx := context.WithoutCancel(obsCtx)
			promptCtx, cancelPrompt := context.WithTimeout(baseCtx, 5*time.Second)
			rep.peerClient.DeletePromptAll(promptCtx, nar.UID)
			cancelPrompt()

			notifyCtx, cancelNotify := context.WithTimeout(baseCtx, 5*time.Second)
			_ = dispatcher.UpdateAll(notifyCtx, nar)
			cancelNotify()
		})
	}
	registerObservers(repA)
	registerObservers(repB)

	reconciler, err := controller.NewNARReconciler(cfgA, k8sClient, backend,
		controller.WithLogger(logger),
		controller.WithClock(clock.Now),
		controller.WithNotifier(dispatcher),
		controller.WithPromptCleaner(repA.peerClient),
	)
	if err != nil {
		t.Fatalf("NewNARReconciler: %v", err)
	}
	c.reconciler = reconciler

	leaderLifecycle, err := controller.NewLifecycleManager(cfgA, k8sClient, backend,
		controller.WithLogger(logger),
		controller.WithClock(clock.Now),
		controller.WithNotifier(dispatcher),
		controller.WithPromptCleaner(repA.peerClient),
	)
	if err != nil {
		t.Fatalf("NewLifecycleManager: %v", err)
	}
	c.lifecycle = leaderLifecycle

	sweeper, err := controller.NewSweeper(cfgA, k8sClient, backend, reconciler,
		controller.WithLogger(logger),
		controller.WithClock(clock.Now),
		controller.WithSweepInterval(time.Hour), // driven explicitly on clock advances
	)
	if err != nil {
		t.Fatalf("NewSweeper: %v", err)
	}
	c.sweeper = sweeper

	loop := newReconcilerLoop(reconciler)
	c.loop = loop
	k8sClient.SetEnqueuer(loop.Enqueue)
	loop.Start(ctx)

	if dispatcher.HasProviders() {
		c.consumerWG.Add(1)
		go func() {
			defer c.consumerWG.Done()
			_ = dispatcher.RunConsumers(ctx)
		}()
	}

	t.Cleanup(func() {
		cancel()
		c.consumerWG.Wait()
		loop.Wait()
		c.httpClient.CloseIdleConnections()
		repA.appServer.CloseClientConnections()
		repB.appServer.CloseClientConnections()
		repA.appServer.Close()
		repB.appServer.Close()
		repA.webhookServer.Close()
		repB.webhookServer.Close()
		_ = repA.peerHTTP.Close()
		_ = repB.peerHTTP.Close()
		c.peerWG.Wait()
	})

	return c
}

// RegisterEnrolledPod persists a Running enrolled Pod into the shared K8s store
// and registers its projected ServiceAccount bearer token in TokenReview.
func (c *e2eCluster) RegisterEnrolledPod(name, token string, podID string) *corev1.Pod {
	c.t.Helper()
	if podID == "" {
		podID = mustUUIDv4()
	}
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      name,
			Namespace: e2eAgentNS,
			UID:       types.UID(mustUUIDv4()),
			Labels: map[string]string{
				"karinokagi.jjgadgets.tech/enrolled": "true",
				"karinokagi.jjgadgets.tech/pod-id":   podID,
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: e2eAgentSA,
			Containers:         []corev1.Container{{Name: "agent", Image: "ghcr.io/example/agent:latest"}},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	if err := c.k8s.Create(context.Background(), pod); err != nil {
		c.t.Fatalf("create pod %s: %v", name, err)
	}
	c.tokens.Register(token, e2eTokenIdentity{
		Namespace:      e2eAgentNS,
		ServiceAccount: e2eAgentSA,
		PodName:        pod.Name,
		PodUID:         pod.UID,
		Audiences:      []string{config.DefaultDomainPrefix},
	})
	return pod
}

// Attest calls POST /api/v1/attest on the specified replica and returns the attestation ID.
func (c *e2eCluster) Attest(rep *e2eReplica, bearerToken, sessionID, toolName string, toolInput map[string]any, userPrompt string) string {
	c.t.Helper()
	rawInput, err := json.Marshal(toolInput)
	if err != nil {
		c.t.Fatalf("marshal tool_input: %v", err)
	}
	body, err := json.Marshal(identity.AttestRequest{
		ToolName:   toolName,
		ToolInput:  rawInput,
		SessionID:  sessionID,
		UserPrompt: userPrompt,
	})
	if err != nil {
		c.t.Fatalf("marshal attest request: %v", err)
	}

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rep.appServer.URL+"/api/v1/attest", bytes.NewReader(body))
	if err != nil {
		c.t.Fatalf("build attest request: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+bearerToken)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		c.t.Fatalf("POST /api/v1/attest on %s: %v", rep.name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("POST /api/v1/attest on %s returned HTTP %d: %s", rep.name, resp.StatusCode, string(respBytes))
	}
	var out identity.AttestResponse
	if err := json.Unmarshal(respBytes, &out); err != nil {
		c.t.Fatalf("decode attest response: %v", err)
	}
	if out.AttestationID == "" {
		c.t.Fatal("empty attestation_id returned")
	}
	return out.AttestationID
}

// ConnectMCP connects a real Streamable-HTTP MCP client to rep's /mcp endpoint.
func (c *e2eCluster) ConnectMCP(rep *e2eReplica) *mcp.ClientSession {
	c.t.Helper()
	cli := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0.0"}, nil)
	transport := &mcp.StreamableClientTransport{
		Endpoint:             rep.appServer.URL + mcpserver.PathMCP,
		DisableStandaloneSSE: true,
	}
	sess, err := cli.Connect(c.ctx, transport, nil)
	if err != nil {
		c.t.Fatalf("connect MCP client to %s: %v", rep.name, err)
	}
	c.t.Cleanup(func() { _ = sess.Close() })
	return sess
}

type mcpCallOutcome struct {
	res *mcp.CallToolResult
	err error
}

// callMCPToolAsync executes CallTool in a goroutine without ever calling testing.T
// methods from the background goroutine.
func callMCPToolAsync(ctx context.Context, sess *mcp.ClientSession, toolName string, rawArgs json.RawMessage) <-chan mcpCallOutcome {
	ch := make(chan mcpCallOutcome, 1)
	go func() {
		res, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name:      toolName,
			Arguments: rawArgs,
		})
		ch <- mcpCallOutcome{res: res, err: err}
	}()
	return ch
}

// CallMCPToolRaw invokes a tool on sess with exact JSON arguments.
func callMCPToolRaw(t *testing.T, ctx context.Context, sess *mcp.ClientSession, toolName string, rawArgs json.RawMessage) *mcp.CallToolResult {
	t.Helper()
	res, err := sess.CallTool(ctx, &mcp.CallToolParams{
		Name:      toolName,
		Arguments: rawArgs,
	})
	if err != nil {
		t.Fatalf("CallTool(%s) transport error: %v", toolName, err)
	}
	return res
}

func decodeToolResultJSON[T any](t *testing.T, res *mcp.CallToolResult) T {
	t.Helper()
	var zero T
	if res == nil {
		t.Fatal("CallToolResult is nil")
	}
	if res.IsError {
		t.Fatalf("expected non-error CallToolResult, got error: %s", extractMCPText(t, res))
	}
	txt := extractMCPText(t, res)
	var out T
	if err := json.Unmarshal([]byte(txt), &out); err != nil {
		t.Fatalf("unmarshal tool result %q into %T: %v", txt, zero, err)
	}
	return out
}

func extractMCPText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res == nil || len(res.Content) == 0 {
		t.Fatal("empty CallToolResult content")
	}
	tc, ok := res.Content[0].(*mcp.TextContent)
	if !ok {
		t.Fatalf("expected *mcp.TextContent, got %T", res.Content[0])
	}
	return tc.Text
}

// AdvanceAndSweep advances the shared deterministic clock and runs the real
// leader Sweeper immediately.
func (c *e2eCluster) AdvanceAndSweep(d time.Duration) {
	c.t.Helper()
	c.clock.Advance(d)
	if err := c.sweeper.SweepOnce(context.Background()); err != nil {
		c.t.Fatalf("sweeper.SweepOnce after +%v: %v", d, err)
	}
}

// AssertNoSecretOrPromptLeakage verifies that NONE of the sensitive strings
// (user_prompt values, bearer/peer/callback/bot tokens, webhook/LLM secrets)
// appear in captured JSON slog output OR in any persisted NetworkAccessRequest CR.
func (c *e2eCluster) AssertNoSecretOrPromptLeakage(forbidden ...string) {
	c.t.Helper()

	logs := c.logBuf.String()
	if strings.TrimSpace(logs) == "" {
		c.t.Fatal("expected non-empty structured JSON slog output for leakage audit")
	}
	for i, line := range strings.Split(strings.TrimSpace(logs), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var parsed map[string]any
		if err := json.Unmarshal([]byte(line), &parsed); err != nil {
			c.t.Errorf("log line %d is not valid structured JSON: %v (%s)", i+1, err, line)
		}
	}

	alwaysForbidden := append([]string{e2ePeerToken, e2ePodAToken, e2ePodBToken}, forbidden...)
	for _, secret := range alwaysForbidden {
		if secret == "" {
			continue
		}
		if strings.Contains(logs, secret) {
			c.t.Errorf("SECURITY VIOLATION: sensitive value %q leaked into structured slog output", secret)
		}
	}

	var nars v1alpha1.NetworkAccessRequestList
	if err := c.k8s.List(context.Background(), &nars); err != nil {
		c.t.Fatalf("list NARs for leakage audit: %v", err)
	}
	narJSON, err := json.Marshal(nars)
	if err != nil {
		c.t.Fatalf("marshal NARs for leakage audit: %v", err)
	}
	for _, secret := range alwaysForbidden {
		if secret == "" {
			continue
		}
		if strings.Contains(string(narJSON), secret) {
			c.t.Errorf("SECURITY VIOLATION: sensitive value %q leaked into NetworkAccessRequest CR JSON", secret)
		}
	}
}

// waitForCondition polls fn until it returns true or timeout elapses.
func waitForCondition(t *testing.T, timeout time.Duration, desc string, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if fn() {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("timed out after %v waiting for %s", timeout, desc)
		}
		<-ticker.C
	}
}

// invokeMutatePodHTTPS sends a real AdmissionReview POST /mutate-pod over TLS 1.3
// verified against the 2-tier ML-DSA-87 CA (or the parameterized ECDSA legacy CA) and applies the returned RFC 6902 JSONPatch.
func (c *e2eCluster) invokeMutatePodHTTPS(rep *e2eReplica, pod *corev1.Pod) *corev1.Pod {
	c.t.Helper()
	rawPod, err := json.Marshal(pod)
	if err != nil {
		c.t.Fatalf("marshal pod: %v", err)
	}
	review := admissionv1.AdmissionReview{
		TypeMeta: metav1.TypeMeta{
			APIVersion: admissionv1.SchemeGroupVersion.String(),
			Kind:       "AdmissionReview",
		},
		Request: &admissionv1.AdmissionRequest{
			UID:       types.UID(mustUUIDv4()),
			Kind:      metav1.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"},
			Resource:  metav1.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"},
			Namespace: pod.Namespace,
			Name:      pod.Name,
			Operation: admissionv1.Create,
			Object:    runtime.RawExtension{Raw: rawPod},
		},
	}
	reqBytes, err := json.Marshal(review)
	if err != nil {
		c.t.Fatalf("marshal AdmissionReview: %v", err)
	}

	// Verify TLS 1.3 against the DNS-SAN-only leaf cert using ServerName.
	tlsClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    c.pki.caPool,
				ServerName: "karinokagi.karinokagi.svc",
			},
		},
	}
	defer tlsClient.CloseIdleConnections()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, rep.webhookServer.URL+"/mutate-pod", bytes.NewReader(reqBytes))
	if err != nil {
		c.t.Fatalf("build /mutate-pod request: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := tlsClient.Do(req)
	if err != nil {
		c.t.Fatalf("POST /mutate-pod over TLS 1.3: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		c.t.Fatalf("expected TLS 1.3 on /mutate-pod, got %v", resp.TLS)
	}
	if len(resp.TLS.PeerCertificates) == 0 || len(resp.TLS.PeerCertificates[0].IPAddresses) != 0 {
		c.t.Fatalf("expected DNS-SAN-only serving certificate (zero IP SANs), got %+v", resp.TLS.PeerCertificates)
	}
	respBytes, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK {
		c.t.Fatalf("POST /mutate-pod returned HTTP %d: %s", resp.StatusCode, string(respBytes))
	}

	var out admissionv1.AdmissionReview
	if err := json.Unmarshal(respBytes, &out); err != nil {
		c.t.Fatalf("unmarshal AdmissionReview response: %v", err)
	}
	if out.Response == nil || !out.Response.Allowed {
		c.t.Fatalf("expected /mutate-pod Allowed=true, got %+v", out.Response)
	}
	if out.Response.PatchType == nil || *out.Response.PatchType != admissionv1.PatchTypeJSONPatch {
		c.t.Fatalf("expected JSONPatch, got %v", out.Response.PatchType)
	}

	patch, err := jsonpatch.DecodePatch(out.Response.Patch)
	if err != nil {
		c.t.Fatalf("decode JSONPatch: %v", err)
	}
	patchedRaw, err := patch.Apply(rawPod)
	if err != nil {
		c.t.Fatalf("apply JSONPatch: %v", err)
	}
	var mutated corev1.Pod
	if err := json.Unmarshal(patchedRaw, &mutated); err != nil {
		c.t.Fatalf("unmarshal mutated pod: %v", err)
	}
	return &mutated
}

// renderHelmVAPManifest renders the cluster-wide ValidatingAdmissionPolicy and
// Binding from deploy/helm using helm template.
func renderHelmVAPManifest(t *testing.T) []byte {
	t.Helper()
	helmBin, err := exec.LookPath("helm")
	if err != nil {
		t.Fatalf("helm binary not found in PATH (run via 'mise run e2e'): %v", err)
	}
	chartDir := filepath.Join("..", "..", "deploy", "helm")
	cmd := exec.CommandContext(t.Context(), helmBin, //nolint:gosec // helm resolved via LookPath
		"template", "karinokagi", chartDir,
		"--namespace", "karinokagi",
		"--show-only", "templates/validatingadmissionpolicy.yaml",
	)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("helm template VAP failed (ensure 'mise run helm-lint' has built dependencies): %v\nstderr:\n%s", err, stderr.String())
	}
	return stdout.Bytes()
}

// compileRepoVAPEvaluator renders and compiles the real CEL rules from
// deploy/helm/templates/validatingadmissionpolicy.yaml using k8s.io/apiserver's CEL compiler.
func compileRepoVAPEvaluator(t *testing.T) plugincel.ConditionEvaluator {
	t.Helper()
	data := renderHelmVAPManifest(t)

	var policyObj *admissionregistrationv1.ValidatingAdmissionPolicy
	dec := k8syaml.NewYAMLOrJSONDecoder(bytes.NewReader(data), 4096)
	for {
		var raw runtime.RawExtension
		if err := dec.Decode(&raw); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			t.Fatalf("decode VAP YAML: %v", err)
		}
		if len(bytes.TrimSpace(raw.Raw)) == 0 {
			continue
		}
		var meta metav1.TypeMeta
		if err := k8syaml.Unmarshal(raw.Raw, &meta); err != nil {
			t.Fatalf("unmarshal TypeMeta: %v", err)
		}
		if meta.Kind == "ValidatingAdmissionPolicy" {
			var p admissionregistrationv1.ValidatingAdmissionPolicy
			if err := k8syaml.Unmarshal(raw.Raw, &p); err != nil {
				t.Fatalf("unmarshal ValidatingAdmissionPolicy: %v", err)
			}
			policyObj = &p
		}
	}
	if policyObj == nil || len(policyObj.Spec.Validations) == 0 {
		t.Fatal("ValidatingAdmissionPolicy validations not found in rendered deploy/helm chart")
	}

	exprs := make([]plugincel.ExpressionAccessor, 0, len(policyObj.Spec.Validations))
	for i, v := range policyObj.Spec.Validations {
		exprs = append(exprs, &matchconditions.MatchCondition{
			Name:       fmt.Sprintf("vap-rule-%d", i),
			Expression: v.Expression,
		})
	}

	envSet := environment.MustBaseEnvSet(environment.DefaultCompatibilityVersion())
	compiler := plugincel.NewConditionCompiler(envSet)
	eval := compiler.CompileCondition(
		exprs,
		plugincel.OptionalVariableDeclarations{HasParams: false, HasAuthorizer: false},
		environment.NewExpressions,
	)
	if errs := eval.CompilationErrors(); len(errs) > 0 {
		t.Fatalf("VAP CEL compilation errors: %v", errs)
	}
	return eval
}

func evalVAPRules(
	t *testing.T,
	eval plugincel.ConditionEvaluator,
	op k8sadmission.Operation,
	subresource string,
	obj, oldObj *corev1.Pod,
	ns *corev1.Namespace,
) (bool, []string) {
	t.Helper()
	scheme := runtime.NewScheme()
	if err := corev1.AddToScheme(scheme); err != nil {
		t.Fatalf("corev1.AddToScheme: %v", err)
	}

	gvk := schema.GroupVersionKind{Group: "", Version: "v1", Kind: "Pod"}
	gvr := schema.GroupVersionResource{Group: "", Version: "v1", Resource: "pods"}

	var rtObj, rtOld runtime.Object
	if obj != nil {
		rtObj = obj.DeepCopy()
	}
	if oldObj != nil {
		rtOld = oldObj.DeepCopy()
	}
	attr := k8sadmission.NewAttributesRecord(
		rtObj, rtOld, gvk, ns.Name, obj.Name, gvr, subresource, op, nil, false,
		&user.DefaultInfo{Name: "system:admin"},
	)
	versionedAttr, err := k8sadmission.NewVersionedAttributes(attr, gvk, k8sadmission.NewObjectInterfacesFromScheme(scheme))
	if err != nil {
		t.Fatalf("NewVersionedAttributes: %v", err)
	}
	admReq := plugincel.CreateAdmissionRequest(
		versionedAttr,
		metav1.GroupVersionResource{Group: gvr.Group, Version: gvr.Version, Resource: gvr.Resource},
		metav1.GroupVersionKind{Group: gvk.Group, Version: gvk.Version, Kind: gvk.Kind},
	)
	results, budget, err := eval.ForInput(
		context.Background(),
		versionedAttr,
		admReq,
		plugincel.OptionalVariableBindings{},
		ns,
		apiservercel.RuntimeCELCostBudget,
	)
	if err != nil {
		t.Fatalf("VAP CEL ForInput error: %v", err)
	}
	if budget < 0 {
		t.Fatalf("VAP CEL budget exhausted: %d", budget)
	}

	allowed := true
	var failures []string
	for i, r := range results {
		if r.Error != nil {
			t.Fatalf("VAP rule[%d] runtime error: %v", i, r.Error)
		}
		passed, ok := r.EvalResult.Value().(bool)
		if !ok {
			t.Fatalf("VAP rule[%d] non-bool result %T", i, r.EvalResult.Value())
		}
		if !passed {
			allowed = false
			failures = append(failures, fmt.Sprintf("rule[%d] denied", i))
		}
	}
	return allowed, failures
}

func mustUUIDv4() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(fmt.Sprintf("crypto/rand failed: %v", err))
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func marshalArgsWithAttestID(t *testing.T, args map[string]any, attestID string) json.RawMessage {
	t.Helper()
	cloned := make(map[string]any, len(args)+1)
	for k, v := range args {
		cloned[k] = v
	}
	if attestID != "" {
		cloned[attest.AttestationIDField] = attestID
	}
	raw, err := json.Marshal(cloned)
	if err != nil {
		t.Fatalf("marshal MCP args: %v", err)
	}
	return raw
}
