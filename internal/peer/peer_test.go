package peer_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	discoveryv1 "k8s.io/api/discovery/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

type fakeTokenReviewer struct {
	mu       sync.Mutex
	calls    int
	handler  func(ctx context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error)
	lastSeen string
}

func (f *fakeTokenReviewer) Create(ctx context.Context, tr *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	f.mu.Lock()
	f.calls++
	f.lastSeen = tr.Spec.Token
	h := f.handler
	f.mu.Unlock()
	if h != nil {
		return h(ctx, tr)
	}
	return &authenticationv1.TokenReview{}, nil
}

func (f *fakeTokenReviewer) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

func makeFakeJWT(t *testing.T, exp any) string {
	t.Helper()
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payload, err := json.Marshal(map[string]any{"sub": "system:serviceaccount:karinokagi:karinokagi", "exp": exp})
	if err != nil {
		t.Fatalf("marshal jwt: %v", err)
	}
	return hdr + "." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

// testKeyAlgorithm selects the key algorithm minted by the ephemeral test PKI
// helpers. testKeyMLDSA87 is the production CNSA 2.0 default for the :8444
// peer PKI (ADR 0013); the ECDSA variants exercise the explicit
// --peer-tls-require-mldsa87=false legacy override and negative rejection.
type testKeyAlgorithm int

const (
	testKeyMLDSA87 testKeyAlgorithm = iota
	testKeyECDSAP521
	testKeyECDSAP256
)

func (a testKeyAlgorithm) String() string {
	switch a {
	case testKeyMLDSA87:
		return "ML-DSA-87"
	case testKeyECDSAP521:
		return "ECDSA-P-521"
	case testKeyECDSAP256:
		return "ECDSA-P-256"
	}
	return "unknown"
}

type testPKI struct {
	dir     string
	caAlg   testKeyAlgorithm
	leafAlg testKeyAlgorithm
	caCert  *x509.Certificate
	caKey   crypto.Signer
	caPEM   []byte
	serials int64
}

func newTestPKI(t *testing.T) *testPKI {
	t.Helper()
	return newTestPKIInDir(t, t.TempDir())
}

// newTestPKIInDir mints the production-default ML-DSA-87 2-tier PKI into dir.
func newTestPKIInDir(t *testing.T, dir string) *testPKI {
	t.Helper()
	return newTestPKIWithAlgorithms(t, dir, testKeyMLDSA87, testKeyMLDSA87)
}

// newTestPKIWithAlgorithms mints a 2-tier PKI with the requested CA and leaf
// key algorithms into dir, using atomic tmp+rename writes that mirror
// cert-manager Secret updates.
func newTestPKIWithAlgorithms(t *testing.T, dir string, caAlg, leafAlg testKeyAlgorithm) *testPKI {
	t.Helper()
	p := &testPKI{dir: dir, caAlg: caAlg, leafAlg: leafAlg, serials: 10}
	p.rotateCA(t, "karinokagi-test-ca-1")
	// DNS-SAN-only leaf cert (zero IP SANs), matching deploy/helm cert-manager output.
	p.writeLeaf(t, "karinokagi-peer.karinokagi.svc")
	return p
}

// generateTestSigner mints a private key for the requested algorithm.
func generateTestSigner(t *testing.T, alg testKeyAlgorithm) crypto.Signer {
	t.Helper()
	switch alg {
	case testKeyMLDSA87:
		sk, err := mldsa.GenerateKey(mldsa.MLDSA87())
		if err != nil {
			t.Fatalf("generate %s key: %v", alg, err)
		}
		return sk
	case testKeyECDSAP521, testKeyECDSAP256:
		curve := elliptic.P256()
		if alg == testKeyECDSAP521 {
			curve = elliptic.P521()
		}
		sk, err := ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			t.Fatalf("generate %s key: %v", alg, err)
		}
		return sk
	}
	t.Fatalf("unknown test key algorithm %d", int(alg))
	return nil
}

// marshalTestKeyPEM encodes a test private key the way cert-manager mounts it:
// ML-DSA keys as PKCS#8 "PRIVATE KEY", ECDSA keys as SEC1 "EC PRIVATE KEY".
func marshalTestKeyPEM(t *testing.T, sk crypto.Signer) []byte {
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
	t.Fatalf("unsupported test key type %T", sk)
	return nil
}

func (p *testPKI) rotateCA(t *testing.T, cn string) {
	t.Helper()
	p.serials++
	caKey := generateTestSigner(t, p.caAlg)
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(p.serials),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatalf("create ca cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse ca cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	caPath := filepath.Join(p.dir, "ca.crt")
	tmpPath := caPath + ".tmp"
	if err := os.WriteFile(tmpPath, caPEM, 0o600); err != nil {
		t.Fatalf("write ca.crt.tmp: %v", err)
	}
	if err := os.Rename(tmpPath, caPath); err != nil {
		t.Fatalf("rename ca.crt: %v", err)
	}
	future := time.Now().Add(time.Duration(p.serials) * time.Second)
	_ = os.Chtimes(caPath, future, future)

	p.caCert = caCert
	p.caKey = caKey
	p.caPEM = caPEM
}

// writeLeaf mints a DNS-SAN-only certificate (no IP SANs) to match production cert-manager.
func (p *testPKI) writeLeaf(t *testing.T, dnsNames ...string) *big.Int {
	t.Helper()
	p.serials++
	serial := big.NewInt(p.serials)
	leafKey := generateTestSigner(t, p.leafAlg)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: dnsNames[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     dnsNames,
		IPAddresses:  nil,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, leafKey.Public(), p.caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyPEM := marshalTestKeyPEM(t, leafKey)

	certPath := filepath.Join(p.dir, "tls.crt")
	keyPath := filepath.Join(p.dir, "tls.key")
	if err := os.WriteFile(certPath+".tmp", certPEM, 0o600); err != nil {
		t.Fatalf("write tls.crt.tmp: %v", err)
	}
	if err := os.Rename(certPath+".tmp", certPath); err != nil {
		t.Fatalf("rename tls.crt: %v", err)
	}
	if err := os.WriteFile(keyPath+".tmp", keyPEM, 0o600); err != nil {
		t.Fatalf("write tls.key.tmp: %v", err)
	}
	if err := os.Rename(keyPath+".tmp", keyPath); err != nil {
		t.Fatalf("rename tls.key: %v", err)
	}
	future := time.Now().Add(time.Duration(p.serials) * time.Second)
	_ = os.Chtimes(certPath, future, future)
	_ = os.Chtimes(keyPath, future, future)
	return serial
}

func testPeerConfig(certDir, tokenPath string) *config.Config {
	cfg := config.DefaultConfig()
	cfg.PodNamespace = "karinokagi"
	cfg.PodName = "karinokagi-0"
	cfg.ServiceAccountName = "karinokagi"
	cfg.PeerListenAddr = ":8444"
	cfg.PeerCertDir = certDir
	cfg.PeerTokenPath = tokenPath
	cfg.PeerHeadlessService = "karinokagi-peer"
	cfg.AllowedAudiences = []string{config.DefaultDomainPrefix}
	return cfg
}

func TestEndpointSliceDiscoveryAndSSRFBlock(t *testing.T) {
	t.Parallel()

	scheme := runtime.NewScheme()
	if err := discoveryv1.AddToScheme(scheme); err != nil {
		t.Fatalf("add scheme: %v", err)
	}

	readyTrue := true
	readyFalse := false
	port8444 := int32(8444)
	portName := "peer"

	endpointSlices := []runtime.Object{
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "karinokagi-peer-abc",
				Namespace: "karinokagi",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "karinokagi-peer"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Ports:       []discoveryv1.EndpointPort{{Name: &portName, Port: &port8444}},
			Endpoints: []discoveryv1.Endpoint{
				{
					Addresses:  []string{"10.0.0.1"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "karinokagi-0"}, // self by name
				},
				{
					Addresses:  []string{"10.0.0.2"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "karinokagi-1"},
				},
				{
					Addresses:  []string{"10.0.0.3"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyFalse}, // unready
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "karinokagi-2"},
				},
				{
					Addresses:  []string{"10.0.0.4"},
					Conditions: discoveryv1.EndpointConditions{Ready: nil}, // unknown -> fail closed
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "karinokagi-3"},
				},
				{
					Addresses:  []string{"10.0.0.5"}, // self by IP
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "other-name"},
				},
				{
					// Unsafe SSRF targets: loopback, IMDS link-local, unspecified, multicast.
					Addresses:  []string{"127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "evil-pod"},
				},
			},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "karinokagi-peer-v6",
				Namespace: "karinokagi",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "karinokagi-peer"},
			},
			AddressType: discoveryv1.AddressTypeIPv6,
			Ports:       []discoveryv1.EndpointPort{{Name: &portName, Port: &port8444}},
			Endpoints: []discoveryv1.Endpoint{
				{
					Addresses:  []string{"fd00::2", "::1", "fe80::1", "ff02::1"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
					TargetRef:  &corev1.ObjectReference{Kind: "Pod", Namespace: "karinokagi", Name: "karinokagi-1"},
				},
			},
		},
		&discoveryv1.EndpointSlice{
			ObjectMeta: metav1.ObjectMeta{
				Name:      "other-svc-slice",
				Namespace: "karinokagi",
				Labels:    map[string]string{discoveryv1.LabelServiceName: "other-svc"},
			},
			AddressType: discoveryv1.AddressTypeIPv4,
			Endpoints: []discoveryv1.Endpoint{
				{
					Addresses:  []string{"10.0.0.99"},
					Conditions: discoveryv1.EndpointConditions{Ready: &readyTrue},
				},
			},
		},
	}

	fakeClient := fake.NewClientBuilder().WithScheme(scheme).WithRuntimeObjects(endpointSlices...).Build()
	cfg := testPeerConfig("", "")
	disc := peer.NewEndpointSliceDiscoverer(fakeClient, cfg, peer.WithSelfIPs("10.0.0.5"))

	peers, err := disc.Discover(context.Background())
	if err != nil {
		t.Fatalf("Discover failed: %v", err)
	}
	want := []string{"10.0.0.2:8444", "[fd00::2]:8444"}
	if !slices.Equal(peers, want) {
		t.Fatalf("Discover = %v, want %v", peers, want)
	}
}

func TestDynamicTLSRotationCARotationAndDNSSANOnly(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	reloader, err := peer.NewCertReloader(pki.dir, logging.NewLogger(&bytes.Buffer{}, slog.LevelError))
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	srvTLS, err := reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if srvTLS.MinVersion != tls.VersionTLS13 {
		t.Fatalf("server MinVersion = %#x, want TLS 1.3 (%#x)", srvTLS.MinVersion, tls.VersionTLS13)
	}

	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts.TLS = srvTLS
	ts.StartTLS()
	defer ts.Close()

	// 1. Verify TLS 1.2 client is rejected.
	cliTLS12, err := reloader.ClientTLSConfig("karinokagi-peer.karinokagi.svc")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	cliTLS12.MinVersion = tls.VersionTLS12
	cliTLS12.MaxVersion = tls.VersionTLS12
	if conn12, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS12); err == nil {
		_ = conn12.Close()
		t.Fatal("expected TLS 1.2 handshake to be rejected")
	}

	// 2. Verify wrong ServerName fails closed against DNS-SAN-only cert.
	wrongNameTLS, err := reloader.ClientTLSConfig("wrong-service.other-ns.svc")
	if err != nil {
		t.Fatalf("ClientTLSConfig wrong name: %v", err)
	}
	if connWrong, err := tls.Dial("tcp", ts.Listener.Addr().String(), wrongNameTLS); err == nil {
		_ = connWrong.Close()
		t.Fatal("expected wrong ServerName handshake to fail closed")
	}

	// 3. Verify untrusted CA fails closed.
	untrustedPKI := newTestPKI(t)
	untrustedReloader, err := peer.NewCertReloader(untrustedPKI.dir, logging.NewLogger(&bytes.Buffer{}, slog.LevelError))
	if err != nil {
		t.Fatalf("untrusted reloader: %v", err)
	}
	untrustedTLS, err := untrustedReloader.ClientTLSConfig("karinokagi-peer.karinokagi.svc")
	if err != nil {
		t.Fatalf("untrusted ClientTLSConfig: %v", err)
	}
	if connUntrusted, err := tls.Dial("tcp", ts.Listener.Addr().String(), untrustedTLS); err == nil {
		_ = connUntrusted.Close()
		t.Fatal("expected untrusted CA handshake to fail closed")
	}

	// 4. Dialing 127.0.0.1:<port> succeeds against DNS-SAN-only cert when ServerName matches.
	cliTLS, err := reloader.ClientTLSConfig("karinokagi-peer.karinokagi.svc")
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	conn1, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("TLS 1.3 dial 1 against DNS-SAN-only cert failed: %v", err)
	}
	serial1 := conn1.ConnectionState().PeerCertificates[0].SerialNumber
	_ = conn1.Close()

	// 5. Rotate leaf cert on disk without restarting server.
	expectedSerial2 := pki.writeLeaf(t, "karinokagi-peer.karinokagi.svc")
	conn2, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("TLS 1.3 dial 2 after leaf rotation failed: %v", err)
	}
	serial2 := conn2.ConnectionState().PeerCertificates[0].SerialNumber
	_ = conn2.Close()
	if serial1.Cmp(serial2) == 0 || serial2.Cmp(expectedSerial2) != 0 {
		t.Fatalf("expected rotated serial %s, got before=%s after=%s", expectedSerial2, serial1, serial2)
	}

	// 6. Rotate ca.crt + leaf signed by brand-new CA2 -> hot-reloads cleanly in ClientTLSConfig!
	pki.rotateCA(t, "karinokagi-test-ca-2")
	expectedSerial3 := pki.writeLeaf(t, "karinokagi-peer.karinokagi.svc")

	// Old cached client TLS config (CA1) must now fail against CA2-signed leaf!
	if connOldCA, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS); err == nil {
		_ = connOldCA.Close()
		t.Fatal("expected old CA1 config to reject CA2-signed leaf")
	}

	// Freshly reloaded ClientTLSConfig picks up CA2 without restart!
	cliTLS2, err := reloader.ClientTLSConfig("karinokagi-peer.karinokagi.svc")
	if err != nil {
		t.Fatalf("ClientTLSConfig after CA rotation: %v", err)
	}
	conn3, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS2)
	if err != nil {
		t.Fatalf("TLS 1.3 dial 3 after CA rotation failed: %v", err)
	}
	serial3 := conn3.ConnectionState().PeerCertificates[0].SerialNumber
	_ = conn3.Close()
	if serial3.Cmp(expectedSerial3) != 0 {
		t.Fatalf("expected CA2 leaf serial %s, got %s", expectedSerial3, serial3)
	}
}

func TestPeerTokenAuthAndBoundedCache(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	cur := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	cfg := testPeerConfig("", "")

	reviewer := &fakeTokenReviewer{
		handler: func(_ context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			switch tr.Spec.Token {
			case "wrong-sa-token":
				return &authenticationv1.TokenReview{
					Status: authenticationv1.TokenReviewStatus{
						Authenticated: true,
						Audiences:     []string{config.DefaultDomainPrefix},
						User:          authenticationv1.UserInfo{Username: "system:serviceaccount:agents:agent-sa"},
					},
				}, nil
			case "wrong-aud-token":
				return &authenticationv1.TokenReview{
					Status: authenticationv1.TokenReviewStatus{
						Authenticated: true,
						Audiences:     []string{"https://kubernetes.default.svc"},
						User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
					},
				}, nil
			case "unauth-token":
				return &authenticationv1.TokenReview{
					Status: authenticationv1.TokenReviewStatus{Authenticated: false},
				}, nil
			default:
				return &authenticationv1.TokenReview{
					Status: authenticationv1.TokenReviewStatus{
						Authenticated: true,
						Audiences:     []string{config.DefaultDomainPrefix},
						User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
					},
				}, nil
			}
		},
	}

	auth, err := peer.NewTokenAuthenticator(cfg, reviewer,
		peer.WithAuthClock(func() time.Time { return cur }),
		peer.WithCacheTTL(30*time.Second),
	)
	if err != nil {
		t.Fatalf("NewTokenAuthenticator: %v", err)
	}

	// Wrong SA, wrong audience, unauthenticated, empty, oversized (>16KiB) must fail closed.
	oversized := strings.Repeat("a", peer.MaxBearerTokenBytes+1)
	for _, tok := range []string{"", "unauth-token", "wrong-sa-token", "wrong-aud-token", oversized} {
		if err := auth.Authenticate(ctx, tok); err == nil {
			t.Errorf("Authenticate(len=%d) = nil, want error", len(tok))
		}
	}

	// Overflowing float exp (1e300) must not overflow int64 or panic; falls back cleanly to <= 30s cache.
	hugeExpTok := makeFakeJWT(t, 1e300)
	if err := auth.Authenticate(ctx, hugeExpTok); err != nil {
		t.Fatalf("Authenticate hugeExpTok: %v", err)
	}

	// Valid long-lived JWT caches for 30s.
	longTok := makeFakeJWT(t, cur.Add(10*time.Minute).Unix())
	before := reviewer.callCount()
	if err := auth.Authenticate(ctx, longTok); err != nil {
		t.Fatalf("Authenticate longTok 1: %v", err)
	}
	if err := auth.Authenticate(ctx, longTok); err != nil {
		t.Fatalf("Authenticate longTok 2 (cached): %v", err)
	}
	if got := reviewer.callCount() - before; got != 1 {
		t.Fatalf("expected 1 TokenReview call due to cache hit, got %d", got)
	}

	// Advance past 30s -> must re-verify.
	cur = cur.Add(31 * time.Second)
	if err := auth.Authenticate(ctx, longTok); err != nil {
		t.Fatalf("Authenticate longTok after expiry: %v", err)
	}
	if got := reviewer.callCount() - before; got != 2 {
		t.Fatalf("expected 2 TokenReview calls after cache expiry, got %d", got)
	}

	// Short-lived JWT (5s remaining) must clamp cache TTL to <= 5s!
	shortTok := makeFakeJWT(t, cur.Add(5*time.Second).Unix())
	beforeShort := reviewer.callCount()
	if err := auth.Authenticate(ctx, shortTok); err != nil {
		t.Fatalf("Authenticate shortTok 1: %v", err)
	}
	cur = cur.Add(3 * time.Second)
	if err := auth.Authenticate(ctx, shortTok); err != nil {
		t.Fatalf("Authenticate shortTok 2 (within 5s): %v", err)
	}
	if got := reviewer.callCount() - beforeShort; got != 1 {
		t.Fatalf("expected 1 TokenReview call within 5s, got %d", got)
	}
	// At +6s, JWT is expired: cache entry must be expired AND token rejected!
	cur = cur.Add(3 * time.Second)
	if err := auth.Authenticate(ctx, shortTok); err == nil {
		t.Fatal("expected expired JWT to fail closed")
	}
}

type staticDiscoverer struct {
	peers []string
}

func (s staticDiscoverer) Discover(_ context.Context) ([]string, error) {
	return s.peers, nil
}

func TestPeerEndToEndPopAttestationAndPromptFetch(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	pki := newTestPKI(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	tok1 := makeFakeJWT(t, time.Now().Add(10*time.Minute).Unix())
	if err := os.WriteFile(tokenPath, []byte(tok1+"\n"), 0o400); err != nil {
		t.Fatalf("write token: %v", err)
	}

	cfg := testPeerConfig(pki.dir, tokenPath)
	var logBuf bytes.Buffer
	logger := logging.NewLogger(&logBuf, slog.LevelDebug)

	reloader, err := peer.NewCertReloader(pki.dir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	var seenTokens []string
	var seenMu sync.Mutex
	reviewer := &fakeTokenReviewer{
		handler: func(_ context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			seenMu.Lock()
			seenTokens = append(seenTokens, tr.Spec.Token)
			seenMu.Unlock()
			return &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{config.DefaultDomainPrefix},
					User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
				},
			}, nil
		},
	}

	// Replica A holds the attestation & prompt in RAM.
	storeA := attest.NewMemoryStore(15 * time.Second)
	promptsA := attest.NewPromptStore()
	authA, err := peer.NewTokenAuthenticator(cfg, reviewer)
	if err != nil {
		t.Fatalf("NewTokenAuthenticator: %v", err)
	}
	srvA, err := peer.NewServer(cfg, storeA, promptsA, authA, reloader, logger)
	if err != nil {
		t.Fatalf("NewServer A: %v", err)
	}
	tsA := httptest.NewUnstartedServer(srvA.Handler())
	tsA.TLS, err = reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig A: %v", err)
	}
	tsA.StartTLS()
	defer tsA.Close()

	// Replica B has empty local stores and queries Replica A via peer.Client.
	promptsB := attest.NewPromptStore()
	clientB, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{tsA.Listener.Addr().String()}}, reloader,
		peer.WithLocalPromptStore(promptsB),
		peer.WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewClient B: %v", err)
	}

	// Verify PromptFetcher interface compliance.
	var fetcher peer.PromptFetcher = clientB

	// 1. PopAttestation by ID from Replica A (over DNS-SAN-only TLS 1.3).
	_, _, hash, err := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"dest":"arxiv.org"}`))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}
	id, _ := attest.NewID()
	if err := storeA.Put(ctx, attest.Record{
		ID:                 id,
		ToolName:           attest.ToolRequestNetworkAccess,
		CanonicalInputHash: hash,
		Namespace:          "agents",
		PodName:            "agent-pod-1",
		PodUID:             types.UID("pod-uid-1"),
		PodID:              "11111111-1111-4111-8111-111111111111",
		ServiceAccount:     "agent-sa",
		SessionID:          "sess-42",
		UserPrompt:         "SUPER_PRIVATE_PROMPT_12345",
	}); err != nil {
		t.Fatalf("Put A: %v", err)
	}

	rec, err := clientB.PopAttestation(ctx, id, attest.ToolRequestNetworkAccess, hash)
	if err != nil {
		t.Fatalf("PopAttestation by ID: %v", err)
	}
	if rec.PodUID != "pod-uid-1" || rec.UserPrompt != "SUPER_PRIVATE_PROMPT_12345" || rec.SessionID != "sess-42" {
		t.Fatalf("unexpected popped record: %+v", rec)
	}

	// Second pop must return ErrNotFound (single-use across replicas).
	if _, err := clientB.PopAttestation(ctx, id, attest.ToolRequestNetworkAccess, hash); !errors.Is(err, attest.ErrNotFound) {
		t.Fatalf("second PopAttestation err = %v, want ErrNotFound", err)
	}

	// 2. Rotate projected token on disk atomically (as kubelet does) and verify client reads fresh token.
	tok2 := makeFakeJWT(t, time.Now().Add(20*time.Minute).Unix())
	tmpTokenPath := tokenPath + ".new"
	if err := os.WriteFile(tmpTokenPath, []byte(tok2), 0o400); err != nil {
		t.Fatalf("write rotated temp token file: %v", err)
	}
	if err := os.Rename(tmpTokenPath, tokenPath); err != nil {
		t.Fatalf("rename rotated token file: %v", err)
	}

	// 3. FetchPrompt on local miss -> fetches from Replica A, then wipes on Delete.
	narUID := types.UID("nar-uid-999")
	if err := promptsA.Put(narUID, "PRIVATE_REVIEW_PROMPT_XYZ", 5*time.Minute); err != nil {
		t.Fatalf("Put = %v, want nil", err)
	}

	gotPrompt, ok := fetcher.FetchPrompt(ctx, narUID)
	if !ok || gotPrompt != "PRIVATE_REVIEW_PROMPT_XYZ" {
		t.Fatalf("FetchPrompt = (%q, %v), want (%q, true)", gotPrompt, ok, "PRIVATE_REVIEW_PROMPT_XYZ")
	}

	// Delete across peers wipes Replica A immediately.
	clientB.DeletePromptAll(ctx, narUID)
	if gotPrompt, ok := fetcher.FetchPrompt(ctx, narUID); ok || gotPrompt != "" {
		t.Fatalf("FetchPrompt after DeletePromptAll = (%q, %v), want (\"\", false)", gotPrompt, ok)
	}

	// Verify rotated token was actually sent to TokenReview.
	seenMu.Lock()
	sawTok2 := slices.Contains(seenTokens, tok2)
	seenMu.Unlock()
	if !sawTok2 {
		t.Fatalf("expected peer client to read rotated token from disk")
	}

	// Verify neither prompt nor bearer tokens ever leaked into logs!
	logs := logBuf.String()
	for _, secret := range []string{"SUPER_PRIVATE_PROMPT_12345", "PRIVATE_REVIEW_PROMPT_XYZ", tok1, tok2} {
		if strings.Contains(logs, secret) {
			t.Fatalf("sensitive material %q leaked into logs: %s", secret, logs)
		}
	}
}

func TestPeerNonDestructiveCollisionFailCloseAndSamePodSplit(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	pki := newTestPKI(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	tok := makeFakeJWT(t, time.Now().Add(10*time.Minute).Unix())
	if err := os.WriteFile(tokenPath, []byte(tok), 0o400); err != nil {
		t.Fatalf("write token: %v", err)
	}

	cfg := testPeerConfig(pki.dir, tokenPath)
	logger := logging.NewLogger(&bytes.Buffer{}, slog.LevelError)
	reloader, err := peer.NewCertReloader(pki.dir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	reviewer := &fakeTokenReviewer{
		handler: func(_ context.Context, _ *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			return &authenticationv1.TokenReview{
				Status: authenticationv1.TokenReviewStatus{
					Authenticated: true,
					Audiences:     []string{config.DefaultDomainPrefix},
					User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
				},
			}, nil
		},
	}

	startPeer := func(store attest.Store) *httptest.Server {
		auth, err := peer.NewTokenAuthenticator(cfg, reviewer)
		if err != nil {
			t.Fatalf("auth: %v", err)
		}
		srv, err := peer.NewServer(cfg, store, attest.NewPromptStore(), auth, reloader, logger)
		if err != nil {
			t.Fatalf("server: %v", err)
		}
		ts := httptest.NewUnstartedServer(srv.Handler())
		ts.TLS, err = reloader.ServerTLSConfig()
		if err != nil {
			t.Fatalf("tls: %v", err)
		}
		ts.StartTLS()
		t.Cleanup(ts.Close)
		return ts
	}

	_, _, hash, _ := attest.CanonicalizeAndHash("request_network_access", json.RawMessage(`{"dest":"same.example.com"}`))

	t.Run("cross-pod collision across peers fails closed without deleting either record", func(t *testing.T) {
		s1 := attest.NewMemoryStore(15 * time.Second)
		s2 := attest.NewMemoryStore(15 * time.Second)
		_ = s1.Put(ctx, attest.Record{
			ID: "11111111111111111111111111111111", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: hash,
			Namespace: "agents", PodName: "pod-1", PodUID: "uid-pod-1", PodID: "11111111-1111-4111-8111-111111111111",
			ServiceAccount: "agent-sa", SessionID: "s1",
		})
		_ = s2.Put(ctx, attest.Record{
			ID: "22222222222222222222222222222222", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: hash,
			Namespace: "agents", PodName: "pod-2", PodUID: "uid-pod-2", PodID: "22222222-2222-4222-8222-222222222222",
			ServiceAccount: "agent-sa", SessionID: "s2",
		})
		p1 := startPeer(s1)
		p2 := startPeer(s2)

		cli, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{p1.Listener.Addr().String(), p2.Listener.Addr().String()}}, reloader)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		// Hash-only pop MUST fail closed.
		if _, err := cli.PopAttestation(ctx, "", attest.ToolRequestNetworkAccess, hash); !errors.Is(err, attest.ErrHashCollision) {
			t.Fatalf("cross-replica hash collision err = %v, want ErrHashCollision", err)
		}

		// Non-destructive: Pod 1's exact _attestation_id record is STILL intact and consumable!
		rec1, err := cli.PopAttestation(ctx, "11111111111111111111111111111111", attest.ToolRequestNetworkAccess, hash)
		if err != nil || rec1.PodUID != "uid-pod-1" {
			t.Fatalf("exact ID pop after collision failed: rec=%+v err=%v", rec1, err)
		}
	})

	t.Run("peer error during hash inspect fails closed instead of returning partial match", func(t *testing.T) {
		s1 := attest.NewMemoryStore(15 * time.Second)
		_ = s1.Put(ctx, attest.Record{
			ID: "33333333333333333333333333333333", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: hash,
			Namespace: "agents", PodName: "pod-1", PodUID: "uid-pod-1", PodID: "11111111-1111-4111-8111-111111111111",
			ServiceAccount: "agent-sa", SessionID: "s1",
		})
		p1 := startPeer(s1)

		// Peer 2 returns HTTP 500 on inspect-hash.
		p2 := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "boom", http.StatusInternalServerError)
		}))
		p2.TLS, _ = reloader.ServerTLSConfig()
		p2.StartTLS()
		defer p2.Close()

		cli, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{p1.Listener.Addr().String(), p2.Listener.Addr().String()}}, reloader)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if got, err := cli.PopAttestation(ctx, "", attest.ToolRequestNetworkAccess, hash); err == nil {
			t.Fatalf("expected fail-closed error when one peer returns 500, got %+v", got)
		}
	})

	t.Run("same-pod 2 attestations split across 2 peers consumes only 1 per pop", func(t *testing.T) {
		s1 := attest.NewMemoryStore(15 * time.Second)
		s2 := attest.NewMemoryStore(15 * time.Second)
		_ = s1.Put(ctx, attest.Record{
			ID: "44444444444444444444444444444444", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: hash,
			Namespace: "agents", PodName: "pod-1", PodUID: "uid-same", PodID: "11111111-1111-4111-8111-111111111111",
			ServiceAccount: "agent-sa", SessionID: "call-1",
		})
		_ = s2.Put(ctx, attest.Record{
			ID: "55555555555555555555555555555555", ToolName: attest.ToolRequestNetworkAccess, CanonicalInputHash: hash,
			Namespace: "agents", PodName: "pod-1", PodUID: "uid-same", PodID: "11111111-1111-4111-8111-111111111111",
			ServiceAccount: "agent-sa", SessionID: "call-2",
		})
		p1 := startPeer(s1)
		p2 := startPeer(s2)

		cli, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{p1.Listener.Addr().String(), p2.Listener.Addr().String()}}, reloader)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}

		first, err := cli.PopAttestation(ctx, "", attest.ToolRequestNetworkAccess, hash)
		if err != nil {
			t.Fatalf("first pop failed: %v", err)
		}
		second, err := cli.PopAttestation(ctx, "", attest.ToolRequestNetworkAccess, hash)
		if err != nil {
			t.Fatalf("second pop failed (first pop must not destroy second!): %v", err)
		}
		if first.ID == second.ID {
			t.Fatalf("expected two distinct attestations popped, got duplicate ID %s", first.ID)
		}
		if _, err := cli.PopAttestation(ctx, "", attest.ToolRequestNetworkAccess, hash); !errors.Is(err, attest.ErrNotFound) {
			t.Fatalf("third pop err = %v, want ErrNotFound", err)
		}
	})
}

func TestPeerClientValidationServerGuardsAndShutdown(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	_ = os.WriteFile(tokenPath, []byte("peer-tok"), 0o400)
	cfg := testPeerConfig(pki.dir, tokenPath)
	logger := logging.NewLogger(&bytes.Buffer{}, slog.LevelError)
	reloader, err := peer.NewCertReloader(pki.dir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	// Empty ServerName must fail closed in NewClient.
	badCfg := testPeerConfig(pki.dir, tokenPath)
	badCfg.PeerHeadlessService = ""
	if _, err := peer.NewClient(badCfg, staticDiscoverer{}, reloader); err == nil {
		t.Fatal("expected NewClient with empty ServerName to fail closed")
	}

	// DNS names or disallowed IP:port in peer addresses must be rejected by Client.
	for _, badAddr := range []string{"evil.example.com:8444", "127.0.0.1:0", "169.254.169.254:8444", "not-an-addr"} {
		cli, err := peer.NewClient(cfg, staticDiscoverer{peers: []string{badAddr}}, reloader)
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		if _, err := cli.InspectHashAcrossPeers(context.Background(), attest.ToolRequestNetworkAccess, strings.Repeat("a", 64)); err == nil {
			t.Errorf("expected disallowed peerAddr %q to fail closed", badAddr)
		}
	}

	// PromptResponse redaction across slog, %v, and %#v.
	pr := peer.PromptResponse{Prompt: "SECRET_PROMPT_RESPONSE_777"}
	var buf bytes.Buffer
	logging.NewLogger(&buf, slog.LevelDebug).Info("prompt", "resp", pr)
	for label, s := range map[string]string{
		"slog":     buf.String(),
		"String":   fmt.Sprintf("%v", pr),
		"GoString": fmt.Sprintf("%#v", pr),
	} {
		if strings.Contains(s, "SECRET_PROMPT_RESPONSE_777") {
			t.Fatalf("PromptResponse leaked via %s: %s", label, s)
		}
	}

	// Server guards: missing auth, oversized token, wrong Content-Type (415).
	var calls atomic.Int32
	reviewer := &fakeTokenReviewer{
		handler: func(_ context.Context, tr *authenticationv1.TokenReview) (*authenticationv1.TokenReview, error) {
			calls.Add(1)
			if tr.Spec.Token == "valid-peer-tok" {
				return &authenticationv1.TokenReview{
					Status: authenticationv1.TokenReviewStatus{
						Authenticated: true,
						Audiences:     []string{config.DefaultDomainPrefix},
						User:          authenticationv1.UserInfo{Username: "system:serviceaccount:karinokagi:karinokagi"},
					},
				}, nil
			}
			return &authenticationv1.TokenReview{Status: authenticationv1.TokenReviewStatus{Authenticated: false}}, nil
		},
	}
	auth, err := peer.NewTokenAuthenticator(cfg, reviewer)
	if err != nil {
		t.Fatalf("auth: %v", err)
	}
	cfg.PeerListenAddr = "127.0.0.1:0"
	srv, err := peer.NewServer(cfg, attest.NewMemoryStore(15*time.Second), attest.NewPromptStore(), auth, reloader, logger)
	if err != nil {
		t.Fatalf("server: %v", err)
	}

	// Missing Authorization header -> 401 without calling TokenReview.
	req := httptest.NewRequest(http.MethodGet, "/internal/v1/peer/prompt/uid-1", nil)
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || calls.Load() != 0 {
		t.Fatalf("missing auth: code=%d calls=%d", rec.Code, calls.Load())
	}

	// Oversized Bearer token -> 401 without calling TokenReview!
	reqHuge := httptest.NewRequest(http.MethodGet, "/internal/v1/peer/prompt/uid-1", nil)
	reqHuge.Header.Set("Authorization", "Bearer "+strings.Repeat("x", peer.MaxBearerTokenBytes+1))
	recHuge := httptest.NewRecorder()
	srv.Handler().ServeHTTP(recHuge, reqHuge)
	if recHuge.Code != http.StatusUnauthorized || calls.Load() != 0 {
		t.Fatalf("oversized token: code=%d calls=%d", recHuge.Code, calls.Load())
	}

	// Missing / non-JSON Content-Type on POST endpoints -> 415 Unsupported Media Type.
	for _, path := range []string{peer.PathPopAttestation, peer.PathInspectHash} {
		req415 := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		req415.Header.Set("Authorization", "Bearer valid-peer-tok")
		req415.Header.Set("Content-Type", "text/plain")
		rec415 := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec415, req415)
		if rec415.Code != http.StatusUnsupportedMediaType {
			t.Fatalf("POST %s wrong Content-Type status = %d, want 415", path, rec415.Code)
		}
	}

	// ListenAndServe clean start + graceful shutdown join on ctx cancel.
	runCtx, cancel := context.WithCancel(context.Background())
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- srv.ListenAndServe(runCtx)
	}()
	time.Sleep(25 * time.Millisecond)
	cancel()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("ListenAndServe shutdown error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ListenAndServe did not shut down cleanly within timeout")
	}
}

type blockingDiscoverer struct {
	mu               sync.Mutex
	boundedDeadlines []bool
	maxRemaining     time.Duration
}

func (b *blockingDiscoverer) Discover(ctx context.Context) ([]string, error) {
	dl, ok := ctx.Deadline()
	bounded := ok && time.Until(dl) <= b.maxRemaining
	b.mu.Lock()
	b.boundedDeadlines = append(b.boundedDeadlines, bounded)
	b.mu.Unlock()
	<-ctx.Done()
	return nil, ctx.Err()
}

func (b *blockingDiscoverer) allBoundedDeadlines() (int, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, ok := range b.boundedDeadlines {
		if !ok {
			return len(b.boundedDeadlines), false
		}
	}
	return len(b.boundedDeadlines), len(b.boundedDeadlines) > 0
}

func TestPeerClientDiscoveryTimeoutFailsClosed(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	tokenPath := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenPath, []byte("peer-tok"), 0o400); err != nil {
		t.Fatalf("write token: %v", err)
	}
	cfg := testPeerConfig(pki.dir, tokenPath)
	logger := logging.NewLogger(&bytes.Buffer{}, slog.LevelError)
	reloader, err := peer.NewCertReloader(pki.dir, logger)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	const clientTimeout = 50 * time.Millisecond
	const maxAllowed = 1 * time.Second
	disc := &blockingDiscoverer{maxRemaining: maxAllowed}
	localPrompts := attest.NewPromptStore()

	cli, err := peer.NewClient(cfg, disc, reloader,
		peer.WithRequestTimeout(clientTimeout),
		peer.WithLocalPromptStore(localPrompts),
		peer.WithLogger(logger),
	)
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}

	// Simulate a long-lived /mcp outer request context that far exceeds c.timeout.
	outerCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	hash := strings.Repeat("a", 64)

	t.Run("PopAttestation by exact ID", func(t *testing.T) {
		start := time.Now()
		_, err := cli.PopAttestation(outerCtx, "11111111111111111111111111111111", attest.ToolRequestNetworkAccess, hash)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("PopAttestation(by ID) err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= maxAllowed {
			t.Fatalf("PopAttestation(by ID) took %v, want < %v", elapsed, maxAllowed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("PopAttestation by hash", func(t *testing.T) {
		start := time.Now()
		_, err := cli.PopAttestation(outerCtx, "", attest.ToolRequestNetworkAccess, hash)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("PopAttestation(by hash) err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= maxAllowed {
			t.Fatalf("PopAttestation(by hash) took %v, want < %v", elapsed, maxAllowed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("InspectHashAcrossPeers", func(t *testing.T) {
		start := time.Now()
		_, err := cli.InspectHashAcrossPeers(outerCtx, attest.ToolRequestNetworkAccess, hash)
		elapsed := time.Since(start)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("InspectHashAcrossPeers err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed >= maxAllowed {
			t.Fatalf("InspectHashAcrossPeers took %v, want < %v", elapsed, maxAllowed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("FetchPrompt", func(t *testing.T) {
		start := time.Now()
		prompt, ok := cli.FetchPrompt(outerCtx, types.UID("nar-uid-timeout"))
		elapsed := time.Since(start)
		if ok || prompt != "" {
			t.Fatalf("FetchPrompt = (%q, %v), want (\"\", false)", prompt, ok)
		}
		if elapsed >= maxAllowed {
			t.Fatalf("FetchPrompt took %v, want < %v", elapsed, maxAllowed)
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	t.Run("DeletePromptAll", func(t *testing.T) {
		narUID := types.UID("nar-uid-wipe-on-timeout")
		if err := localPrompts.Put(narUID, "EPHEMERAL_PROMPT", time.Minute); err != nil {
			t.Fatalf("Put = %v, want nil", err)
		}

		start := time.Now()
		cli.DeletePromptAll(outerCtx, narUID)
		elapsed := time.Since(start)
		if elapsed >= maxAllowed {
			t.Fatalf("DeletePromptAll took %v, want < %v", elapsed, maxAllowed)
		}
		if _, stillPresent := localPrompts.Get(narUID); stillPresent {
			t.Fatal("DeletePromptAll failed to wipe local prompt store before remote discovery timed out")
		}
		if outerCtx.Err() != nil {
			t.Fatalf("outer context unexpectedly canceled: %v", outerCtx.Err())
		}
	})

	calls, allBounded := disc.allBoundedDeadlines()
	if calls != 5 || !allBounded {
		t.Fatalf("blockingDiscoverer calls=%d allBounded=%v, want 5 and true", calls, allBounded)
	}
}
