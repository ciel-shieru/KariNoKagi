//go:build e2e

package e2e_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/url"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/peer"
)

// TestE2E_WebhookServesBothAlgorithms parameterizes the /mutate-pod webhook TLS
// harness over the serving-certificate key algorithm. The :8443 webhook enforces
// NO key algorithm (TLS 1.3 minimum only, mirroring cmd/karinokagi
// buildWebhookServer), so kube-apiserver must negotiate cleanly on BOTH the CNSA
// 2.0 ML-DSA-87 default (K8s 1.38+) and the ECDSA P-521 legacy override
// (K8s<=1.37). Each case mints an isolated PKI with the target algorithm and
// proves a real AdmissionReview POST /mutate-pod succeeds over TLS 1.3.
func TestE2E_WebhookServesBothAlgorithms(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		newPKI func(*testing.T) *e2ePKI
		want   func(*x509.Certificate) bool
	}{
		{
			name:   "ML-DSA-87-default",
			newPKI: newE2EPKI,
			want: func(c *x509.Certificate) bool {
				pk, ok := c.PublicKey.(*mldsa.PublicKey)
				return ok && pk.Parameters() == mldsa.MLDSA87()
			},
		},
		{
			name: "ECDSA-P-521-legacy-override",
			newPKI: func(t *testing.T) *e2ePKI {
				return newE2EPKIWithAlgorithms(t, e2eKeyECDSAP521, e2eKeyECDSAP521)
			},
			want: func(c *x509.Certificate) bool {
				pk, ok := c.PublicKey.(*ecdsa.PublicKey)
				return ok && pk.Curve == elliptic.P521()
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			cluster := newE2ECluster(t, e2eClusterOptions{newPKI: tc.newPKI})

			// 1. The webhook serving leaf MUST present the target algorithm and be
			//    verifiable over TLS 1.3 against the isolated CA.
			leaf := dialWebhookPeerCert(t, cluster, cluster.replicaA)
			if !tc.want(leaf) {
				t.Fatalf("webhook serving leaf PublicKey = %T, want %s", leaf.PublicKey, tc.name)
			}
			if len(leaf.IPAddresses) != 0 {
				t.Fatalf("webhook leaf must be DNS-SAN-only (zero IP SANs), got %v", leaf.IPAddresses)
			}

			// 2. A real AdmissionReview POST /mutate-pod must succeed over TLS 1.3
			//    and the mutator must overwrite the forged pod-id + inject the token.
			mutated := cluster.invokeMutatePodHTTPS(cluster.replicaA, newWebhookAlgorithmTestPod())
			newID := mutated.Labels["karinokagi.jjgadgets.tech/pod-id"]
			if newID == "" || newID == "forged-attacker-pod-id" {
				t.Fatalf("expected webhook to overwrite forged pod-id, got %q", newID)
			}
		})
	}
}

// TestE2E_PeerMeshFailsClosedOnNonMLDSA87 is the ADR 0013 negative test at the
// in-process mesh level: when the :8444 peer PKI presents non-ML-DSA-87 material
// (ECDSA P-256 or P-521) under the DEFAULT CNSA 2.0 policy
// (--peer-tls-require-mldsa87=true), a real cross-replica peer lookup MUST fail
// closed with peer.ErrPeerChainNotMLDSA87. Both replicas share the ECDSA CA so
// the chain cryptographically verifies and the failure is the algorithm policy,
// not CA verification.
func TestE2E_PeerMeshFailsClosedOnNonMLDSA87(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name   string
		newPKI func(*testing.T) *e2ePKI
	}{
		{
			name: "ECDSA-P-256",
			newPKI: func(t *testing.T) *e2ePKI {
				return newE2EPKIWithAlgorithms(t, e2eKeyECDSAP256, e2eKeyECDSAP256)
			},
		},
		{
			name: "ECDSA-P-521",
			newPKI: func(t *testing.T) *e2ePKI {
				return newE2EPKIWithAlgorithms(t, e2eKeyECDSAP521, e2eKeyECDSAP521)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			cluster := newE2ECluster(t, e2eClusterOptions{newPKI: tc.newPKI})

			_, err := cluster.replicaA.peerClient.InspectHashAcrossPeers(context.Background(),
				attest.ToolRequestNetworkAccess, strings.Repeat("ab", 32))
			if err == nil {
				t.Fatalf("expected peer mesh to fail closed on %s under default policy, got nil error", tc.name)
			}
			if !errors.Is(err, peer.ErrPeerChainNotMLDSA87) {
				t.Fatalf("peer mesh error = %v, want errors.Is peer.ErrPeerChainNotMLDSA87", err)
			}
		})
	}
}

// TestE2E_PeerMeshRelaxedPolicyP521Only covers the explicit
// --peer-tls-require-mldsa87=false legacy safeguard at the mesh level: an
// ECDSA P-521 peer chain is ACCEPTED, while an ML-DSA-87 chain is REJECTED
// (fail-closed on any algorithm other than P-521 in relaxed mode).
func TestE2E_PeerMeshRelaxedPolicyP521Only(t *testing.T) {
	t.Parallel()

	falsePolicy := false

	t.Run("P-521-accepted", func(t *testing.T) {
		t.Parallel()
		cluster := newE2ECluster(t, e2eClusterOptions{
			newPKI: func(t *testing.T) *e2ePKI {
				return newE2EPKIWithAlgorithms(t, e2eKeyECDSAP521, e2eKeyECDSAP521)
			},
			peerRequireMLDSA87: &falsePolicy,
		})
		// Relaxed policy + P-521 chain: the handshake succeeds and the lookup
		// completes against the (empty) sibling store with no error.
		_, err := cluster.replicaA.peerClient.InspectHashAcrossPeers(context.Background(),
			attest.ToolRequestNetworkAccess, strings.Repeat("cd", 32))
		if err != nil {
			t.Fatalf("expected relaxed-policy P-521 mesh to succeed, got %v", err)
		}
	})

	t.Run("ML-DSA-87-rejected", func(t *testing.T) {
		t.Parallel()
		cluster := newE2ECluster(t, e2eClusterOptions{
			peerRequireMLDSA87: &falsePolicy,
		})
		// Relaxed policy + ML-DSA-87 chain: fail closed with ErrPeerChainNotP521.
		_, err := cluster.replicaA.peerClient.InspectHashAcrossPeers(context.Background(),
			attest.ToolRequestNetworkAccess, strings.Repeat("ef", 32))
		if err == nil {
			t.Fatal("expected relaxed policy to reject ML-DSA-87, got nil error")
		}
		if !errors.Is(err, peer.ErrPeerChainNotP521) {
			t.Fatalf("peer mesh error = %v, want errors.Is peer.ErrPeerChainNotP521", err)
		}
	})
}

// newWebhookAlgorithmTestPod builds an enrolled Pod with a forged pod-id that
// the /mutate-pod webhook must overwrite with a fresh UUIDv4 and inject the
// projected ServiceAccount token volume into.
func newWebhookAlgorithmTestPod() *corev1.Pod {
	return &corev1.Pod{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"},
		ObjectMeta: metav1.ObjectMeta{
			Name:      "webhook-algorithm-pod",
			Namespace: e2eAgentNS,
			Labels: map[string]string{
				"karinokagi.jjgadgets.tech/enrolled": "true",
				"karinokagi.jjgadgets.tech/pod-id":   "forged-attacker-pod-id",
			},
		},
		Spec: corev1.PodSpec{
			ServiceAccountName: e2eAgentSA,
			Containers:         []corev1.Container{{Name: "agent", Image: "ghcr.io/example/agent:v1"}},
		},
	}
}

// dialWebhookPeerCert performs a real TLS 1.3 handshake against a replica's
// /mutate-pod webhook server and returns the verified serving leaf certificate
// (DNS-SAN verification against the isolated CA pool).
func dialWebhookPeerCert(t *testing.T, cluster *e2eCluster, rep *e2eReplica) *x509.Certificate {
	t.Helper()
	u, err := url.Parse(rep.webhookServer.URL)
	if err != nil {
		t.Fatalf("parse webhook server URL %q: %v", rep.webhookServer.URL, err)
	}
	cliTLS := &tls.Config{
		MinVersion: tls.VersionTLS13,
		RootCAs:    cluster.pki.caPool,
		ServerName: "karinokagi.karinokagi.svc",
	}
	conn, err := tls.Dial("tcp", u.Host, cliTLS)
	if err != nil {
		t.Fatalf("TLS 1.3 dial to webhook %s: %v", u.Host, err)
	}
	defer func() { _ = conn.Close() }()
	if conn.ConnectionState().Version != tls.VersionTLS13 {
		t.Fatalf("webhook negotiated %v, want TLS 1.3", conn.ConnectionState().Version)
	}
	peerCerts := conn.ConnectionState().PeerCertificates
	if len(peerCerts) == 0 {
		t.Fatal("webhook handshake produced no peer certificates")
	}
	return peerCerts[0]
}
