package peer_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"karinokagi.jjgadgets.tech/internal/logging"
	"karinokagi.jjgadgets.tech/internal/peer"
)

const cnsaTestServerName = "karinokagi-peer.karinokagi.svc"

// cnsaWantCurvePreferences is the CNSA 2.0 key-exchange set mandated by ADR 0013
// for the :8444 peer mesh: pure ML-KEM-1024 plus the ML-KEM-1024/P-384 hybrid.
var cnsaWantCurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}

func cnsaTestLogger() *slog.Logger {
	return logging.NewLogger(&bytes.Buffer{}, slog.LevelError)
}

// startCNSAPeerTLSServer starts an httptest TLS server using the given server
// tls.Config (real net.Listener under the hood).
func startCNSAPeerTLSServer(t *testing.T, srvTLS *tls.Config) *httptest.Server {
	t.Helper()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	ts.TLS = srvTLS
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts
}

// TestPeerTLSConfigCNSA20Shape asserts both :8444 tls.Configs carry TLS 1.3
// minimum, the CNSA 2.0 CurvePreferences, and a VerifyConnection policy hook,
// while the client config preserves ServerName + RootCAs (DNS-SAN verification).
func TestPeerTLSConfigCNSA20Shape(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	reloader, err := peer.NewCertReloader(pki.dir, cnsaTestLogger())
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}

	srvTLS, err := reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	if srvTLS.MinVersion != tls.VersionTLS13 {
		t.Errorf("server MinVersion = %#x, want TLS 1.3 (%#x)", srvTLS.MinVersion, tls.VersionTLS13)
	}
	if !slices.Equal(srvTLS.CurvePreferences, cnsaWantCurvePreferences) {
		t.Errorf("server CurvePreferences = %v, want %v", srvTLS.CurvePreferences, cnsaWantCurvePreferences)
	}
	if srvTLS.VerifyConnection == nil {
		t.Error("server VerifyConnection must be set to enforce the peer cert algorithm policy")
	}
	if srvTLS.GetCertificate == nil {
		t.Error("server GetCertificate must be set for hot reload")
	}

	cliTLS, err := reloader.ClientTLSConfig(cnsaTestServerName)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	if cliTLS.MinVersion != tls.VersionTLS13 {
		t.Errorf("client MinVersion = %#x, want TLS 1.3 (%#x)", cliTLS.MinVersion, tls.VersionTLS13)
	}
	if !slices.Equal(cliTLS.CurvePreferences, cnsaWantCurvePreferences) {
		t.Errorf("client CurvePreferences = %v, want %v", cliTLS.CurvePreferences, cnsaWantCurvePreferences)
	}
	if cliTLS.VerifyConnection == nil {
		t.Error("client VerifyConnection must be set to enforce the peer cert algorithm policy")
	}
	if cliTLS.ServerName != cnsaTestServerName {
		t.Errorf("client ServerName = %q, want %q", cliTLS.ServerName, cnsaTestServerName)
	}
	if cliTLS.RootCAs == nil {
		t.Error("client RootCAs must be set from ca.crt")
	}
	if cliTLS.InsecureSkipVerify {
		t.Error("client InsecureSkipVerify must never be set")
	}
}

// TestPeerHandshakeMLDSA87DefaultPolicySucceeds proves the default (CNSA 2.0)
// policy completes a real TLS 1.3 handshake between two ML-DSA-87 PKI peers and
// the verified peer chain is pure ML-DSA-87.
func TestPeerHandshakeMLDSA87DefaultPolicySucceeds(t *testing.T) {
	t.Parallel()

	pki := newTestPKI(t)
	reloader, err := peer.NewCertReloader(pki.dir, cnsaTestLogger())
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	srvTLS, err := reloader.ServerTLSConfig()
	if err != nil {
		t.Fatalf("ServerTLSConfig: %v", err)
	}
	ts := startCNSAPeerTLSServer(t, srvTLS)

	cliTLS, err := reloader.ClientTLSConfig(cnsaTestServerName)
	if err != nil {
		t.Fatalf("ClientTLSConfig: %v", err)
	}
	conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
	if err != nil {
		t.Fatalf("ML-DSA-87 default-policy handshake failed: %v", err)
	}
	defer func() { _ = conn.Close() }()

	cs := conn.ConnectionState()
	if cs.Version != tls.VersionTLS13 {
		t.Errorf("negotiated version = %#x, want TLS 1.3 (%#x)", cs.Version, tls.VersionTLS13)
	}
	if len(cs.PeerCertificates) == 0 {
		t.Fatal("handshake produced no peer certificates")
	}
	for i, cert := range cs.PeerCertificates {
		pk, ok := cert.PublicKey.(*mldsa.PublicKey)
		if !ok {
			t.Fatalf("peer chain cert %d is %T, want *mldsa.PublicKey", i, cert.PublicKey)
		}
		if pk.Parameters() != mldsa.MLDSA87() {
			t.Fatalf("peer chain cert %d parameters = %s, want ML-DSA-87", i, pk.Parameters())
		}
	}
}

// TestPeerHandshakeRejectsNonMLDSA87ByDefault is the ADR 0013 negative test at
// the unit level: ECDSA P-256 and P-521 peer chains must be rejected fail-closed
// under the default policy.
func TestPeerHandshakeRejectsNonMLDSA87ByDefault(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		alg  testKeyAlgorithm
	}{
		{"ECDSA-P-256", testKeyECDSAP256},
		{"ECDSA-P-521", testKeyECDSAP521},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			pki := newTestPKIWithAlgorithms(t, t.TempDir(), tc.alg, tc.alg)
			// One directory serves both roles: the server presents the non-ML-DSA
			// leaf; the client trusts the same CA but must reject it by policy.
			srvReloader, err := peer.NewCertReloader(pki.dir, cnsaTestLogger())
			if err != nil {
				t.Fatalf("server NewCertReloader: %v", err)
			}
			srvTLS, err := srvReloader.ServerTLSConfig()
			if err != nil {
				t.Fatalf("ServerTLSConfig: %v", err)
			}
			ts := startCNSAPeerTLSServer(t, srvTLS)

			cliReloader, err := peer.NewCertReloader(pki.dir, cnsaTestLogger())
			if err != nil {
				t.Fatalf("client NewCertReloader: %v", err)
			}
			cliTLS, err := cliReloader.ClientTLSConfig(cnsaTestServerName)
			if err != nil {
				t.Fatalf("ClientTLSConfig: %v", err)
			}
			conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
			if err == nil {
				_ = conn.Close()
				t.Fatalf("expected %s peer chain to be rejected under default policy", tc.alg)
			}
			if !errors.Is(err, peer.ErrPeerChainNotMLDSA87) {
				t.Fatalf("handshake error = %v, want errors.Is ErrPeerChainNotMLDSA87", err)
			}
		})
	}
}

// TestPeerHandshakeRelaxedPolicyP521Only covers the explicit
// --peer-tls-require-mldsa87=false safeguard: ECDSA P-521 chains succeed and
// ML-DSA-87 chains are rejected (fail-closed on any other algorithm).
func TestPeerHandshakeRelaxedPolicyP521Only(t *testing.T) {
	t.Parallel()

	t.Run("P-521-succeeds", func(t *testing.T) {
		t.Parallel()

		pki := newTestPKIWithAlgorithms(t, t.TempDir(), testKeyECDSAP521, testKeyECDSAP521)
		srvReloader, err := peer.NewCertReloaderWithPolicy(pki.dir, false, cnsaTestLogger())
		if err != nil {
			t.Fatalf("server NewCertReloaderWithPolicy: %v", err)
		}
		srvTLS, err := srvReloader.ServerTLSConfig()
		if err != nil {
			t.Fatalf("ServerTLSConfig: %v", err)
		}
		ts := startCNSAPeerTLSServer(t, srvTLS)

		cliReloader, err := peer.NewCertReloaderWithPolicy(pki.dir, false, cnsaTestLogger())
		if err != nil {
			t.Fatalf("client NewCertReloaderWithPolicy: %v", err)
		}
		cliTLS, err := cliReloader.ClientTLSConfig(cnsaTestServerName)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
		if err != nil {
			t.Fatalf("relaxed-policy P-521 handshake failed: %v", err)
		}
		defer func() { _ = conn.Close() }()

		cs := conn.ConnectionState()
		if cs.Version != tls.VersionTLS13 {
			t.Errorf("negotiated version = %#x, want TLS 1.3 (%#x)", cs.Version, tls.VersionTLS13)
		}
		for i, cert := range cs.PeerCertificates {
			pk, ok := cert.PublicKey.(*ecdsa.PublicKey)
			if !ok {
				t.Fatalf("peer chain cert %d is %T, want *ecdsa.PublicKey", i, cert.PublicKey)
			}
			if pk.Curve != elliptic.P521() {
				t.Fatalf("peer chain cert %d curve = %v, want P-521", i, pk.Curve)
			}
		}
	})

	t.Run("MLDSA87-rejected", func(t *testing.T) {
		t.Parallel()

		pki := newTestPKI(t)
		srvReloader, err := peer.NewCertReloaderWithPolicy(pki.dir, false, cnsaTestLogger())
		if err != nil {
			t.Fatalf("server NewCertReloaderWithPolicy: %v", err)
		}
		srvTLS, err := srvReloader.ServerTLSConfig()
		if err != nil {
			t.Fatalf("ServerTLSConfig: %v", err)
		}
		ts := startCNSAPeerTLSServer(t, srvTLS)

		cliReloader, err := peer.NewCertReloaderWithPolicy(pki.dir, false, cnsaTestLogger())
		if err != nil {
			t.Fatalf("client NewCertReloaderWithPolicy: %v", err)
		}
		cliTLS, err := cliReloader.ClientTLSConfig(cnsaTestServerName)
		if err != nil {
			t.Fatalf("ClientTLSConfig: %v", err)
		}
		conn, err := tls.Dial("tcp", ts.Listener.Addr().String(), cliTLS)
		if err == nil {
			_ = conn.Close()
			t.Fatal("expected ML-DSA-87 chain to be rejected under relaxed P-521 policy")
		}
		if !errors.Is(err, peer.ErrPeerChainNotP521) {
			t.Fatalf("handshake error = %v, want errors.Is ErrPeerChainNotP521", err)
		}
	})
}

// TestPeerCertReloaderFailsClosedOnMissingFiles keeps the fail-closed contract:
// a missing tls.crt, tls.key, or ca.crt must abort construction.
func TestPeerCertReloaderFailsClosedOnMissingFiles(t *testing.T) {
	t.Parallel()

	fullPKI := newTestPKI(t)

	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T) string
	}{
		{
			name: "empty-dir",
			prepare: func(t *testing.T) string {
				return t.TempDir()
			},
		},
		{
			name: "missing-tls.crt",
			prepare: func(t *testing.T) string {
				dir := t.TempDir()
				copyPeerCertFiles(t, fullPKI.dir, dir)
				if err := os.Remove(filepath.Join(dir, "tls.crt")); err != nil {
					t.Fatalf("remove tls.crt: %v", err)
				}
				return dir
			},
		},
		{
			name: "missing-tls.key",
			prepare: func(t *testing.T) string {
				dir := t.TempDir()
				copyPeerCertFiles(t, fullPKI.dir, dir)
				if err := os.Remove(filepath.Join(dir, "tls.key")); err != nil {
					t.Fatalf("remove tls.key: %v", err)
				}
				return dir
			},
		},
		{
			name: "missing-ca.crt",
			prepare: func(t *testing.T) string {
				dir := t.TempDir()
				copyPeerCertFiles(t, fullPKI.dir, dir)
				if err := os.Remove(filepath.Join(dir, "ca.crt")); err != nil {
					t.Fatalf("remove ca.crt: %v", err)
				}
				return dir
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			dir := tc.prepare(t)
			if _, err := peer.NewCertReloader(dir, cnsaTestLogger()); err == nil {
				t.Fatalf("expected %s to fail closed", tc.name)
			}
			if _, err := peer.NewCertReloaderWithPolicy(dir, false, cnsaTestLogger()); err == nil {
				t.Fatalf("expected %s to fail closed under relaxed policy too", tc.name)
			}
		})
	}
}

// copyPeerCertFiles copies tls.crt, tls.key, and ca.crt from src into dst.
func copyPeerCertFiles(t *testing.T, src, dst string) {
	t.Helper()
	for _, name := range []string{"tls.crt", "tls.key", "ca.crt"} {
		data, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dst, name), data, 0o600); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
}
