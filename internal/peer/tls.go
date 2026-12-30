// Package peer implements Active-Active sibling replica discovery via
// Kubernetes EndpointSlices and authenticated TLS 1.3 peer-to-peer RAM lookups
// on :8444 for single-use attestations and PendingReview user prompts.
package peer

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
)

const (
	certFileName = "tls.crt"
	keyFileName  = "tls.key"
	caFileName   = "ca.crt"
)

// Fail-closed :8444 peer certificate algorithm policy errors (ADR 0013).
// Static strings only: untrusted peer material never reflects into these.
var (
	// ErrPeerNoVerifiedChain is returned when a client handshake produced no
	// verified peer certificate chain.
	ErrPeerNoVerifiedChain = errors.New("peer TLS: no verified peer certificate chain")
	// ErrPeerChainNotMLDSA87 is returned when the default CNSA 2.0 policy
	// rejects a verified chain containing a non-ML-DSA-87 certificate.
	ErrPeerChainNotMLDSA87 = errors.New("peer TLS: peer certificate chain must use ML-DSA-87 public keys")
	// ErrPeerChainNotP521 is returned when the explicit relaxed policy
	// (--peer-tls-require-mldsa87=false) rejects a verified chain containing a
	// certificate that is not ECDSA P-521.
	ErrPeerChainNotP521 = errors.New("peer TLS: peer certificate chain must use ECDSA P-521 public keys")
	// ErrPeerUnverifiedClientChain is returned by the server policy when a
	// client presents a certificate chain that could not be verified.
	ErrPeerUnverifiedClientChain = errors.New("peer TLS: client presented an unverifiable certificate chain")
)

// cnsaPeerCurvePreferences is the CNSA 2.0 key-exchange preference for the
// :8444 peer mesh (ADR 0013): pure ML-KEM-1024 first, then the ML-KEM-1024
// hybrid with P-384. Go 1.27.5+ exposes these as tls.MLKEM1024 and
// tls.SecP384r1MLKEM1024.
var cnsaPeerCurvePreferences = []tls.CurveID{tls.MLKEM1024, tls.SecP384r1MLKEM1024}

// CertReloader dynamically reloads cert-manager serving certificates (tls.crt,
// tls.key) and CA bundle (ca.crt) from a directory without process restart.
type CertReloader struct {
	dir            string
	logger         *slog.Logger
	requireMLDSA87 bool

	mu       sync.RWMutex
	cert     *tls.Certificate
	certInfo os.FileInfo
	keyInfo  os.FileInfo

	caPool *x509.CertPool
	caInfo os.FileInfo
}

// NewCertReloader initializes a CertReloader from certDir with the default
// CNSA 2.0 policy (ML-DSA-87 peer chains required) and eagerly loads the
// serving key pair and CA certificate, failing closed if unreadable.
func NewCertReloader(certDir string, logger *slog.Logger) (*CertReloader, error) {
	return NewCertReloaderWithPolicy(certDir, true, logger)
}

// NewCertReloaderWithPolicy initializes a CertReloader with an explicit peer
// certificate algorithm policy. requireMLDSA87=true (default) enforces
// ML-DSA-87 across every verified peer chain; requireMLDSA87=false relaxes
// the check to ECDSA P-521 ONLY (the documented cert-manager<1.22 / K8s<=1.37
// legacy override). Any other key material fails closed in both modes.
func NewCertReloaderWithPolicy(certDir string, requireMLDSA87 bool, logger *slog.Logger) (*CertReloader, error) {
	if certDir == "" {
		return nil, errors.New("peer cert directory must be non-empty")
	}
	if logger == nil {
		logger = slog.Default()
	}
	r := &CertReloader{
		dir:            certDir,
		logger:         logger,
		requireMLDSA87: requireMLDSA87,
	}
	if err := r.reloadKeyPair(); err != nil {
		return nil, fmt.Errorf("load initial peer serving certificate: %w", err)
	}
	if err := r.reloadCA(); err != nil {
		return nil, fmt.Errorf("load initial peer CA certificate: %w", err)
	}
	return r, nil
}

// ServerTLSConfig returns a CNSA 2.0 TLS 1.3-minimum server tls.Config backed
// by zero-downtime GetCertificate reloading. VerifyConnection enforces the
// peer certificate algorithm policy whenever a client certificate chain is
// verified; :8444 authenticates peers with bearer tokens (no mTLS), so the
// hook is a documented no-op unless client-cert verification is ever enabled.
func (r *CertReloader) ServerTLSConfig() (*tls.Config, error) {
	if err := r.reloadKeyPair(); err != nil {
		r.mu.RLock()
		hasCert := r.cert != nil
		r.mu.RUnlock()
		if !hasCert {
			return nil, err
		}
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cnsaPeerCurvePreferences,
		GetCertificate:   r.GetCertificate,
		VerifyConnection: r.verifyServerConnection,
	}, nil
}

// GetCertificate implements tls.Config.GetCertificate, hot-reloading tls.crt
// and tls.key whenever their inode, size, or modification time changes.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	if err := r.reloadKeyPair(); err != nil {
		r.mu.RLock()
		fallback := r.cert
		r.mu.RUnlock()
		if fallback != nil {
			r.logger.Warn("peer serving cert reload failed; continuing with previous cert", "error", err)
			return fallback, nil
		}
		return nil, err
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.cert == nil {
		return nil, errors.New("no peer serving certificate loaded")
	}
	return r.cert, nil
}

// ClientTLSConfig returns a fresh CNSA 2.0 TLS 1.3-minimum client tls.Config
// using the latest hot-reloaded ca.crt pool and verifying serverName. DNS-SAN
// verification is preserved via ServerName + RootCAs; VerifyConnection then
// enforces the peer certificate algorithm policy across the verified chain.
func (r *CertReloader) ClientTLSConfig(serverName string) (*tls.Config, error) {
	if err := r.reloadCA(); err != nil {
		r.mu.RLock()
		hasPool := r.caPool != nil
		r.mu.RUnlock()
		if !hasPool {
			return nil, err
		}
		r.logger.Warn("peer CA reload failed; continuing with previous CA bundle", "error", err)
	}
	r.mu.RLock()
	pool := r.caPool
	r.mu.RUnlock()
	if pool == nil {
		return nil, errors.New("no peer CA pool loaded")
	}
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: cnsaPeerCurvePreferences,
		ServerName:       serverName,
		RootCAs:          pool,
		VerifyConnection: r.verifyClientConnection,
	}, nil
}

// verifyClientConnection enforces the peer certificate algorithm policy across
// every certificate in the verified server chain, failing closed when no chain
// was verified. x509 chain + DNS-SAN verification runs first, so reaching this
// hook already implies a cryptographically verified chain.
func (r *CertReloader) verifyClientConnection(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 {
		return ErrPeerNoVerifiedChain
	}
	return r.verifyChainAlgorithms(cs.VerifiedChains[0])
}

// verifyServerConnection enforces the same policy when a client certificate
// chain is verified. :8444 uses bearer-token authentication (no mTLS), so this
// is a no-op unless client-cert verification is enabled; a presented but
// unverifiable client chain fails closed.
func (r *CertReloader) verifyServerConnection(cs tls.ConnectionState) error {
	if len(cs.VerifiedChains) == 0 {
		if len(cs.PeerCertificates) > 0 {
			return ErrPeerUnverifiedClientChain
		}
		return nil
	}
	return r.verifyChainAlgorithms(cs.VerifiedChains[0])
}

// verifyChainAlgorithms enforces the configured policy on every certificate in
// the verified chain: pure ML-DSA-87 (default, CNSA 2.0) or — only when
// explicitly relaxed — ECDSA P-521. Any other key fails closed.
func (r *CertReloader) verifyChainAlgorithms(chain []*x509.Certificate) error {
	for _, cert := range chain {
		if r.requireMLDSA87 {
			pk, ok := cert.PublicKey.(*mldsa.PublicKey)
			if !ok || pk.Parameters() != mldsa.MLDSA87() {
				return ErrPeerChainNotMLDSA87
			}
			continue
		}
		pk, ok := cert.PublicKey.(*ecdsa.PublicKey)
		if !ok || pk.Curve != elliptic.P521() {
			return ErrPeerChainNotP521
		}
	}
	return nil
}

func (r *CertReloader) reloadKeyPair() error {
	certPath := filepath.Join(r.dir, certFileName)
	keyPath := filepath.Join(r.dir, keyFileName)

	ci, err := os.Stat(certPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", certFileName, err)
	}
	ki, err := os.Stat(keyPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", keyFileName, err)
	}

	r.mu.RLock()
	unchanged := r.cert != nil && fileUnchanged(r.certInfo, ci) && fileUnchanged(r.keyInfo, ki)
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load keypair: %w", err)
	}

	r.mu.Lock()
	r.cert = &pair
	r.certInfo = ci
	r.keyInfo = ki
	r.mu.Unlock()
	return nil
}

func (r *CertReloader) reloadCA() error {
	caPath := filepath.Join(r.dir, caFileName)
	info, err := os.Stat(caPath)
	if err != nil {
		return fmt.Errorf("stat %s: %w", caFileName, err)
	}

	r.mu.RLock()
	unchanged := r.caPool != nil && fileUnchanged(r.caInfo, info)
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", caFileName, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return fmt.Errorf("parse %s: no valid PEM certificates found", caFileName)
	}

	r.mu.Lock()
	r.caPool = pool
	r.caInfo = info
	r.mu.Unlock()
	return nil
}

func fileUnchanged(prev, cur os.FileInfo) bool {
	if prev == nil || cur == nil {
		return false
	}
	return os.SameFile(prev, cur) &&
		prev.Size() == cur.Size() &&
		prev.ModTime().Equal(cur.ModTime())
}
