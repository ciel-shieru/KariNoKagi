package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"k8s.io/apimachinery/pkg/types"

	"karinokagi.jjgadgets.tech/internal/attest"
	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	defaultPeerRequestTimeout = 5 * time.Second
	maxPeerResponseBodyBytes  = 1 << 20 // 1 MiB
)

// PromptFetcher retrieves a PendingReview user_prompt from RAM (checking local
// RAM first when backed by a local PromptStore, then fanning out to sibling
// replicas over :8444 TLS).
type PromptFetcher interface {
	FetchPrompt(ctx context.Context, narUID types.UID) (string, bool)
}

// PeerHashCandidate pairs a sibling replica's literal IP:port address with a
// non-destructively inspected attestation candidate.
type PeerHashCandidate struct {
	PeerAddr  string
	Candidate attest.HashCandidate
}

// ClientOption configures a peer Client.
type ClientOption func(*Client)

// WithLocalPromptStore attaches the local replica's PromptStore so FetchPrompt
// checks local RAM before fanning out to peers and DeletePrompt wipes local RAM.
func WithLocalPromptStore(ps *attest.PromptStore) ClientOption {
	return func(c *Client) {
		c.localPrompts = ps
	}
}

// WithLogger sets the structured logger used by Client.
func WithLogger(logger *slog.Logger) ClientOption {
	return func(c *Client) {
		if logger != nil {
			c.logger = logger
		}
	}
}

// WithRequestTimeout sets the per-request HTTP timeout for sibling peer calls.
func WithRequestTimeout(d time.Duration) ClientOption {
	return func(c *Client) {
		if d > 0 {
			c.timeout = d
		}
	}
}

// WithServerName overrides the TLS ServerName verified against sibling peer certs.
func WithServerName(name string) ClientOption {
	return func(c *Client) {
		c.serverName = strings.TrimSpace(name)
	}
}

// Client fans out authenticated TLS 1.3 peer RAM lookups to sibling replicas.
type Client struct {
	tokenPath    string
	serverName   string
	discoverer   Discoverer
	certReloader *CertReloader
	localPrompts *attest.PromptStore
	logger       *slog.Logger
	timeout      time.Duration
	httpClient   *http.Client
}

// NewClient constructs a peer Client using dynamic CA reloading (TLS 1.3 min),
// strict non-empty TLS ServerName verification, and per-call fresh ServiceAccount
// token reads from cfg.PeerTokenPath.
func NewClient(cfg *config.Config, discoverer Discoverer, certReloader *CertReloader, opts ...ClientOption) (*Client, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if strings.TrimSpace(cfg.PeerTokenPath) == "" {
		return nil, errors.New("peer token path is required")
	}
	if discoverer == nil {
		return nil, errors.New("peer discoverer is required")
	}
	if certReloader == nil {
		return nil, errors.New("cert reloader is required")
	}

	c := &Client{
		tokenPath:    cfg.PeerTokenPath,
		serverName:   PeerServerName(cfg),
		discoverer:   discoverer,
		certReloader: certReloader,
		logger:       slog.Default(),
		timeout:      defaultPeerRequestTimeout,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if strings.TrimSpace(c.serverName) == "" {
		return nil, errors.New("peer TLS server name must be non-empty")
	}

	dialer := &net.Dialer{Timeout: c.timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			tlsCfg, err := c.certReloader.ClientTLSConfig(c.serverName)
			if err != nil {
				return nil, err
			}
			tlsDialer := &tls.Dialer{
				NetDialer: dialer,
				Config:    tlsCfg,
			}
			return tlsDialer.DialContext(ctx, network, addr)
		},
		TLSHandshakeTimeout:   c.timeout,
		ResponseHeaderTimeout: c.timeout,
		MaxIdleConns:          32,
		IdleConnTimeout:       30 * time.Second,
		ForceAttemptHTTP2:     false,
	}

	c.httpClient = &http.Client{
		Transport: transport,
		Timeout:   c.timeout,
		// Never follow redirects on internal peer calls so Bearer tokens cannot leak.
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return c, nil
}

// PopAttestation fans out to discovered sibling replicas to atomically pop an
// attestation by exact attestationID, or (when attestationID == "") performs
// non-destructive hash inspection across all peers (failing closed on any peer
// error or cross-pod collision) before popping a single chosen candidate by ID.
func (c *Client) PopAttestation(ctx context.Context, attestationID, toolName, canonicalInputHash string) (*attest.Record, error) {
	if attestationID == "" {
		return c.popByHashAcrossPeers(ctx, toolName, canonicalInputHash)
	}

	peers, err := c.discoverValidatedPeers(ctx)
	if err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, attest.ErrNotFound
	}

	token, err := c.readFreshToken()
	if err != nil {
		return nil, err
	}

	payload, err := json.Marshal(PopAttestationRequest{
		AttestationID:      attestationID,
		ToolName:           toolName,
		CanonicalInputHash: canonicalInputHash,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal pop request: %w", err)
	}

	return c.popByIDAcrossPeers(ctx, peers, token, payload)
}

// InspectHashAcrossPeers non-destructively queries every discovered sibling
// replica for unconsumed attestations matching (toolName, canonicalInputHash).
// It fails closed if peer discovery fails or if ANY peer returns an error.
func (c *Client) InspectHashAcrossPeers(ctx context.Context, toolName, canonicalInputHash string) ([]PeerHashCandidate, error) {
	peers, err := c.discoverValidatedPeers(ctx)
	if err != nil {
		return nil, err
	}
	if len(peers) == 0 {
		return nil, nil
	}

	token, err := c.readFreshToken()
	if err != nil {
		return nil, err
	}

	payload, err := json.Marshal(InspectHashRequest{
		ToolName:           toolName,
		CanonicalInputHash: canonicalInputHash,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal inspect-hash request: %w", err)
	}

	type result struct {
		peerAddr   string
		candidates []attest.HashCandidate
		err        error
	}
	results := make([]result, len(peers))
	var wg sync.WaitGroup
	for i, addr := range peers {
		wg.Add(1)
		go func(idx int, peerAddr string) {
			defer wg.Done()
			cands, reqErr := c.inspectHashOnPeer(ctx, peerAddr, token, payload)
			results[idx] = result{peerAddr: peerAddr, candidates: cands, err: reqErr}
		}(i, addr)
	}
	wg.Wait()

	var all []PeerHashCandidate
	for _, res := range results {
		if res.err != nil {
			// Fail closed: any unreachable or erroring peer could hold a colliding attestation.
			return nil, res.err
		}
		for _, cand := range res.candidates {
			all = append(all, PeerHashCandidate{
				PeerAddr:  res.peerAddr,
				Candidate: cand,
			})
		}
	}
	return all, nil
}

// PopAttestationFromPeer atomically pops a single attestation by exact ID from
// the specified validated peer IP:port.
func (c *Client) PopAttestationFromPeer(ctx context.Context, peerAddr, attestationID, toolName, canonicalInputHash string) (*attest.Record, error) {
	validatedAddr, err := validatePeerAddr(peerAddr)
	if err != nil {
		return nil, err
	}
	if attestationID == "" {
		return nil, errors.New("attestation ID is required for single-peer pop")
	}
	token, err := c.readFreshToken()
	if err != nil {
		return nil, err
	}
	payload, err := json.Marshal(PopAttestationRequest{
		AttestationID:      attestationID,
		ToolName:           toolName,
		CanonicalInputHash: canonicalInputHash,
	})
	if err != nil {
		return nil, fmt.Errorf("marshal pop request: %w", err)
	}
	return c.popFromPeer(ctx, validatedAddr, token, payload)
}

func (c *Client) popByIDAcrossPeers(ctx context.Context, peers []string, token string, payload []byte) (*attest.Record, error) {
	fanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type result struct {
		rec *attest.Record
		err error
	}
	results := make(chan result, len(peers))

	var wg sync.WaitGroup
	for _, addr := range peers {
		wg.Add(1)
		go func(peerAddr string) {
			defer wg.Done()
			rec, err := c.popFromPeer(fanCtx, peerAddr, token, payload)
			if err == nil || errors.Is(err, attest.ErrInputMismatch) {
				cancel()
			}
			results <- result{rec: rec, err: err}
		}(addr)
	}
	go func() {
		wg.Wait()
		close(results)
	}()

	var firstErr error
	for res := range results {
		if res.err == nil && res.rec != nil {
			return res.rec, nil
		}
		if errors.Is(res.err, attest.ErrInputMismatch) {
			return nil, attest.ErrInputMismatch
		}
		if res.err != nil && !errors.Is(res.err, attest.ErrNotFound) && !errors.Is(res.err, context.Canceled) && firstErr == nil {
			firstErr = res.err
		}
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return nil, attest.ErrNotFound
}

func (c *Client) popByHashAcrossPeers(ctx context.Context, toolName, canonicalInputHash string) (*attest.Record, error) {
	candidates, err := c.InspectHashAcrossPeers(ctx, toolName, canonicalInputHash)
	if err != nil {
		return nil, err
	}
	if len(candidates) == 0 {
		return nil, attest.ErrNotFound
	}

	firstUID := candidates[0].Candidate.PodUID
	for _, cand := range candidates[1:] {
		if cand.Candidate.PodUID != firstUID {
			return nil, attest.ErrHashCollision
		}
	}

	chosen := candidates[0]
	for _, cand := range candidates[1:] {
		if cand.Candidate.ExpiresAt.Before(chosen.Candidate.ExpiresAt) ||
			(cand.Candidate.ExpiresAt.Equal(chosen.Candidate.ExpiresAt) && cand.Candidate.Seq < chosen.Candidate.Seq) {
			chosen = cand
		}
	}
	return c.PopAttestationFromPeer(ctx, chosen.PeerAddr, chosen.Candidate.ID, toolName, canonicalInputHash)
}

func (c *Client) inspectHashOnPeer(ctx context.Context, peerAddr, token string, payload []byte) ([]attest.HashCandidate, error) {
	reqURL := (&url.URL{Scheme: "https", Host: peerAddr, Path: PathInspectHash}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("peer %s inspect-hash request failed: %w", peerAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read peer %s inspect-hash response: %w", peerAddr, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer %s inspect-hash returned HTTP %d", peerAddr, resp.StatusCode)
	}

	var out InspectHashResponse
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("decode peer %s inspect-hash response: %w", peerAddr, err)
	}
	return out.Candidates, nil
}

func (c *Client) popFromPeer(ctx context.Context, peerAddr, token string, payload []byte) (*attest.Record, error) {
	reqURL := (&url.URL{Scheme: "https", Host: peerAddr, Path: PathPopAttestation}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, reqURL, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("peer %s pop request failed: %w", peerAddr, err)
	}
	defer func() { _ = resp.Body.Close() }()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerResponseBodyBytes))
	if err != nil {
		return nil, fmt.Errorf("read peer %s response: %w", peerAddr, err)
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var out PopAttestationResponse
		if err := json.Unmarshal(body, &out); err != nil {
			return nil, fmt.Errorf("decode peer %s pop response: %w", peerAddr, err)
		}
		return &out.Record, nil
	case http.StatusNotFound:
		return nil, attest.ErrNotFound
	case http.StatusConflict:
		var errResp peerErrorResponse
		_ = json.Unmarshal(body, &errResp)
		switch errResp.Code {
		case errCodeHashCollision:
			return nil, attest.ErrHashCollision
		case errCodeInputMismatch:
			return nil, attest.ErrInputMismatch
		default:
			return nil, fmt.Errorf("peer %s conflict: %s", peerAddr, errResp.Code)
		}
	default:
		return nil, fmt.Errorf("peer %s returned HTTP %d", peerAddr, resp.StatusCode)
	}
}

// FetchPrompt implements PromptFetcher. It checks the local PromptStore first
// (if configured) and on a miss queries sibling replicas over :8444 TLS.
func (c *Client) FetchPrompt(ctx context.Context, narUID types.UID) (string, bool) {
	prompt, _, ok := c.FetchPromptWithTrust(ctx, narUID)
	return prompt, ok
}

// FetchPromptWithTrust retrieves a PendingReview user_prompt together with its
// server-derived PromptTrust from local RAM or sibling replicas over :8444 TLS.
// Any unknown non-empty wire PromptTrust outside {Unverified, Verified} is
// normalized fail-closed to attest.PromptTrustUnverified.
func (c *Client) FetchPromptWithTrust(ctx context.Context, narUID types.UID) (string, attest.PromptTrust, bool) {
	if !isValidNARUID(string(narUID)) {
		return "", "", false
	}
	if c.localPrompts != nil {
		if prompt, trust, ok := c.localPrompts.GetWithTrust(narUID); ok {
			return prompt, trust, true
		}
	}

	peers, err := c.discoverValidatedPeers(ctx)
	if err != nil {
		c.logger.Warn("peer discovery failed during prompt fetch", "nar_uid", string(narUID), "error", err)
		return "", "", false
	}
	if len(peers) == 0 {
		return "", "", false
	}

	token, err := c.readFreshToken()
	if err != nil {
		c.logger.Warn("failed to read peer token during prompt fetch", "error", err)
		return "", "", false
	}

	fanCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type promptResult struct {
		prompt string
		trust  attest.PromptTrust
	}
	promptCh := make(chan promptResult, len(peers))
	var wg sync.WaitGroup
	for _, addr := range peers {
		wg.Add(1)
		go func(peerAddr string) {
			defer wg.Done()
			if prompt, trust, ok := c.fetchPromptFromPeer(fanCtx, peerAddr, token, narUID); ok {
				cancel()
				promptCh <- promptResult{prompt: prompt, trust: trust}
			}
		}(addr)
	}
	go func() {
		wg.Wait()
		close(promptCh)
	}()

	if res, ok := <-promptCh; ok {
		return res.prompt, res.trust, true
	}
	return "", "", false
}

func (c *Client) fetchPromptFromPeer(ctx context.Context, peerAddr, token string, narUID types.UID) (string, attest.PromptTrust, bool) {
	reqURL := (&url.URL{Scheme: "https", Host: peerAddr, Path: PathPromptPrefix + string(narUID)}).String()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return "", "", false
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return "", "", false
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return "", "", false
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPeerResponseBodyBytes))
	if err != nil {
		return "", "", false
	}
	var out PromptResponse
	if err := json.Unmarshal(body, &out); err != nil || !attest.HasVisiblePromptContent(out.Prompt) {
		return "", "", false
	}
	trust := out.PromptTrust
	switch trust {
	case "", attest.PromptTrustUnverified, attest.PromptTrustVerified:
	default:
		trust = attest.PromptTrustUnverified
	}
	return out.Prompt, trust, true
}

// DeletePrompt immediately wipes narUID from the local PromptStore (when configured).
func (c *Client) DeletePrompt(narUID types.UID) {
	if c.localPrompts != nil {
		c.localPrompts.Delete(narUID)
	}
}

// DeletePromptAll immediately wipes narUID from local RAM and best-effort
// wipes it across all discovered sibling replicas.
func (c *Client) DeletePromptAll(ctx context.Context, narUID types.UID) {
	c.DeletePrompt(narUID)
	if !isValidNARUID(string(narUID)) {
		return
	}
	peers, err := c.discoverValidatedPeers(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	token, err := c.readFreshToken()
	if err != nil {
		return
	}
	var wg sync.WaitGroup
	for _, addr := range peers {
		wg.Add(1)
		go func(peerAddr string) {
			defer wg.Done()
			reqURL := (&url.URL{Scheme: "https", Host: peerAddr, Path: PathPromptPrefix + string(narUID)}).String()
			req, reqErr := http.NewRequestWithContext(ctx, http.MethodDelete, reqURL, nil)
			if reqErr != nil {
				return
			}
			req.Header.Set("Authorization", "Bearer "+token)
			resp, doErr := c.httpClient.Do(req)
			if doErr == nil {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
			}
		}(addr)
	}
	wg.Wait()
}

func (c *Client) discoverPeers(ctx context.Context) ([]string, error) {
	discCtx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	return c.discoverer.Discover(discCtx)
}

func (c *Client) discoverValidatedPeers(ctx context.Context) ([]string, error) {
	rawPeers, err := c.discoverPeers(ctx)
	if err != nil {
		return nil, fmt.Errorf("discover peers: %w", err)
	}
	validated := make([]string, 0, len(rawPeers))
	for _, raw := range rawPeers {
		addr, err := validatePeerAddr(raw)
		if err != nil {
			return nil, err
		}
		validated = append(validated, addr)
	}
	return validated, nil
}

func validatePeerAddr(raw string) (string, error) {
	ap, err := netip.ParseAddrPort(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid peer address %q: must be literal IP:port: %w", raw, err)
	}
	addr := ap.Addr().Unmap()
	if !addr.IsValid() ||
		addr.Zone() != "" ||
		ap.Port() == 0 ||
		addr.IsUnspecified() ||
		addr.IsMulticast() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() {
		return "", fmt.Errorf("disallowed peer address %q", raw)
	}
	return netip.AddrPortFrom(addr, ap.Port()).String(), nil
}

func (c *Client) readFreshToken() (string, error) {
	raw, err := os.ReadFile(c.tokenPath)
	if err != nil {
		return "", fmt.Errorf("read peer token file: %w", err)
	}
	tok := strings.TrimSpace(string(raw))
	if !IsValidBearerTokenValue(tok) {
		return "", errors.New("peer token file is empty, oversized, or malformed")
	}
	return tok, nil
}
