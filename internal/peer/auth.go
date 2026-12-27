package peer

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	authenticationv1 "k8s.io/api/authentication/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	"karinokagi.jjgadgets.tech/internal/config"
)

const (
	// MaxAuthCacheTTL enforces the security ceiling on cached TokenReview results.
	MaxAuthCacheTTL     = 30 * time.Second
	defaultMaxCacheSize = 1024
	// MaxBearerTokenBytes caps incoming Bearer tokens before hashing or TokenReview
	// to prevent memory/API-server amplification DoS.
	MaxBearerTokenBytes = 16384
	// maxJWTExpiryUnix bounds RFC 7519 NumericDate exp values (< year 10000) to
	// avoid float64->int64 overflow.
	maxJWTExpiryUnix = 253402300800
)

var (
	// ErrUnauthenticated indicates missing, invalid, expired, or rejected peer credentials.
	ErrUnauthenticated = errors.New("peer request unauthenticated")
	// ErrUnauthorizedPeer indicates a valid token whose ServiceAccount is not KariNoKagi itself.
	ErrUnauthorizedPeer = errors.New("peer service account not authorized")
)

// TokenReviewClient matches client-go's authenticationv1.TokenReviewInterface.
type TokenReviewClient interface {
	Create(ctx context.Context, tokenReview *authenticationv1.TokenReview, opts metav1.CreateOptions) (*authenticationv1.TokenReview, error)
}

type crTokenReviewer struct {
	writer client.Writer
}

// NewControllerRuntimeTokenReviewer adapts a controller-runtime client.Writer
// to TokenReviewClient.
func NewControllerRuntimeTokenReviewer(w client.Writer) TokenReviewClient {
	return crTokenReviewer{writer: w}
}

func (c crTokenReviewer) Create(ctx context.Context, tr *authenticationv1.TokenReview, _ metav1.CreateOptions) (*authenticationv1.TokenReview, error) {
	if c.writer == nil {
		return nil, errors.New("controller-runtime writer is nil")
	}
	if err := c.writer.Create(ctx, tr); err != nil {
		return nil, err
	}
	return tr, nil
}

// AuthOption configures TokenAuthenticator.
type AuthOption func(*TokenAuthenticator)

// WithAuthClock overrides the time source used by TokenAuthenticator.
func WithAuthClock(fn func() time.Time) AuthOption {
	return func(a *TokenAuthenticator) {
		if fn != nil {
			a.now = fn
		}
	}
}

// WithCacheTTL configures the positive TokenReview cache TTL, clamped to <= 30s.
func WithCacheTTL(d time.Duration) AuthOption {
	return func(a *TokenAuthenticator) {
		if d > 0 {
			a.cacheTTL = min(d, MaxAuthCacheTTL)
		}
	}
}

// WithMaxCacheEntries configures the upper bound on cached SHA-256 token entries.
func WithMaxCacheEntries(n int) AuthOption {
	return func(a *TokenAuthenticator) {
		if n > 0 {
			a.maxEntries = n
		}
	}
}

// TokenAuthenticator verifies sibling peer Bearer tokens via Kubernetes
// TokenReview and caches positive results in a bounded short-TTL SHA-256 map.
type TokenAuthenticator struct {
	reviewer         TokenReviewClient
	allowedAudiences []string
	expectedUsername string
	cacheTTL         time.Duration
	maxEntries       int
	now              func() time.Time

	mu    sync.Mutex
	cache map[[sha256.Size]byte]time.Time
}

// NewTokenAuthenticator constructs a fail-closed peer TokenAuthenticator.
func NewTokenAuthenticator(cfg *config.Config, reviewer TokenReviewClient, opts ...AuthOption) (*TokenAuthenticator, error) {
	if cfg == nil {
		return nil, errors.New("config is required")
	}
	if reviewer == nil {
		return nil, errors.New("token reviewer is required")
	}
	ns := strings.TrimSpace(cfg.PodNamespace)
	sa := strings.TrimSpace(cfg.ServiceAccountName)
	if ns == "" || sa == "" {
		return nil, errors.New("pod namespace and service account name are required for peer authentication")
	}
	if len(cfg.AllowedAudiences) == 0 {
		return nil, errors.New("allowed audiences must be non-empty")
	}

	a := &TokenAuthenticator{
		reviewer:         reviewer,
		allowedAudiences: slices.Clone(cfg.AllowedAudiences),
		expectedUsername: fmt.Sprintf("system:serviceaccount:%s:%s", ns, sa),
		cacheTTL:         MaxAuthCacheTTL,
		maxEntries:       defaultMaxCacheSize,
		now:              time.Now,
		cache:            make(map[[sha256.Size]byte]time.Time),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a, nil
}

// Authenticate validates bearerToken via the bounded SHA-256 cache or
// Kubernetes TokenReview, asserting Authenticated == true, audience match,
// non-expired JWT exp (when present), and exact controller ServiceAccount identity.
func (a *TokenAuthenticator) Authenticate(ctx context.Context, bearerToken string) error {
	if !IsValidBearerTokenValue(bearerToken) {
		return ErrUnauthenticated
	}

	now := a.now()

	// If the token is a JWT with an exp claim already in the past, fail closed immediately.
	jwtExp, hasJWTExp := parseJWTExpiry(bearerToken)
	if hasJWTExp && !jwtExp.After(now) {
		return ErrUnauthenticated
	}

	digest := sha256.Sum256([]byte(bearerToken))

	a.mu.Lock()
	if exp, ok := a.cache[digest]; ok {
		if exp.After(now) {
			a.mu.Unlock()
			return nil
		}
		delete(a.cache, digest)
	}
	a.mu.Unlock()

	tr := &authenticationv1.TokenReview{
		Spec: authenticationv1.TokenReviewSpec{
			Token:     bearerToken,
			Audiences: slices.Clone(a.allowedAudiences),
		},
	}
	res, err := a.reviewer.Create(ctx, tr, metav1.CreateOptions{})
	if err != nil {
		return fmt.Errorf("%w: tokenreview error: %w", ErrUnauthenticated, err)
	}
	if res == nil || !res.Status.Authenticated || res.Status.Error != "" {
		return ErrUnauthenticated
	}
	if !HasMatchingAudience(res.Status.Audiences, a.allowedAudiences) {
		return ErrUnauthenticated
	}
	if res.Status.User.Username != a.expectedUsername {
		return ErrUnauthorizedPeer
	}

	// Cache positive verification bounded by <= 30s and <= token expiry.
	cacheExp := now.Add(a.cacheTTL)
	if hasJWTExp && jwtExp.Before(cacheExp) {
		cacheExp = jwtExp
	}
	if cacheExp.After(now) {
		a.mu.Lock()
		a.purgeExpiredLocked(now)
		if _, exists := a.cache[digest]; !exists && len(a.cache) >= a.maxEntries {
			a.evictEarliestLocked()
		}
		a.cache[digest] = cacheExp
		a.mu.Unlock()
	}
	return nil
}

func (a *TokenAuthenticator) purgeExpiredLocked(now time.Time) {
	for k, exp := range a.cache {
		if !exp.After(now) {
			delete(a.cache, k)
		}
	}
}

func (a *TokenAuthenticator) evictEarliestLocked() {
	var oldestKey [sha256.Size]byte
	var oldestExp time.Time
	first := true
	for k, exp := range a.cache {
		if first || exp.Before(oldestExp) {
			oldestKey = k
			oldestExp = exp
			first = false
		}
	}
	if !first {
		delete(a.cache, oldestKey)
	}
}

// HasMatchingAudience reports whether got contains at least one audience in allowed.
func HasMatchingAudience(got, allowed []string) bool {
	for _, aud := range got {
		if slices.Contains(allowed, aud) {
			return true
		}
	}
	return false
}

// IsValidBearerTokenValue reports whether tok is a non-empty, bounded-length
// bearer token containing no whitespace or control characters.
func IsValidBearerTokenValue(tok string) bool {
	if tok == "" || len(tok) > MaxBearerTokenBytes || strings.TrimSpace(tok) != tok {
		return false
	}
	for i := range len(tok) {
		c := tok[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// ExtractBearerTokenFromHeader parses a strict RFC 6750 "Bearer <token>" header.
func ExtractBearerTokenFromHeader(authHeader string) (string, error) {
	scheme, tok, ok := strings.Cut(authHeader, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", ErrUnauthenticated
	}
	if !IsValidBearerTokenValue(tok) {
		return "", ErrUnauthenticated
	}
	return tok, nil
}

// parseJWTExpiry extracts the numeric "exp" claim from a 3-segment JWT payload
// solely to clamp positive cache TTL downward after TokenReview verification.
func parseJWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp *float64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp == nil {
		return time.Time{}, false
	}
	exp := *claims.Exp
	if math.IsNaN(exp) || math.IsInf(exp, 0) || exp <= 0 || exp >= maxJWTExpiryUnix {
		return time.Time{}, false
	}
	return time.Unix(int64(math.Floor(exp)), 0).UTC(), true
}
