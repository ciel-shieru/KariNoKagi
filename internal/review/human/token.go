// Package human implements KariNoKagi's human review coordinator, single-use
// callback token generation/verification, preset and custom deny reason
// resolution, and strict-CSP HTML review card + decision API HTTP handlers.
package human

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
)

const (
	// callbackTokenBytes is 256 bits of CSPRNG entropy per PLAN.md §8.2.
	callbackTokenBytes = 32
	sha256HexLength    = 64
)

// dummySHA256Hex is used to equalize constant-time comparison work when no
// CallbackTokenHash is stored on the NAR.
var dummySHA256Hex = []byte(strings.Repeat("0", sha256HexLength))

var (
	ErrInvalidToken       = errors.New("invalid or missing callback token")
	ErrReviewExpired      = errors.New("human review window has expired")
	ErrAlreadyDecided     = errors.New("network access request has already been decided")
	ErrInvalidAction      = errors.New("invalid decision action: must be allow or deny")
	ErrInvalidReviewer    = errors.New("invalid reviewer identifier")
	ErrInvalidPresetIndex = errors.New("deny reason preset index out of range")
	ErrEmptyCustomReason  = errors.New("custom deny reason must not be empty")
	ErrMissingDenyReason  = errors.New("deny decision requires a preset index or custom reason")
	ErrAmbiguousDenyReason = errors.New("cannot supply both a preset index and a custom deny reason")
	ErrInvalidOverrideTTL = errors.New("override TTL must be greater than zero")
	ErrRequestNotFound    = errors.New("network access request not found")
)

// GenerateCallbackToken generates a single-use 256-bit random token and its
// lowercase hex SHA-256 hash. Only the hash is stored on the NAR status.
func GenerateCallbackToken() (rawToken, sha256Hex string, err error) {
	buf := make([]byte, callbackTokenBytes)
	if _, err = rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate callback token: %w", err)
	}
	rawToken = base64.RawURLEncoding.EncodeToString(buf)
	return rawToken, HashCallbackToken(rawToken), nil
}

// HashCallbackToken returns the lowercase hex-encoded SHA-256 digest of rawToken.
func HashCallbackToken(rawToken string) string {
	sum := sha256.Sum256([]byte(rawToken))
	return hex.EncodeToString(sum[:])
}

// VerifyCallbackToken verifies incomingToken against nar.Status.CallbackTokenHash
// in constant time BEFORE checking expiry or phase whenever a hash is present,
// preventing unauthenticated expiry/phase oracle leaks.
func VerifyCallbackToken(nar *v1alpha1.NetworkAccessRequest, incomingToken string, now time.Time, reviewTimeout time.Duration) error {
	if nar == nil {
		return ErrRequestNotFound
	}
	if incomingToken == "" {
		return ErrInvalidToken
	}

	incomingHash := []byte(HashCallbackToken(incomingToken))
	storedHash := strings.ToLower(strings.TrimSpace(nar.Status.CallbackTokenHash))
	if len(storedHash) == sha256HexLength {
		if subtle.ConstantTimeCompare(incomingHash, []byte(storedHash)) != 1 {
			return ErrInvalidToken
		}
	} else {
		_ = subtle.ConstantTimeCompare(incomingHash, dummySHA256Hex)
		if nar.Status.Phase != v1alpha1.PhasePendingReview {
			return ErrAlreadyDecided
		}
		return ErrInvalidToken
	}

	if nar.Status.Phase != v1alpha1.PhasePendingReview {
		return ErrAlreadyDecided
	}
	if nar.CreationTimestamp.IsZero() || reviewTimeout <= 0 || !now.Before(nar.CreationTimestamp.Add(reviewTimeout)) {
		return ErrReviewExpired
	}
	return nil
}

// ReviewCardURL builds the signed HTML review card URL for a PendingReview NAR.
// Returns "" when publicBaseURL or rawToken is empty.
func ReviewCardURL(publicBaseURL, namespace, narName, rawToken string) string {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" || rawToken == "" {
		return ""
	}
	q := url.Values{}
	q.Set("token", rawToken)
	return fmt.Sprintf("%s/review/%s/%s?%s",
		base,
		url.PathEscape(namespace),
		url.PathEscape(narName),
		q.Encode(),
	)
}

// DecideAPIURL builds the decision callback API URL for a NAR.
// The callback token is intentionally omitted from the URL; callers pass it
// via Authorization: Bearer or POST body.
func DecideAPIURL(publicBaseURL, namespace, narName string) string {
	base := strings.TrimRight(strings.TrimSpace(publicBaseURL), "/")
	if base == "" {
		return ""
	}
	return fmt.Sprintf("%s/api/v1/reviews/%s/%s/decide",
		base,
		url.PathEscape(namespace),
		url.PathEscape(narName),
	)
}
