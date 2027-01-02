package config

import (
	"errors"
	"fmt"
	"path"
	"strings"
)

type parsedFQDNPattern struct {
	empty        bool
	bareWildcard bool
	leadingWild  bool
	labels       []string
}

func parseFQDNPattern(raw string) (parsedFQDNPattern, error) {
	trimmed := strings.ToLower(strings.TrimSpace(raw))
	if trimmed == "" {
		return parsedFQDNPattern{empty: true}, nil
	}
	if trimmed == "*" || trimmed == "**" {
		return parsedFQDNPattern{bareWildcard: true}, nil
	}
	if trimmed == "." || trimmed == "*." || trimmed == "**." {
		return parsedFQDNPattern{}, errors.New("wildcard pattern must have a non-empty base")
	}
	blk := strings.TrimSuffix(trimmed, ".")
	if strings.ContainsAny(blk, "/\\") {
		return parsedFQDNPattern{}, errors.New("pattern must not contain path separators")
	}

	var leadingWild bool
	base := blk
	switch {
	case strings.HasPrefix(blk, "**."):
		leadingWild = true
		base = blk[3:]
	case strings.HasPrefix(blk, "*."):
		leadingWild = true
		base = blk[2:]
	}
	if base == "" {
		return parsedFQDNPattern{}, errors.New("wildcard pattern must have a non-empty base")
	}

	parts := strings.Split(base, ".")
	for _, lbl := range parts {
		if lbl == "" {
			return parsedFQDNPattern{}, errors.New("pattern must not contain empty labels")
		}
		if _, err := path.Match(lbl, "a"); err != nil {
			return parsedFQDNPattern{}, fmt.Errorf("invalid glob syntax in label %q: %w", lbl, err)
		}
	}
	return parsedFQDNPattern{
		leadingWild: leadingWild,
		labels:      parts,
	}, nil
}

// ValidateFQDNPattern validates an operator-supplied FQDN glob pattern used in
// BLOCKED_FQDN_PATTERNS or REQUIRE_HUMAN_FQDN_PATTERNS.
func ValidateFQDNPattern(raw string) error {
	_, err := parseFQDNPattern(raw)
	return err
}

func labelMatchesPattern(pattern, concreteLabel string) bool {
	matched, err := path.Match(pattern, concreteLabel)
	if err != nil {
		// Fail closed on any glob evaluation error.
		return true
	}
	return matched
}

// FQDNPatternsOverlap reports whether requested FQDN pattern req (exact or
// leading "*.") overlaps blocked pattern rawPattern in either direction
// (case-insensitive). Bare wildcards ("*" / "**") only match bare wildcard
// requests so DefaultBlockedFQDNPatterns still permits concrete hostnames such
// as "api.example.com". Fails closed (returns true) on any malformed pattern.
//
// Bidirectional label-by-label intersection guarantees:
//   - If "*.internal" or "**.corp.example.com" is blocked, matching exact and
//     subdomain wildcard requests (including broader "*.example.com") are denied.
//   - If "secret.example.com", "api-*.example.com", or "secret.*.com" is
//     blocked, "*.example.com" is ALSO denied because the wildcard grant could
//     match a blocked hostname.
func FQDNPatternsOverlap(req, rawPattern string) bool {
	return fqdnPatternsMatch(req, rawPattern, false)
}

// MatchesRequireHumanFQDNPattern reports whether requested FQDN pattern req
// matches a REQUIRE_HUMAN_FQDN_PATTERNS entry. It shares the exact same parser
// and bidirectional matcher as FQDNPatternsOverlap, EXCEPT bare wildcards
// ("*" / "**") return true so operators can escalate ALL FQDN requests to
// human review with REQUIRE_HUMAN_FQDN_PATTERNS="*". Fails closed (returns
// true) on any malformed pattern.
func MatchesRequireHumanFQDNPattern(req, rawPattern string) bool {
	return fqdnPatternsMatch(req, rawPattern, true)
}

func fqdnPatternsMatch(req, rawPattern string, bareMatchesAll bool) bool {
	blk, err := parseFQDNPattern(rawPattern)
	if err != nil {
		// Fail closed on malformed operator pattern.
		return true
	}
	if blk.empty {
		return false
	}

	normalizedReq := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(req)), ".")
	if blk.bareWildcard {
		if bareMatchesAll {
			return true
		}
		return normalizedReq == "*" || normalizedReq == "**"
	}

	reqWild, reqBase := splitWildcardFQDN(normalizedReq)
	reqLabels := strings.Split(reqBase, ".")
	k := len(reqLabels)
	m := len(blk.labels)

	if !reqWild {
		if !blk.leadingWild {
			if k != m {
				return false
			}
			for i := range m {
				if !labelMatchesPattern(blk.labels[i], reqLabels[i]) {
					return false
				}
			}
			return true
		}
		// Leading *. or **. requires >= 1 concrete label before blk.labels.
		if k <= m {
			return false
		}
		offset := k - m
		for i := range m {
			if !labelMatchesPattern(blk.labels[i], reqLabels[offset+i]) {
				return false
			}
		}
		return true
	}

	// Wildcard request *.r_0..r_{k-1} matches [x_1..x_p, r_0..r_{k-1}] for p >= 1.
	if !blk.leadingWild {
		// Concrete-length pattern b_0..b_{m-1} intersects iff m > k and
		// trailing k labels b_{m-k..m-1} match r_0..r_{k-1}.
		if m <= k {
			return false
		}
		offset := m - k
		for i := range k {
			if !labelMatchesPattern(blk.labels[offset+i], reqLabels[i]) {
				return false
			}
		}
		return true
	}

	// Both have leading wildcards: *.r_0..r_{k-1} and (*|**.)b_0..b_{m-1}.
	// They share a common concrete hostname iff their right-aligned overlapping
	// suffix of length min(k, m) matches label-by-label.
	n := min(k, m)
	reqOffset := k - n
	blkOffset := m - n
	for i := range n {
		if !labelMatchesPattern(blk.labels[blkOffset+i], reqLabels[reqOffset+i]) {
			return false
		}
	}
	return true
}

func splitWildcardFQDN(pattern string) (isWildcard bool, base string) {
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		return true, rest
	}
	return false, pattern
}
