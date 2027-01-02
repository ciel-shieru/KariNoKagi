package attest_test

// PLAN.md §2.5 / watch-out 10 and ADR 0009 — JCS canonicalisation compatibility pins.
// The expected canonical byte strings and SHA-256 digests below were captured from
// the PRE-refactor parser (encoding/json.Decoder-token based). Any refactor of the
// strict JSON front end (e.g. onto internal/jsonstrict) MUST keep every success-path
// digest byte-identical and every failure-path rejected, because tool-input
// attestation hashes are correlated across hook, server replicas and peers.
// Error MESSAGES are not pinned (only rejection + ErrInvalidInput wrapping), because
// the shared parser returns static sentinel errors instead of key-reflecting text.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"karinokagi.jjgadgets.tech/internal/attest"
)

// jcsCanonVector pins one CanonicalizeJSON success vector: exact canonical bytes
// (when wantCanon is non-empty) and the SHA-256 digest of the canonical bytes.
type jcsCanonVector struct {
	name       string
	raw        string
	wantCanon  string
	wantDigest string
}

func TestJCSCompatibilityCanonicalizeJSON(t *testing.T) {
	t.Parallel()

	depth65 := strings.Repeat(`{"a":`, 64) + `1` + strings.Repeat(`}`, 64)

	vectors := []jcsCanonVector{
		{name: "simple-sorted", raw: `{"b":1,"a":2}`, wantCanon: `{"a":2,"b":1}`, wantDigest: "d3626ac30a87e6f7a6428233b3c68299976865fa5508e4267c5415c76af7a772"},
		{name: "tool-input-style", raw: `{"ports":[{"protocol":"TCP","port":443}],"destination":{"fqdn":{"hostnames":["api.example.com"]}},"justification":"fetch <docs> & specs"}`, wantCanon: `{"destination":{"fqdn":{"hostnames":["api.example.com"]}},"justification":"fetch <docs> & specs","ports":[{"port":443,"protocol":"TCP"}]}`, wantDigest: "7846dd6de5c5098b00c78a73856a6993a9e28777d5f9511dd3b1c1e1056924ae"},
		{name: "numbers", raw: `{"negZero":-0,"zero":0,"big":1e20,"sci":1e21,"small":0.000001,"tiny":1e-7,"frac":1.5,"negFrac":-3.25e-7,"huge":123456789012345678901234567890,"intFloat":4.0}`, wantCanon: `{"big":100000000000000000000,"frac":1.5,"huge":1.2345678901234568e+29,"intFloat":4,"negFrac":-3.25e-7,"negZero":0,"sci":1e+21,"small":0.000001,"tiny":1e-7,"zero":0}`, wantDigest: "21882e0ad574f250b9f42ab1f6318fd935e954ae17337bee222d2375c8262451"},
		{name: "strings", raw: `{"esc":"a\"b\\c\nd\te\f\rg\u001Fh","emoji":"\ud83d\ude00","uni":"h\u00e9llo\u3000\u03c0","empty":"","html":"<a>&b"}`, wantCanon: "{\"emoji\":\"\U0001F600\",\"empty\":\"\",\"esc\":\"a\\\"b\\\\c\\nd\\te\\f\\rg\\u001fh\",\"html\":\"<a>&b\",\"uni\":\"h\u00e9llo\u3000\u03c0\"}", wantDigest: "e09075af04058bf5a34e274bb797ff8bde8f0ee7ad5dc95991371c202c04d244"},
		{name: "nested-arrays", raw: `{"a":[1,[2,[3,[]]],null,true,false]}`, wantCanon: `{"a":[1,[2,[3,[]]],null,true,false]}`, wantDigest: "bacf4b116566d7b5b5471e217ed3c41029e83b4bf4af964ba53fe6cfe6d8e49c"},
		{name: "utf16-key-order", raw: `{"\ue000":1,"\ud83d\ude00":2,"A":3,"a":4,"Z":5}`, wantCanon: "{\"A\":3,\"Z\":5,\"a\":4,\"\U0001F600\":2,\"\uE000\":1}", wantDigest: "7f9adffcdd0979f9e514290e2958b2cbbd9233037f49cacf93805b8dca801c3f"},
		{name: "top-null", raw: `null`, wantCanon: `null`, wantDigest: "74234e98afe7498fb5daf1f36ac2d78acc339464f950703b8c019892f982b90b"},
		{name: "top-number", raw: `42`, wantCanon: `42`, wantDigest: "73475cb40a568e8da8a045ced110137e159f890ac4da883b6b17dc651b3a8049"},
		{name: "top-string", raw: `"x"`, wantCanon: `"x"`, wantDigest: "ba2df4903a2c14e86dc3bcca58911b44ac1d2514b7227bf6eb08cfb978f55a1b"},
		{name: "top-bool", raw: `true`, wantCanon: `true`, wantDigest: "b5bea41b6c623f7c09f1bf24dcae58ebab3c0cdd90ad966bc43a45b44867e12b"},
		{name: "top-array", raw: `[1,2]`, wantCanon: `[1,2]`, wantDigest: "49a64717d5d4cb19952e6eac2946415cf6879adacf9908e7d872332d32c6e684"},
		{name: "depth-65-ok", raw: depth65, wantCanon: depth65, wantDigest: "a741f79345b1f3886abe63c669e21f7aa6a2f3147600c61f6c0d6cee13802adb"},
		{name: "underflow-to-zero", raw: `{"x":1e-999,"y":-1e-999}`, wantCanon: `{"x":0,"y":0}`, wantDigest: "cc978be5ab093d2b7fb688557d3772db2cf0fcebcd4262ff5954e634d0e2fbbd"},
		{name: "case-distinct-keys", raw: `{"a":1,"A":2,"a ":3}`, wantCanon: `{"A":2,"a":1,"a ":3}`, wantDigest: "461ddc42ae25231578ba82af70905553947716be87164972cb10f5d707c470b5"},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			got, err := attest.CanonicalizeJSON(json.RawMessage(v.raw))
			if err != nil {
				t.Fatalf("CanonicalizeJSON failed: %v", err)
			}
			if v.wantCanon != "" && string(got) != v.wantCanon {
				t.Errorf("canonical bytes mismatch:\ngot:  %s\nwant: %s", string(got), v.wantCanon)
			}
			sum := sha256.Sum256(got)
			if digest := hex.EncodeToString(sum[:]); digest != v.wantDigest {
				t.Errorf("JCS digest mismatch:\ngot:  %s\nwant: %s", digest, v.wantDigest)
			}
		})
	}
}

// TestJCSCompatibilityCanonicalizeJSONRejections pins the pre-refactor rejection
// semantics: duplicate keys (exact and \u-escaped at any level), trailing data,
// malformed JSON, empty payloads, invalid UTF-8, unpaired surrogate escapes,
// non-finite numbers, and excessive nesting must all fail closed with an error
// wrapping ErrInvalidInput. Error text is deliberately NOT pinned.
func TestJCSCompatibilityCanonicalizeJSONRejections(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		raw  string
	}{
		{name: "depth-66-exceeded", raw: strings.Repeat(`{"a":`, 65) + `1` + strings.Repeat(`}`, 65)},
		{name: "overflow-number", raw: `{"x":1e999}`},
		{name: "duplicate-exact-keys", raw: `{"a":1,"a":2}`},
		{name: "duplicate-escaped-key", raw: `{"a":1,"\u0061":2}`},
		{name: "duplicate-nested-key", raw: `{"a":{"b":1,"b":2}}`},
		{name: "trailing-second-object", raw: `{}{}`},
		{name: "trailing-garbage", raw: `{} x`},
		{name: "whitespace-only", raw: `   `},
		{name: "empty", raw: ``},
		{name: "malformed", raw: `{"a":`},
		{name: "invalid-utf8", raw: "{\"a\":\"" + string([]byte{0xff}) + "\"}"},
		{name: "lone-high-surrogate", raw: `{"a":"\ud800"}`},
		{name: "lone-low-surrogate", raw: `{"a":"\udc00"}`},
		{name: "reversed-surrogate-pair", raw: `{"a":"\udc00\ud800"}`},
		{name: "surrogate-in-key", raw: `{"\ud801":1}`},
		{name: "two-high-surrogates", raw: `{"a":"\ud800\ud801"}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := attest.CanonicalizeJSON(json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("expected rejection for %s, got nil error", tc.name)
			}
			if !errors.Is(err, attest.ErrInvalidInput) {
				t.Errorf("error does not wrap ErrInvalidInput: %v", err)
			}
		})
	}
}

// jcsHashVector pins one CanonicalizeAndHash success vector.
type jcsHashVector struct {
	name     string
	tool     string
	raw      string
	wantTool string
	wantID   string
	wantHash string
}

// TestJCSCompatibilityCanonicalizeAndHash pins the attestation-envelope digests
// consumed by hook, server, and peer hash correlation (PLAN watch-out 10).
func TestJCSCompatibilityCanonicalizeAndHash(t *testing.T) {
	t.Parallel()

	vectors := []jcsHashVector{
		{name: "rna-basic", tool: "request_network_access", raw: `{"justification":"papers","ports":[{"port":443,"protocol":"TCP"}]}`, wantTool: "request_network_access", wantID: "", wantHash: "cf20fa7df465763ee2193781e1aca7844672fc035d7c83ec7142ec440ecb39e2"},
		{name: "rna-with-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":"0123456789abcdef0123456789abcdef","justification":"x"}`, wantTool: "request_network_access", wantID: "0123456789abcdef0123456789abcdef", wantHash: "bf103df0949abda7e6a197954e13fac9dacefde34389135d7e48693799cf69f4"},
		{name: "rna-prefixed-tool", tool: "mcp__karinokagi__request_network_access", raw: `{"justification":"papers"}`, wantTool: "request_network_access", wantID: "", wantHash: "972095884f7118668d6ec07267f612137cc4c2a6efcd09eb69f7e73f887b143c"},
		{name: "list-active-prefixed", tool: "karinokagi_list_active_network_access", raw: `{}`, wantTool: "list_active_network_access", wantID: "", wantHash: "4192ad5f005624c96e6809b1be4f26f826eed846c8e0494962e7b5761f78c000"},
		{name: "nested-attestation-id-kept", tool: "request_network_access", raw: `{"nested":{"_attestation_id":"keep"}}`, wantTool: "request_network_access", wantID: "", wantHash: "6c1527bc39f03679b4f154a02c78f77abad630de1d87d81b06501bd9a3c0eb2c"},
		{name: "numbers-envelope", tool: "request_network_access", raw: `{"port":4.43e2,"negZero":-0}`, wantTool: "request_network_access", wantID: "", wantHash: "b80b6ddec908d0938df363aafd97c24ed83ec2b4747142a8ecaa1cca93b7fd47"},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			tool, id, hash, err := attest.CanonicalizeAndHash(v.tool, json.RawMessage(v.raw))
			if err != nil {
				t.Fatalf("CanonicalizeAndHash failed: %v", err)
			}
			if tool != v.wantTool || id != v.wantID || hash != v.wantHash {
				t.Errorf("got tool=%q id=%q hash=%s; want tool=%q id=%q hash=%s", tool, id, hash, v.wantTool, v.wantID, v.wantHash)
			}
		})
	}
}

// TestJCSCompatibilityCanonicalizeAndHashRejections pins the pre-refactor
// CanonicalizeAndHash rejection semantics (ErrInvalidToolName for unknown tools,
// ErrInvalidInput for every other malformed envelope).
func TestJCSCompatibilityCanonicalizeAndHashRejections(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name     string
		tool     string
		raw      string
		wantSent error
	}{
		{name: "unknown-tool", tool: "unknown_tool", raw: `{}`, wantSent: attest.ErrInvalidToolName},
		{name: "null-root", tool: "request_network_access", raw: `null`, wantSent: attest.ErrInvalidInput},
		{name: "array-root", tool: "request_network_access", raw: `[1,2]`, wantSent: attest.ErrInvalidInput},
		{name: "number-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":123}`, wantSent: attest.ErrInvalidInput},
		{name: "bool-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":true}`, wantSent: attest.ErrInvalidInput},
		{name: "null-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":null}`, wantSent: attest.ErrInvalidInput},
		{name: "object-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":{}}`, wantSent: attest.ErrInvalidInput},
		{name: "empty-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":""}`, wantSent: attest.ErrInvalidInput},
		{name: "whitespace-attestation-id", tool: "request_network_access", raw: `{"_attestation_id":"  "}`, wantSent: attest.ErrInvalidInput},
		{name: "duplicate-keys", tool: "request_network_access", raw: `{"a":1,"a":2}`, wantSent: attest.ErrInvalidInput},
		{name: "escaped-duplicate-keys", tool: "request_network_access", raw: `{"a":1,"\u0061":2}`, wantSent: attest.ErrInvalidInput},
		{name: "deeply-nested-80", tool: "request_network_access", raw: strings.Repeat(`{"a":`, 80) + `1` + strings.Repeat(`}`, 80), wantSent: attest.ErrInvalidInput},
		{name: "lone-surrogate", tool: "request_network_access", raw: `{"a":"\ud800"}`, wantSent: attest.ErrInvalidInput},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, _, err := attest.CanonicalizeAndHash(tc.tool, json.RawMessage(tc.raw))
			if err == nil {
				t.Fatalf("expected rejection for %s, got nil error", tc.name)
			}
			if !errors.Is(err, tc.wantSent) {
				t.Errorf("error does not wrap %v: %v", tc.wantSent, err)
			}
		})
	}
}
