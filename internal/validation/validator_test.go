package validation

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"

	"karinokagi.jjgadgets.tech/api/v1alpha1"
	"karinokagi.jjgadgets.tech/internal/config"
	"karinokagi.jjgadgets.tech/internal/policy"
)

func mustScheme(t *testing.T) *runtime.Scheme {
	t.Helper()
	s := runtime.NewScheme()
	if err := policy.AddToScheme(s); err != nil {
		t.Fatalf("policy.AddToScheme: %v", err)
	}
	return s
}

func newValidatedConfig(t *testing.T, kind config.NetworkPolicyKind) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.NetworkPolicyKind = kind
	cfg.AuthorizedSubjectsRaw = []string{"agents:default"}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("cfg.Validate: %v", err)
	}
	return cfg
}

func newCandidateNAR(dest v1alpha1.DestinationSpec, ports []v1alpha1.PortSpec) *v1alpha1.NetworkAccessRequest {
	return &v1alpha1.NetworkAccessRequest{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "nar-01jtest000001",
			Namespace: "agents",
		},
		Spec: v1alpha1.NetworkAccessRequestSpec{
			SourcePod: v1alpha1.SourcePodRef{
				Name:           "agent-0",
				UID:            types.UID("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"),
				PodID:          "f47ac10b-58cc-4372-a567-0e02b2c3d479",
				ServiceAccount: "default",
				SessionID:      "sess-1",
			},
			ValidityMode:    v1alpha1.ValidityModeTTL,
			Justification:   "Retrieve API documentation for the requested task",
			DestinationType: dest.Type(),
			Destination:     dest,
			Ports:           ports,
		},
	}
}

func assertInvalidRequest(t *testing.T, err error, wantStage Stage, wantSubstr string) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected error (stage=%s, substr=%q), got nil", wantStage, wantSubstr)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) {
		t.Fatalf("expected *ValidationError, got %T: %v", err, err)
	}
	if ve.Stage != wantStage {
		t.Errorf("ValidationError.Stage = %q, want %q (msg=%q)", ve.Stage, wantStage, ve.Message)
	}
	if !strings.HasPrefix(ve.Error(), "invalid request: ") {
		t.Errorf("error %q must have 'invalid request: ' prefix", ve.Error())
	}
	if wantSubstr != "" && !strings.Contains(strings.ToLower(ve.Error()), strings.ToLower(wantSubstr)) {
		t.Errorf("error %q does not contain %q", ve.Error(), wantSubstr)
	}
}

func TestNewValidatorFailClosed(t *testing.T) {
	cfg := newValidatedConfig(t, config.PolicyKindCilium)
	b, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	cl := fake.NewClientBuilder().WithScheme(mustScheme(t)).Build()

	if _, err := NewValidator(nil, b, cl); err == nil {
		t.Error("expected error for nil cfg")
	}
	if _, err := NewValidator(cfg, nil, cl); err == nil {
		t.Error("expected error for nil backend")
	}
	if _, err := NewValidator(cfg, b, nil); err == nil {
		t.Error("expected error for nil client")
	}

	// Unvalidated cfg with bad BlockedCIDRs must fail closed.
	badCfg := config.DefaultConfig()
	badCfg.BlockedCIDRs = []string{"not-a-cidr"}
	if _, err := NewValidator(badCfg, b, cl); err == nil {
		t.Error("expected error for invalid BlockedCIDRs")
	}

	// Malformed BlockedFQDNPatterns globs must fail closed in NewValidator.
	for _, badPat := range []string{"[unclosed", "api..example.com", "foo/bar.com", "*."} {
		badFQDNCfg := newValidatedConfig(t, config.PolicyKindCilium)
		badFQDNCfg.BlockedFQDNPatterns = []string{badPat}
		if _, err := NewValidator(badFQDNCfg, b, cl); err == nil {
			t.Errorf("expected error for invalid BlockedFQDNPatterns entry %q", badPat)
		}
	}
}

func TestStage1_FQDNCapabilityCheck(t *testing.T) {
	cfg := newValidatedConfig(t, config.PolicyKindKubernetes)
	b, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	cl := fake.NewClientBuilder().WithScheme(mustScheme(t)).Build()
	v, err := NewValidator(cfg, b, cl)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	nar := newCandidateNAR(v1alpha1.DestinationSpec{
		FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
	}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})

	err = v.Validate(context.Background(), nar)
	if err == nil {
		t.Fatal("expected Stage 1 denial, got nil")
	}
	const wantExact = "FQDN/DNS based network policies are not supported by the NetworkPolicy implementation used."
	if err.Error() != wantExact {
		t.Fatalf("Stage 1 error = %q, want exact %q", err.Error(), wantExact)
	}
	var ve *ValidationError
	if !errors.As(err, &ve) || ve.Stage != StageCapability {
		t.Errorf("expected StageCapability ValidationError, got %+v", err)
	}
}

func TestStage2_InputAndSyntaxValidation(t *testing.T) {
	cfg := newValidatedConfig(t, config.PolicyKindCilium)
	b, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	cl := fake.NewClientBuilder().WithScheme(mustScheme(t)).Build()
	v, err := NewValidator(cfg, b, cl)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	tcp443 := []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}}

	t.Run("nil nar", func(t *testing.T) {
		assertInvalidRequest(t, v.Validate(context.Background(), nil), StageSyntax, "nil")
	})

	t.Run("namespace and sourcePod.podID validated in Stage 2 before Stage 4 cluster calls", func(t *testing.T) {
		listCalled := false
		strictCL := fake.NewClientBuilder().
			WithScheme(mustScheme(t)).
			WithInterceptorFuncs(interceptor.Funcs{
				List: func(ctx context.Context, c client.WithWatch, list client.ObjectList, opts ...client.ListOption) error {
					listCalled = true
					return c.List(ctx, list, opts...)
				},
			}).
			Build()
		sv, err := NewValidator(cfg, b, strictCL)
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}

		for _, badNS := range []string{"", " agents", "Agents", "bad_ns"} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{
					Targets: []v1alpha1.PodTarget{{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
					}},
				},
			}, tcp443)
			nar.Namespace = badNS
			assertInvalidRequest(t, sv.Validate(context.Background(), nar), StageSyntax, "namespace")
		}

		for _, badPodID := range []string{"", " abc", "bad pod id", strings.Repeat("a", 64)} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{
					Targets: []v1alpha1.PodTarget{{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
					}},
				},
			}, tcp443)
			nar.Spec.SourcePod.PodID = badPodID
			assertInvalidRequest(t, sv.Validate(context.Background(), nar), StageSyntax, "podID")
		}

		if listCalled {
			t.Fatal("Stage 4 List was called despite Stage 2 namespace/podID validation failure")
		}
	})

	t.Run("justification bounds", func(t *testing.T) {
		for _, j := range []string{"", "   \t\n  ", strings.Repeat("a", 2001)} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
			}, tcp443)
			nar.Spec.Justification = j
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "justification")
		}
	})

	t.Run("duration bounds", func(t *testing.T) {
		for _, d := range []time.Duration{0, -time.Second} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
			}, tcp443)
			nar.Spec.RequestedDuration = &metav1.Duration{Duration: d}
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "duration")
		}

		if d, err := ParseDuration(""); err != nil || d != nil {
			t.Errorf("ParseDuration('') = (%v, %v), want (nil, nil)", d, err)
		}
		if d, err := ParseDuration("15m"); err != nil || d == nil || d.Duration != 15*time.Minute {
			t.Errorf("ParseDuration('15m') = (%v, %v), want 15m", d, err)
		}
		if _, err := ParseDuration("0s"); err == nil {
			t.Error("ParseDuration('0s') expected error")
		}
		if _, err := ParseDuration("-5m"); err == nil {
			t.Error("ParseDuration('-5m') expected error")
		}
		if _, err := ParseDuration("bogus"); err == nil {
			t.Error("ParseDuration('bogus') expected error")
		}
	})

	t.Run("ports validation and duplicate rejection", func(t *testing.T) {
		tooMany := make([]v1alpha1.PortSpec, 17)
		for i := range tooMany {
			tooMany[i] = v1alpha1.PortSpec{Port: int32(8000 + i), Protocol: v1alpha1.ProtocolTCP}
		}
		cases := [][]v1alpha1.PortSpec{
			nil,
			{},
			tooMany,
			{{Port: 0, Protocol: v1alpha1.ProtocolTCP}},
			{{Port: -1, Protocol: v1alpha1.ProtocolTCP}},
			{{Port: 65536, Protocol: v1alpha1.ProtocolTCP}},
			{{Port: 443, Protocol: "SCTP"}},
			{{Port: 443, Protocol: ""}},
			{{Port: 443, Protocol: v1alpha1.ProtocolTCP}, {Port: 443, Protocol: v1alpha1.ProtocolTCP}},
		}
		for _, ports := range cases {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
			}, ports)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "port")
		}

		// Same port with different protocol (TCP + UDP) is permitted.
		narBothProto := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
		}, []v1alpha1.PortSpec{
			{Port: 443, Protocol: v1alpha1.ProtocolTCP},
			{Port: 443, Protocol: v1alpha1.ProtocolUDP},
		})
		if err := v.Validate(context.Background(), narBothProto); err != nil {
			t.Errorf("same port TCP+UDP unexpectedly rejected: %v", err)
		}
	})

	t.Run("destination branch exclusivity", func(t *testing.T) {
		narZero := newCandidateNAR(v1alpha1.DestinationSpec{}, tcp443)
		assertInvalidRequest(t, v.Validate(context.Background(), narZero), StageSyntax, "destination")

		narBoth := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
		}, tcp443)
		assertInvalidRequest(t, v.Validate(context.Background(), narBoth), StageSyntax, "destination")
	})

	t.Run("FQDN syntax and case-folded duplicate rejection", func(t *testing.T) {
		invalidHostnames := []string{
			"",
			"*",
			"*.com",
			"*.*.example.com",
			"a*.example.com",
			"foo.*.example.com",
			"**.example.com",
			"localhost",
			"singlelabel",
			"https://api.example.com",
			"api.example.com:443",
			"api.example.com/v1",
			"api.example.com.",
			".api.example.com",
			"api..example.com",
			"-bad.example.com",
			"bad-.example.com",
			"bad_underscore.example.com",
			" api.example.com",
			"api.example.com ",
			"api.example.com\n",
			"ex\u0430mple.com",  // Cyrillic 'а' homoglyph
			"example\u3002com", // fullwidth dot
			"xn--p1ai.example.com",
			strings.Repeat("a", 64) + ".example.com",
			strings.Repeat("a.", 127) + "com",
		}
		for _, host := range invalidHostnames {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{host}},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "")
		}

		// Case-folded duplicate FQDNs rejected.
		narDupFQDN := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"API.Example.COM", "api.example.com"}},
		}, tcp443)
		assertInvalidRequest(t, v.Validate(context.Background(), narDupFQDN), StageSyntax, "duplicate")

		// Empty and > 32 hostnames.
		narEmpty := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: nil},
		}, tcp443)
		assertInvalidRequest(t, v.Validate(context.Background(), narEmpty), StageSyntax, "hostnames")

		tooMany := make([]string, 33)
		for i := range tooMany {
			tooMany[i] = fmt.Sprintf("host-%02d.example.com", i)
		}
		narTooMany := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: tooMany},
		}, tcp443)
		assertInvalidRequest(t, v.Validate(context.Background(), narTooMany), StageSyntax, "hostnames")

		// Valid FQDNs pass end-to-end.
		for _, host := range []string{"api.github.com", "example.com", "*.example.com", "*.sub.example.com", "API.Example.COM"} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{host}},
			}, tcp443)
			if err := v.Validate(context.Background(), nar); err != nil {
				t.Errorf("valid hostname %q unexpectedly rejected: %v", host, err)
			}
		}
	})

	t.Run("CIDR syntax, canonical enforcement, and duplicate rejection", func(t *testing.T) {
		invalidCIDRs := []string{
			"",
			"not-a-cidr",
			"1.1.1.1",
			"198.51.100.5/24", // non-canonical host bits set
			"10.1.2.3/8",      // non-canonical
			"2001:db8::1/64",  // non-canonical IPv6
			" 1.1.1.1/32",
		}
		for _, cidr := range invalidCIDRs {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{cidr}},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "")
		}

		// Duplicate CIDRs (including IPv6 equivalent representations) rejected.
		for _, pair := range [][]string{
			{"1.1.1.1/32", "1.1.1.1/32"},
			{"2001:db8::/32", "2001:0db8::/32"},
		} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: pair},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, "duplicate")
		}
	})

	t.Run("Pod selector syntax and Cilium synthetic identity label rejection", func(t *testing.T) {
		badTargets := []struct {
			target v1alpha1.PodTarget
			substr string
		}{
			{
				target: v1alpha1.PodTarget{
					PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"invalid key!": "v"}},
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"env": "prod"}},
				},
				substr: "podSelector",
			},
			{
				target: v1alpha1.PodTarget{
					PodSelector: metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
					NamespaceSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{Key: "env", Operator: "BogusOp", Values: []string{"prod"}},
						},
					},
				},
				substr: "namespaceSelector",
			},
			{
				target: v1alpha1.PodTarget{
					PodSelector: metav1.LabelSelector{
						MatchExpressions: []metav1.LabelSelectorRequirement{
							{Key: "io.kubernetes.pod.namespace", Operator: metav1.LabelSelectorOpDoesNotExist},
						},
					},
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
				},
				substr: "reserved",
			},
			{
				target: v1alpha1.PodTarget{
					PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"io.cilium.k8s.policy.serviceaccount": "coredns"}},
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app"}},
				},
				substr: "reserved",
			},
			{
				target: v1alpha1.PodTarget{
					PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
					NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"io.cilium.k8s.namespace.labels.env": "prod"}},
				},
				substr: "reserved",
			},
		}
		for _, tc := range badTargets {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{tc.target}},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageSyntax, tc.substr)
		}
	})
}

func TestStage3_GuardrailBlocklists(t *testing.T) {
	tcp443 := []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}}

	t.Run("CIDR blocklist denies private/default/metadata/IPv4-in-IPv6/NAT64 and permits CGNAT", func(t *testing.T) {
		// Deliberately use DefaultConfig() WITHOUT calling cfg.Validate() to ensure
		// NewValidator parses BlockedCIDRs fail-closed.
		cfg := config.DefaultConfig()
		cfg.NetworkPolicyKind = config.PolicyKindCilium
		b, err := policy.NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}
		cl := fake.NewClientBuilder().WithScheme(mustScheme(t)).Build()
		v, err := NewValidator(cfg, b, cl)
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}

		deniedCIDRs := []string{
			"10.0.0.0/8",
			"10.42.0.1/32",
			"172.16.0.0/12",
			"172.20.1.5/32",
			"192.168.0.0/16",
			"192.168.1.1/32",
			"0.0.0.0/0",
			"0.0.0.0/1",
			"128.0.0.0/1",
			"169.254.169.254/32",
			"169.254.0.0/16",
			"127.0.0.1/32",
			"224.0.0.1/32",
			"::/0",
			"::/1",
			"8000::/1",
			"::1/128",
			"fe80::1/128",
			"fc00::/7",
			"fd12:3456::1/128",
			"ff02::1/128",
			"::ffff:169.254.169.254/128",
			"::ffff:10.0.0.1/128",
			"64:ff9b::a9fe:a9fe/128",
			"2.0.0.0/7",
		}
		for _, cidr := range deniedCIDRs {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{cidr}},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageBlocklist, "")
		}

		permittedCIDRs := []string{
			"100.64.0.1/32", // CGNAT (Tailscale / WireGuard / VPN) MUST be permitted!
			"100.64.0.0/10",
			"1.1.1.1/32",
			"198.51.100.0/24",
			"2606:4700:4700::1111/128",
		}
		for _, cidr := range permittedCIDRs {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{cidr}},
			}, tcp443)
			if err := v.Validate(context.Background(), nar); err != nil {
				t.Errorf("permitted CIDR %q unexpectedly rejected: %v", cidr, err)
			}
		}
	})

	t.Run("FQDN bidirectional blocklist overlap including globs and **.", func(t *testing.T) {
		cfg := newValidatedConfig(t, config.PolicyKindCilium)
		cfg.BlockedFQDNPatterns = append(cfg.BlockedFQDNPatterns,
			"secret.example.com",
			"*.corp.example.net",
			"api-*.glob.org",
			"**.deep.example.io",
			"secret.*.info",
		)
		b, err := policy.NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}
		cl := fake.NewClientBuilder().WithScheme(mustScheme(t)).Build()
		v, err := NewValidator(cfg, b, cl)
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}

		deniedFQDNs := []string{
			"db.internal",
			"DB.INTERNAL",
			"*.db.internal",
			"cluster.local",
			"*.cluster.local",
			"kubernetes.default.svc.cluster.local",
			"foo.localhost",
			"*.sub.localhost",
			"secret.example.com",
			"SECRET.EXAMPLE.COM",
			"*.example.com",         // wildcard overlaps blocked exact secret.example.com
			"*.example.net",         // broader wildcard overlaps blocked *.corp.example.net
			"a.corp.example.net",    // exact under blocked *.corp.example.net
			"*.db.corp.example.net", // narrower wildcard under blocked *.corp.example.net
			"api-prod.glob.org",     // exact matches api-*.glob.org
			"*.glob.org",            // wildcard overlaps api-*.glob.org
			"a.deep.example.io",     // exact under **.deep.example.io
			"*.example.io",          // broader wildcard overlaps **.deep.example.io
			"*.anything.info",       // wildcard overlaps secret.*.info
			"secret.foo.info",       // exact matches secret.*.info
		}
		for _, host := range deniedFQDNs {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{host}},
			}, tcp443)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageBlocklist, "blocked")
		}

		permittedFQDNs := []string{
			"api.example.com",
			"example.com",
			"public.example.net",
			"web.glob.org",
			"deep.example.io",
			"public.foo.info",
			"myinternal.com",
			"api.github.com",
			"*.arxiv.org",
		}
		for _, host := range permittedFQDNs {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{host}},
			}, tcp443)
			if err := v.Validate(context.Background(), nar); err != nil {
				t.Errorf("permitted FQDN %q unexpectedly rejected: %v", host, err)
			}
		}
	})
}

func TestFQDNPatternsOverlap(t *testing.T) {
	tests := []struct {
		req, blk string
		want     bool
	}{
		{"*", "*", true},
		{"api.github.com", "*", false},
		{"*.example.com", "*", false},
		{"*.internal", "*.internal", true},
		{"db.internal", "*.internal", true},
		{"*.db.internal", "*.internal", true},
		{"*.example.com", "secret.example.com", true},
		{"*.example.com", "a.secret.example.com", true},
		{"*.example.com", "example.com", false},
		{"api.example.com", "secret.example.com", false},
		{"*.example.net", "*.corp.example.net", true},
		{"*.corp.example.net", "*.example.net", true},
		{"localhost", "localhost", true},
		{"*.localhost", "*.localhost", true},
		{"api.notinternal.com", "*.internal", false},
		{"db.internal", "*.INTERNAL.", true},
		// Glob and Cilium-style **. bidirectional intersection cases:
		{"*.example.com", "api-*.example.com", true},
		{"*.example.com", "*secret*.sub.example.com", true},
		{"*.example.com", "**.corp.example.com", true},
		{"*.example.com", "secret.*.com", true},
		{"api-1.example.com", "api-*.example.com", true},
		{"web.example.com", "api-*.example.com", false},
		{"a.b.corp.example.com", "**.corp.example.com", true},
		{"corp.example.com", "**.corp.example.com", false},
		// Malformed operator globs MUST fail closed (return true):
		{"api.example.com", "[bad", true},
		{"*.example.com", "[bad", true},
		{"api.example.com", "a..b", true},
	}
	for _, tc := range tests {
		if got := config.FQDNPatternsOverlap(tc.req, tc.blk); got != tc.want {
			t.Errorf("config.FQDNPatternsOverlap(%q, %q) = %v, want %v", tc.req, tc.blk, got, tc.want)
		}
	}
}

func TestStage4_LiveTargetPodExistenceCheck(t *testing.T) {
	now := metav1.Now()
	nsKubeSystem := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "kube-system",
			Labels: map[string]string{"kubernetes.io/metadata.name": "kube-system", "shared": "yes"},
		},
	}
	nsController := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "karinokagi",
			Labels: map[string]string{"kubernetes.io/metadata.name": "karinokagi"},
		},
	}
	nsCustomBlocked := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "vault",
			Labels:            map[string]string{"kubernetes.io/metadata.name": "vault"},
			DeletionTimestamp: &now,
			Finalizers:        []string{"test/finalizer"},
		},
		Status: corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating},
	}
	nsTerminatingUnblocked := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "dying-ns",
			Labels:            map[string]string{"kubernetes.io/metadata.name": "dying-ns"},
			DeletionTimestamp: &now,
			Finalizers:        []string{"test/finalizer"},
		},
		Status: corev1.NamespaceStatus{Phase: corev1.NamespaceTerminating},
	}
	nsApp := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "app-ns",
			Labels: map[string]string{"kubernetes.io/metadata.name": "app-ns", "shared": "yes"},
		},
	}
	nsEmpty := &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{
			Name:   "empty-ns",
			Labels: map[string]string{"kubernetes.io/metadata.name": "empty-ns"},
		},
	}

	activePod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "api-0",
			Namespace: "app-ns",
			Labels:    map[string]string{"app": "api"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	podInTerminatingNS := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "dying-api-0",
			Namespace: "dying-ns",
			Labels:    map[string]string{"app": "api"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	terminatingPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "old-worker-0",
			Namespace:         "app-ns",
			Labels:            map[string]string{"app": "terminating-only"},
			DeletionTimestamp: &now,
			Finalizers:        []string{"test/finalizer"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}
	succeededPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "job-0",
			Namespace: "app-ns",
			Labels:    map[string]string{"app": "completed-only"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodSucceeded},
	}
	failedPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "failed-0",
			Namespace: "app-ns",
			Labels:    map[string]string{"app": "completed-only"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodFailed},
	}
	unknownPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "unknown-0",
			Namespace: "app-ns",
			Labels:    map[string]string{"app": "unknown-only"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodUnknown},
	}
	kubeDNSPod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "coredns-0",
			Namespace: "kube-system",
			Labels:    map[string]string{"k8s-app": "kube-dns", "app": "api"},
		},
		Status: corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cfg := newValidatedConfig(t, config.PolicyKindKubernetes)
	cfg.BlockedTargetNamespaces = []string{"kube-system", "vault"}
	b, err := policy.NewBackend(cfg)
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	cl := fake.NewClientBuilder().
		WithScheme(mustScheme(t)).
		WithObjects(
			nsKubeSystem, nsController, nsCustomBlocked, nsTerminatingUnblocked, nsApp, nsEmpty,
			activePod, podInTerminatingNS, terminatingPod, succeededPod, failedPod, unknownPod, kubeDNSPod,
		).
		Build()
	v, err := NewValidator(cfg, b, cl)
	if err != nil {
		t.Fatalf("NewValidator: %v", err)
	}

	tcp8080 := []v1alpha1.PortSpec{{Port: 8080, Protocol: v1alpha1.ProtocolTCP}}

	t.Run("empty namespaceSelector rejected because it matches blocked kube-system/karinokagi", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{},
					},
				},
			},
		}, tcp8080)
		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "blocked namespace")
	})

	t.Run("selector matching mix of allowed and blocked namespace is rejected", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"shared": "yes"}},
					},
				},
			},
		}, tcp8080)
		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "blocked namespace")
	})

	t.Run("explicit blocked namespaces rejected even when terminating", func(t *testing.T) {
		for _, ns := range []string{"kube-system", "karinokagi", "vault"} {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{
					Targets: []v1alpha1.PodTarget{
						{
							PodSelector:       metav1.LabelSelector{},
							NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": ns}},
						},
					},
				},
			}, tcp8080)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "blocked namespace")
		}
	})

	t.Run("terminating unblocked namespace is ignored and rejected as 0 namespaces", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "dying-ns"}},
					},
				},
			},
		}, tcp8080)
		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "0 namespaces")
	})

	t.Run("zero matching namespaces rejected", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "nonexistent"}},
					},
				},
			},
		}, tcp8080)
		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "0 namespaces")
	})

	t.Run("zero active pods rejected (empty ns, terminating pod, succeeded/failed/unknown pods)", func(t *testing.T) {
		cases := []v1alpha1.PodTarget{
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "missing"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "empty-ns"}},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "terminating-only"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "completed-only"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
			},
			{
				PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "unknown-only"}},
				NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
			},
		}
		for _, target := range cases {
			nar := newCandidateNAR(v1alpha1.DestinationSpec{
				Pod: &v1alpha1.PodDestination{Targets: []v1alpha1.PodTarget{target}},
			}, tcp8080)
			assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "0 active pods")
		}
	})

	t.Run("active pod in unblocked namespace passes", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
					},
				},
			},
		}, tcp8080)
		if err := v.Validate(context.Background(), nar); err != nil {
			t.Fatalf("expected active target pod to pass, got %v", err)
		}
	})

	t.Run("multi-target fails closed if any target has 0 active pods", func(t *testing.T) {
		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			Pod: &v1alpha1.PodDestination{
				Targets: []v1alpha1.PodTarget{
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "api"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
					},
					{
						PodSelector:       metav1.LabelSelector{MatchLabels: map[string]string{"app": "does-not-exist"}},
						NamespaceSelector: metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "app-ns"}},
					},
				},
			},
		}, tcp8080)
		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageTargetPods, "target[1]")
	})
}

func TestStage5_DryRunAllExecutionAndErrorPropagation(t *testing.T) {
	t.Run("passes DryRunAll and does not persist policy object", func(t *testing.T) {
		cfg := newValidatedConfig(t, config.PolicyKindKubernetes)
		b, err := policy.NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}

		var sawCreate bool
		var sawDryRunAll bool
		cl := fake.NewClientBuilder().
			WithScheme(mustScheme(t)).
			WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					sawCreate = true
					createOpts := &client.CreateOptions{}
					createOpts.ApplyOptions(opts)
					sawDryRunAll = slices.Contains(createOpts.DryRun, metav1.DryRunAll)
					return c.Create(ctx, obj, opts...)
				},
			}).
			Build()

		v, err := NewValidator(cfg, b, cl)
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}

		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			CIDR: &v1alpha1.CIDRDestination{Prefixes: []string{"1.1.1.1/32"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})

		if err := v.Validate(context.Background(), nar); err != nil {
			t.Fatalf("Validate() unexpected error: %v", err)
		}
		if !sawCreate || !sawDryRunAll {
			t.Fatalf("expected Create with DryRunAll: sawCreate=%v sawDryRunAll=%v", sawCreate, sawDryRunAll)
		}

		var list networkingv1.NetworkPolicyList
		if err := cl.List(context.Background(), &list); err != nil {
			t.Fatalf("List: %v", err)
		}
		if len(list.Items) != 0 {
			t.Errorf("DryRunAll should not persist objects, found %d NetworkPolicies", len(list.Items))
		}
	})

	t.Run("propagates DryRunAll error with invalid request prefix", func(t *testing.T) {
		cfg := newValidatedConfig(t, config.PolicyKindKubeNetworkPolicies)
		b, err := policy.NewBackend(cfg)
		if err != nil {
			t.Fatalf("NewBackend: %v", err)
		}

		cl := fake.NewClientBuilder().
			WithScheme(mustScheme(t)).
			WithInterceptorFuncs(interceptor.Funcs{
				Create: func(ctx context.Context, c client.WithWatch, obj client.Object, opts ...client.CreateOption) error {
					return errors.New("admission webhook denied: CEL validation failed")
				},
			}).
			Build()

		v, err := NewValidator(cfg, b, cl)
		if err != nil {
			t.Fatalf("NewValidator: %v", err)
		}

		nar := newCandidateNAR(v1alpha1.DestinationSpec{
			FQDN: &v1alpha1.FQDNDestination{Hostnames: []string{"api.github.com"}},
		}, []v1alpha1.PortSpec{{Port: 443, Protocol: v1alpha1.ProtocolTCP}})

		assertInvalidRequest(t, v.Validate(context.Background(), nar), StageDryRun, "CEL validation failed")
	})
}
