// SPDX-License-Identifier: Apache-2.0

package v1alpha1_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/testenv"
)

const ns = "default"

var c client.Client

func TestMain(m *testing.M) {
	released, err := testenv.Fetch()
	if err != nil {
		fmt.Fprintln(os.Stderr, "fetch the released CRDs:", err)
		os.Exit(1)
	}
	env := &envtest.Environment{
		CRDDirectoryPaths:     append(released, filepath.Join("..", "..", "config", "crd")),
		ErrorIfCRDPathMissing: true,
	}
	cfg, err := env.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "start envtest (make test sets KUBEBUILDER_ASSETS):", err)
		os.Exit(1)
	}
	scheme := runtime.NewScheme()
	if err := v1alpha1.AddToScheme(scheme); err != nil {
		panic(err)
	}
	if c, err = client.New(cfg, client.Options{Scheme: scheme}); err != nil {
		panic(err)
	}
	code := m.Run()
	if err := env.Stop(); err != nil {
		fmt.Fprintln(os.Stderr, "stop envtest:", err)
	}
	os.Exit(code)
}

func TestSamplesAreValid(t *testing.T) {
	paths, err := filepath.Glob(filepath.Join("..", "..", "config", "samples", "*", "*.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	top, _ := filepath.Glob(filepath.Join("..", "..", "config", "samples", "*.yaml"))
	paths = append(paths, top...)
	if len(paths) < 6 {
		t.Fatalf("found %d samples, want at least 6", len(paths))
	}
	for _, p := range paths {
		t.Run(filepath.Base(p), func(t *testing.T) {
			var u unstructured.Unstructured
			readYAML(t, p, &u.Object)
			namespaced, err := c.IsObjectNamespaced(&u)
			if err != nil {
				t.Fatal(err)
			}
			if namespaced {
				u.SetNamespace(ns)
			}
			if err := c.Create(t.Context(), &u, client.FieldValidation("Strict")); err != nil {
				t.Fatal(err)
			}
			if err := c.Delete(t.Context(), &u); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// defaultedSpec is the spec of a policy that sets only workloadSelector and
// targetSignatureAlgorithm, with every default.
func defaultedSpec() v1alpha1.CryptoMigrationPolicySpec {
	return v1alpha1.CryptoMigrationPolicySpec{
		WorkloadSelector: &metav1.LabelSelector{},
		TargetProfile: v1alpha1.TargetCryptoProfileSpec{
			MinKeyExchangeQuantumLevel: ptr.To[int32](3),
			Fips140ComplianceMode:      "Standard",
			PreferredTlsGroups:         []string{"X25519MLKEM768", "SecP256r1MLKEM768"},
			CertificateStrategy:        "DualStackECDSAAndMLDSA",
			TargetSignatureAlgorithm:   "ML-DSA-65",
		},
		CredentialBindings: v1alpha1.CredentialBindingsSpec{
			DeliveryMode:                  "EnvoySds",
			PodCertificateSignerName:      "epitaxy.isochore.github.io/workload",
			RotateSessionTicketsOnEnforce: ptr.To(true),
			StekDrainDuration:             metav1.Duration{Duration: 20 * time.Minute},
		},
		RolloutStrategy: v1alpha1.CanaryRolloutSpec{
			ExecutionMode:                        "DownstreamListenerWeighted",
			RequirePreFlightChecks:               ptr.To(true),
			CanaryStepsPercent:                   []int32{5, 25, 50, 98},
			StepSoakDuration:                     metav1.Duration{Duration: 30 * time.Minute},
			MinCanarySampleHandshakes:            500,
			MinBaselineSampleHandshakes:          500,
			MaxExcessAlertBps:                    30,
			MaxAbsoluteFailureBps:                500,
			BreakerWindow:                        metav1.Duration{Duration: 5 * time.Minute},
			BaselineEwmaMaxAge:                   metav1.Duration{Duration: 30 * time.Minute},
			CallerPrefixHandshakeCap:             50,
			CallerPrefixAlertCap:                 5,
			LocalEmergencyFuseDistinctPrefixes:   8,
			LocalEmergencyFuseWindow:             metav1.Duration{Duration: 10 * time.Second},
			LocalEmergencyFuseMinFailureRatioBps: 2000,
		},
		DowngradeProtection: v1alpha1.DowngradeProtectionSpec{Mode: "AuditAndAlert"},
	}
}

func TestMinimalPolicyGetsDefaults(t *testing.T) {
	var u unstructured.Unstructured
	readYAMLString(t, `
apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoMigrationPolicy
metadata: {name: minimal}
spec:
  workloadSelector: {}
  targetProfile: {targetSignatureAlgorithm: ML-DSA-65}
`, &u.Object)
	got := create(t, &u, &v1alpha1.CryptoMigrationPolicy{})
	if d := cmp.Diff(defaultedSpec(), got.Spec); d != "" {
		t.Errorf("defaults (-want +got):\n%s", d)
	}
}

func TestTypedClientGetsDefaults(t *testing.T) {
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "typed-defaults", Namespace: ns},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{TargetSignatureAlgorithm: "ML-DSA-65"},
		},
	}
	createTyped(t, p)
	if d := cmp.Diff(defaultedSpec(), p.Spec); d != "" {
		t.Errorf("defaults (-want +got):\n%s", d)
	}
}

func TestTypedClientKeepsExplicitZeroValues(t *testing.T) {
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "typed-zero", Namespace: ns},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{},
			TargetProfile: v1alpha1.TargetCryptoProfileSpec{
				MinKeyExchangeQuantumLevel: ptr.To[int32](0),
				TargetSignatureAlgorithm:   "ML-DSA-65",
			},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{RotateSessionTicketsOnEnforce: ptr.To(false)},
			RolloutStrategy:    v1alpha1.CanaryRolloutSpec{RequirePreFlightChecks: ptr.To(false)},
		},
	}
	createTyped(t, p)
	want := defaultedSpec()
	want.TargetProfile.MinKeyExchangeQuantumLevel = ptr.To[int32](0)
	want.CredentialBindings.RotateSessionTicketsOnEnforce = ptr.To(false)
	want.RolloutStrategy.RequirePreFlightChecks = ptr.To(false)
	if d := cmp.Diff(want, p.Spec); d != "" {
		t.Errorf("explicit values (-want +got):\n%s", d)
	}
}

func TestSunsetRuleDefaults(t *testing.T) {
	var u unstructured.Unstructured
	readYAMLString(t, `
apiVersion: epitaxy.isochore.github.io/v1alpha1
kind: CryptoSunsetRule
metadata: {name: defaults}
spec:
  match: [{groupCodepoints: [25497]}]
  action: Warn
  source: test
`, &u.Object)
	got := create(t, &u, &v1alpha1.CryptoSunsetRule{})
	want := v1alpha1.CryptoSunsetRuleSpec{
		Match:  []v1alpha1.SunsetMatch{{AlgorithmClasses: []string{}, GroupCodepoints: []int32{25497}}},
		Action: "Warn",
		Source: "test",
	}
	if d := cmp.Diff(want, got.Spec); d != "" {
		t.Errorf("defaults (-want +got):\n%s", d)
	}
}

func TestCryptoMigrationPolicySpecRejects(t *testing.T) {
	base := createSample(t, "cryptomigrationpolicy-downstream-listener-weighted.yaml", &v1alpha1.CryptoMigrationPolicy{})
	tp := func(f func(*v1alpha1.TargetCryptoProfileSpec)) func(*v1alpha1.CryptoMigrationPolicy) {
		return func(p *v1alpha1.CryptoMigrationPolicy) { f(&p.Spec.TargetProfile) }
	}
	ro := func(f func(*v1alpha1.CanaryRolloutSpec)) func(*v1alpha1.CryptoMigrationPolicy) {
		return func(p *v1alpha1.CryptoMigrationPolicy) { f(&p.Spec.RolloutStrategy) }
	}
	steps := func(s ...int32) func(*v1alpha1.CryptoMigrationPolicy) {
		return ro(func(r *v1alpha1.CanaryRolloutSpec) { r.CanaryStepsPercent = s })
	}
	cases := []struct {
		name   string
		mutate func(*v1alpha1.CryptoMigrationPolicy)
		want   string
	}{
		{
			"no target", func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.TargetRefs = nil },
			"set workloadSelector or at least one targetRef",
		},
		{
			"targetRefs that no mode reads", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.ExecutionMode = "ReplicaCanary" }),
			"only DownstreamListenerWeighted uses targetRefs",
		},
		{"pod certificate request without replica canary", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.CredentialBindings.DeliveryMode = "ControlPlanePodCertificateRequest"
		}, "ControlPlanePodCertificateRequest requires ReplicaCanary"},
		{
			"key exchange level", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.MinKeyExchangeQuantumLevel = ptr.To[int32](2) }),
			"minKeyExchangeQuantumLevel must be 0, 1, 3 or 5",
		},
		{
			"strategy without algorithm", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.TargetSignatureAlgorithm = "" }),
			"this certificateStrategy requires targetSignatureAlgorithm",
		},
		{"pure ML-DSA with composite algorithm", tp(func(s *v1alpha1.TargetCryptoProfileSpec) {
			s.CertificateStrategy, s.TargetSignatureAlgorithm = "PureMLDSA", "id-MLDSA65-ECDSA-P256-SHA512"
		}), "this certificateStrategy requires an ML-DSA targetSignatureAlgorithm"},
		{
			"composite with ML-DSA algorithm", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.CertificateStrategy = "CompositeMLDSA" }),
			"CompositeMLDSA requires an RFC 10073 targetSignatureAlgorithm",
		},
		{
			"strict FIPS without ECDHE-first group", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.Fips140ComplianceMode = "StrictSp80056C" }),
			"StrictSp80056C requires SecP256r1MLKEM768 or SecP384r1MLKEM1024",
		},
		{
			"FIPS mode enum", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.Fips140ComplianceMode = "FIPS" }),
			`spec.targetProfile.fips140ComplianceMode: Unsupported value: "FIPS"`,
		},
		{"too many groups", tp(func(s *v1alpha1.TargetCryptoProfileSpec) {
			s.PreferredTlsGroups = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024", "MLKEM1024"}
		}), "spec.targetProfile.preferredTlsGroups: Too many: 6: must have at most 5 items"},
		{
			"group enum", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.PreferredTlsGroups = []string{"X25519"} }),
			`spec.targetProfile.preferredTlsGroups[0]: Unsupported value: "X25519"`,
		},
		{
			"duplicate group", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.PreferredTlsGroups = []string{"MLKEM1024", "MLKEM1024"} }),
			"groups must be unique",
		},
		{
			"certificate strategy enum", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.CertificateStrategy = "Hybrid" }),
			`spec.targetProfile.certificateStrategy: Unsupported value: "Hybrid"`,
		},
		{
			"algorithm length", tp(func(s *v1alpha1.TargetCryptoProfileSpec) { s.TargetSignatureAlgorithm = strings.Repeat("x", 65) }),
			"spec.targetProfile.targetSignatureAlgorithm: Too long: may not be more than 64 bytes",
		},
		{
			"delivery mode enum", func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.CredentialBindings.DeliveryMode = "Files" },
			`spec.credentialBindings.deliveryMode: Unsupported value: "Files"`,
		},
		{"existing certificate with a new one", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.CredentialBindings = v1alpha1.CredentialBindingsSpec{DeliveryMode: "ExistingCertificate"}
		}, "ExistingCertificate requires certificateStrategy ClassicalCertWithHybridKEM"},
		{"existing certificate with an issuer", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.TargetProfile.CertificateStrategy = "ClassicalCertWithHybridKEM"
			p.Spec.CredentialBindings.DeliveryMode = "ExistingCertificate"
		}, "ExistingCertificate uses no issuer"},
		{"reserved label in trustBundleSelector", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.CredentialBindings.TrustBundleSelector = &metav1.LabelSelector{MatchLabels: map[string]string{"epitaxy.isochore.github.io/policy-namespace": "shop"}}
		}, "only the operator sets the label epitaxy.isochore.github.io/policy-namespace"},
		{"reserved label in an expression of trustBundleSelector", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.CredentialBindings.TrustBundleSelector = &metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{
				{Key: "epitaxy.isochore.github.io/policy-namespace", Operator: metav1.LabelSelectorOpExists},
			}}
		}, "only the operator sets the label epitaxy.isochore.github.io/policy-namespace"},
		{
			"alert cap above handshake cap", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.CallerPrefixAlertCap = 51 }),
			"callerPrefixAlertCap must not exceed callerPrefixHandshakeCap",
		},
		{
			"execution mode enum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.ExecutionMode = "Weighted" }),
			`spec.rolloutStrategy.executionMode: Unsupported value: "Weighted"`,
		},
		{
			"too many steps", steps(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11),
			"spec.rolloutStrategy.canaryStepsPercent: Too many: 11: must have at most 10 items",
		},
		{
			"step below 1", steps(0),
			"spec.rolloutStrategy.canaryStepsPercent[0] in body should be greater than or equal to 1",
		},
		{
			"step above 99", steps(100),
			"spec.rolloutStrategy.canaryStepsPercent[0] in body should be less than or equal to 99",
		},
		{"steps descending", steps(25, 5), "steps must be strictly ascending"},
		{"steps repeated", steps(5, 5), "steps must be strictly ascending"},
		{
			"canary sample minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MinCanarySampleHandshakes = -1 }),
			"spec.rolloutStrategy.minCanarySampleHandshakes in body should be greater than or equal to 1",
		},
		{
			"baseline sample minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MinBaselineSampleHandshakes = -1 }),
			"spec.rolloutStrategy.minBaselineSampleHandshakes in body should be greater than or equal to 1",
		},
		{
			"excess minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MaxExcessAlertBps = -1 }),
			"spec.rolloutStrategy.maxExcessAlertBps in body should be greater than or equal to 1",
		},
		{
			"excess maximum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MaxExcessAlertBps = 5001 }),
			"spec.rolloutStrategy.maxExcessAlertBps in body should be less than or equal to 5000",
		},
		{
			"absolute minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MaxAbsoluteFailureBps = -1 }),
			"spec.rolloutStrategy.maxAbsoluteFailureBps in body should be greater than or equal to 1",
		},
		{
			"absolute maximum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.MaxAbsoluteFailureBps = 10001 }),
			"spec.rolloutStrategy.maxAbsoluteFailureBps in body should be less than or equal to 10000",
		},
		{
			"handshake cap minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.CallerPrefixHandshakeCap, r.CallerPrefixAlertCap = -1, -1 }),
			"spec.rolloutStrategy.callerPrefixHandshakeCap in body should be greater than or equal to 1",
		},
		{
			"alert cap minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.CallerPrefixAlertCap = -1 }),
			"spec.rolloutStrategy.callerPrefixAlertCap in body should be greater than or equal to 1",
		},
		{
			"fuse prefixes minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.LocalEmergencyFuseDistinctPrefixes = 2 }),
			"spec.rolloutStrategy.localEmergencyFuseDistinctPrefixes in body should be greater than or equal to 3",
		},
		{
			"fuse ratio minimum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.LocalEmergencyFuseMinFailureRatioBps = -1 }),
			"spec.rolloutStrategy.localEmergencyFuseMinFailureRatioBps in body should be greater than or equal to 1",
		},
		{
			"fuse ratio maximum", ro(func(r *v1alpha1.CanaryRolloutSpec) { r.LocalEmergencyFuseMinFailureRatioBps = 10001 }),
			"spec.rolloutStrategy.localEmergencyFuseMinFailureRatioBps in body should be less than or equal to 10000",
		},
		{
			"downgrade mode enum", func(p *v1alpha1.CryptoMigrationPolicy) { p.Spec.DowngradeProtection.Mode = "Block" },
			`spec.downgradeProtection.mode: Unsupported value: "Block"`,
		},
		{"too many exemptions", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.DowngradeProtection.Exemptions = make([]v1alpha1.DowngradeExemption, 33)
			for i := range p.Spec.DowngradeProtection.Exemptions {
				p.Spec.DowngradeProtection.Exemptions[i] = v1alpha1.DowngradeExemption{SourceCIDRs: []string{"10.0.0.0/8"}, ServerNames: []string{}}
			}
		}, "spec.downgradeProtection.exemptions: Too many: 33: must have at most 32 items"},
		{"empty exemption", func(p *v1alpha1.CryptoMigrationPolicy) {
			p.Spec.DowngradeProtection.Exemptions = []v1alpha1.DowngradeExemption{{SourceCIDRs: []string{}, ServerNames: []string{}}}
		}, "set sourceCIDRs or serverNames"},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := fresh(base, i)
			tc.mutate(p)
			expectInvalid(t, c.Create(t.Context(), p), tc.want)
		})
	}
}

func TestDeliveryModeTransitions(t *testing.T) {
	base := createSample(t, "cryptomigrationpolicy-downstream-listener-weighted.yaml", &v1alpha1.CryptoMigrationPolicy{})
	const kept = "ExistingCertificate"
	for i, tt := range []struct{ name, execution, from, to, want string }{
		{"Gateway to a new certificate", "DownstreamListenerWeighted", kept, "EnvoySds", ""},
		{"Gateway to its own certificate", "DownstreamListenerWeighted", "EnvoySds", kept, "a policy cannot change to ExistingCertificate"},
		{"pods to a new certificate", "ReplicaCanary", kept, "EpitaxyCsiEphemeral", "only a policy of a Gateway can change from it"},
		{"between modes with an issuer", "ReplicaCanary", "EpitaxyCsiEphemeral", "ControlPlanePodCertificateRequest", ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p := fresh(base, i)
			p.Spec.TargetProfile.CertificateStrategy = "ClassicalCertWithHybridKEM"
			p.Spec.CredentialBindings = v1alpha1.CredentialBindingsSpec{DeliveryMode: tt.from}
			p.Spec.RolloutStrategy.ExecutionMode = tt.execution
			if tt.execution != "DownstreamListenerWeighted" {
				p.Spec.TargetRefs, p.Spec.WorkloadSelector = nil, &metav1.LabelSelector{}
			}
			createTyped(t, p)
			p.Spec.CredentialBindings.DeliveryMode = tt.to
			err := c.Update(t.Context(), p)
			if tt.want != "" {
				expectInvalid(t, err, tt.want)
			} else if err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A typed client omits empty lists, so these cases send the JSON that a user writes.
func TestCryptoMigrationPolicyEmptyListsRejected(t *testing.T) {
	base := createSample(t, "cryptomigrationpolicy-downstream-listener-weighted.yaml", &v1alpha1.CryptoMigrationPolicy{})
	cases := []struct{ path, want string }{
		{"targetProfile.preferredTlsGroups", "spec.targetProfile.preferredTlsGroups in body should have at least 1 items"},
		{"rolloutStrategy.canaryStepsPercent", "spec.rolloutStrategy.canaryStepsPercent in body should have at least 1 items"},
	}
	for i, tc := range cases {
		t.Run(tc.path, func(t *testing.T) {
			obj, err := runtime.DefaultUnstructuredConverter.ToUnstructured(fresh(base, i))
			if err != nil {
				t.Fatal(err)
			}
			if err := unstructured.SetNestedSlice(obj, []any{}, append([]string{"spec"}, strings.Split(tc.path, ".")...)...); err != nil {
				t.Fatal(err)
			}
			expectInvalid(t, c.Create(t.Context(), &unstructured.Unstructured{Object: obj}), tc.want)
		})
	}
}

func TestCryptoMigrationPolicyStatusRejects(t *testing.T) {
	base := createSample(t, "cryptomigrationpolicy-replica-canary.yaml", &v1alpha1.CryptoMigrationPolicy{})
	cases := []struct {
		name   string
		status v1alpha1.CryptoMigrationPolicyStatus
		want   string
	}{
		{"stage enum", v1alpha1.CryptoMigrationPolicyStatus{CurrentStage: "Done"}, `status.currentStage: Unsupported value: "Done"`},
		{
			"seed pattern",
			v1alpha1.CryptoMigrationPolicyStatus{CohortHash: &v1alpha1.CohortHashStatus{Seed: "XYZ"}},
			`status.cohortHash.seed: Invalid value: "XYZ": cohortHash.seed in body should match '^[0-9a-f]{16}$'`,
		},
		{
			"weight minimum",
			v1alpha1.CryptoMigrationPolicyStatus{CohortHash: &v1alpha1.CohortHashStatus{Seed: "0123456789abcdef", WeightBps: -1}},
			"cohortHash.weightBps in body should be greater than or equal to 0",
		},
		{
			"weight maximum",
			v1alpha1.CryptoMigrationPolicyStatus{CohortHash: &v1alpha1.CohortHashStatus{Seed: "0123456789abcdef", WeightBps: 10001}},
			"cohortHash.weightBps in body should be less than or equal to 10000",
		},
		{
			"breaker state enum",
			v1alpha1.CryptoMigrationPolicyStatus{Breaker: v1alpha1.BreakerStatus{State: "Open"}},
			`status.breaker.state: Unsupported value: "Open"`,
		},
		{
			"breaker reason enum",
			v1alpha1.CryptoMigrationPolicyStatus{Breaker: v1alpha1.BreakerStatus{Reason: "Manual"}},
			`status.breaker.reason: Unsupported value: "Manual"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := base.DeepCopy()
			p.Status = tc.status
			expectInvalid(t, c.Status().Update(t.Context(), p), tc.want)
		})
	}
}

func TestWorkloadCryptoSummaryStatusRejects(t *testing.T) {
	base := &v1alpha1.WorkloadCryptoSummary{
		ObjectMeta: metav1.ObjectMeta{Name: "deployment-payments-api", Namespace: ns},
		Spec:       v1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: v1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: "payments-api"}},
	}
	if err := c.Create(t.Context(), base); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), base) })
	valid := base.DeepCopy()
	valid.Status = v1alpha1.WorkloadCryptoSummaryStatus{
		MinObservedKemQuantumLevel: 3,
		Tunnels:                    []v1alpha1.TunnelCoverage{{Type: "HBONE", KemQuantumLevel: 3, Edges: 2}, {Type: "WireGuard", Edges: 1}},
		TopBlockingLegacyCallers:   []v1alpha1.LegacyCaller{{Identity: "payments-prod/batch-0", NamedGroup: 0x001D, TlsVersion: 0x0304, Handshakes: 9}},
		LatestCbomDigest:           "sha256:" + strings.Repeat("0a", 32),
		PathMssP1Bytes:             1380, HandshakeRetransPerMille: 4, QuicServerHandshakes: 10, QuicRetries: 10,
		HandshakesByGroupClass: &v1alpha1.GroupClassCounts{Classical: 3, HybridMLKEM: 7},
		KernelGuard:            &v1alpha1.KernelGuardStatus{PassedNodes: 2, UnreportedNodes: []string{"node-c"}},
		CallerEvidence:         &v1alpha1.CallerEvidence{Since: metav1.Now(), PeriodSeconds: 86400},
	}
	if err := c.Status().Update(t.Context(), valid); err != nil {
		t.Fatal(err)
	}
	callers := make([]v1alpha1.LegacyCaller, 11)
	for i := range callers {
		callers[i] = v1alpha1.LegacyCaller{Identity: fmt.Sprintf("ns/pod-%d", i)}
	}
	cases := []struct {
		name   string
		mutate func(*v1alpha1.WorkloadCryptoSummaryStatus)
		want   string
	}{
		{"too many tunnels", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
			s.Tunnels = append(s.Tunnels, v1alpha1.TunnelCoverage{Type: "HBONE"})
		}, "status.tunnels: Too many: 3: must have at most 2 items"},
		{
			"tunnel type enum", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.Tunnels[0].Type = "IPsec" },
			`status.tunnels[0].type: Unsupported value: "IPsec"`,
		},
		{
			"too many legacy callers", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.TopBlockingLegacyCallers = callers },
			"status.topBlockingLegacyCallers: Too many: 11: must have at most 10 items",
		},
		{
			"evidence without a period", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.CallerEvidence.PeriodSeconds = 0 },
			"status.callerEvidence.periodSeconds: Invalid value: 0",
		},
		{
			"negative retransmissions", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.HandshakeRetransPerMille = -1 },
			"status.handshakeRetransPerMille: Invalid value: -1: handshakeRetransPerMille in body should be greater than or equal to 0",
		},
		{
			"negative group class count", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
				s.HandshakesByGroupClass = &v1alpha1.GroupClassCounts{HybridMLKEM: -1}
			},
			"status.handshakesByGroupClass.hybridMLKEM: Invalid value: -1",
		},
		{
			"too many failed guard nodes", func(s *v1alpha1.WorkloadCryptoSummaryStatus) {
				s.KernelGuard = &v1alpha1.KernelGuardStatus{FailedNodes: make([]string, 65)}
			},
			"status.kernelGuard.failedNodes: Too many: 65: must have at most 64 items",
		},
		{
			"digest pattern", func(s *v1alpha1.WorkloadCryptoSummaryStatus) { s.LatestCbomDigest = "sha256:abc" },
			`status.latestCbomDigest: Invalid value: "sha256:abc": latestCbomDigest in body should match '^sha256:[0-9a-f]{64}$'`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := valid.DeepCopy()
			tc.mutate(&w.Status)
			expectInvalid(t, c.Status().Update(t.Context(), w), tc.want)
		})
	}
}

func TestCryptoSunsetRuleRejects(t *testing.T) {
	base := createSample(t, filepath.Join("sunset", "nist-ir-8547-deprecated.yaml"), &v1alpha1.CryptoSunsetRule{})
	cases := []struct {
		name   string
		mutate func(*v1alpha1.CryptoSunsetRuleSpec)
		want   string
	}{
		{
			"no match", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Match = []v1alpha1.SunsetMatch{} },
			"spec.match in body should have at least 1 items",
		},
		{
			"action enum", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Action = "Block" },
			`spec.action: Unsupported value: "Block"`,
		},
		{
			"empty source", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Source = "" },
			"spec.source in body should be at least 1 chars long",
		},
		{"empty match", func(s *v1alpha1.CryptoSunsetRuleSpec) {
			s.Match = []v1alpha1.SunsetMatch{{AlgorithmClasses: []string{}, GroupCodepoints: []int32{}}}
		}, "set algorithmClasses or groupCodepoints"},
		{
			"algorithm class enum", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Match[0].AlgorithmClasses = []string{"DSA"} },
			`spec.match[0].algorithmClasses[0]: Unsupported value: "DSA"`,
		},
		{
			"codepoint minimum", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Match[0].GroupCodepoints = []int32{-1} },
			"spec.match[0].groupCodepoints[0] in body should be greater than or equal to 0",
		},
		{
			"codepoint maximum", func(s *v1alpha1.CryptoSunsetRuleSpec) { s.Match[0].GroupCodepoints = []int32{65536} },
			"spec.match[0].groupCodepoints[0] in body should be less than or equal to 65535",
		},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := fresh(base, i)
			tc.mutate(&r.Spec)
			expectInvalid(t, c.Create(t.Context(), r), tc.want)
		})
	}
}

// createSample creates a sample as kubectl would and decodes the stored object, with every default set, into obj.
func createSample[T client.Object](t *testing.T, name string, obj T) T {
	t.Helper()
	var u unstructured.Unstructured
	readYAML(t, filepath.Join("..", "..", "config", "samples", name), &u.Object)
	return create(t, &u, obj)
}

func create[T client.Object](t *testing.T, u *unstructured.Unstructured, obj T) T {
	t.Helper()
	namespaced, err := c.IsObjectNamespaced(u)
	if err != nil {
		t.Fatal(err)
	}
	if namespaced {
		u.SetNamespace(ns)
	}
	if err := c.Create(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), u) })
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, obj); err != nil {
		t.Fatal(err)
	}
	return obj
}

func createTyped(t *testing.T, obj client.Object) {
	t.Helper()
	if err := c.Create(t.Context(), obj); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Delete(context.Background(), obj) })
}

// fresh returns a copy of a stored object that can be created again under a new name.
func fresh[T interface {
	client.Object
	DeepCopy() T
}](obj T, i int) T {
	cp := obj.DeepCopy()
	cp.SetResourceVersion("")
	cp.SetUID("")
	cp.SetName(fmt.Sprintf("reject-%d", i))
	return cp
}

func expectInvalid(t *testing.T, err error, want string) {
	t.Helper()
	if !apierrors.IsInvalid(err) {
		t.Fatalf("got %v, want an Invalid error with %q", err, want)
	}
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error does not contain %q:\n%v", want, err)
	}
}

func readYAML(t *testing.T, path string, into any) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	readYAMLString(t, string(b), into)
}

func readYAMLString(t *testing.T, s string, into any) {
	t.Helper()
	if err := yaml.UnmarshalStrict([]byte(s), into); err != nil {
		t.Fatal(err)
	}
}
