// SPDX-License-Identifier: Apache-2.0

package admission_test

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/go-cmp/cmp"
	admissionv1 "k8s.io/api/admission/v1"
	admissionregistrationv1 "k8s.io/api/admissionregistration/v1"
	appsv1 "k8s.io/api/apps/v1"
	certificatesv1 "k8s.io/api/certificates/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	k8sruntime "k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	webhook "sigs.k8s.io/controller-runtime/pkg/webhook/admission"
	gwapiv1 "sigs.k8s.io/gateway-api/apis/v1"

	v1alpha1 "github.com/isochore/epitaxy/api/v1alpha1"
	"github.com/isochore/epitaxy/internal/admission"
	"github.com/isochore/epitaxy/internal/featuregate"
	"github.com/isochore/epitaxy/internal/operator"
	"github.com/isochore/epitaxy/internal/rollout"
	"github.com/isochore/epitaxy/internal/runtimegroups"
)

func repoFile(parts ...string) string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(append([]string{filepath.Dir(file), "..", ".."}, parts...)...)
}

// waitBootstrap waits until the operator issued its first certificate through the canary, and the
// kube-apiserver trusts it on every path.
func waitBootstrap(t *testing.T) {
	t.Helper()
	eventually(t, 90*time.Second, func() error {
		if err := apiServiceAvailable(admission.APIServiceName); err != nil {
			return err
		}
		var m admissionregistrationv1.MutatingWebhookConfiguration
		if err := admin.Get(context.Background(), client.ObjectKey{Name: admission.MutatingName}, &m); err != nil {
			return err
		}
		if len(m.Webhooks[0].ClientConfig.CABundle) == 0 {
			return errors.New("the pod webhook has no caBundle")
		}
		// With failurePolicy Fail, only a webhook that answers lets this pass.
		return admin.Create(context.Background(), deployment(appNS, "bootstrap"), client.DryRunAll)
	})
}

func apiServiceAvailable(name string) error {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("apiregistration.k8s.io/v1")
	u.SetKind("APIService")
	if err := admin.Get(context.Background(), client.ObjectKey{Name: name}, u); err != nil {
		return err
	}
	conds, _, _ := unstructured.NestedSlice(u.Object, "status", "conditions")
	for _, c := range conds {
		if m := c.(map[string]any); m["type"] == "Available" {
			if m["status"] == "True" {
				return nil
			}
			return fmt.Errorf("APIService %s: %v %v", name, m["reason"], m["message"])
		}
	}
	return fmt.Errorf("APIService %s has no Available condition", name)
}

type policyOpts struct {
	name, mode, delivery string
	stage                string
	step                 int32
	groups               []string
	sunsetPast           bool
	targetGateway        bool
}

// mkPolicy creates a policy and sets the status that the rollout core would write.
func mkPolicy(t *testing.T, op client.Client, o policyOpts) *v1alpha1.CryptoMigrationPolicy {
	t.Helper()
	ctx := context.Background()
	if o.mode == "" {
		o.mode = rollout.Replica
	}
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: o.name},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": o.name}},
			TargetProfile:    v1alpha1.TargetCryptoProfileSpec{TargetSignatureAlgorithm: "ML-DSA-65", PreferredTlsGroups: o.groups},
			RolloutStrategy:  v1alpha1.CanaryRolloutSpec{ExecutionMode: o.mode},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{
				DeliveryMode:               o.delivery,
				ClassicalFallbackIssuerRef: &v1alpha1.ExternalIssuerReference{Name: pcrIssuer, Kind: "ClusterIssuer"},
				PqcIssuerRef:               &v1alpha1.ExternalIssuerReference{Name: pcrIssuer, Kind: "ClusterIssuer"},
			},
		},
	}
	if o.delivery == rollout.ExistingCertificate {
		p.Spec.TargetProfile = v1alpha1.TargetCryptoProfileSpec{CertificateStrategy: "ClassicalCertWithHybridKEM"}
		p.Spec.CredentialBindings = v1alpha1.CredentialBindingsSpec{DeliveryMode: o.delivery}
	}
	sel := p.Spec.WorkloadSelector
	if o.targetGateway {
		p.Spec.TargetRefs = []gwapiv1.LocalPolicyTargetReferenceWithSectionName{{
			LocalPolicyTargetReference: gwapiv1.LocalPolicyTargetReference{Group: gwapiv1.GroupName, Kind: "Gateway", Name: "gw"},
			SectionName:                ptr.To(gwapiv1.SectionName("https")),
		}}
		sel = &metav1.LabelSelector{MatchLabels: map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "gw", "gateway.envoyproxy.io/owning-gateway-namespace": appNS}}
	}
	if o.sunsetPast {
		p.Spec.DowngradeProtection.ClassicalSunsetDeadline = &metav1.Time{Time: time.Now().Add(-time.Hour)}
	}
	if err := admin.Create(ctx, p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		p.Finalizers = nil
		_ = admin.Delete(context.Background(), p)
	})
	if o.stage == "" {
		o.stage = rollout.HybridCanary
	}
	p.Status = v1alpha1.CryptoMigrationPolicyStatus{
		CurrentStage: o.stage, StepIndex: o.step, RolloutGeneration: 7, StageGeneration: 7,
		CohortHash: &v1alpha1.CohortHashStatus{Seed: "0123456789abcdef"}, TargetPodSelector: sel,
		Breaker: v1alpha1.BreakerStatus{State: rollout.Closed},
	}
	if err := admin.Status().Update(ctx, p); err != nil {
		t.Fatal(err)
	}
	eventually(t, 10*time.Second, func() error {
		var got v1alpha1.CryptoMigrationPolicy
		if err := op.Get(ctx, client.ObjectKeyFromObject(p), &got); err != nil {
			return err
		}
		if got.Status.TargetPodSelector == nil {
			return fmt.Errorf("the operator cache has no status for %s yet", p.Name)
		}
		return nil
	})
	return p
}

func mkPod(t *testing.T, ns, name string, labels, annotations map[string]string, containers ...corev1.Container) *corev1.Pod {
	t.Helper()
	if len(containers) == 0 {
		containers = []corev1.Container{{Name: "app", Image: "app"}}
	}
	pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: labels, Annotations: annotations}, Spec: corev1.PodSpec{Containers: containers}}
	if err := admin.Create(context.Background(), pod); err != nil {
		t.Fatalf("create pod %s/%s: %v", ns, name, err)
	}
	t.Cleanup(func() { _ = admin.Delete(context.Background(), pod, client.GracePeriodSeconds(0)) })
	return pod
}

func envOf(c corev1.Container) map[string]string {
	out := map[string]string{}
	for _, e := range c.Env {
		out[e.Name] = e.Value
	}
	return out
}

func TestRuntimeGroupsDisabled(t *testing.T) {
	pref := []string{"X25519MLKEM768", "SecP256r1MLKEM768"}
	for _, tc := range []struct {
		name string
		env  []corev1.EnvVar
		off  bool
	}{
		{"nothing", nil, false},
		{"GODEBUG tlsmlkem", []corev1.EnvVar{{Name: "GODEBUG", Value: "http2client=0,tlsmlkem=0"}}, true},
		{"GODEBUG of a group not preferred", []corev1.EnvVar{{Name: "GODEBUG", Value: "tlssecpmlkem=0"}}, true},
		{"classical EPITAXY_TLS_GROUPS", []corev1.EnvVar{{Name: "EPITAXY_TLS_GROUPS", Value: "x25519"}}, true},
		{"hybrid EPITAXY_TLS_GROUPS", []corev1.EnvVar{{Name: "EPITAXY_TLS_GROUPS", Value: "x25519,X25519MLKEM768"}}, false},
		{"classical JDK groups", []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Xmx1g -Djdk.tls.namedGroups=x25519,secp256r1"}}, true},
		{"injected JDK groups", []corev1.EnvVar{{Name: "JDK_JAVA_OPTIONS", Value: "-Djdk.tls.namedGroups=X25519MLKEM768,x25519"}}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, off := runtimegroups.Disabled([]corev1.Container{{Name: "c", Env: tc.env}}, pref)
			if off != tc.off {
				t.Fatalf("Disabled = %v, want %v", off, tc.off)
			}
		})
	}
	// tlssecpmlkem=0 disables SecP256r1MLKEM768, which is preferred.
	if _, off := runtimegroups.Disabled([]corev1.Container{{Env: []corev1.EnvVar{{Name: "GODEBUG", Value: "tlssecpmlkem=0"}}}}, []string{"X25519MLKEM768"}); off {
		t.Fatal("tlssecpmlkem=0 must not fail a policy that prefers only X25519MLKEM768")
	}
}

// TestKeyTypeGates covers each combination of the Epitaxy gate, the answer of the API server and the cohort.
func TestKeyTypeGates(t *testing.T) {
	p := &v1alpha1.CryptoMigrationPolicy{
		ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "p"},
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			TargetProfile:      v1alpha1.TargetCryptoProfileSpec{TargetSignatureAlgorithm: "ML-DSA-65", CertificateStrategy: "PureMLDSA"},
			RolloutStrategy:    v1alpha1.CanaryRolloutSpec{ExecutionMode: rollout.Replica, CanaryStepsPercent: []int32{5, 50}},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{DeliveryMode: rollout.PCR, PodCertificateSignerName: "epitaxy.isochore.github.io/workload"},
		},
		Status: v1alpha1.CryptoMigrationPolicyStatus{CurrentStage: rollout.PurePQCCanary, StepIndex: 1, RolloutGeneration: 3, Breaker: v1alpha1.BreakerStatus{State: rollout.Closed}},
	}
	keyType := func(gate, k138 bool, cohort string) (string, bool) {
		h := &admission.Pods{Gates: featuregate.Gates{featuregate.PodCertificateMLDSA: gate}, PodCertificates: true, MLDSAKeys: k138, Clock: clock.RealClock{}}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{rollout.LabelCohort: cohort}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c"}}}}
		h.Mutate(pod, p)
		_, injected := pod.Annotations[rollout.AnnotationInjected]
		for _, v := range pod.Spec.Volumes {
			if v.Projected != nil {
				return v.Projected.Sources[0].PodCertificate.KeyType, injected
			}
		}
		return "", injected
	}
	for _, tc := range []struct {
		gate, k138 bool
		cohort     string
		want       string
		injected   bool
	}{
		{true, true, "canary", "MLDSA65", true},
		{true, false, "canary", "ECDSAP256", false},
		{false, true, "canary", "ECDSAP256", false},
		{true, true, "baseline", "ECDSAP256", true},
		{true, false, "baseline", "ECDSAP256", true},
	} {
		if got, injected := keyType(tc.gate, tc.k138, tc.cohort); got != tc.want || injected != tc.injected {
			t.Errorf("gate %v, accepted by the API server %v, cohort %s: keyType %s, injected %v; want %s, %v", tc.gate, tc.k138, tc.cohort, got, injected, tc.want, tc.injected)
		}
	}
	// HybridCanary keeps the classical slot even for canary pods.
	p.Status.CurrentStage = rollout.HybridCanary
	if got, injected := keyType(true, false, "canary"); got != "ECDSAP256" || !injected {
		t.Errorf("HybridCanary canary keyType %s, injected %v; want ECDSAP256, true", got, injected)
	}
}

// brokenReader fails every read, as the manager cache does before it starts.
type brokenReader struct{ panics bool }

func (r brokenReader) Get(context.Context, client.ObjectKey, client.Object, ...client.GetOption) error {
	return r.List(context.Background(), nil)
}

func (r brokenReader) List(context.Context, client.ObjectList, ...client.ListOption) error {
	if r.panics {
		panic("boom")
	}
	return &cache.ErrCacheNotStarted{}
}

// TestFailOpen proves that a webhook that cannot decide allows the request.
// An error response would deny it, whatever the failurePolicy.
func TestFailOpen(t *testing.T) {
	scheme := k8sruntime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		t.Fatal(err)
	}
	raw := []byte(`{"apiVersion":"v1","kind":"Pod","metadata":{"name":"p"},"spec":{"containers":[{"name":"c"}]}}`)
	for _, panics := range []bool{false, true} {
		for name, h := range map[string]webhook.Handler{
			"pods":   &admission.Pods{Reader: brokenReader{panics}, Clock: clock.RealClock{}, Decoder: webhook.NewDecoder(scheme)},
			"sunset": &admission.Sunset{Reader: brokenReader{panics}, Clock: clock.RealClock{}},
		} {
			for _, obj := range [][]byte{raw, []byte("not JSON")} {
				req := webhook.Request{AdmissionRequest: admissionv1.AdmissionRequest{UID: "u", Namespace: "ns", Object: k8sruntime.RawExtension{Raw: obj}}}
				wh := &webhook.Webhook{Handler: admission.FailOpen(h)}
				if resp := wh.Handle(context.Background(), req); !resp.Allowed {
					t.Errorf("%s with panics=%v and object %.10q: denied: %v", name, panics, obj, resp.Result)
				}
			}
		}
	}
	// A real denial passes through.
	deny := webhook.HandlerFunc(func(context.Context, webhook.Request) webhook.Response { return webhook.Denied("no") })
	if admission.FailOpen(deny).Handle(context.Background(), webhook.Request{}).Allowed {
		t.Error("FailOpen turned a denial into an allow")
	}
}

// TestNoPodCertificateBefore137 keeps pods valid on an API server without podCertificate volumes.
func TestNoPodCertificateBefore137(t *testing.T) {
	p := &v1alpha1.CryptoMigrationPolicy{
		Spec: v1alpha1.CryptoMigrationPolicySpec{
			RolloutStrategy:    v1alpha1.CanaryRolloutSpec{ExecutionMode: rollout.Replica},
			CredentialBindings: v1alpha1.CredentialBindingsSpec{DeliveryMode: rollout.PCR, PodCertificateSignerName: "epitaxy.isochore.github.io/workload"},
		},
		Status: v1alpha1.CryptoMigrationPolicyStatus{CurrentStage: rollout.Observe, RolloutGeneration: 1, Breaker: v1alpha1.BreakerStatus{State: rollout.Closed}},
	}
	pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c"}}}}
	(&admission.Pods{Clock: clock.RealClock{}}).Mutate(pod, p)
	if len(pod.Spec.Volumes) != 0 || pod.Annotations[rollout.AnnotationInjected] != "1" {
		t.Fatalf("volumes %+v, annotations %v; want no volume and the injected annotation", pod.Spec.Volumes, pod.Annotations)
	}
}

// A replica whose cache still holds the stage before the canary gives a canary pod no groups. The
// annotation would make the kernel guard cut off every connection of that pod after enforcement.
func TestCanaryPodWithoutCanaryPlanIsNotMarked(t *testing.T) {
	for stage, want := range map[string]string{rollout.PreFlight: "", rollout.HybridCanary: "7"} {
		p := &v1alpha1.CryptoMigrationPolicy{
			Spec: v1alpha1.CryptoMigrationPolicySpec{
				TargetProfile:      v1alpha1.TargetCryptoProfileSpec{PreferredTlsGroups: []string{"X25519MLKEM768"}},
				RolloutStrategy:    v1alpha1.CanaryRolloutSpec{ExecutionMode: rollout.Replica, CanaryStepsPercent: []int32{50}},
				CredentialBindings: v1alpha1.CredentialBindingsSpec{DeliveryMode: rollout.CSI},
			},
			Status: v1alpha1.CryptoMigrationPolicyStatus{CurrentStage: stage, StepIndex: 1, RolloutGeneration: 7, Breaker: v1alpha1.BreakerStatus{State: rollout.Closed}},
		}
		pod := &corev1.Pod{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{rollout.LabelCohort: "canary"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c"}}}}
		(&admission.Pods{Clock: clock.RealClock{}}).Mutate(pod, p)
		if pod.Annotations[rollout.AnnotationInjected] != want || (len(pod.Spec.Containers[0].Env) > 0) != (want != "") || len(pod.Spec.Volumes) == 0 {
			t.Errorf("%s: annotations %v env %v volumes %d", stage, pod.Annotations, pod.Spec.Containers[0].Env, len(pod.Spec.Volumes))
		}
	}
}

func TestAdmission(t *testing.T) {
	op, _ := startOperator(t, opts{gates: featuregate.Gates{featuregate.PodCertificateMLDSA: true}})
	waitBootstrap(t)
	applyYAML(t, repoFile("config", "samples", "emergency-bypass.yaml"))
	applyYAML(t, repoFile("config", "samples", "operator-limits.yaml"))

	t.Run("AcceptsKeyType", func(t *testing.T) {
		for keyType, want := range map[string]bool{"ECDSAP256": true, "MLDSA65": kube138, "BOGUS": false} {
			if got, err := rollout.AcceptsKeyType(context.Background(), op, keyType); err != nil || got != want {
				t.Errorf("%s: %v, %v; want %v", keyType, got, err, want)
			}
		}
	})
	t.Run("RuntimeGroups", func(t *testing.T) { testRuntimeRows(t, op) })
	t.Run("DeliveryVolumes", func(t *testing.T) { testDeliveryVolumes(t, op) })
	t.Run("Sunset", func(t *testing.T) { testSunset(t, op) })
	t.Run("BreakGlass", testBreakGlass)
	t.Run("SunsetRuleController", testRuleController)
	t.Run("OperatorLimits", func(t *testing.T) { testOperatorLimits(t, op) })
	t.Run("ChartUpgrade", testChartUpgrade)
	t.Run("PodCertificateSigner", func(t *testing.T) { testSigner(t, op) })
}

func testRuntimeRows(t *testing.T, op client.Client) {
	mkPolicy(t, op, policyOpts{name: "web", step: 1})
	mkPolicy(t, op, policyOpts{name: "big", step: 1, groups: []string{"SecP384r1MLKEM1024", "MLKEM1024"}})
	mkPolicy(t, op, policyOpts{name: "pure", step: 1, groups: []string{"MLKEM1024"}})
	mkPolicy(t, op, policyOpts{name: "enforced", stage: rollout.HybridEnforced})
	mkPolicy(t, op, policyOpts{name: "late", stage: rollout.HybridEnforced, sunsetPast: true})
	const def = "X25519MLKEM768,SecP256r1MLKEM768,x25519,secp256r1"
	canary := func(app string) map[string]string {
		return map[string]string{"app": app, rollout.LabelCohort: "canary"}
	}

	for _, tc := range []struct {
		name        string
		labels      map[string]string
		annotations map[string]string
		container   corev1.Container
		wantEnv     map[string]string
		wantInclude string // the include line of openssl.cnf; empty means no OpenSSL injection
		wantOpenSSL string // Groups of openssl.cnf; empty means the default list
		wantLabel   string
	}{
		{
			name: "all runtimes", labels: canary("web"),
			wantEnv: map[string]string{
				"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def,
			},
			wantInclude: "/etc/ssl/openssl.cnf", wantLabel: "canary",
		},
		{
			name: "include annotation", labels: canary("web"), annotations: map[string]string{admission.AnnotationOpenSSLInclude: "/opt/app/openssl.cnf"},
			wantEnv:     map[string]string{"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def},
			wantInclude: "/opt/app/openssl.cnf", wantLabel: "canary",
		},
		{
			name: "include annotation with a newline", labels: canary("web"), annotations: map[string]string{admission.AnnotationOpenSSLInclude: "/x\n[evil]"},
			wantEnv:   map[string]string{"JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def},
			wantLabel: "canary",
		},
		{
			name: "the container sets every variable", labels: canary("web"),
			container: corev1.Container{Env: []corev1.EnvVar{
				{Name: "OPENSSL_CONF", Value: "/etc/own.cnf"}, {Name: "JDK_JAVA_OPTIONS", Value: "-Djdk.tls.namedGroups=x25519"}, {Name: "EPITAXY_TLS_GROUPS", Value: "x25519"},
			}},
			wantEnv:   map[string]string{"OPENSSL_CONF": "/etc/own.cnf", "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=x25519", "EPITAXY_TLS_GROUPS": "x25519"},
			wantLabel: "canary",
		},
		{
			name: "JDK options without groups get the property appended", labels: canary("web"),
			container:   corev1.Container{Env: []corev1.EnvVar{{Name: "JDK_JAVA_OPTIONS", Value: "-Xmx512m"}}},
			wantEnv:     map[string]string{"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Xmx512m -Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def},
			wantInclude: "/etc/ssl/openssl.cnf", wantLabel: "canary",
		},
		{
			name: "JAVA_TOOL_OPTIONS with groups", labels: canary("web"),
			container:   corev1.Container{Env: []corev1.EnvVar{{Name: "JAVA_TOOL_OPTIONS", Value: "-Djdk.tls.namedGroups=x25519"}}},
			wantEnv:     map[string]string{"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JAVA_TOOL_OPTIONS": "-Djdk.tls.namedGroups=x25519", "EPITAXY_TLS_GROUPS": def},
			wantInclude: "/etc/ssl/openssl.cnf", wantLabel: "canary",
		},
		{
			name: "envFrom hides the values", labels: canary("web"),
			container: corev1.Container{EnvFrom: []corev1.EnvFromSource{{ConfigMapRef: &corev1.ConfigMapEnvSource{LocalObjectReference: corev1.LocalObjectReference{Name: "cfg"}}}}},
			wantEnv:   map[string]string{}, wantLabel: "canary",
		},
		{
			name: "intersection with the runtime groups", labels: canary("big"),
			wantEnv: map[string]string{
				"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=SecP384r1MLKEM1024,x25519,secp256r1",
				"EPITAXY_TLS_GROUPS": "SecP384r1MLKEM1024,MLKEM1024,x25519,secp256r1",
			},
			wantInclude: "/etc/ssl/openssl.cnf", wantOpenSSL: "SecP384r1MLKEM1024:x25519:secp256r1", wantLabel: "canary",
		},
		{
			name: "no post-quantum group for OpenSSL and the JDK", labels: canary("pure"),
			wantEnv: map[string]string{"EPITAXY_TLS_GROUPS": "MLKEM1024,x25519,secp256r1"}, wantLabel: "canary",
		},
		{
			name: "baseline pod in a canary stage", labels: map[string]string{"app": "web"},
			wantEnv: map[string]string{},
		},
		{
			name: "enforced stage labels the pod canary", labels: map[string]string{"app": "enforced"},
			wantEnv:     map[string]string{"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def},
			wantInclude: "/etc/ssl/openssl.cnf", wantLabel: "canary",
		},
		{
			name: "enforced stage keeps an existing baseline label", labels: map[string]string{"app": "enforced", rollout.LabelCohort: "baseline"},
			wantEnv:     map[string]string{"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=" + def, "EPITAXY_TLS_GROUPS": def},
			wantInclude: "/etc/ssl/openssl.cnf", wantLabel: "baseline",
		},
		{
			name: "after classicalSunsetDeadline", labels: map[string]string{"app": "late"},
			wantEnv: map[string]string{
				"OPENSSL_CONF": runtimegroups.OpenSSLConf, "JDK_JAVA_OPTIONS": "-Djdk.tls.namedGroups=X25519MLKEM768,SecP256r1MLKEM768",
				"EPITAXY_TLS_GROUPS": "X25519MLKEM768,SecP256r1MLKEM768",
			},
			wantInclude: "/etc/ssl/openssl.cnf", wantOpenSSL: "X25519MLKEM768:SecP256r1MLKEM768", wantLabel: "canary",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := tc.container
			c.Name, c.Image = "app", "app"
			name := strings.Map(func(r rune) rune {
				if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
					return r
				}
				return '-'
			}, strings.ToLower(tc.name))
			pod := mkPod(t, appNS, "rt-"+name, tc.labels, tc.annotations, c)
			got := envOf(pod.Spec.Containers[0])
			if diff := cmp.Diff(tc.wantEnv, got); diff != "" {
				t.Errorf("env (-want +got):\n%s", diff)
			}
			if g := pod.Labels[rollout.LabelCohort]; g != tc.wantLabel {
				t.Errorf("cohort label %q, want %q", g, tc.wantLabel)
			}
			if pod.Annotations[rollout.AnnotationInjected] != "7" {
				t.Errorf("annotation %s = %q, want the rollout generation 7", rollout.AnnotationInjected, pod.Annotations[rollout.AnnotationInjected])
			}
			conf := pod.Annotations[admission.AnnotationOpenSSLConf]
			if tc.wantInclude == "" {
				if conf != "" || slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == "epitaxy-runtime" }) {
					t.Errorf("unexpected OpenSSL injection: %q", conf)
				}
				return
			}
			groups := tc.wantOpenSSL
			if groups == "" {
				groups = strings.ReplaceAll(def, ",", ":")
			}
			want := runtimegroups.OpenSSLConfig(tc.wantInclude, strings.Split(groups, ":"))
			if conf != want {
				t.Errorf("openssl.cnf:\n%s\nwant:\n%s", conf, want)
			}
			if !slices.ContainsFunc(pod.Spec.Containers[0].VolumeMounts, func(m corev1.VolumeMount) bool {
				return m.MountPath == admission.RuntimeMountPath && m.ReadOnly
			}) {
				t.Error("no read-only mount of the runtime volume")
			}
		})
	}

	t.Run("a pod that no policy selects", func(t *testing.T) {
		pod := mkPod(t, appNS, "unselected", map[string]string{"app": "nobody"}, nil)
		if len(pod.Annotations) != 0 || len(pod.Spec.Volumes) != 0 || len(pod.Spec.Containers[0].Env) != 0 {
			t.Fatalf("the webhook changed a pod that no policy selects: %+v", pod)
		}
	})
	t.Run("a pod in a protected namespace", func(t *testing.T) {
		// The policy selects by labels; a pod in kube-system with the same labels stays unchanged.
		pod := mkPod(t, "kube-system", "protected", map[string]string{"app": "web", rollout.LabelCohort: "canary"}, nil)
		if pod.Annotations[rollout.AnnotationInjected] != "" {
			t.Fatal("the webhook changed a pod in kube-system")
		}
	})
	t.Run("break-glass pod", func(t *testing.T) {
		pod := mkPod(t, appNS, "bypass", canary("web"), map[string]string{admission.AnnotationBypass: "true"})
		if pod.Annotations[rollout.AnnotationInjected] != "" {
			t.Fatal("the webhook changed a pod with the break-glass annotation")
		}
	})
}

func testDeliveryVolumes(t *testing.T, op client.Client) {
	mkPolicy(t, op, policyOpts{name: "sds", step: 1, delivery: rollout.EnvoySds})
	mkPolicy(t, op, policyOpts{name: "files", step: 1, delivery: rollout.CSI})
	mkPolicy(t, op, policyOpts{name: "pcr", stage: rollout.PurePQCCanary, step: 1, delivery: rollout.PCR})
	mkPolicy(t, op, policyOpts{name: "edge", mode: rollout.Downstream, delivery: rollout.EnvoySds, targetGateway: true})
	mkPolicy(t, op, policyOpts{name: "own", step: 1, delivery: rollout.ExistingCertificate})

	csi := func(t *testing.T, pod *corev1.Pod, mode, policy, mount string) {
		t.Helper()
		i := slices.IndexFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.CSI != nil })
		if i < 0 {
			t.Fatalf("no CSI volume: %+v", pod.Spec.Volumes)
		}
		v := pod.Spec.Volumes[i].CSI
		want := map[string]string{"mode": mode, "policy": policy}
		if v.Driver != admission.CSIDriver || !cmp.Equal(v.VolumeAttributes, want) {
			t.Fatalf("CSI volume %+v, want driver %s and attributes %v", v, admission.CSIDriver, want)
		}
		if ptr.Deref(v.ReadOnly, false) {
			t.Error("the kubelet does not relabel a read-only volume for SELinux")
		}
		for _, c := range pod.Spec.Containers {
			if !slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool {
				return m.MountPath == mount && m.ReadOnly == (mode == "files")
			}) {
				t.Errorf("container %s has no mount at %s with readOnly=%t", c.Name, mount, mode == "files")
			}
		}
	}
	t.Run("EnvoySds", func(t *testing.T) {
		pod := mkPod(t, appNS, "sds", map[string]string{"app": "sds"}, nil)
		csi(t, pod, "sds", appNS+"/sds", admission.SDSMountPath)
	})
	t.Run("EpitaxyCsiEphemeral", func(t *testing.T) {
		pod := mkPod(t, appNS, "files", map[string]string{"app": "files"}, nil)
		csi(t, pod, "files", appNS+"/files", admission.CredentialsMountPath)
	})
	t.Run("ExistingCertificate", func(t *testing.T) {
		pod := mkPod(t, appNS, "own", map[string]string{"app": "own", rollout.LabelCohort: "canary"}, nil)
		if len(pod.Spec.Containers[0].Env) == 0 || pod.Annotations[rollout.AnnotationInjected] == "" {
			t.Errorf("the canary pod has no hybrid groups: %+v", pod)
		}
		if slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.CSI != nil || v.Projected != nil }) {
			t.Errorf("the pod got a credential volume: %+v", pod.Spec.Volumes)
		}
		envoy := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "envoy"}}}}
		p := &v1alpha1.CryptoMigrationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "own-edge"}}
		p.Spec.CredentialBindings.DeliveryMode, p.Spec.RolloutStrategy.ExecutionMode = rollout.ExistingCertificate, rollout.Downstream
		(&admission.Pods{Clock: clock.RealClock{}}).Mutate(envoy, p)
		csi(t, envoy, "telemetry", appNS+"/own-edge", admission.SDSMountPath)
	})
	t.Run("Envoy pod of a target Gateway", func(t *testing.T) {
		labels := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "gw", "gateway.envoyproxy.io/owning-gateway-namespace": appNS}
		if other := mkPod(t, "gateways", "envoy", labels, nil); len(other.Spec.Volumes) != 0 {
			t.Errorf("a pod outside the namespace of the policy got volumes: %+v", other.Spec.Volumes)
		}
		pod := mkPod(t, appNS, "envoy", labels, nil, corev1.Container{Name: "envoy", Image: "envoy"}, corev1.Container{Name: "shutdown-manager", Image: "envoy"})
		csi(t, pod, "sds", appNS+"/edge", admission.SDSMountPath)
		if pod.Labels[rollout.LabelCohort] != "" || len(pod.Spec.Containers[0].Env) != 0 {
			t.Fatal("an Envoy pod gets no cohort label and no runtime variables; its cohort is the client address hash")
		}
	})
	t.Run("Envoy pod in envoy-gateway-system", func(t *testing.T) {
		labels := map[string]string{"gateway.envoyproxy.io/owning-gateway-name": "gw", "gateway.envoyproxy.io/owning-gateway-namespace": appNS}
		pod := mkPod(t, "envoy-gateway-system", "envoy", labels, nil, corev1.Container{Name: "envoy", Image: "envoy"})
		if len(pod.Spec.Volumes) != 0 {
			t.Fatal("the webhook changed an Envoy pod in a protected namespace")
		}
	})
	t.Run("EnvoyProxy volume set by hand", func(t *testing.T) {
		pod := &corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "own-sds", Labels: map[string]string{"app": "sds"}},
			Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "app", Image: "app"}},
				Volumes:    []corev1.Volume{{Name: "mine", VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{Driver: admission.CSIDriver}}}},
			},
		}
		if err := admin.Create(context.Background(), pod); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Delete(context.Background(), pod) })
		if len(pod.Spec.Volumes) != 1 {
			t.Fatalf("the webhook added a second csi.epitaxy.isochore.github.io volume: %+v", pod.Spec.Volumes)
		}
	})
	t.Run("ControlPlanePodCertificateRequest", func(t *testing.T) {
		for _, cohort := range []string{"baseline", "canary"} {
			pod := mkPod(t, appNS, "pcr-"+cohort, map[string]string{"app": "pcr", rollout.LabelCohort: cohort}, nil)
			i := slices.IndexFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Projected != nil && v.Name == "epitaxy-credentials" })
			if i < 0 {
				t.Fatalf("%s: no podCertificate volume", cohort)
			}
			src := pod.Spec.Volumes[i].Projected.Sources
			// Kubernetes 1.37 has no ML-DSA key types, so there the canary also gets ECDSAP256.
			keyType := "ECDSAP256"
			if kube138 && cohort == "canary" {
				keyType = "MLDSA65"
			}
			if pc := src[0].PodCertificate; pc == nil || pc.SignerName != "epitaxy.isochore.github.io/workload" || pc.KeyType != keyType || pc.CertificateChainPath != "tls.crt" || pc.KeyPath != "tls.key" {
				t.Fatalf("%s: podCertificate %+v", cohort, src[0].PodCertificate)
			}
			if ctb := src[1].ClusterTrustBundle; ctb == nil || *ctb.SignerName != "epitaxy.isochore.github.io/workload" || ctb.Path != "ca.crt" || !*ctb.Optional {
				t.Fatalf("%s: clusterTrustBundle %+v", cohort, src[1].ClusterTrustBundle)
			} else if want := (&metav1.LabelSelector{MatchLabels: map[string]string{"epitaxy.isochore.github.io/policy-namespace": appNS}}); !cmp.Equal(ctb.LabelSelector, want) {
				t.Fatalf("%s: the pod trusts the bundles of other tenants: selector %+v", cohort, ctb.LabelSelector)
			}
		}
	})
	t.Run("ControlPlanePodCertificateRequest with another signer", func(t *testing.T) {
		pod := &corev1.Pod{Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "app"}}}}
		p := &v1alpha1.CryptoMigrationPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "other-signer"}}
		p.Spec.CredentialBindings = v1alpha1.CredentialBindingsSpec{DeliveryMode: rollout.PCR, PodCertificateSignerName: "example.com/ca"}
		(&admission.Pods{Clock: clock.RealClock{}, PodCertificates: true}).Mutate(pod, p)
		ctb := pod.Spec.Volumes[0].Projected.Sources[1].ClusterTrustBundle
		if *ctb.SignerName != "example.com/ca" || !cmp.Equal(ctb.LabelSelector, &metav1.LabelSelector{}) {
			t.Fatalf("clusterTrustBundle %+v, want all bundles of the signer", ctb)
		}
	})
}

func certificate(name, alg string, annotations map[string]string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{"secretName": name, "issuerRef": map[string]any{"name": "x"}, "dnsNames": []any{"a.example"}}}}
	if alg != "" {
		u.Object["spec"].(map[string]any)["privateKey"] = map[string]any{"algorithm": alg}
	}
	u.SetAPIVersion("cert-manager.io/v1")
	u.SetKind("Certificate")
	u.SetNamespace(appNS)
	u.SetName(name)
	u.SetAnnotations(annotations)
	return u
}

func rule(t *testing.T, name, action string, confirmed bool, notAfter *time.Time, m v1alpha1.SunsetMatch) {
	t.Helper()
	r := &v1alpha1.CryptoSunsetRule{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Spec:       v1alpha1.CryptoSunsetRuleSpec{Match: []v1alpha1.SunsetMatch{m}, Action: action, Source: "test " + name, Confirmed: confirmed},
	}
	if notAfter != nil {
		r.Spec.NotAfter = &metav1.Time{Time: *notAfter}
	}
	if err := admin.Create(context.Background(), r); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Delete(context.Background(), r) })
}

// waitRules waits until the operator cache holds n rules.
func waitRules(t *testing.T, op client.Client, n int) {
	t.Helper()
	eventually(t, 10*time.Second, func() error {
		var list v1alpha1.CryptoSunsetRuleList
		if err := op.List(context.Background(), &list); err != nil {
			return err
		}
		if len(list.Items) != n {
			return fmt.Errorf("%d rules in the cache, want %d", len(list.Items), n)
		}
		return nil
	})
}

func testSunset(t *testing.T, op client.Client) {
	ctx := context.Background()
	w := &warnings{}
	c := clientWith(t, env.Admin, w)
	legacy := certificate("legacy-rsa", "RSA", nil)
	if err := admin.Create(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	past, future := time.Now().Add(-time.Hour), time.Now().Add(24*time.Hour)
	rule(t, "deny-rsa", "Deny", true, &past, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"RSA"}})
	rule(t, "deny-ecdsa-later", "Deny", true, &future, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"ECDSA"}})
	rule(t, "deny-ed25519-unconfirmed", "Deny", false, nil, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"EdDSA"}})
	rule(t, "warn-p256", "Warn", true, nil, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"ECDH"}, MaxKeySizeBits: ptr.To[int32](256)})
	rule(t, "deny-draft", "Deny", true, nil, v1alpha1.SunsetMatch{GroupCodepoints: []int32{0x6399, 0x11EB}})
	scoped := &v1alpha1.CryptoSunsetRule{ObjectMeta: metav1.ObjectMeta{Name: "deny-mldsa-other"}, Spec: v1alpha1.CryptoSunsetRuleSpec{
		Match: []v1alpha1.SunsetMatch{{AlgorithmClasses: []string{"MLDSA"}}}, Action: "Deny", Source: "test", Confirmed: true,
		NamespaceSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"kubernetes.io/metadata.name": "other"}},
	}}
	if err := admin.Create(ctx, scoped); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Delete(ctx, scoped) })
	waitRules(t, op, 6)

	denied := func(t *testing.T, err error, rule string) {
		t.Helper()
		if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), rule) {
			t.Fatalf("want a denial by %s, got %v", rule, err)
		}
	}
	t.Run("Certificate", func(t *testing.T) {
		denied(t, c.Create(ctx, certificate("rsa-default", "", nil)), "deny-rsa")
		denied(t, c.Create(ctx, certificate("rsa", "RSA", nil)), "deny-rsa")
		for _, alg := range []string{"ECDSA", "Ed25519", "MLDSA"} {
			if err := c.Create(ctx, certificate(strings.ToLower(alg), alg, nil)); err != nil {
				t.Errorf("%s (rule before notAfter or not confirmed): %v", alg, err)
			}
		}
		if got := w.take(); len(got) != 0 {
			t.Errorf("unexpected warnings %v", got)
		}
	})
	t.Run("namespaceSelector", func(t *testing.T) {
		// The Certificate subtest creates an ML-DSA Certificate in the other namespace without a denial.
		crt := certificate("mldsa-other", "MLDSA", nil)
		crt.SetNamespace("other")
		denied(t, c.Create(ctx, crt), "deny-mldsa-other")
	})
	t.Run("update", func(t *testing.T) {
		// An object from before the rule keeps its use: a label change passes with a warning.
		old := &unstructured.Unstructured{}
		old.SetGroupVersionKind(legacy.GroupVersionKind())
		if err := c.Get(ctx, client.ObjectKeyFromObject(legacy), old); err != nil {
			t.Fatal(err)
		}
		old.SetLabels(map[string]string{"touched": "yes"})
		if err := c.Update(ctx, old); err != nil {
			t.Fatalf("an update that keeps an old use must pass: %v", err)
		}
		if got := w.take(); len(got) != 1 || !strings.Contains(got[0], "deny-rsa") {
			t.Errorf("warnings %v, want one of deny-rsa", got)
		}
		// A change that adds the use is denied.
		crt := certificate("new-rsa", "ECDSA", nil)
		if err := c.Create(ctx, crt); err != nil {
			t.Fatal(err)
		}
		_ = unstructured.SetNestedField(crt.Object, "RSA", "spec", "privateKey", "algorithm")
		denied(t, c.Update(ctx, crt), "deny-rsa")
	})
	t.Run("ClientTrafficPolicy", func(t *testing.T) {
		ctp := func(name string, curves ...any) *unstructured.Unstructured {
			u := &unstructured.Unstructured{Object: map[string]any{"spec": map[string]any{
				"targetRefs": []any{map[string]any{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw"}},
				"tls":        map[string]any{"ecdhCurves": curves},
			}}}
			u.SetAPIVersion("gateway.envoyproxy.io/v1alpha1")
			u.SetKind("ClientTrafficPolicy")
			u.SetNamespace(appNS)
			u.SetName(name)
			return u
		}
		if err := c.Create(ctx, ctp("p256", "X25519MLKEM768", "P-256")); err != nil {
			t.Fatal(err)
		}
		if got := w.take(); len(got) != 1 || !strings.Contains(got[0], "warn-p256") || !strings.Contains(got[0], "secp256r1") {
			t.Errorf("warnings %v, want one of warn-p256 for secp256r1", got)
		}
		// P-384 is above maxKeySizeBits 256.
		if err := c.Create(ctx, ctp("p384", "P-384")); err != nil {
			t.Fatal(err)
		}
		if got := w.take(); len(got) != 0 {
			t.Errorf("warnings %v for P-384", got)
		}
	})
	t.Run("CryptoMigrationPolicy", func(t *testing.T) {
		p := &v1alpha1.CryptoMigrationPolicy{
			ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "secp"},
			Spec: v1alpha1.CryptoMigrationPolicySpec{
				WorkloadSelector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "secp"}},
				TargetProfile:    v1alpha1.TargetCryptoProfileSpec{TargetSignatureAlgorithm: "ML-DSA-65", PreferredTlsGroups: []string{"SecP256r1MLKEM768"}},
			},
		}
		denied(t, c.Create(ctx, p), "deny-draft")
	})
	t.Run("workloads only warn", func(t *testing.T) {
		wcs := &v1alpha1.WorkloadCryptoSummary{
			ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "deployment-legacy"},
			Spec:       v1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: v1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: "legacy"}},
		}
		if err := admin.Create(ctx, wcs); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Delete(ctx, wcs) })
		wcs.Status.ObsoleteDraftGroupsObserved = true
		wcs.Status.TopBlockingLegacyCallers = []v1alpha1.LegacyCaller{{Identity: "spiffe://x/ns/a/sa/b", NamedGroup: 0x0017, TlsVersion: 0x0304, Handshakes: 9}}
		if err := admin.Status().Update(ctx, wcs); err != nil {
			t.Fatal(err)
		}
		eventually(t, 10*time.Second, func() error {
			var got v1alpha1.WorkloadCryptoSummary
			if err := op.Get(ctx, client.ObjectKeyFromObject(wcs), &got); err != nil || !got.Status.ObsoleteDraftGroupsObserved {
				return fmt.Errorf("the cache has no posture yet: %w", err)
			}
			return nil
		})
		d := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{Namespace: appNS, Name: "legacy"},
			Spec: appsv1.DeploymentSpec{
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{"app": "legacy"}},
				Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{"app": "legacy"}}, Spec: corev1.PodSpec{Containers: []corev1.Container{{Name: "c", Image: "c"}}}},
			},
		}
		if err := c.Create(ctx, d); err != nil {
			t.Fatalf("a Deny rule must not deny a workload: %v", err)
		}
		t.Cleanup(func() { _ = admin.Delete(ctx, d) })
		got := strings.Join(w.take(), "\n")
		for _, want := range []string{"deny-draft", "X25519Kyber768Draft00", "warn-p256", "secp256r1"} {
			if !strings.Contains(got, want) {
				t.Errorf("warnings %q lack %q", got, want)
			}
		}
	})
}

func testBreakGlass(t *testing.T) {
	ctx := context.Background()
	past := time.Now().Add(-time.Hour)
	rule(t, "deny-all-rsa", "Deny", true, &past, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"RSA"}})
	bypass := map[string]string{admission.AnnotationBypass: "true"}
	user := func(t *testing.T, name string, groups ...string) client.Client {
		t.Helper()
		u, err := env.AddUser(envtest.User{Name: name, Groups: groups}, nil)
		if err != nil {
			t.Fatal(err)
		}
		c := clientWith(t, u.Config(), nil)
		// cluster-admin without system:masters: RBAC allows everything, so the policy is the only guard.
		role := &unstructured.Unstructured{Object: map[string]any{
			"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "ClusterRoleBinding", "metadata": map[string]any{"name": "cert-" + name},
			"roleRef":  map[string]any{"apiGroup": "rbac.authorization.k8s.io", "kind": "ClusterRole", "name": "cluster-admin"},
			"subjects": []any{map[string]any{"kind": "User", "apiGroup": "rbac.authorization.k8s.io", "name": name}},
		}}
		if err := admin.Create(ctx, role); err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
		return c
	}
	before := counter(t, "epitaxy.admission.emergency_bypass", map[string]string{"namespace": appNS, "resource": "certificates"})
	eventually(t, 10*time.Second, func() error {
		err := admin.Create(ctx, certificate("probe-rsa", "RSA", nil))
		if err == nil {
			_ = admin.Delete(ctx, certificate("probe-rsa", "", nil))
			return fmt.Errorf("rule deny-all-rsa is not in effect yet")
		}
		return nil
	})

	t.Run("user without the group", func(t *testing.T) {
		c := user(t, "dev")
		// The API server loads a new policy within seconds.
		eventually(t, 15*time.Second, func() error {
			err := c.Create(ctx, certificate("bg-dev", "RSA", bypass))
			if err == nil {
				_ = admin.Delete(ctx, certificate("bg-dev", "", nil))
			}
			if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "epitaxy-emergency-bypass") {
				return fmt.Errorf("want a denial by ValidatingAdmissionPolicy epitaxy-emergency-bypass, got %w", err)
			}
			return nil
		})
	})
	t.Run("member of epitaxy:break-glass", func(t *testing.T) {
		c := user(t, "oncall", "epitaxy:break-glass")
		if err := c.Create(ctx, certificate("bg-oncall", "RSA", bypass)); err != nil {
			t.Fatalf("break-glass create: %v", err)
		}
		// Any later update that keeps the annotation passes for everyone, so controllers keep working.
		dev := user(t, "dev2")
		crt := &unstructured.Unstructured{}
		crt.SetGroupVersionKind(certificate("", "", nil).GroupVersionKind())
		if err := dev.Get(ctx, client.ObjectKey{Namespace: appNS, Name: "bg-oncall"}, crt); err != nil {
			t.Fatal(err)
		}
		crt.SetLabels(map[string]string{"touched": "yes"})
		if err := dev.Update(ctx, crt); err != nil {
			t.Fatalf("update with the same annotation: %v", err)
		}
		crt.SetAnnotations(map[string]string{admission.AnnotationBypass: "false"})
		if err := dev.Update(ctx, crt); !apierrors.IsForbidden(err) {
			t.Fatalf("an annotation change by a user without the group must fail, got %v", err)
		}
	})
	t.Run("counter", func(t *testing.T) {
		eventually(t, 5*time.Second, func() error {
			if got := counter(t, "epitaxy.admission.emergency_bypass", map[string]string{"namespace": appNS, "resource": "certificates"}); got < before+2 {
				return fmt.Errorf("epitaxy.admission.emergency_bypass is %d, want at least %d", got, before+2)
			}
			return nil
		})
	})
}

func testRuleController(t *testing.T) {
	ctx := context.Background()
	rule(t, "count-ecdh", "Warn", true, nil, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"ECDH"}})
	rule(t, "unconfirmed", "Deny", false, nil, v1alpha1.SunsetMatch{AlgorithmClasses: []string{"ECDH"}})
	for _, ns := range []string{appNS, "kube-system"} {
		wcs := &v1alpha1.WorkloadCryptoSummary{
			ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "deployment-count"},
			Spec:       v1alpha1.WorkloadCryptoSummarySpec{WorkloadRef: v1alpha1.WorkloadReference{Group: "apps", Kind: "Deployment", Name: "count"}},
		}
		if err := admin.Create(ctx, wcs); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = admin.Delete(ctx, wcs) })
		wcs.Status.TopBlockingLegacyCallers = []v1alpha1.LegacyCaller{{Identity: "x", NamedGroup: 0x001D, TlsVersion: 0x0304, Handshakes: 1}}
		if err := admin.Status().Update(ctx, wcs); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, 15*time.Second, func() error {
		for name, want := range map[string]metav1.ConditionStatus{"count-ecdh": metav1.ConditionTrue, "unconfirmed": metav1.ConditionFalse} {
			var r v1alpha1.CryptoSunsetRule
			if err := admin.Get(ctx, client.ObjectKey{Name: name}, &r); err != nil {
				return err
			}
			c := meta.FindStatusCondition(r.Status.Conditions, admission.ConditionConfirmed)
			if c == nil || c.Status != want {
				return fmt.Errorf("rule %s: condition %+v, want %s", name, c, want)
			}
			// The workload in kube-system does not count.
			if wantN := map[string]int32{"count-ecdh": 1, "unconfirmed": 0}[name]; r.Status.MatchedWorkloads != wantN {
				return fmt.Errorf("rule %s matches %d workloads, want %d", name, r.Status.MatchedWorkloads, wantN)
			}
		}
		return nil
	})
}

// testOperatorLimits writes what the RBAC of the operator allows and its admission policy must deny.
func testOperatorLimits(t *testing.T, op client.Client) {
	ctx := context.Background()
	api := func(name, group, service string) client.Object {
		u := apiServiceObj()
		u.SetName(name)
		u.Object["spec"] = map[string]any{
			"group": group, "version": "v1alpha1", "groupPriorityMinimum": int64(1000), "versionPriority": int64(15), "caBundle": "Zm9v",
			"service": map[string]any{"name": service, "namespace": admission.Namespace, "port": int64(admission.CanaryPort)},
		}
		return u
	}
	secret := func(typ corev1.SecretType, data map[string][]byte) client.Object {
		return &corev1.Secret{Type: typ, Data: data, ObjectMeta: metav1.ObjectMeta{
			Namespace: admission.Namespace, Name: "limits", Annotations: map[string]string{corev1.ServiceAccountNameKey: "epitaxy-cbom-engine"},
		}}
	}
	service := func(ips ...string) *corev1.Service {
		return &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Namespace: "default", Name: "limits"},
			Spec:       corev1.ServiceSpec{ExternalIPs: ips, Ports: []corev1.ServicePort{{Port: 443}}},
		}
	}
	trust := func(name string) client.Object {
		pem := issuers.snapshot()[issuerCA].PEM
		b := &certificatesv1.ClusterTrustBundle{ObjectMeta: metav1.ObjectMeta{Name: name}, Spec: certificatesv1.ClusterTrustBundleSpec{TrustBundle: string(pem)}}
		if strings.Contains(name, ":") {
			b.Spec.SignerName = rollout.SignerName
		}
		return b
	}
	for name, tc := range map[string]struct {
		o       client.Object
		allowed bool
	}{
		"canary APIService":                       {api(admission.CanaryName, admission.CanaryGroup, admission.ServiceName), true},
		"APIService of another group":             {api("v1alpha1.metrics.example.com", "metrics.example.com", admission.ServiceName), false},
		"canary APIService on another Service":    {api(admission.CanaryName, admission.CanaryGroup, "other"), false},
		"Secret":                                  {secret(corev1.SecretTypeOpaque, nil), true},
		"token of another ServiceAccount":         {secret(corev1.SecretTypeServiceAccountToken, nil), false},
		"Helm release":                            {secret("helm.sh/release.v1", nil), false},
		"Service":                                 {service(), true},
		"Service with an external address":        {service("203.0.113.1"), false},
		"ClusterTrustBundle of the signer":        {trust("epitaxy.isochore.github.io:workload:limits"), true},
		"ClusterTrustBundle of another component": {trust("limits"), false},
	} {
		err := op.Create(ctx, tc.o, client.DryRunAll)
		if tc.allowed && err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if !tc.allowed && (err == nil || !strings.Contains(err.Error(), "ValidatingAdmissionPolicy 'epitaxy-operator'")) {
			t.Errorf("%s: got %v, want a denial by the policy", name, err)
		}
	}
	release := secret("helm.sh/release.v1", nil)
	if err := create(t, release); err != nil {
		t.Fatal(err)
	}
	release.SetLabels(map[string]string{"status": "superseded"})
	if err := op.Patch(ctx, release, client.Merge); err == nil || !strings.Contains(err.Error(), "epitaxy-operator") {
		t.Errorf("a change of a Helm release: got %v, want a denial by the policy", err)
	}
	// A Service of a user can have an address, and a rollout changes its selector.
	svc := service("203.0.113.1")
	if err := create(t, svc); err != nil {
		t.Fatal(err)
	}
	if err := op.Patch(ctx, svc, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"selector":{"app":"canary"}}}`))); err != nil {
		t.Errorf("a new selector: %v", err)
	}
	if err := op.Patch(ctx, svc, client.RawPatch(types.MergePatchType, []byte(`{"spec":{"externalIPs":["203.0.113.2"]}}`))); err == nil || !strings.Contains(err.Error(), "epitaxy-operator") {
		t.Errorf("a new address of a Service: got %v, want a denial by the policy", err)
	}
}

// testChartUpgrade checks the objects that only the chart writes: both exclusions of every protected
// namespace, and a caBundle that stays when the chart is applied again.
func testChartUpgrade(t *testing.T) {
	get := func() ([][]byte, []admissionregistrationv1.MatchCondition, *metav1.LabelSelector) {
		var m admissionregistrationv1.MutatingWebhookConfiguration
		var v admissionregistrationv1.ValidatingWebhookConfiguration
		for name, o := range map[string]client.Object{admission.MutatingName: &m, admission.ValidatingName: &v} {
			if err := admin.Get(context.Background(), client.ObjectKey{Name: name}, o); err != nil {
				t.Fatal(err)
			}
		}
		return [][]byte{m.Webhooks[0].ClientConfig.CABundle, v.Webhooks[0].ClientConfig.CABundle, v.Webhooks[1].ClientConfig.CABundle}, v.Webhooks[1].MatchConditions, m.Webhooks[0].NamespaceSelector
	}
	before, conditions, selector := get()
	if want := (&metav1.LabelSelector{MatchExpressions: []metav1.LabelSelectorRequirement{{Key: corev1.LabelMetadataName, Operator: metav1.LabelSelectorOpNotIn, Values: protected}}}); !cmp.Equal(selector, want) {
		t.Errorf("namespaceSelector %v, want %v", selector, want)
	}
	if want := "!(request.namespace in ['" + strings.Join(protected, "', '") + "'])"; len(conditions) != 2 || conditions[0].Expression != want {
		t.Errorf("matchConditions %+v, want %s", conditions, want)
	}
	injectorDown.Store(true)
	defer injectorDown.Store(false)
	installChart(t, "--set=webhooks.sunset.failurePolicy=Fail", "--set=protectedNamespaces={linkerd}")
	after, _, selector := get()
	if !slices.Contains(selector.MatchExpressions[0].Values, "linkerd") {
		t.Errorf("the upgrade did not change the selector: %v", selector)
	}
	if diff := cmp.Diff(before, after); diff != "" {
		t.Errorf("the upgrade changed the injected caBundle:\n%s", diff)
	}
}
