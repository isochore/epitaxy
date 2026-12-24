// SPDX-License-Identifier: Apache-2.0

// Package admission holds the admission side of valence-operator: the pod
// webhook, the sunset webhook, the
// CryptoSunsetRule controller, the webhook configurations that the operator
// renders itself, and the serving certificate rotation with the canary APIService.
package admission

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/utils/clock"
	"k8s.io/utils/ptr"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/webhook/admission"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/agentsync"
	"github.com/isochore/valence/internal/featuregate"
	"github.com/isochore/valence/internal/rollout"
	"github.com/isochore/valence/internal/runtimegroups"
	agilityv1 "github.com/isochore/valence/proto/valence/agility/v1"
)

// Names and paths of the volumes that the pod webhook adds.
const (
	CSIDriver            = rollout.CSIDriver
	SDSMountPath         = "/var/run/valence/sds"
	CredentialsMountPath = "/var/run/valence/credentials"
	RuntimeMountPath     = "/var/run/valence/runtime"

	AnnotationOpenSSLInclude = "valence.isochore.github.io/openssl-conf-include"
	// AnnotationOpenSSLConf holds the generated openssl.cnf. A downward API volume projects it.
	AnnotationOpenSSLConf = "valence.isochore.github.io/openssl-conf"
	AnnotationBypass      = "valence.isochore.github.io/emergency-bypass"
	defaultOpenSSLInclude = "/etc/ssl/openssl.cnf"

	volCredentials = "valence-credentials"
	volRuntime     = "valence-runtime"
)

// Pods is the mutating webhook pods.valence.isochore.github.io.
type Pods struct {
	// Reader is the manager cache, the same informers that the rollout reconciler reads.
	Reader    client.Reader
	Protected []string
	Gates     featuregate.Gates
	// PodCertificates is true when the API server accepts podCertificate volumes. A server before
	// Kubernetes 1.37 rejects a pod with one, so the webhook then leaves the volume out.
	PodCertificates bool
	// MLDSAKeys is true when the API server accepts ML-DSA podCertificate key types.
	MLDSAKeys bool
	Clock     clock.Clock
	Decoder   admission.Decoder
}

// FailOpen allows a request that h cannot decide: an internal error or a panic.
// The API server applies failurePolicy only when the call itself fails, so an
// error response would deny the request, for example every pod while the
// operator starts and its cache is not ready.
func FailOpen(h admission.Handler) admission.Handler {
	return admission.HandlerFunc(func(ctx context.Context, req admission.Request) (resp admission.Response) {
		defer func() {
			if r := recover(); r != nil {
				logf.FromContext(ctx).Error(fmt.Errorf("panic: %v", r), "webhook failed; allow the request", "stack", string(debug.Stack()))
				resp = admission.Allowed("")
			}
		}()
		resp = h.Handle(ctx, req)
		if !resp.Allowed && resp.Result != nil && resp.Result.Code != http.StatusForbidden {
			logf.FromContext(ctx).Error(errors.New(resp.Result.Message), "webhook failed; allow the request")
			return admission.Allowed("")
		}
		return resp
	})
}

func (h *Pods) Handle(ctx context.Context, req admission.Request) admission.Response {
	if slices.Contains(h.Protected, req.Namespace) {
		return admission.Allowed("protected namespace")
	}
	var pod corev1.Pod
	if err := h.Decoder.Decode(req, &pod); err != nil {
		return admission.Errored(http.StatusBadRequest, err)
	}
	pod.Namespace = req.Namespace
	p, err := SelectingPolicy(ctx, h.Reader, &pod)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	if p == nil {
		return admission.Allowed("no single policy selects the pod")
	}
	h.Mutate(&pod, p)
	b, err := json.Marshal(&pod)
	if err != nil {
		return admission.Errored(http.StatusInternalServerError, err)
	}
	return admission.PatchResponseFromRaw(req.Object.Raw, b)
}

// SelectingPolicy returns the one policy that selects pod, or nil when none or several do: a workload has at most one policy.
func SelectingPolicy(ctx context.Context, r client.Reader, pod *corev1.Pod) (*v1alpha1.CryptoMigrationPolicy, error) {
	var list v1alpha1.CryptoMigrationPolicyList
	if err := r.List(ctx, &list); err != nil {
		return nil, fmt.Errorf("list policies: %w", err)
	}
	var found *v1alpha1.CryptoMigrationPolicy
	for i := range list.Items {
		// The callers refuse the protected namespaces, and the one of Envoy Gateway is protected.
		if agentsync.Selects(&list.Items[i], pod, "") {
			if found != nil {
				return nil, nil
			}
			found = &list.Items[i]
		}
	}
	return found, nil
}

// Mutate applies the configuration of the current plan of p to pod. It never
// changes a value that the pod sets itself.
func (h *Pods) Mutate(pod *corev1.Pod, p *v1alpha1.CryptoMigrationPolicy) {
	now := h.Clock.Now()
	pl := rollout.PlanFor(p, now, h.Gates)
	if pod.Annotations == nil {
		pod.Annotations = map[string]string{}
	}
	canary := false
	if p.Spec.RolloutStrategy.ExecutionMode != rollout.Downstream {
		// In enforced stages all traffic is canary.
		enforced := pl.WeightBps == 10000
		label := pod.Labels[rollout.LabelCohort]
		if label == "" && enforced {
			if pod.Labels == nil {
				pod.Labels = map[string]string{}
			}
			pod.Labels[rollout.LabelCohort], label = "canary", "canary"
		}
		canary = label == "canary" || enforced
		if (canary && pl.CanaryCurves != nil) || (!canary && pl.BaselineCurves != nil) {
			injectGroups(pod, p.Spec.TargetProfile.PreferredTlsGroups, !rollout.PastSunset(p, now))
		}
	}
	policy := p.Namespace + "/" + p.Name
	switch p.Spec.CredentialBindings.DeliveryMode {
	case rollout.EnvoySds:
		addCSIVolume(pod, "sds", policy, SDSMountPath)
	case rollout.CSI:
		addCSIVolume(pod, "files", policy, CredentialsMountPath)
	case rollout.ExistingCertificate:
		if p.Spec.RolloutStrategy.ExecutionMode == rollout.Downstream {
			addCSIVolume(pod, "telemetry", policy, SDSMountPath)
		}
	case rollout.PCR:
		if !h.PodCertificates {
			break
		}
		keyType, ok := h.keyType(p, pl, canary)
		addPodCertificate(pod, p.Namespace, p.Spec.CredentialBindings.PodCertificateSignerName, keyType)
		if !ok {
			// The canary would prove a classical certificate. Without the annotation, the rollout holds.
			return
		}
	}
	// The annotation on a canary pod states that the pod has the canary groups: the kernel guard cuts
	// off the classical handshakes of such a pod. A plan without canary groups is one that this replica
	// read before the canary stage reached its cache, so the pod counts as baseline.
	if pod.Labels[rollout.LabelCohort] == "canary" && pl.CanaryCurves == nil {
		return
	}
	pod.Annotations[rollout.AnnotationInjected] = strconv.FormatInt(p.Status.RolloutGeneration, 10)
}

// keyType is the podCertificate key type of the cohort: ECDSAP256, or ML-DSA for the canary of a PQC stage.
// ok is false when the canary needs ML-DSA and the cluster cannot give it; the pod then gets ECDSAP256, so it still runs.
func (h *Pods) keyType(p *v1alpha1.CryptoMigrationPolicy, pl rollout.Plan, canary bool) (keyType string, ok bool) {
	alg := p.Spec.TargetProfile.TargetSignatureAlgorithm
	if _, mldsa := agentsync.MLDSAParameters(alg); !mldsa || !canary || pl.CanarySlot != agilityv1.CredentialSlot_CREDENTIAL_SLOT_PQC {
		return "ECDSAP256", true
	}
	if !h.MLDSAKeys || !h.Gates.Enabled(featuregate.PodCertificateMLDSA) {
		return "ECDSAP256", false
	}
	return strings.ReplaceAll(alg, "-", ""), true
}

func injectGroups(pod *corev1.Pod, preferred []string, classical bool) {
	openssl := runtimegroups.List(preferred, runtimegroups.OpenSSL, classical)
	jdk := runtimegroups.List(preferred, runtimegroups.JDK, classical)
	golang := runtimegroups.List(preferred, runtimegroups.GoRustls, classical)
	include := pod.Annotations[AnnotationOpenSSLInclude]
	if include == "" {
		include = defaultOpenSSLInclude
	}
	// The pod author controls the annotation; a value that is not a clean
	// absolute path could add lines to the generated configuration.
	if !path.IsAbs(include) || path.Clean(include) != include || strings.ContainsAny(include, " \t\r\n\"'$\\") {
		openssl = nil
	}
	if openssl != nil && hasVolume(pod, volRuntime) {
		openssl = nil
	}
	usedOpenSSL := false
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		// A variable from envFrom is invisible here, and an env entry would override it.
		if len(c.EnvFrom) > 0 {
			continue
		}
		if openssl != nil && env(c, runtimegroups.EnvOpenSSLConf) == nil && !mountedAt(c, RuntimeMountPath) {
			c.Env = append(c.Env, corev1.EnvVar{Name: runtimegroups.EnvOpenSSLConf, Value: runtimegroups.OpenSSLConf})
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: volRuntime, MountPath: RuntimeMountPath, ReadOnly: true})
			usedOpenSSL = true
		}
		if jdk != nil && !jdkGroupsSet(c) {
			prop := runtimegroups.JDKProperty + strings.Join(jdk, ",")
			if e := env(c, runtimegroups.EnvJDKOptions); e == nil {
				c.Env = append(c.Env, corev1.EnvVar{Name: runtimegroups.EnvJDKOptions, Value: prop})
			} else if e.ValueFrom == nil {
				e.Value = strings.TrimSpace(e.Value + " " + prop)
			}
		}
		if golang != nil && env(c, runtimegroups.EnvGroups) == nil {
			c.Env = append(c.Env, corev1.EnvVar{Name: runtimegroups.EnvGroups, Value: strings.Join(golang, ",")})
		}
	}
	if usedOpenSSL {
		pod.Annotations[AnnotationOpenSSLConf] = runtimegroups.OpenSSLConfig(include, openssl)
		pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: volRuntime, VolumeSource: corev1.VolumeSource{
			DownwardAPI: &corev1.DownwardAPIVolumeSource{Items: []corev1.DownwardAPIVolumeFile{{
				Path: "openssl.cnf", FieldRef: &corev1.ObjectFieldSelector{FieldPath: "metadata.annotations['" + AnnotationOpenSSLConf + "']"},
			}}},
		}})
	}
}

// jdkGroupsSet reports whether the container sets jdk.tls.namedGroups itself,
// or sets JDK_JAVA_OPTIONS from a source that the webhook cannot extend.
func jdkGroupsSet(c *corev1.Container) bool {
	for _, name := range []string{runtimegroups.EnvJDKOptions, runtimegroups.EnvJavaTool} {
		if e := env(c, name); e != nil {
			if _, ok := runtimegroups.JDKGroups(e.Value); ok || (e.ValueFrom != nil && name == runtimegroups.EnvJDKOptions) {
				return true
			}
		}
	}
	return false
}

func addCSIVolume(pod *corev1.Pod, mode, policy, mountPath string) {
	for _, v := range pod.Spec.Volumes {
		if v.CSI != nil && v.CSI.Driver == CSIDriver {
			return
		}
	}
	if hasVolume(pod, volCredentials) {
		return
	}
	// Only the mounts are read-only: the kubelet does not relabel a read-only volume, and without the
	// SELinux categories of the pod, other containers may read the key.
	pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: volCredentials, VolumeSource: corev1.VolumeSource{CSI: &corev1.CSIVolumeSource{
		Driver: CSIDriver, VolumeAttributes: map[string]string{"mode": mode, "policy": policy},
	}}})
	mountAll(pod, mountPath, mode == "files")
}

func addPodCertificate(pod *corev1.Pod, policyNamespace, signer, keyType string) {
	for _, v := range pod.Spec.Volumes {
		if v.Projected == nil {
			continue
		}
		for _, s := range v.Projected.Sources {
			if s.PodCertificate != nil && s.PodCertificate.SignerName == signer {
				return
			}
		}
	}
	if hasVolume(pod, volCredentials) {
		return
	}
	// The administrator of another signer controls all its bundles. The bundles of Valence come from all tenants.
	trust := &metav1.LabelSelector{}
	if signer == rollout.SignerName {
		trust.MatchLabels = map[string]string{rollout.LabelPolicyNamespace: policyNamespace}
	}
	pod.Spec.Volumes = append(pod.Spec.Volumes, corev1.Volume{Name: volCredentials, VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{
		Sources: []corev1.VolumeProjection{
			{PodCertificate: &corev1.PodCertificateProjection{SignerName: signer, KeyType: keyType, KeyPath: "tls.key", CertificateChainPath: "tls.crt"}},
			// Optional, so the pod starts before the first bundle exists.
			{ClusterTrustBundle: &corev1.ClusterTrustBundleProjection{SignerName: &signer, LabelSelector: trust, Path: "ca.crt", Optional: ptr.To(true)}},
		},
	}}})
	mountAll(pod, CredentialsMountPath, true)
}

func mountAll(pod *corev1.Pod, mountPath string, readOnly bool) {
	for i := range pod.Spec.Containers {
		c := &pod.Spec.Containers[i]
		if !mountedAt(c, mountPath) {
			c.VolumeMounts = append(c.VolumeMounts, corev1.VolumeMount{Name: volCredentials, MountPath: mountPath, ReadOnly: readOnly})
		}
	}
}

func hasVolume(pod *corev1.Pod, name string) bool {
	return slices.ContainsFunc(pod.Spec.Volumes, func(v corev1.Volume) bool { return v.Name == name })
}

func mountedAt(c *corev1.Container, p string) bool {
	return slices.ContainsFunc(c.VolumeMounts, func(m corev1.VolumeMount) bool { return path.Clean(m.MountPath) == p })
}

func env(c *corev1.Container, name string) *corev1.EnvVar {
	for i := range c.Env {
		if c.Env[i].Name == name {
			return &c.Env[i]
		}
	}
	return nil
}
