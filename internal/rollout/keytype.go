// SPDX-License-Identifier: Apache-2.0

package rollout

import (
	"context"
	"fmt"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// AcceptsKeyType asks the API server, with a dry run, whether a pod may have a
// podCertificate volume of the key type. The version does not tell: Kubernetes
// 1.38 has the gate PodCertificateMLDSA, but leaves it off by default. A
// Deployment needs no permission that the operator does not already have, and
// its template gets the validation of a pod.
func AcceptsKeyType(ctx context.Context, c client.Client, keyType string) (bool, error) {
	const name = "valence-pod-certificate-check"
	labels := map[string]string{"app.kubernetes.io/name": name}
	d := &appsv1.Deployment{
		ObjectMeta: metav1.ObjectMeta{Namespace: systemNamespace, Name: name},
		Spec: appsv1.DeploymentSpec{
			Selector: &metav1.LabelSelector{MatchLabels: labels},
			Template: corev1.PodTemplateSpec{ObjectMeta: metav1.ObjectMeta{Labels: labels}, Spec: corev1.PodSpec{
				Containers: []corev1.Container{{Name: "check", Image: "check"}},
				Volumes: []corev1.Volume{{Name: "check", VolumeSource: corev1.VolumeSource{Projected: &corev1.ProjectedVolumeSource{Sources: []corev1.VolumeProjection{
					{PodCertificate: &corev1.PodCertificateProjection{SignerName: "valence.yukiku.me/workload", KeyType: keyType, CredentialBundlePath: "bundle.pem"}},
				}}}}},
			}},
		},
	}
	err := c.Create(ctx, d, client.DryRunAll)
	switch {
	case err == nil:
		return true, nil
	case apierrors.ReasonForError(err) == metav1.StatusReasonUnknown:
		return false, fmt.Errorf("check podCertificate key type %s: %w", keyType, err)
	}
	ctrl.Log.WithName("pod-certificates").Info("the API server rejects this podCertificate key type; pods do not get it", "keyType", keyType, "reason", err.Error())
	return false, nil
}
