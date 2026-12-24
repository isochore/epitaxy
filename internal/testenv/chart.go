// SPDX-License-Identifier: Apache-2.0

package testenv

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/util/yaml"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

// WebhookManifest renders the webhook configurations and the APIService of the Helm chart. It needs helm in PATH.
func WebhookManifest(args ...string) (string, error) {
	var stderr bytes.Buffer
	cmd := exec.Command("helm", append([]string{
		"template", "valence", filepath.Join(repoRoot(), "charts", "valence"), "--namespace=valence-system",
		"--show-only=templates/webhooks.yaml", "--set=cbom.ociRepository=registry.example.com/valence",
	}, args...)...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("helm template: %w: %s", err, stderr.String())
	}
	return string(out), nil
}

// RenderWebhooks returns the objects of WebhookManifest.
func RenderWebhooks(args ...string) ([]*unstructured.Unstructured, error) {
	manifest, err := WebhookManifest(args...)
	if err != nil {
		return nil, err
	}
	var objs []*unstructured.Unstructured
	for dec := yaml.NewYAMLOrJSONDecoder(strings.NewReader(manifest), 4096); ; {
		u := &unstructured.Unstructured{}
		if err := dec.Decode(&u.Object); errors.Is(err, io.EOF) {
			return objs, nil
		} else if err != nil {
			return nil, fmt.Errorf("parse the rendered chart: %w", err)
		}
		if u.Object != nil {
			objs = append(objs, u)
		}
	}
}

// InjectCA plays the cainjector of cert-manager v1.22 for one webhook configuration or APIService. Like
// cert-manager, it reads only a Secret that allows it, adds the certificates of key ca.crt to each
// caBundle, and removes only expired ones.
func InjectCA(ctx context.Context, c client.Client, kind, name string) error {
	u := &unstructured.Unstructured{}
	u.SetAPIVersion("admissionregistration.k8s.io/v1")
	if kind == "APIService" {
		u.SetAPIVersion("apiregistration.k8s.io/v1")
	}
	u.SetKind(kind)
	if err := c.Get(ctx, client.ObjectKey{Name: name}, u); err != nil {
		return client.IgnoreNotFound(err)
	}
	ns, secret, ok := strings.Cut(u.GetAnnotations()["cert-manager.io/inject-ca-from-secret"], "/")
	if !ok {
		return nil
	}
	var sec corev1.Secret
	if err := c.Get(ctx, client.ObjectKey{Namespace: ns, Name: secret}, &sec); err != nil {
		return client.IgnoreNotFound(err)
	}
	if sec.Annotations["cert-manager.io/allow-direct-injection"] != "true" {
		return fmt.Errorf("secret %s/%s does not allow a direct injection", ns, secret)
	}
	parents := []any{u.Object["spec"]}
	if kind != "APIService" {
		parents = nil
		hooks, _, _ := unstructured.NestedSlice(u.Object, "webhooks")
		for _, h := range hooks {
			parents = append(parents, h.(map[string]any)["clientConfig"])
		}
		u.Object["webhooks"] = hooks
	}
	changed := false
	for _, p := range parents {
		m := p.(map[string]any)
		old, _ := m["caBundle"].(string)
		have, _ := base64.StdEncoding.DecodeString(old)
		if merged := base64.StdEncoding.EncodeToString(mergeCAs(have, sec.Data["ca.crt"])); merged != old {
			m["caBundle"], changed = merged, true
		}
	}
	if !changed {
		return nil
	}
	return c.Update(ctx, u)
}

func mergeCAs(bundles ...[]byte) []byte {
	var out []byte
	for _, rest := range bundles {
		for {
			var b *pem.Block
			if b, rest = pem.Decode(rest); b == nil {
				break
			}
			enc := pem.EncodeToMemory(&pem.Block{Type: b.Type, Bytes: b.Bytes})
			if crt, err := x509.ParseCertificate(b.Bytes); err == nil && time.Now().Before(crt.NotAfter) && !bytes.Contains(out, enc) {
				out = append(out, enc...)
			}
		}
	}
	return out
}
