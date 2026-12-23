// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1alpha1 "github.com/isoyuki/valence/api/v1alpha1"
	"github.com/isoyuki/valence/internal/admission"
	"github.com/isoyuki/valence/internal/operator"
)

const (
	signingSecret    = "valence-cbom-signing"     // key key.pem, read by valence-cbom-engine
	signingConfigMap = "valence-cbom-signing-pub" // key cosign.pub, mounted by valence-apiserver
)

// hooks are the subcommands that the Helm chart runs as hook Jobs.
var hooks = map[string]func(context.Context, client.Client) error{
	"create-signing-key": createSigningKey,
	"check-uninstall":    checkUninstall,
}

func runHook(f func(context.Context, client.Client) error) error {
	scheme := runtime.NewScheme()
	if err := operator.AddToScheme(scheme); err != nil {
		return err
	}
	cfg, err := ctrl.GetConfig()
	if err != nil {
		return err
	}
	c, err := client.New(cfg, client.Options{Scheme: scheme})
	if err != nil {
		return err
	}
	return f(ctrl.SetupSignalHandler(), c)
}

// createSigningKey creates the CBOM signing key in the cluster, so it never
// passes through Helm values or the release Secret. It keeps a key that exists,
// and publishes its public key when the ConfigMap is absent.
func createSigningKey(ctx context.Context, c client.Client) error {
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: admission.Namespace, Name: name}
	}
	sec := &corev1.Secret{ObjectMeta: meta(signingSecret)}
	err := c.Get(ctx, client.ObjectKeyFromObject(sec), sec)
	if apierrors.IsNotFound(err) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return fmt.Errorf("generate the CBOM signing key: %w", err)
		}
		der, err := x509.MarshalPKCS8PrivateKey(key)
		if err != nil {
			return fmt.Errorf("encode the CBOM signing key: %w", err)
		}
		sec.Data = map[string][]byte{"key.pem": pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})}
		if err := c.Create(ctx, sec); err != nil {
			return fmt.Errorf("create Secret %s: %w", signingSecret, err)
		}
	} else if err != nil {
		return fmt.Errorf("get Secret %s: %w", signingSecret, err)
	}
	pub, err := publicKeyPEM(sec.Data["key.pem"])
	if err != nil {
		return fmt.Errorf("key.pem of Secret %s: %w", signingSecret, err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: meta(signingConfigMap), Data: map[string]string{"cosign.pub": string(pub)}}
	if err := c.Create(ctx, cm); err != nil && !apierrors.IsAlreadyExists(err) {
		return fmt.Errorf("create ConfigMap %s: %w", signingConfigMap, err)
	}
	return nil
}

func publicKeyPEM(keyPEM []byte) ([]byte, error) {
	b, _ := pem.Decode(keyPEM)
	if b == nil {
		return nil, errors.New("no PEM block")
	}
	var key any
	var err error
	if b.Type == "EC PRIVATE KEY" {
		key, err = x509.ParseECPrivateKey(b.Bytes)
	} else {
		key, err = x509.ParsePKCS8PrivateKey(b.Bytes)
	}
	if err != nil {
		return nil, err
	}
	pk, ok := key.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("unsupported key %T", key)
	}
	der, err := x509.MarshalPKIXPublicKey(pk.Public())
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// checkUninstall refuses an uninstall that would break workloads: only the
// operator can restore the data plane of a policy and remove its finalizer, and
// only the agent can unmount a csi.valence.yukiku.me volume, so the pods of a removed
// agent never terminate.
func checkUninstall(ctx context.Context, c client.Client) error {
	var blockers []string
	var policies v1alpha1.CryptoMigrationPolicyList
	if err := c.List(ctx, &policies); err != nil {
		return fmt.Errorf("list CryptoMigrationPolicies: %w", err)
	}
	for _, p := range policies.Items {
		blockers = append(blockers, "CryptoMigrationPolicy "+p.Namespace+"/"+p.Name)
	}
	pods := &corev1.PodList{}
	for {
		if err := c.List(ctx, pods, client.Limit(500), client.Continue(pods.Continue)); err != nil {
			return fmt.Errorf("list pods: %w", err)
		}
		for _, p := range pods.Items {
			for _, v := range p.Spec.Volumes {
				if v.CSI != nil && v.CSI.Driver == admission.CSIDriver {
					blockers = append(blockers, "Pod "+p.Namespace+"/"+p.Name+" with a "+admission.CSIDriver+" volume")
				}
			}
		}
		if pods.Continue == "" {
			break
		}
	}
	if len(blockers) == 0 {
		return nil
	}
	more := ""
	if n := len(blockers) - 20; n > 0 {
		blockers, more = blockers[:20], fmt.Sprintf("\n  and %d more", n)
	}
	// The refusal leaves the release in status uninstalling, and helm upgrade then finds no deployed release.
	return fmt.Errorf("delete the policies first, then restart the pods without the volume, and uninstall again; still in use:\n  %s%s\nto keep Valence instead, run: %s",
		strings.Join(blockers, "\n  "), more, os.Getenv("KEEP_COMMAND"))
}
