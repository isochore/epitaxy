// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller/controllerutil"

	v1alpha1 "github.com/isochore/valence/api/v1alpha1"
	"github.com/isochore/valence/internal/admission"
	"github.com/isochore/valence/internal/operator"
)

const (
	signingSecret    = "valence-cbom-signing"     // key key.pem, read by valence-cbom-engine
	signingConfigMap = "valence-cbom-signing-pub" // key cosign.pub, mounted by valence-apiserver
	engineSecret     = "valence-cbom-engine-tls"  // tls.crt, tls.key and ca.crt, mounted by valence-cbom-engine
	engineConfigMap  = "valence-cbom-engine-ca"   // key ca.crt, mounted by valence-probe

	// Only helm upgrade renews this certificate, so it lives as long as the internal CA of a full
	// installation.
	engineLifetime = 87600 * time.Hour
)

// hooks are the subcommands that the Helm chart runs as hook Jobs.
var hooks = map[string]func(context.Context, client.Client) error{
	"create-signing-key":        createSigningKey,
	"create-engine-certificate": createEngineCertificate,
	"check-uninstall":           checkUninstall,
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

// createEngineCertificate creates the serving certificate of valence-cbom-engine for an
// inventory-only installation, which has no cert-manager. Nothing else needs its CA, so the
// key of the CA is not stored. It keeps a certificate that is valid for half of the lifetime.
func createEngineCertificate(ctx context.Context, c client.Client) error {
	now := time.Now()
	meta := func(name string) metav1.ObjectMeta {
		return metav1.ObjectMeta{Namespace: admission.Namespace, Name: name}
	}
	sec := &corev1.Secret{ObjectMeta: meta(engineSecret)}
	if _, err := controllerutil.CreateOrUpdate(ctx, c, sec, func() error {
		if engineCertificateValid(sec.Data, now.Add(engineLifetime/2)) {
			return nil
		}
		data, err := newEngineCertificate(now)
		// cert-manager keeps a certificate that names no issuer. The full installation must get
		// one from its own CA, because the probes trust only that.
		sec.Annotations = map[string]string{"cert-manager.io/issuer-name": engineConfigMap}
		sec.Labels, sec.Type, sec.Data = nil, corev1.SecretTypeTLS, data
		return err
	}); err != nil {
		return fmt.Errorf("create the certificate in Secret %s: %w", engineSecret, err)
	}
	cm := &corev1.ConfigMap{ObjectMeta: meta(engineConfigMap)}
	if _, err := controllerutil.CreateOrUpdate(ctx, c, cm, func() error {
		cm.Data = map[string]string{"ca.crt": string(sec.Data["ca.crt"])}
		return nil
	}); err != nil {
		return fmt.Errorf("publish the CA in ConfigMap %s: %w", engineConfigMap, err)
	}
	return nil
}

// engineCertificateValid reports whether valence-probe accepts the certificate at t.
func engineCertificateValid(data map[string][]byte, t time.Time) bool {
	pair, err := tls.X509KeyPair(data["tls.crt"], data["tls.key"])
	if err != nil {
		return false
	}
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(data["ca.crt"])
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, DNSName: operator.TelemetryHost, CurrentTime: t})
	return err == nil
}

func newEngineCertificate(now time.Time) (map[string][]byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	// The clock of a node can be behind.
	notBefore, notAfter := now.Add(-time.Hour), now.Add(engineLifetime)
	ca := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: engineConfigMap}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: true, MaxPathLenZero: true,
	}
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), DNSNames: []string{operator.TelemetryHost}, NotBefore: notBefore, NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, caKey.Public(), caKey)
	if err != nil {
		return nil, err
	}
	// The parsed CA has the key identifier that the leaf refers to.
	if ca, err = x509.ParseCertificate(caDER); err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, ca, key.Public(), caKey)
	if err != nil {
		return nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	block := func(kind string, der []byte) []byte { return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}) }
	return map[string][]byte{
		"tls.crt": block("CERTIFICATE", der), "tls.key": block("PRIVATE KEY", keyDER), "ca.crt": block("CERTIFICATE", caDER),
	}, nil
}

// checkUninstall refuses an uninstall that would break workloads: only the
// operator can restore the data plane of a policy and remove its finalizer, and
// only the agent can unmount a csi.valence.isochore.github.io volume, so the pods of a removed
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
