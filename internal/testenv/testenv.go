// SPDX-License-Identifier: Apache-2.0

// Package testenv starts envtest with the released CRDs that the operator
// uses, pinned by version and SHA-256, and gives a client that runs with the
// generated operator RBAC. Only tests import it.
package testenv

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/envtest"
	"sigs.k8s.io/yaml"
)

// CRDs are the released manifests that the envtest suites install. Gateway API
// v1.6.1 is the version that Envoy Gateway v1.10.1 builds against.
var CRDs = []struct{ URL, SHA256 string }{
	{"https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.6.1/standard-install.yaml", "24d931f22abd8e40c973264319ead7cfa09d0fb7716b7ab1ee2ff174cb063a73"},
	{"https://github.com/envoyproxy/gateway/releases/download/v1.10.1/envoy-gateway-crds.yaml", "c312f475e7662dc8cc2c29f2d3cf23f7711bec6432e20026b7ab62d697bd8757"},
	{"https://github.com/cert-manager/cert-manager/releases/download/v1.22.0/cert-manager.crds.yaml", "176cc64b25b0fe068bc2e5f474d29e0e2f11114d1cc9e313dd5e5035be48cf1c"},
}

// OperatorUser is the identity that the operator RBAC binds to in envtest.
const OperatorUser = "system:serviceaccount:valence-system:valence-operator"

func repoRoot() string {
	_, file, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(file), "..", "..")
}

// Fetch downloads the CRD manifests and returns their paths.
func Fetch() ([]string, error) {
	var paths []string
	for _, c := range CRDs {
		p, err := Download(c.URL, c.SHA256)
		if err != nil {
			return nil, err
		}
		paths = append(paths, p)
	}
	return paths, nil
}

// Download fetches a release file once into the user cache directory, checks
// its SHA-256 and returns the path.
func Download(url, sha string) (string, error) {
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	dir = filepath.Join(dir, "valence", "downloads")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", err
	}
	path := filepath.Join(dir, sha+filepath.Ext(url))
	if b, err := os.ReadFile(path); err == nil && digest(b) == sha {
		return path, nil
	}
	resp, err := http.Get(url) //nolint:gosec,noctx // pinned release URL, verified by digest below
	if err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	b, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: status %d", url, resp.StatusCode)
	}
	if got := digest(b); got != sha {
		return "", fmt.Errorf("download %s: SHA-256 %s, want %s", url, got, sha)
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Env is a running envtest control plane.
type Env struct {
	*envtest.Environment
	Admin    *rest.Config
	Operator *rest.Config // the operator user with the generated RBAC of config/rbac
}

// Start runs envtest with the Valence CRDs, the pinned released CRDs and a
// LiveCBOM CRD that stands in for the aggregated API of valence-apiserver.
// Each configure function can change the environment before it starts.
func Start(ctx context.Context, configure ...func(*envtest.Environment)) (*Env, error) {
	paths, err := Fetch()
	if err != nil {
		return nil, err
	}
	root := repoRoot()
	paths = append(paths, filepath.Join(root, "config", "crd"), filepath.Join(root, "internal", "testenv", "testdata"))
	e := &Env{Environment: &envtest.Environment{CRDDirectoryPaths: paths, ErrorIfCRDPathMissing: true}}
	for _, f := range configure {
		f(e.Environment)
	}
	if e.Admin, err = e.Start(); err != nil {
		return nil, fmt.Errorf("start envtest (make test sets KUBEBUILDER_ASSETS): %w", err)
	}
	e.Admin.QPS, e.Admin.Burst = 200, 400
	if err := e.bindOperatorRBAC(ctx); err != nil {
		_ = e.Stop()
		return nil, err
	}
	return e, nil
}

// bindOperatorRBAC applies config/rbac and binds it to OperatorUser.
func (e *Env) bindOperatorRBAC(ctx context.Context) error {
	u, err := e.AddUser(envtest.User{Name: OperatorUser}, nil)
	if err != nil {
		return err
	}
	e.Operator = u.Config()
	e.Operator.QPS, e.Operator.Burst = 200, 400
	c, err := client.New(e.Admin, client.Options{})
	if err != nil {
		return err
	}
	if err := c.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "valence-system"}}); err != nil {
		return err
	}
	b, err := os.ReadFile(filepath.Join(repoRoot(), "config", "rbac", "role.yaml"))
	if err != nil {
		return err
	}
	for _, doc := range strings.Split(string(b), "\n---\n") {
		var u unstructured.Unstructured
		if err := yaml.Unmarshal([]byte(doc), &u.Object); err != nil {
			return fmt.Errorf("parse role.yaml: %w", err)
		}
		if u.Object == nil {
			continue
		}
		if err := c.Create(ctx, &u); err != nil {
			return fmt.Errorf("create %s: %w", u.GetKind(), err)
		}
	}
	subject := []rbacv1.Subject{{Kind: rbacv1.UserKind, APIGroup: rbacv1.GroupName, Name: OperatorUser}}
	for _, o := range []client.Object{
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "valence-operator"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "valence-operator"}, Subjects: subject,
		},
		&rbacv1.ClusterRoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "valence-operator-workloads"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "ClusterRole", Name: "valence-operator-workloads"}, Subjects: subject,
		},
		&rbacv1.RoleBinding{
			ObjectMeta: metav1.ObjectMeta{Name: "valence-operator", Namespace: "valence-system"},
			RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: "valence-operator"}, Subjects: subject,
		},
	} {
		if err := c.Create(ctx, o); err != nil {
			return fmt.Errorf("bind operator RBAC: %w", err)
		}
	}
	return nil
}
