// SPDX-License-Identifier: Apache-2.0

//go:build kind

package apiserver

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/v1/remote"
)

// cosignRegistry is the network alias of the registry container. A DNS name
// makes cosign and ggcr use HTTPS, as they would with a production registry.
const cosignRegistry = "cosign-registry.test:5000"

func docker(t *testing.T, args ...string) string {
	t.Helper()
	// The progress of an image pull goes to stderr.
	var stderr strings.Builder
	cmd := exec.Command("docker", args...)
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return strings.TrimSpace(string(out))
}

// TestCosign checks the publication contract against the cosign release in
// $COSIGN in both directions: cosign verifies what the publisher helper
// writes, and the loader verifies what cosign writes.
func TestCosign(t *testing.T) {
	bin := os.Getenv("COSIGN")
	if bin == "" {
		t.Fatal("set COSIGN to the cosign binary (make test-apiserver-kind does)")
	}
	dir := t.TempDir()
	ca := newTestCA(t)
	certFile, keyFile := ca.issue(t, dir, "cosign-registry.test")
	caFile := filepath.Join(dir, "ca.crt")
	writeFile(t, caFile, ca.pem)

	writeFile(t, filepath.Join(dir, "zot.json"), []byte(`{"distSpecVersion":"1.1.1","storage":{"rootDirectory":"/tmp/zot"},`+
		`"http":{"address":"0.0.0.0","port":"5000","tls":{"cert":"/tls/`+filepath.Base(certFile)+`","key":"/tls/`+filepath.Base(keyFile)+`"}},"log":{"level":"warn"}}`))
	network := "epitaxy-cosign-" + strings.ToLower(rand.Text()[:8])
	docker(t, "network", "create", network)
	t.Cleanup(func() { _ = exec.Command("docker", "network", "rm", network).Run() })
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca.pem)

	// startRegistry runs a registry container under the name cosignRegistry and
	// returns a transport that reaches it through the published port.
	startRegistry := func(t *testing.T, args ...string) *http.Transport {
		t.Helper()
		ctr := docker(t, append([]string{"run", "-d", "--network", network, "--network-alias", "cosign-registry.test", "-p", "127.0.0.1::5000", "-v", dir + ":/tls:ro"}, args...)...)
		t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", ctr).Run() })
		addr := docker(t, "port", ctr, "5000/tcp")
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			},
		}
		eventually(t, 30*time.Second, func() error {
			resp, err := (&http.Client{Transport: tr}).Get("https://" + cosignRegistry + "/v2/")
			if err == nil {
				_ = resp.Body.Close()
			}
			return err
		})
		return tr
	}

	// cosign runs in a container on the same network, as a verifier would.
	cosign := func(args ...string) (string, error) {
		cmd := exec.Command("docker", append([]string{
			"run", "--rm", "--network", network, "--user", fmt.Sprintf("%d:%d", os.Getuid(), os.Getgid()),
			"-v", bin + ":/cosign:ro", "-v", dir + ":/w", "-w", "/w", "-e", "HOME=/w", "-e", "COSIGN_PASSWORD=",
			"gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5",
			"/cosign",
		}, args...)...)
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	// No transparency log and no timestamp authority: the contract uses a key only.
	writeFile(t, filepath.Join(dir, "signing-config.json"), []byte(`{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json"}`))
	writeFile(t, filepath.Join(dir, "trusted-root.json"), []byte(`{"mediaType":"application/vnd.dev.sigstore.trustedroot+json;version=0.1"}`))
	verifyFlags := []string{"--registry-cacert=/w/ca.crt", "--trusted-root=/w/trusted-root.json", "--rekor-threshold=0", "--timestamp-threshold=0", "--type=cyclonedx"}

	if out, err := cosign("generate-key-pair"); err != nil {
		t.Fatalf("cosign generate-key-pair: %v\n%s", err, out)
	}
	signer := ecdsaKey(t)
	writeFile(t, filepath.Join(dir, "helper.pub"), publicKeyPEM(t, signer))
	writeFile(t, filepath.Join(dir, "other.pub"), publicKeyPEM(t, ecdsaKey(t)))

	for _, reg := range []struct {
		name         string
		referrersAPI bool
		args         []string
	}{
		{"distribution with the referrers tag schema", false, []string{
			"-e", "REGISTRY_HTTP_TLS_CERTIFICATE=/tls/" + filepath.Base(certFile),
			"-e", "REGISTRY_HTTP_TLS_KEY=/tls/" + filepath.Base(keyFile),
			"registry:3@sha256:5899cc96578f6bebce9d7cf8a910ced5f15b42ca5914544d2552ba8e89cfb92a",
		}},
		{"zot with the referrers API", true, []string{
			"ghcr.io/project-zot/zot:v2.1.24@sha256:d8e106547699efc16c0267d7ff29efd7b17d93ecfc8c3b4d76437c2a690d9030",
			"serve", "/tls/zot.json",
		}},
	} {
		t.Run(reg.name, func(t *testing.T) {
			tr := startRegistry(t, reg.args...)
			testCosignRegistry(t, tr, signer, dir, cosign, verifyFlags, reg.referrersAPI)
		})
	}
}

func testCosignRegistry(t *testing.T, tr *http.Transport, signer crypto.Signer, dir string,
	cosign func(...string) (string, error), verifyFlags []string, referrersAPI bool,
) {
	pub := publisher{signer: signer, opts: []remote.Option{remote.WithTransport(tr)}}
	repo := func(workload string) name.Repository {
		r, err := name.NewRepository(cosignRegistry+"/epitaxy/kind/payments/deployment-"+workload, name.StrictValidation)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}

	t.Run("cosign verifies the helper attestation", func(t *testing.T) {
		a := pub.publish(t, repo("api"), testDocument("payments", "Deployment", "api", posture("api")))
		checkReferrersAPI(t, tr, a, referrersAPI)
		verify := func(key string) (string, error) {
			return cosign(append([]string{"verify-attestation", "--key=" + key}, append(verifyFlags, a.ref.String())...)...)
		}
		if out, err := verify("/w/helper.pub"); err != nil {
			t.Fatalf("cosign verify-attestation: %v\n%s", err, out)
		}
		if out, err := verify("/w/other.pub"); err == nil {
			t.Fatalf("cosign verify-attestation accepts another key:\n%s", out)
		}
	})

	t.Run("loader verifies the cosign attestation", func(t *testing.T) {
		doc := testDocument("payments", "Deployment", "web", posture("web"))
		writeFile(t, filepath.Join(dir, "bom.json"), doc)
		a := pub.push(t, repo("web"), doc)
		if out, err := cosign("attest", "--key=/w/cosign.key", "--type=cyclonedx", "--predicate=/w/bom.json",
			"--registry-cacert=/w/ca.crt", "--signing-config=/w/signing-config.json", "--yes", a.ref.String()); err != nil {
			t.Fatalf("cosign attest: %v\n%s", err, out)
		}
		checkReferrersAPI(t, tr, a, referrersAPI)
		key, err := os.ReadFile(filepath.Join(dir, "cosign.pub"))
		if err != nil {
			t.Fatal(err)
		}
		f := filepath.Join(t.TempDir(), "cosign.pub")
		writeFile(t, f, key)
		l, err := NewLoader(f, "", tr)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := l.Load(t.Context(), a.ref.String(), "workload/payments/Deployment/web", posture("web")); err != nil {
			t.Fatalf("loader rejects the cosign attestation: %v", err)
		}
	})
}

// checkReferrersAPI makes sure that the test covers the path it names: the
// referrers API lists the attestation, or the registry does not have the API.
func checkReferrersAPI(t *testing.T, tr *http.Transport, a artifact, want bool) {
	t.Helper()
	u := "https://" + cosignRegistry + "/v2/" + a.ref.Context().RepositoryStr() + "/referrers/" + a.ref.DigestStr()
	resp, err := (&http.Client{Transport: tr}).Get(u)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.StatusCode == http.StatusOK && strings.Contains(string(b), mediaTypeBundle); got != want {
		t.Fatalf("referrers API lists the attestation: %v, want %v (status %d)", got, want, resp.StatusCode)
	}
}
