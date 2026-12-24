// SPDX-License-Identifier: Apache-2.0

//go:build kind

// Package e2e runs the reference CA and peers in the kind cluster of
// test/reference-peers/kind.sh: issuance through cert-manager CertificateRequests, and
// trust distribution through ClusterTrustBundle projected volumes that change while the
// relying party runs.
package e2e

import (
	"bytes"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/isochore/valence/internal/composite"
	"github.com/isochore/valence/internal/tai"
	"github.com/isochore/valence/test/reference-peers/pki"
)

func kubectl(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	cmd := exec.Command("kubectl", args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("kubectl %v: %v\n%s", args, err, out)
	}
	return string(out)
}

func apply(t *testing.T, yaml string) { kubectl(t, yaml, "apply", "-f", "-") }

// eventually polls cond every two seconds until it holds or the timeout passes.
func eventually(t *testing.T, timeout time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(timeout); time.Now().Before(end); time.Sleep(2 * time.Second) {
		if cond() {
			return
		}
	}
	t.Fatalf("timed out: %s", what)
}

func issuerField(t *testing.T, name, field string) string {
	return kubectl(t, "", "get", "referenceclusterissuer", name, "-o", "jsonpath={.status."+field+"}")
}

func pemCerts(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for {
		var blk *pem.Block
		if blk, b = pem.Decode(b); blk == nil {
			return out
		}
		out = append(out, blk.Bytes)
	}
}

func encode(typ string, ders ...[]byte) string {
	var b []byte
	for _, d := range ders {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: d})...)
	}
	return string(b)
}

// request creates a CertificateRequest and returns its certificate and CA fields, or the
// Ready condition reason when wantFail is set.
func request(t *testing.T, ns, name, issuer string, csrPEM []byte, usages string, wantFail bool) (cert, ca []byte, reason string) {
	t.Helper()
	apply(t, fmt.Sprintf(`apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata: {name: %s, namespace: %s}
spec:
  request: %s
  duration: 24h
  usages: [%s]
  issuerRef: {group: reference-ca.valence.isochore.github.io, kind: ReferenceClusterIssuer, name: %s}
`, name, ns, base64.StdEncoding.EncodeToString(csrPEM), usages, issuer))
	path := `{.status.conditions[?(@.type=="Ready")].reason}`
	eventually(t, 2*time.Minute, "CertificateRequest "+name, func() bool {
		reason = kubectl(t, "", "-n", ns, "get", "certificaterequest", name, "-o", "jsonpath="+path)
		return reason == "Issued" || reason == "Failed"
	})
	if wantFail {
		return nil, nil, reason
	}
	if reason != "Issued" {
		t.Fatalf("%s: %s", name, kubectl(t, "", "-n", ns, "get", "certificaterequest", name, "-o", "yaml"))
	}
	field := func(f string) []byte {
		b, err := base64.StdEncoding.DecodeString(kubectl(t, "", "-n", ns, "get", "certificaterequest", name, "-o", "jsonpath={.status."+f+"}"))
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	return field("certificate"), field("ca"), reason
}

func serverCSR(t *testing.T, dns string) (keyPEM, csrPEM []byte) {
	t.Helper()
	key, err := pki.GenerateKey("ML-DSA-65")
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.CreateRequest(key, pki.SubjectAltName(nil, []string{dns}))
	if err != nil {
		t.Fatal(err)
	}
	der, err := pki.MarshalPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(encode("PRIVATE KEY", der)), []byte(encode("CERTIFICATE REQUEST", csr))
}

func trustBundle(t *testing.T, feature, bundle string) {
	t.Helper()
	b, _ := json.Marshal(map[string]any{
		"apiVersion": "certificates.k8s.io/v1", "kind": "ClusterTrustBundle",
		"metadata": map[string]any{"name": "valence.isochore.github.io:trust:" + feature, "labels": map[string]string{"reference.valence.isochore.github.io/feature": feature}},
		"spec":     map[string]any{"signerName": "valence.isochore.github.io/trust", "trustBundle": bundle},
	})
	apply(t, string(b))
}

// peers deploys the server Deployment with its Secret and Service, and a client pod that
// projects the trust bundle and connects every two seconds.
func peers(t *testing.T, feature string, files map[string]string) {
	t.Helper()
	secret, _ := json.Marshal(map[string]any{
		"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": "server", "namespace": feature}, "stringData": files,
	})
	apply(t, string(secret))
	apply(t, fmt.Sprintf(`apiVersion: apps/v1
kind: Deployment
metadata: {name: web, namespace: %[1]s}
spec:
  selector: {matchLabels: {app: web}}
  template:
    metadata: {labels: {app: web}}
    spec:
      containers:
      - name: server
        image: reference-peer:dev
        imagePullPolicy: Never
        args: [serve, --tls, %[1]s, --listen, "0.0.0.0:8443", --credentials, /creds/credentials.pem, --fallback, /creds/fallback.pem, --key, /creds/server.key]
        volumeMounts: [{name: creds, mountPath: /creds, readOnly: true}]
      volumes: [{name: creds, secret: {secretName: server}}]
---
apiVersion: v1
kind: Service
metadata: {name: web, namespace: %[1]s}
spec:
  selector: {app: web}
  ports: [{port: 8443}]
---
apiVersion: v1
kind: Pod
metadata: {name: client, namespace: %[1]s}
spec:
  restartPolicy: Never
  containers:
  - name: client
    image: reference-peer:dev
    imagePullPolicy: Never
    args: [connect, --tls, %[1]s, --addr, "web.%[1]s.svc:8443", --server-name, web.%[1]s.svc, --trust-bundle, /var/run/valence/trust/bundle.pem, --repeat, "100000", --interval-ms, "2000"]
    volumeMounts: [{name: trust, mountPath: /var/run/valence/trust, readOnly: true}]
  volumes:
  - name: trust
    projected:
      sources:
      - clusterTrustBundle:
          signerName: valence.isochore.github.io/trust
          labelSelector: {matchLabels: {reference.valence.isochore.github.io/feature: %[1]s}}
          path: bundle.pem
`, feature))
	kubectl(t, "", "-n", feature, "rollout", "status", "deployment/web", "--timeout=120s")
	kubectl(t, "", "-n", feature, "wait", "pod/client", "--for=condition=Ready", "--timeout=120s")
}

type line map[string]any

// clientLines returns the connection reports of the client pod.
func clientLines(t *testing.T, feature string) []line {
	t.Helper()
	var out []line
	for _, l := range strings.Split(kubectl(t, "", "-n", feature, "logs", "client"), "\n") {
		var r line
		if json.Unmarshal([]byte(l), &r) == nil {
			out = append(out, r)
		}
	}
	return out
}

// waitLine waits for a report after the first skip reports that satisfies match.
func waitLine(t *testing.T, feature, what string, skip int, match func(line) bool) int {
	t.Helper()
	var n int
	var last line
	defer func() {
		if t.Failed() {
			t.Logf("last client report: %v\nserver: %s", last, kubectl(t, "", "-n", feature, "logs", "deployment/web", "--tail=5"))
		}
	}()
	eventually(t, 4*time.Minute, feature+": "+what, func() bool {
		lines := clientLines(t, feature)
		n = len(lines)
		if n > 0 {
			last = lines[n-1]
		}
		for _, l := range lines[min(skip, n):] {
			if match(l) {
				return true
			}
		}
		return false
	})
	return n
}

func clientNeverRestarted(t *testing.T, feature, uid string) {
	t.Helper()
	got := kubectl(t, "", "-n", feature, "get", "pod", "client", "-o", "jsonpath={.metadata.uid} {.status.containerStatuses[0].restartCount}")
	if got != uid+" 0" {
		t.Errorf("%s client pod: %q, want %q", feature, got, uid+" 0")
	}
}

func issuer(t *testing.T, name, spec string) {
	t.Helper()
	apply(t, fmt.Sprintf("apiVersion: reference-ca.valence.isochore.github.io/v1alpha1\nkind: ReferenceClusterIssuer\nmetadata: {name: %s}\nspec: %s\n", name, spec))
	eventually(t, time.Minute, "issuer "+name, func() bool {
		return kubectl(t, "", "get", "referenceclusterissuer", name, "-o", `jsonpath={.status.conditions[?(@.type=="Ready")].status}`) == "True"
	})
}

func TestKind(t *testing.T) {
	for _, ns := range []string{"composite", "tai", "mtc"} {
		apply(t, "apiVersion: v1\nkind: Namespace\nmetadata: {name: "+ns+"}\n")
	}
	issuer(t, "composite", `{mode: X509, algorithm: id-MLDSA65-ECDSA-P256-SHA512, trustAnchorID: "32473.20"}`)
	issuer(t, "tai", `{mode: X509, algorithm: ML-DSA-65, trustAnchorID: "32473.21"}`)
	issuer(t, "mtc", `{mode: MerkleTree, trustAnchorID: "32473.22", landmarkInterval: 5s}`)
	t.Run("composite issuance of an agent CSR", testComposite)
	t.Run("trust anchor IDs from a ClusterTrustBundle", testTAI)
	t.Run("landmarks from a ClusterTrustBundle", testMTC)
}

// The credential agent CSR (Rust) goes through cert-manager to the reference CA (Go),
// and RFC 10073 section 5.2 stops a request for key encipherment. The cert-manager
// v1.22 webhook verifies the CSR signature with crypto/x509, which has no Composite
// ML-DSA, so it rejects the request. The test shows that, then issues in a namespace
// with the cert-manager.io/disable-validation label.
func testComposite(t *testing.T) {
	bin := os.Getenv("VALENCE_AGENT_CSR")
	if bin == "" {
		t.Fatal("VALENCE_AGENT_CSR is not set")
	}
	csr, err := exec.Command(bin, "id-MLDSA65-ECDSA-P256-SHA512").Output()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("kubectl", "apply", "-f", "-")
	cmd.Stdin = strings.NewReader(fmt.Sprintf("apiVersion: cert-manager.io/v1\nkind: CertificateRequest\nmetadata: {name: rejected, namespace: composite}\nspec:\n  request: %s\n  issuerRef: {group: reference-ca.valence.isochore.github.io, kind: ReferenceClusterIssuer, name: composite}\n",
		base64.StdEncoding.EncodeToString(csr)))
	if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "algorithm unimplemented") {
		t.Errorf("the cert-manager webhook accepted a composite CSR: %v %s", err, out)
	}
	kubectl(t, "", "label", "namespace", "composite", "cert-manager.io/disable-validation=true")
	cert, ca, _ := request(t, "composite", "agent", "composite", csr, "digital signature, server auth, client auth", false)
	chain, roots := pemCerts(t, cert), pemCerts(t, ca)
	if len(chain) != 2 || len(roots) != 1 {
		t.Fatalf("%d certificates and %d roots", len(chain), len(roots))
	}
	var parsed []*x509.Certificate
	for _, d := range append(chain, roots...) {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, c)
	}
	if err := composite.VerifyCertificateSignature(parsed[0], parsed[1]); err != nil {
		t.Error(err)
	}
	if err := composite.VerifyCertificateSignature(parsed[1], parsed[2]); err != nil {
		t.Error(err)
	}
	if err := composite.CheckKeyUsage(parsed[0]); err != nil {
		t.Error(err)
	}
	if _, _, reason := request(t, "composite", "agent-encipherment", "composite", csr, "digital signature, key encipherment", true); reason != "Failed" {
		t.Errorf("a composite request with key encipherment: %s", reason)
	}
}

func taiCredentials(t *testing.T, name string, dns string) map[string]string {
	t.Helper()
	key, csr := serverCSR(t, dns)
	cert, ca, _ := request(t, "tai", name, "tai", csr, "digital signature, server auth", false)
	chain, root := pemCerts(t, cert), pemCerts(t, ca)
	id := func(der []byte) tai.ID {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		v, ok := tai.FromCertificate(c)
		if !ok {
			t.Fatalf("CA certificate %s has no trust anchor ID", c.Subject)
		}
		return v
	}
	interID, rootID := id(chain[1]), id(root[0])
	return map[string]string{
		"credentials.pem": string(pki.Credentials(chain[0], pki.Authority{ID: interID, Cert: chain[1]}, rootID)),
		"fallback.pem":    string(cert),
		"server.key":      string(key),
	}
}

// draft-ietf-tls-trust-anchor-ids-08 section 9.5 through a ClusterTrustBundle: the client
// elides the intermediate while it holds it, falls back to the full path when the server
// moves to a new intermediate, and elides again once the bundle carries the new one. The
// client pod never restarts.
func testTAI(t *testing.T) {
	const dns = "web.tai.svc"
	trustBundle(t, "tai", issuerField(t, "tai", "trustBundle"))
	peers(t, "tai", taiCredentials(t, "server-1", dns))
	uid := kubectl(t, "", "-n", "tai", "get", "pod", "client", "-o", "jsonpath={.metadata.uid}")
	elided := func(l line) bool {
		return l["ok"] == true && l["chainLength"] == 1.0 && l["matchedTrustAnchor"] == true
	}
	n := waitLine(t, "tai", "elided path with intermediate 1", 0, elided)

	apply(t, "apiVersion: reference-ca.valence.isochore.github.io/v1alpha1\nkind: ReferenceClusterIssuer\nmetadata: {name: tai}\nspec: {mode: X509, algorithm: ML-DSA-65, trustAnchorID: \"32473.21\", intermediateGeneration: 2}\n")
	eventually(t, time.Minute, "intermediate 2", func() bool { return issuerField(t, "tai", "currentIntermediate") == "32473.21.2.2" })
	creds := taiCredentials(t, "server-2", dns)
	secret, _ := json.Marshal(map[string]any{"apiVersion": "v1", "kind": "Secret", "metadata": map[string]any{"name": "server", "namespace": "tai"}, "stringData": creds})
	apply(t, string(secret))
	kubectl(t, "", "-n", "tai", "rollout", "restart", "deployment/web")
	kubectl(t, "", "-n", "tai", "rollout", "status", "deployment/web", "--timeout=120s")
	n = waitLine(t, "tai", "full path before the bundle has intermediate 2", n, func(l line) bool {
		return l["ok"] == true && l["chainLength"] == 2.0 && l["matchedTrustAnchor"] == true
	})

	trustBundle(t, "tai", issuerField(t, "tai", "trustBundle"))
	waitLine(t, "tai", "elided path with intermediate 2", n, func(l line) bool {
		ids, _ := l["requestedTrustAnchors"].([]any)
		return elided(l) && len(ids) == 3
	})
	clientNeverRestarted(t, "tai", uid)
}

// draft-ietf-plants-merkle-tree-certs-09 section 8.2 through a ClusterTrustBundle: with
// the CA certificate only, the client gets the standalone certificate; once the bundle
// carries the landmark, it gets the landmark-relative certificate. The client pod never
// restarts.
func testMTC(t *testing.T) {
	key, csr := serverCSR(t, "web.mtc.svc")
	cert, ca, _ := request(t, "mtc", "server", "mtc", csr, "digital signature, server auth", false)
	var creds string
	eventually(t, time.Minute, "landmark-relative credentials", func() bool {
		creds = kubectl(t, "", "-n", "mtc", "get", "certificaterequest", "server", "-o", `jsonpath={.metadata.annotations.reference-ca\.valence\.isochore\.github\.io/credentials}`)
		return creds != ""
	})
	trustBundle(t, "mtc", string(ca))
	peers(t, "mtc", map[string]string{"credentials.pem": creds, "fallback.pem": string(cert), "server.key": string(key)})
	uid := kubectl(t, "", "-n", "mtc", "get", "pod", "client", "-o", "jsonpath={.metadata.uid}")
	n := waitLine(t, "mtc", "standalone certificate", 0, func(l line) bool { return l["ok"] == true && l["landmarkRelative"] == false })

	bundle := issuerField(t, "mtc", "trustBundle")
	if c := pemCerts(t, []byte(bundle)); len(c) < 2 || !bytes.Equal(c[0], pemCerts(t, ca)[0]) {
		t.Fatalf("issuer trust bundle has %d certificates", len(c))
	}
	trustBundle(t, "mtc", bundle)
	waitLine(t, "mtc", "landmark-relative certificate", n, func(l line) bool {
		return l["ok"] == true && l["landmarkRelative"] == true && l["trustedSubtree"] == true && l["matchedTrustAnchor"] == true
	})
	clientNeverRestarted(t, "mtc", uid)
}
