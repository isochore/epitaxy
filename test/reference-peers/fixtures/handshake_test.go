// SPDX-License-Identifier: Apache-2.0

package fixtures

import (
	"bufio"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// REFERENCE_PEER names the reference-peer binary (test/reference-peers/peer).
// make test-reference-peers builds it and sets the variable.
func peerBin(t *testing.T) string {
	t.Helper()
	b := os.Getenv("REFERENCE_PEER")
	if b == "" {
		t.Skip("REFERENCE_PEER is not set")
	}
	return b
}

type result map[string]any

// serve starts a server and returns its address and its handshake reports.
func serve(t *testing.T, args ...string) (string, <-chan result) {
	t.Helper()
	cmd := exec.Command(peerBin(t), append([]string{"serve", "--listen", "127.0.0.1:0"}, args...)...)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })
	lines := make(chan result, 16)
	sc := bufio.NewScanner(out)
	if !sc.Scan() {
		t.Fatalf("the server exited: %v", sc.Err())
	}
	var first result
	if err := json.Unmarshal(sc.Bytes(), &first); err != nil || first["event"] != "listening" {
		t.Fatalf("server: %s", sc.Bytes())
	}
	go func() {
		defer close(lines)
		for sc.Scan() {
			var r result
			if json.Unmarshal(sc.Bytes(), &r) == nil {
				lines <- r
			}
		}
	}()
	return first["addr"].(string), lines
}

func connect(t *testing.T, addr string, args ...string) result {
	t.Helper()
	out, _ := exec.Command(peerBin(t), append([]string{"connect", "--addr", addr, "--server-name", ServerName}, args...)...).Output()
	var r result
	if err := json.Unmarshal(out, &r); err != nil {
		t.Fatalf("client output %q: %v", out, err)
	}
	return r
}

func next(t *testing.T, lines <-chan result) result {
	t.Helper()
	select {
	case r := <-lines:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("no server report")
		return nil
	}
}

func fixtures(t *testing.T, f func(string, time.Time) error) string {
	t.Helper()
	dir := t.TempDir()
	if err := f(dir, time.Now()); err != nil {
		t.Fatal(err)
	}
	return dir
}

func want(t *testing.T, r result, key string, v any) {
	t.Helper()
	if r[key] != v {
		t.Errorf("%s = %v, want %v (report %v)", key, r[key], v, r)
	}
}

// A rustls server and client authenticate with Composite ML-DSA certificates, first the
// server alone, then both sides (mutual TLS).
func TestCompositeHandshake(t *testing.T) {
	d := fixtures(t, Composite)
	p := func(f string) string { return filepath.Join(d, f) }
	addr, lines := serve(t, "--tls", "composite", "--credentials", p("server.pem"), "--key", p("server.key"))
	r := connect(t, addr, "--tls", "composite", "--trust-bundle", p("trust-bundle.pem"))
	want(t, r, "ok", true)
	want(t, r, "chainLength", 2.0)
	want(t, r, "group", "X25519MLKEM768")
	want(t, r, "reply", "ok")
	want(t, next(t, lines), "ok", true)

	addr, lines = serve(t, "--tls", "composite", "--credentials", p("server.pem"), "--key", p("server.key"), "--client-ca", p("trust-bundle.pem"))
	r = connect(t, addr, "--tls", "composite", "--trust-bundle", p("trust-bundle.pem"), "--cert", p("client.pem"), "--key", p("client.key"))
	want(t, r, "ok", true)
	s := next(t, lines)
	want(t, s, "ok", true)
	want(t, s, "clientChainLength", 2.0)
	r = connect(t, addr, "--tls", "composite", "--trust-bundle", p("trust-bundle.pem"))
	want(t, r, "ok", false)
}

// A relying party without RFC 10073 support fails. In TLS 1.3 it
// does not offer a composite SignatureScheme, so the server finds no scheme for its
// certificate key and aborts with handshake_failure before it sends the certificate.
// crypto/x509 cannot verify the composite chain either.
func TestCompositeWithoutSupport(t *testing.T) {
	d := fixtures(t, Composite)
	p := func(f string) string { return filepath.Join(d, f) }
	addr, lines := serve(t, "--tls", "composite", "--credentials", p("server.pem"), "--key", p("server.key"))

	r := connect(t, addr, "--tls", "composite", "--trust-bundle", p("trust-bundle.pem"), "--without-composite")
	want(t, r, "ok", false)
	if e, _ := r["error"].(string); !strings.Contains(e, "HandshakeFailure") {
		t.Errorf("rustls without composite: %v", e)
	}
	if s := next(t, lines); s["ok"] != false || !strings.Contains(s["error"].(string), "NoSignatureSchemesInCommon") {
		t.Errorf("server: %v", s)
	}

	roots := x509.NewCertPool()
	b, _ := os.ReadFile(p("trust-bundle.pem"))
	roots.AppendCertsFromPEM(b)
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: ServerName, MinVersion: tls.VersionTLS13})
	if err == nil {
		_ = conn.Close()
		t.Fatal("crypto/tls completed a handshake with a composite certificate")
	}
	if !strings.Contains(err.Error(), "handshake failure") {
		t.Errorf("crypto/tls: %v", err)
	}
	next(t, lines)

	chain, _ := os.ReadFile(p("server.pem"))
	var certs []*x509.Certificate
	for rest := chain; ; {
		var blk *pem.Block
		if blk, rest = pem.Decode(rest); blk == nil {
			break
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		certs = append(certs, c)
	}
	inter := x509.NewCertPool()
	inter.AddCert(certs[1])
	if _, err := certs[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, DNSName: ServerName}); err == nil {
		t.Error("crypto/x509 verified a composite chain")
	}
}

// draft-ietf-tls-trust-anchor-ids-08 on BoringSSL: a client that holds the current
// intermediate as a trust anchor gets the elided path [leaf] with the empty
// trust_anchors extension (section 5.5). A client with the root only gets [leaf,
// intermediate], and a client that sends no trust_anchors gets the fallback.
func TestTrustAnchorIDElision(t *testing.T) {
	d := fixtures(t, TAI)
	p := func(f string) string { return filepath.Join(d, f) }
	addr, _ := serve(t, "--tls", "tai", "--credentials", p("credentials.pem"), "--fallback", p("fallback.pem"), "--key", p("server.key"))

	elided := connect(t, addr, "--tls", "tai", "--trust-bundle", p("trust-bundle.pem"))
	want(t, elided, "ok", true)
	want(t, elided, "chainLength", 1.0)
	want(t, elided, "matchedTrustAnchor", true)
	want(t, elided, "group", "X25519MLKEM768")
	if ids := elided["requestedTrustAnchors"].([]any); !slices.Contains(ids, any("32473.11.1")) || !slices.Contains(ids, any("32473.11.2.1")) {
		t.Errorf("requested %v", ids)
	}
	if av := elided["availableTrustAnchors"].([]any); len(av) < 2 || av[0] != "32473.11.2.1" {
		t.Errorf("EncryptedExtensions trust_anchors = %v, want the intermediate ID first", av)
	}

	full := connect(t, addr, "--tls", "tai", "--trust-bundle", p("trust-bundle-root.pem"))
	want(t, full, "ok", true)
	want(t, full, "chainLength", 2.0)
	want(t, full, "matchedTrustAnchor", true)

	legacy := connect(t, addr, "--tls", "tai", "--trust-bundle", p("trust-bundle.pem"), "--no-trust-anchors")
	want(t, legacy, "ok", true)
	want(t, legacy, "chainLength", 2.0)
	want(t, legacy, "matchedTrustAnchor", false)

	saved := full["certificateBytes"].(float64) - elided["certificateBytes"].(float64)
	if saved < 5261 {
		t.Errorf("elision saved %v bytes, want at least the 5,261 bytes of an ML-DSA-65 key and signature", saved)
	}
	t.Logf("certificate bytes: elided %v, full %v", elided["certificateBytes"], full["certificateBytes"])

	// crypto/tls sends no trust_anchors and verifies the fallback path to the root.
	roots := x509.NewCertPool()
	b, _ := os.ReadFile(p("trust-bundle-root.pem"))
	roots.AppendCertsFromPEM(b)
	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: roots, ServerName: ServerName, MinVersion: tls.VersionTLS13})
	if err != nil {
		t.Fatalf("crypto/tls: %v", err)
	}
	if n := len(conn.ConnectionState().PeerCertificates); n != 2 {
		t.Errorf("crypto/tls got %d certificates", n)
	}
	_ = conn.Close()
}

// draft-ietf-plants-merkle-tree-certs-09 section 8.2 on BoringSSL: a client with the
// landmark subtrees gets the landmark-relative certificate, a client with the CA only
// gets the standalone certificate, and both verify in the handshake. The BoringSSL
// verifier (draft -07 code) checks the standalone certificate of this -09 CA.
func TestMerkleTreeCertificates(t *testing.T) {
	d := fixtures(t, MTC)
	p := func(f string) string { return filepath.Join(d, f) }
	addr, _ := serve(t, "--tls", "mtc", "--credentials", p("credentials.pem"), "--fallback", p("fallback.pem"), "--key", p("server.key"))

	rel := connect(t, addr, "--tls", "mtc", "--trust-bundle", p("trust-bundle.pem"))
	want(t, rel, "ok", true)
	want(t, rel, "landmarkRelative", true)
	want(t, rel, "matchedTrustAnchor", true)
	want(t, rel, "chainLength", 1.0)
	if ids := rel["requestedTrustAnchors"].([]any); len(ids) != 1 || ids[0] != "32473.12.2.1.1" {
		t.Errorf("requested %v, want the landmark group", ids)
	}

	standalone := connect(t, addr, "--tls", "mtc", "--trust-bundle", p("trust-bundle-ca.pem"))
	want(t, standalone, "ok", true)
	want(t, standalone, "landmarkRelative", false)
	want(t, standalone, "matchedTrustAnchor", true)

	fallback := connect(t, addr, "--tls", "mtc", "--trust-bundle", p("trust-bundle.pem"), "--no-trust-anchors")
	want(t, fallback, "ok", true)
	want(t, fallback, "landmarkRelative", false)

	native := connect(t, addr, "--tls", "mtc", "--trust-bundle", p("trust-bundle-ca.pem"), "--native-verify")
	want(t, native, "ok", true)
	nativeRel := connect(t, addr, "--tls", "mtc", "--trust-bundle", p("trust-bundle.pem"), "--native-verify")
	want(t, nativeRel, "ok", false)

	if s, r := standalone["certificateBytes"].(float64), rel["certificateBytes"].(float64); s-r < 2420 {
		t.Errorf("landmark-relative %v bytes, standalone %v: want at least the ML-DSA-44 cosignature saved", r, s)
	}
	t.Logf("certificate bytes: landmark-relative %v, standalone %v", rel["certificateBytes"], standalone["certificateBytes"])

	// The offline verifier with the same files.
	off, _ := exec.Command(peerBin(t), "verify-mtc", "--trust-bundle", p("trust-bundle.pem"), "--cert", p("landmark-relative.pem"), "--server-name", ServerName).Output()
	if !strings.Contains(string(off), `"landmarkRelative":true`) {
		t.Errorf("verify-mtc: %s", off)
	}
	off, _ = exec.Command(peerBin(t), "verify-mtc", "--trust-bundle", p("trust-bundle-ca.pem"), "--cert", p("landmark-relative.pem"), "--server-name", ServerName).Output()
	if !strings.Contains(string(off), `"ok":false`) {
		t.Errorf("verify-mtc without landmarks: %s", off)
	}
}
