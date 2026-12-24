# Reference CA and peers

This directory holds test infrastructure for the three alpha certificate features.
No released TLS stack or CA supports them. Do not use this code in
production: keys live in memory, and the code has no hardening.

| Feature | Specification | CA issues | Real TLS 1.3 handshake | Offline check |
| :--- | :--- | :--- | :--- | :--- |
| Composite ML-DSA | RFC 10073; draft-ietf-tls-composite-mldsa-00 for TLS | Yes | Yes, rustls 0.23 with aws-lc-rs, server and mutual TLS | Appendix E test vectors in Go and Rust |
| Trust Anchor Identifiers | draft-ietf-tls-trust-anchor-ids-08 | Yes | Yes, BoringSSL (boring-sys 5.7.2) native implementation | Appendix B and section 7.3 vectors |
| Merkle Tree Certificates | draft-ietf-plants-merkle-tree-certs-09 | Yes, standalone and landmark-relative | Yes, BoringSSL with a verify callback; BoringSSL's own verifier checks the standalone form | Appendix C vectors; `reference-peer verify-mtc` |

## Contents

- `mtc/`, `pki/`: Go packages of the CA. With `internal/composite` and `internal/tai`, which the
  operator uses too, they compose crypto/mldsa, crypto/ecdsa, crypto/rsa, crypto/ed25519 and
  crypto/sha256 only.
- `cmd/reference-ca`: `reference-ca controller` is a cert-manager external issuer for
  `ReferenceClusterIssuer` (`reference-ca.valence.isochore.github.io/v1alpha1`, `deploy/reference-ca.yaml`).
  `reference-ca fixtures DIR` writes the files of `fixtures/fixtures.go` for all features.
- `peer/`: the `reference-peer` binary (Rust). It compiles the Composite ML-DSA module of
  `crates/credential-agent`, so the agent and the peers share one implementation.
- `internal/composite/testdata/rfc10073-vectors.json`: the RFC 10073 Appendix E test vectors, extracted from
  the RFC text.
- `e2e/` and `kind.sh`: the kind suite.

## What is proven

Composite ML-DSA. The Go CA reproduces every Appendix E encoding of the 15 algorithms that
Go can compose. The Rust module reproduces the 7 that the agent supports (ECDSA P-256,
P-384, P-521 and Ed25519 components). Go has no Ed448 and no brainpool curves. CSRs of the
agent verify in the Go CA, also through cert-manager in kind. rustls peers complete server
and mutual TLS handshakes with composite chains. A Go crypto/tls client and a rustls client
without composite support fail with `handshake_failure` (40): they offer no composite
SignatureScheme, so the server cannot use its certificate. The draft leaves the codepoints
TBD. The peers use the private-use values 0xFE11 to 0xFE17 (TBD1 to TBD7), so only these
peers interoperate.

Trust Anchor Identifiers. A client that holds the current intermediate as a trust anchor
gets `[leaf]` with the empty `trust_anchors` extension in the first CertificateEntry
(section 5.5): 5,570 instead of 11,095 certificate bytes with ML-DSA-65. A client with the
root only gets `[leaf, intermediate]`. A client without the extension gets the fallback.
The server lists its trust anchors in EncryptedExtensions (section 5.6). BoringSSL
implements server certificates only, so client certificate negotiation is not tested.

Merkle Tree Certificates. A client with landmark certificates in its trust bundle sends the
landmark group `{caID 2 N L}` and gets the landmark-relative certificate (2,167 bytes); a
client with the CA certificate only gets the standalone certificate (4,596 bytes). The
client verifies both during the handshake. BoringSSL's verifier, written for draft -07,
accepts the standalone certificates of this -09 CA, which checks the encoding against an
independent implementation. The CA has one log and one cosigner, the CA cosigner
(section 7.3 allows a policy without transparency cosigners). The draft defines no
full-signature form beyond the standalone certificate.

Distribution. In kind (Kubernetes 1.37), a client pod projects a signer-linked
ClusterTrustBundle and picks up a new intermediate and a new landmark without a restart.

cert-manager. The v1.22 webhook verifies the CSR signature with crypto/x509, which has no
Composite ML-DSA, so it rejects a composite CertificateRequest for every issuer. The kind
suite shows the rejection, then issues in a namespace with the label
`cert-manager.io/disable-validation: "true"`. ML-DSA CSRs need the `MLDSAPrivateKeys`
gate in the cert-manager webhook, also for an external issuer. The cert-manager approver
needs `approve` on the signer `referenceclusterissuers.reference-ca.valence.isochore.github.io/*`
(`deploy/reference-ca.yaml`).

## Trust bundle file layout

The kubelet projects only PEM CERTIFICATE blocks and drops inter-block text, headers and
duplicates. The API server accepts only CA certificates that its crypto/x509 parses.
Kubernetes 1.37 builds with Go 1.26, which rejects a Name with a RELATIVE-OID attribute,
so the trust anchor ID names of draft-ietf-tls-trust-anchor-ids-08 section 4.1 and the
CA ID subject of draft-ietf-plants-merkle-tree-certs-09 section 5.5 cannot be in a
ClusterTrustBundle. Go 1.27 parses them. The layout therefore uses ordinary names and
carries the IDs in extensions. The extension OIDs use the arc 1.3.6.1.4.1.32473.1, the
documentation PEN of RFC 5612, because the format is for tests.

1. A trust bundle file is a sequence of PEM CERTIFICATE blocks in any order. A relying
   party MUST ignore certificates that it does not recognize.
2. X.509 trust anchors. The associated trust anchor ID (section 5.2) of a root or of a
   short-lived intermediate is its subject when the subject has the section 4.1 form, or
   else the value of its extension `1.3.6.1.4.1.32473.1.2` (non-critical, a DER
   RELATIVE-OID). A relying party MAY treat every certificate of the file as a trust
   anchor (partial chains), so the current intermediate enables elision (section 9.5). It
   requests the IDs of all anchors that have one.
3. MTC CA. A carrier certificate: an RFC 9925 unsigned CA certificate with the placeholder
   issuer `1.3.6.1.5.5.7.25.1=#0C00`, an ordinary subject and the CA cosigner key. Its
   non-critical extension `1.3.6.1.4.1.32473.1.3` holds the DER of the section 5.5 CA
   certificate. A relying party replaces the carrier with that certificate.
4. Landmark certificate. An RFC 9925 unsigned CA certificate (basicConstraints cA TRUE)
   with the placeholder issuer, an ordinary subject, the landmark expiration as notAfter
   and the CA cosigner key. Its non-critical extension `1.3.6.1.4.1.32473.1.1` is:

       LandmarkSubtrees ::= SEQUENCE {
           caID                  OCTET STRING, -- binary trust anchor ID of the CA
           logNumber             INTEGER,
           landmark              INTEGER,
           treeSize              INTEGER,      -- tree size of the landmark
           rootHash              OCTET STRING, -- MTH(D[0:treeSize])
           timestamp             INTEGER,      -- non-zero
           checkpointCosignature OCTET STRING, -- CA cosignature of [0, treeSize)
           subtrees              SEQUENCE SIZE (2) OF SEQUENCE {
               start INTEGER, end INTEGER, hash OCTET STRING,
               consistencyProof OCTET STRING } }

   The two subtrees are the landmark subtrees of section 6.4.1, and the landmark ID is
   `{caID 1 logNumber landmark}`. A relying party MUST check the cosignature (section
   5.3.1, CosignedSubtree with this timestamp) with the key of the CA named by caID, check
   each subtree consistency proof (section 4.4.3) against the checkpoint, require that the
   second subtree ends at treeSize, and discard expired landmark certificates. It then
   trusts the non-empty subtrees (section 7.4) and requests `{caID 2 N L}` for the newest
   landmark L of each log, or the CA ID without landmarks (section 8.2.1).

The operator copies the `status.trustBundle` of a `ReferenceClusterIssuer`
into the ClusterTrustBundle of a policy, and `deploy/reference-ca.yaml` gives it the verb `get`.
The certificates are self-checking, so the copy needs no cryptography.

## Credentials

The server reads a PEM credential list (draft-ietf-tls-trust-anchor-ids-08 section 7.5):
each path starts with a CERTIFICATE PROPERTIES block. In X509 mode the paths are `[leaf]`
for the intermediate ID and `[leaf, intermediate]` for the root ID. In MerkleTree mode the
CA writes the list to the CertificateRequest annotation
`reference-ca.valence.isochore.github.io/credentials` once a landmark contains the entry:
landmark-relative (ID `{caID 1 N L}`, group `caID.2.N.{L-}`), then standalone (ID `caID`,
group `caID.2.{0-}.{0-}`). `status.certificate` holds the standalone certificate.

## Command line

    reference-peer serve --tls composite|tai|mtc --listen ADDR --credentials FILE --key FILE
        [--fallback CHAIN] [--client-ca ROOTS] [--count N]
    reference-peer connect --tls composite|tai|mtc --addr HOST:PORT --server-name NAME
        --trust-bundle FILE [--cert CHAIN --key KEY] [--no-trust-anchors]
        [--without-composite] [--native-verify] [--repeat N --interval-ms MS]
    # --trust-bundle can repeat; a missing file adds nothing. serve reads its files again for
    # each connection, so it follows the credential volume of the agent.
    reference-peer verify-mtc --trust-bundle FILE --cert FILE --server-name NAME
    reference-ca fixtures DIR

Each handshake prints one JSON line with `ok`, `error`, `group`, `chainLength`,
`certificateBytes`, `requestedTrustAnchors`, `matchedTrustAnchor`,
`availableTrustAnchors`, `landmarkRelative` and `trustedSubtree`. `connect` reads the trust
bundle again before each attempt and exits non-zero when the last attempt failed.

## Run

    make test-reference-peers
    make test-alpha-kind

It builds the images in the VM (the peer image runs the peer unit tests), runs the Go
tests with the peer binary and the agent `composite-csr` example, and runs `kind.sh`. The
kind suite creates the cluster `valence-reference-peers-e2e`, installs cert-manager and the
reference CA, and deletes the cluster at the end.

`make test-alpha-kind` runs the operator, the credential agent, cert-manager and the reference CA
in the cluster `valence-alpha-e2e`, with these peers as the servers and callers of one policy
per feature.
