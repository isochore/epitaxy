// SPDX-License-Identifier: Apache-2.0

//! A real issuer signs an agent ML-DSA-65 CSR: cert-manager with the `MLDSAPrivateKeys` gate and
//! an ML-DSA-65 CA issuer, in the kind cluster of `make test-agent-kind`.

#![cfg(target_os = "linux")]

mod common;

use std::process::Command;

use credential_agent::keys::{KeyAlg, SlotKey};

fn kubectl(args: &[&str]) -> String {
    let out = Command::new("kubectl").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "kubectl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

fn try_apply(yaml: &str, extra: &[&str]) -> bool {
    use std::io::Write;
    let mut child = Command::new("kubectl")
        .args(["apply", "-f", "-"])
        .args(extra)
        .stdin(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(yaml.as_bytes())
        .unwrap();
    child.wait().unwrap().success()
}

fn apply(yaml: &str) {
    assert!(try_apply(yaml, &[]));
}

fn b64(b: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    b.chunks(3)
        .flat_map(|c| {
            let n = (u32::from(c[0]) << 16)
                | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
                | u32::from(*c.get(2).unwrap_or(&0));
            (0..4).map(move |i| {
                if i <= c.len() {
                    T[(n >> (18 - 6 * i) & 63) as usize] as char
                } else {
                    '='
                }
            })
        })
        .collect()
}

#[test]
#[ignore = "needs the kind cluster of make test-agent-kind"]
fn cert_manager_signs_an_agent_ml_dsa_65_csr() {
    let version = std::env::var("CERT_MANAGER_VERSION").expect("CERT_MANAGER_VERSION");
    kubectl(&[
        "apply",
        "-f",
        &format!(
            "https://github.com/cert-manager/cert-manager/releases/download/{version}/cert-manager.yaml"
        ),
    ]);
    for d in ["cert-manager", "cert-manager-webhook"] {
        let args = kubectl(&[
            "-n",
            "cert-manager",
            "get",
            "deployment",
            d,
            "-o",
            "jsonpath={.spec.template.spec.containers[0].args}",
        ]);
        if !args.contains("MLDSAPrivateKeys") {
            let patch = r#"[{"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--feature-gates=MLDSAPrivateKeys=true"}]"#;
            kubectl(&[
                "-n",
                "cert-manager",
                "patch",
                "deployment",
                d,
                "--type=json",
                "-p",
                patch,
            ]);
        }
    }
    for d in [
        "cert-manager",
        "cert-manager-webhook",
        "cert-manager-cainjector",
    ] {
        kubectl(&[
            "-n",
            "cert-manager",
            "rollout",
            "status",
            &format!("deployment/{d}"),
            "--timeout=300s",
        ]);
    }
    // The API server rejects the webhook certificate until cainjector writes the CA.
    kubectl(&[
        "wait",
        "--for=jsonpath={.webhooks[0].clientConfig.caBundle}",
        "mutatingwebhookconfiguration/cert-manager-webhook",
        "validatingwebhookconfiguration/cert-manager-webhook",
        "--timeout=180s",
    ]);
    // The Service can still send a call to the webhook pod that the patch replaced.
    let probe = "apiVersion: cert-manager.io/v1\nkind: Issuer\nmetadata: {name: probe, namespace: default}\nspec: {selfSigned: {}}\n";
    assert!(
        (0..30).any(|_| {
            let ok = try_apply(probe, &["--dry-run=server"]);
            if !ok {
                std::thread::sleep(std::time::Duration::from_secs(2));
            }
            ok
        }),
        "the cert-manager webhook does not answer"
    );
    apply(
        r#"
apiVersion: v1
kind: Namespace
metadata: {name: cm-mldsa}
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: selfsigned, namespace: cm-mldsa}
spec: {selfSigned: {}}
---
apiVersion: cert-manager.io/v1
kind: Certificate
metadata: {name: mldsa-ca, namespace: cm-mldsa}
spec:
  isCA: true
  commonName: valence ML-DSA-65 test CA
  secretName: mldsa-ca
  privateKey: {algorithm: MLDSA, size: 65}
  issuerRef: {name: selfsigned, kind: Issuer}
---
apiVersion: cert-manager.io/v1
kind: Issuer
metadata: {name: mldsa-ca, namespace: cm-mldsa}
spec: {ca: {secretName: mldsa-ca}}
"#,
    );
    kubectl(&[
        "-n",
        "cm-mldsa",
        "wait",
        "certificate/mldsa-ca",
        "--for=condition=Ready",
        "--timeout=120s",
    ]);

    let key = SlotKey::generate(KeyAlg::MlDsa65).unwrap();
    let csr = key
        .csr_pem(
            "spiffe://cluster.local/ns/shop/sa/web",
            &["web.shop.svc".into()],
        )
        .unwrap();
    apply(&format!(
        r#"
apiVersion: cert-manager.io/v1
kind: CertificateRequest
metadata:
  name: agent-mldsa
  namespace: cm-mldsa
  annotations: {{valence.isochore.github.io/pod-uid: 00000001-0000-4000-8000-000000000000, valence.isochore.github.io/slot: pqc, valence.isochore.github.io/policy: web-pqc}}
spec:
  request: {}
  duration: 24h
  usages: [digital signature, server auth, client auth]
  issuerRef: {{name: mldsa-ca, kind: Issuer}}
"#,
        b64(csr.as_bytes())
    ));
    kubectl(&[
        "-n",
        "cm-mldsa",
        "wait",
        "certificaterequest/agent-mldsa",
        "--for=condition=Ready",
        "--timeout=120s",
    ]);
    let field = |f: &str| {
        kubectl(&[
            "-n",
            "cm-mldsa",
            "get",
            "certificaterequest",
            "agent-mldsa",
            "-o",
            &format!("go-template={{{{.status.{f} | base64decode}}}}"),
        ])
    };
    let (cert, ca) = (field("certificate"), field("ca"));
    assert!(key.certifies(&cert), "cert-manager certifies the agent key");
    assert_eq!(common::leaf_alg(&cert), common::ML_DSA_65);
    assert_eq!(common::leaf_alg(&ca), common::ML_DSA_65);
    println!("cert-manager {version} issued an ML-DSA-65 certificate for the agent CSR:\n{cert}");
    kubectl(&["delete", "namespace", "cm-mldsa", "--wait=false"]);
}
