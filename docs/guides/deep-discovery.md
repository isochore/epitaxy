# Deep discovery

This guide helps you decide whether to turn on deep discovery, and shows how to turn it on, check it and turn it off.
Deep discovery finds certificates that the other sources of the CBOM do not show: files that a person copied into a Secret or an image volume, and certificates that a TLS 1.3 handshake encrypts.

It is off by default. Many clusters do not need it, because cert-manager issued their certificates and Epitaxy already knows them.

## Risks

Read this section before you turn it on.

**The pods of `epitaxy-probe-deep` can read every private key and every service account token on their node.**
They need the PID namespace of the host, `CAP_SYS_PTRACE` and `CAP_PERFMON` to find processes and their files. The Linux kernel has no smaller privilege for this.
Epitaxy opens only files with the name of a certificate, and never a file whose name contains `key` or `token`. A file with a permitted name, for example `server.pem`, can still contain a private key. This is a rule of the program and not a limit of the kernel. An attacker who controls the process can ignore it.

The second risk is the kernel. Deep discovery attaches uprobes to TLS libraries in all pods of the node.

- Linux gives such a program one stack for each CPU, from version 6.13 on x86-64 and from 6.17 on arm64. But the program can be interrupted. A second run then damages the data of the first one, and the kernel can panic. The Epitaxy programs avoid this with a tail call, which keeps their stack on the task.
- A unit test checks this property on Linux 5.15, 6.1, 6.6, 6.12, 6.18 and 7.2.
- The only load measurement in the repository used Linux 7.0 on arm64, with 500 handshakes per second.

Use a node pool for tests first, and watch it under real load before you extend it.

The third point is the audit. A security review of the cluster must include this DaemonSet. The list of its privileges is in [`privileges-deep-discovery.txt`](../../charts/epitaxy/testdata/privileges-deep-discovery.txt).

## Requirements

- Linux 6.6 or later for the library probes. On an older kernel, only the file scan works, and the metric shows the state `kernel_too_old`.
- x86-64 or arm64.
- A policy for `epitaxy-system` that permits host PID and the capabilities.
- A full installation. The credential agent installs the seccomp profile of these pods, and `inventoryOnly: true` has no agent.

## What it finds

| Source | Method | Finds |
| :--- | :--- | :--- |
| Mounted files | Reads Secret, CSI, projected and `emptyDir` volumes 10 seconds after the start of a pod and then each minute | Certificates in files with a certificate name |
| OpenSSL as a shared library | Uprobes | The certificate of the process and the server certificates that it receives |
| OpenSSL linked into the binary | Uprobes | Server certificates that the process receives |
| Go 1.18 or later | Uprobes | The certificate of the process and those of its peers |
| rustls 0.23 with a symbol table | Uprobes | Server certificates that the process receives |
| BoringSSL, stripped rustls | None | Nothing. The state is `not_instrumentable` |
| Java | None | Nothing. Epitaxy does not detect the library |

Deep discovery reports certificates only. Handshakes come from the default probe, which continues to run.
For each process, it examines the executable and at most 4 files of the shared OpenSSL library.
The tests use OpenSSL 3.5, Go 1.27 and rustls 0.23.
A certificate from a library disappears from the CBOM 24 hours after its last use.

## Turn it on

1. Restrict it to some nodes. The DaemonSet uses the `nodeSelector` and the `tolerations` of the default probe, so a restriction limits both. For a test, use a separate cluster, or accept that the other nodes have no probe.

2. Set the value.

   ```sh
   helm upgrade epitaxy charts/epitaxy --namespace epitaxy-system --reuse-values --wait \
     --set deepDiscovery.enabled=true
   ```

   The notes of the release print a warning about the privileges.

3. Wait for the pods.

   ```sh
   kubectl -n epitaxy-system rollout status daemonset/epitaxy-probe-deep
   ```

4. Look at the libraries that it found. Send the request to the metrics port of one pod:

   ```sh
   kubectl -n epitaxy-system port-forward daemonset/epitaxy-probe-deep 9090 &
   curl -s localhost:9090/metrics | grep -E 'epitaxy_probe_(tls_libraries|discovered_certificates|certificate_files)'
   ```

   | `state` | Meaning |
   | :--- | :--- |
   | `attached` | The probes run |
   | `not_instrumentable` | The binary has no symbols that the probe can use |
   | `kernel_too_old` | Linux before 6.6 |
   | `failed` | The kernel refused the probe. The log has the reason |

5. Find the results in a document. New certificates have the source `mount` or `uprobe`:

   ```sh
   kubectl get livecbom deployment-<name> -n <namespace> -o json \
     | jq '.bom.components[] | select(any(.properties[]?; .name == "epitaxy:certificate:source" and (.value == "mount" or .value == "uprobe"))) | .name'
   ```

## Turn it off

```sh
helm upgrade epitaxy charts/epitaxy --namespace epitaxy-system --reuse-values --wait \
  --set deepDiscovery.enabled=false
```

The kernel removes the uprobes when the process ends. The certificates that only deep discovery found leave the CBOM after about 10 minutes.

## Next steps

- [Security model](../concepts/security-model.md) compares the privileges of all components.
- [Metrics reference](../reference/metrics.md) lists the reasons for lost certificates.
