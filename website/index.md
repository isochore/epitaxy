# Post-quantum TLS for Kubernetes

Epitaxy shows which clients of each workload still use classical key exchange. A policy can then refuse classical handshakes, after 24 hours in which every client that Epitaxy saw offered a post-quantum group. Epitaxy also moves Deployments to ML-DSA certificates in canary steps, and rolls back when too many handshakes fail.

Epitaxy is alpha software. There is no release and no published image yet, so you build from source.

- To install Epitaxy in a local cluster, follow the [quickstart](../docs/getting-started/quickstart.md).
- To learn what Epitaxy does and what it does not do, read the [overview](../docs/overview.md).
- To find the pages for your role, use the [documentation index](../docs/README.md).
- To read the source or to open an issue, go to [GitHub](https://github.com/isochore/epitaxy).
