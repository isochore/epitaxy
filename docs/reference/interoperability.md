<!-- Generated from test/interop-matrix/support.json. Do not edit. -->

# TLS interoperability

These tables show which TLS implementations work together with post-quantum key exchange and
authentication. `make interop` measures every cell with a real handshake, and checks that `epitaxy-probe`
reports the same version, group and outcome as the two peers. The run fails when a result changes.

A failed handshake shows how it ended: the side that sent a TLS alert and the alert number, or
`close` when a side closed the connection without an alert. `no setting` means that the peer
refuses the configuration.

## Versions

| Peer | TLS library |
| :--- | :--- |
| Go 1.27.5 with quic-go | crypto/tls |
| rustls 0.23.49 with aws-lc-rs | rustls |
| OpenSSL 3.5.10 | OpenSSL |
| nginx 1.29.8 with OpenSSL 3.5.5 | OpenSSL |
| HAProxy 3.4.10 with OpenSSL 3.5.10 | OpenSSL |
| Envoy 1.40.2 with BoringSSL | BoringSSL |
| Temurin JDK 27.0.1 | JSSE |
| curl 8.24.0 with OpenSSL 3.5.10 | OpenSSL |
| OpenSSL 1.1.1w | OpenSSL |
| Temurin JDK 11.0.33 | JSSE |

## Key exchange with the default settings

The negotiated group of each server (row) and client (column), with an ECDSA P-256 certificate.

| Server | Go 1.27.5 | rustls 0.23.49 | OpenSSL 3.5.10 | Envoy 1.40.2 | Temurin JDK 27.0.1 | curl 8.24.0 | OpenSSL 1.1.1w | Temurin JDK 11.0.33 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Go 1.27.5 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| rustls 0.23.49 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | secp384r1 | secp384r1 |
| OpenSSL 3.5.10 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| nginx 1.29.8 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| HAProxy 3.4.10 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| Envoy 1.40.2 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| Temurin JDK 27.0.1 | X25519MLKEM768 | X25519MLKEM768 | X25519MLKEM768 | x25519 | X25519MLKEM768 | X25519MLKEM768 | x25519 | x25519 |
| OpenSSL 1.1.1w | secp384r1 | secp384r1 | x25519 | x25519 | x25519 | x25519 | x25519 | x25519 |
| Temurin JDK 11.0.33 | secp384r1 | secp384r1 | x25519 | x25519 | x25519 | x25519 | x25519 | x25519 |

## An ML-DSA-65 chain with the default settings

Each server (row) has only an ML-DSA-65 certificate that an ML-DSA-65 CA signed.

| Server | Go 1.27.5 | rustls 0.23.49 | OpenSSL 3.5.10 | Envoy 1.40.2 | Temurin JDK 27.0.1 | curl 8.24.0 | OpenSSL 1.1.1w | Temurin JDK 11.0.33 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| Go 1.27.5 | yes | yes | yes | server alert 80 | server alert 40 | yes | server alert 40 | server alert 40 |
| rustls 0.23.49 | yes | yes | yes | server alert 49 | server alert 49 | yes | server alert 49 | server alert 49 |
| OpenSSL 3.5.10 | server alert 40 | yes | yes | server alert 40 | server alert 40 | yes | server alert 40 | server alert 40 |
| nginx 1.29.8 | server alert 40 | yes | yes | server alert 40 | server alert 40 | yes | server alert 40 | server alert 40 |
| HAProxy 3.4.10 | server alert 40 | yes | yes | server alert 40 | server alert 40 | yes | server alert 40 | server alert 40 |
| Envoy 1.40.2 | yes | yes | yes | server alert 40 | server alert 40 | yes | server alert 40 | server alert 40 |
| Temurin JDK 27.0.1 | close | close | close | server alert 40 | close | close | close | close |
| OpenSSL 1.1.1w | no setting | no setting | no setting | no setting | no setting | no setting | no setting | no setting |
| Temurin JDK 11.0.33 | close | close | close | server alert 40 | close | close | close | close |

## Features as a server

Each feature runs once with a partner that uses another TLS library.

| Feature | Go 1.27.5 | rustls 0.23.49 | OpenSSL 3.5.10 | nginx 1.29.8 | HAProxy 3.4.10 | Envoy 1.40.2 | Temurin JDK 27.0.1 | OpenSSL 1.1.1w | Temurin JDK 11.0.33 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| HTTP/3 | yes |  |  | yes | yes | yes |  |  |  |
| HelloRetryRequest | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| IPv6 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| ML-DSA-44 | yes | yes | yes | yes | yes | yes | close | no setting | close |
| ML-DSA-65 | yes | yes | yes | yes | yes | yes | close | no setting | close |
| ML-DSA-65 before ECDSA | ML-DSA-65 | ML-DSA-65 | ECDSA | ECDSA | ECDSA | ECDSA | close | no setting | close |
| ML-DSA-65 from an ECDSA CA | yes | yes | yes | yes | yes | yes | close | no setting | close |
| ML-DSA-87 | yes | yes | yes | yes | yes | yes | close | no setting | close |
| MLKEM1024 | yes | yes | yes | yes | yes | yes | no setting | no setting | no setting |
| MLKEM768 | server alert 40 | yes | yes | yes | yes | no setting | no setting | no setting | no setting |
| Resumption TLS 1.2 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| Resumption TLS 1.3 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| SecP256r1MLKEM768 | yes | yes | yes | yes | yes | no setting | yes | no setting | no setting |
| SecP384r1MLKEM1024 | yes | yes | yes | yes | yes | no setting | yes | no setting | no setting |
| TLS 1.2 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| TLS 1.3 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| X25519MLKEM768 | yes | yes | yes | yes | yes | yes | yes | no setting | no setting |
| secp256r1 | yes | yes | yes | yes | yes | yes | yes | yes | yes |
| x25519 | yes | yes | yes | yes | yes | yes | yes | yes | yes |

## Features as a client

Each feature runs once with a partner that uses another TLS library.

| Feature | Go 1.27.5 | rustls 0.23.49 | OpenSSL 3.5.10 | Envoy 1.40.2 | Temurin JDK 27.0.1 | curl 8.24.0 | OpenSSL 1.1.1w | Temurin JDK 11.0.33 |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| HTTP/3 | yes |  | yes | yes |  |  |  |  |
| HelloRetryRequest | yes | yes | yes | yes | yes | yes | yes | yes |
| IPv6 | yes | yes | yes | yes | yes | yes | yes | yes |
| ML-DSA-44 | yes | yes | yes | server alert 49 | server alert 49 | yes | server alert 49 | server alert 49 |
| ML-DSA-65 | yes | yes | yes | server alert 49 | server alert 49 | yes | server alert 49 | server alert 49 |
| ML-DSA-65 before ECDSA | ML-DSA-65 | ECDSA | ML-DSA-65 | ECDSA | ECDSA | ML-DSA-65 | ECDSA | ECDSA |
| ML-DSA-65 from an ECDSA CA | yes | yes | yes | server alert 49 | server alert 49 | yes | server alert 49 | server alert 49 |
| ML-DSA-87 | yes | yes | yes | server alert 49 | server alert 49 | yes | server alert 49 | server alert 49 |
| MLKEM1024 | yes | yes | yes | yes | no setting | yes | no setting | no setting |
| MLKEM768 | no setting | yes | yes | no setting | no setting | yes | no setting | no setting |
| Resumption TLS 1.2 | yes | yes | yes | yes | yes | yes | yes | yes |
| Resumption TLS 1.3 | yes | yes | yes | yes | yes | yes | yes | yes |
| SecP256r1MLKEM768 | yes | yes | yes | no setting | yes | yes | no setting | no setting |
| SecP384r1MLKEM1024 | yes | yes | yes | no setting | yes | yes | no setting | no setting |
| TLS 1.2 | yes | yes | yes | yes | yes | yes | yes | yes |
| TLS 1.3 | yes | yes | yes | yes | yes | yes | yes | yes |
| X25519MLKEM768 | yes | yes | yes | yes | yes | yes | no setting | no setting |
| secp256r1 | yes | yes | yes | yes | yes | yes | yes | yes |
| x25519 | yes | yes | yes | yes | yes | yes | yes | yes |

## Notes

OpenSSL 3.5 as a server gives no ML-DSA certificate to a client that sends the `signature_algorithms_cert` extension, when an ML-DSA CA signed the certificate. Go 1.27 clients send it, so they get `server alert 40` from OpenSSL, nginx and HAProxy. An ML-DSA certificate from an ECDSA CA works.

Envoy as an upstream client uses at most TLS 1.2 by default, so it cannot negotiate a hybrid group. Set `tls_maximum_protocol_version: TLSv1_3` in the upstream TLS context. It then offers `X25519MLKEM768` without a list in `ecdh_curves`. Envoy Gateway v1.10 sets this maximum for a `BackendTLSPolicy`. Envoy offers no ML-DSA signature scheme.

OpenSSL servers with an ECDSA and an ML-DSA certificate follow the signature preference of the client. A client that lists ECDSA first, such as rustls, gets the ECDSA certificate.

Go reads an ML-DSA private key only in the seed format. OpenSSL writes both formats by default; use `-provparam ml-dsa.output_formats=seed-only`.

With `ML-DSA-65 before ECDSA`, the server has both certificates and the table shows the one that it chose.

## SSH key exchange in OpenSSH 10.2

| Method | Result |
| :--- | :--- |
| `curve25519-sha256` | yes |
| `mlkem1024nistp384-sha384` | no setting |
| `mlkem768nistp256-sha256` | no setting |
| `mlkem768x25519-sha256` | yes |
| `sntrup761x25519-sha512` | yes |
