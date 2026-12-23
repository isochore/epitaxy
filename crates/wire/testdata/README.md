# wire fixtures

Each `.bin` file is a sequence of records. A record is the direction (0 client to server, 1 server to client), a 16-bit big-endian length and the bytes of one TCP write or one UDP datagram.
The fuzz targets read the same format, so `fuzz/seed.sh` copies these files into the seed corpus.

The generator is in `gen/`. It is a Go module of its own, and the Go tools skip `testdata`, so the root module does not build it.

| File | Producer | Content |
| :--- | :--- | :--- |
| `tls13-x25519mlkem768.bin` | Go 1.27.5 `crypto/tls`, `go run . tls` | TLS 1.3, X25519MLKEM768, ALPN `h2` and `http/1.1`, ECDSA chain |
| `tls13-secp256r1mlkem768.bin` | same | TLS 1.3, SecP256r1MLKEM768 |
| `tls13-secp384r1mlkem1024.bin` | same | TLS 1.3, SecP384r1MLKEM1024 |
| `tls13-mlkem1024.bin` | same | TLS 1.3, pure MLKEM1024 |
| `tls13-x25519.bin` | same | TLS 1.3, X25519 |
| `tls13-hrr-ccs.bin` | same | HelloRetryRequest from X25519MLKEM768 to SecP384r1MLKEM1024, ChangeCipherSpec before the second ClientHello |
| `tls13-resume-psk-dhe.bin` | same | Second connection of a pair: PSK resumption with `psk_dhe_ke` |
| `tls12-ecdsa-mutual.bin` | same | TLS 1.2, ECDHE-ECDSA, server and client ECDSA chains |
| `tls12-rsa.bin` | same | TLS 1.2, ECDHE-RSA on P-256, RSA 2048 leaf |
| `openssl-hrr-no-ccs.bin` | OpenSSL 3.5.5 `s_client` and `s_server`, `gen/openssl-openssh.sh` | HelloRetryRequest from X25519 to SecP256r1MLKEM768, client with `-no_middlebox` |
| `openssl-mlkem768.bin` | same | TLS 1.3, pure MLKEM768 |
| `openssl-resume-psk-ke.bin` | same | Second connection of a pair: PSK resumption with `psk_ke` (`-allow_no_dhe_kex -prefer_no_dhe_kex`) |
| `ssh-mlkem768x25519.bin` | OpenSSH 10.2p1 `ssh` and `sshd`, `gen/openssl-openssh.sh` | `mlkem768x25519-sha256`, Ed25519 host key, ciphertext after NEWKEYS |
| `ssh-curve25519.bin` | same | `curve25519-sha256` |
| `quic-v1.bin` | quic-go v0.66.0 on Go 1.27.5, `go run . quic` | QUIC version 1. The X25519MLKEM768 ClientHello spans two Initial datagrams. |
| `quic-v2.bin` | same | QUIC version 2 |
| `quic-v1-retry.bin` | same | QUIC version 1 with Retry |
| `quic-rfc9001-initial.bin`, `quic-rfc9001-retry.bin` | RFC 9001 appendix A.2 to A.4 | Known-answer client Initial, server Initial and Retry |
| `quic-rfc9369-initial.bin`, `quic-rfc9369-retry.bin` | RFC 9369 appendix A.2 to A.4 | The same for QUIC version 2 |

`certs/` holds PEM bundles, leaf first:

| File | Producer |
| :--- | :--- |
| `ecdsa-chain.pem`, `rsa-chain.pem` | Go 1.27.5 `crypto/x509`, the chains in the TLS 1.2 fixtures |
| `mldsa44-go.pem`, `mldsa65-go.pem`, `mldsa87-go.pem` | Go 1.27.5 `crypto/mldsa` and `crypto/x509`: an ML-DSA root and leaf |
| `mldsa65-openssl.pem`, `slh-dsa-sha2-128s-openssl.pem` | OpenSSL 3.5.5 `req -x509`: self-signed |

To make them again, run `go run . tls` and `go run . quic` in `gen/` on any host, and `gen/openssl-openssh.sh` on Linux.
New fixtures have new keys and random values, so update the values that the tests compare.
