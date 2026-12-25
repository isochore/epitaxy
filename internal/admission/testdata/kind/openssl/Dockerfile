# SPDX-License-Identifier: Apache-2.0
# OpenSSL 3.5 server of the runtime injection test (Ubuntu 26.04 ships 3.5.5).
FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
RUN openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=openssl -days 30 -keyout /srv.key -out /srv.crt
CMD ["openssl", "s_server", "-accept", "8443", "-cert", "/srv.crt", "-key", "/srv.key", "-tls1_3", "-www"]
