# SPDX-License-Identifier: Apache-2.0
# The Go peer with OpenSSL 3.5 and OpenSSH, for real clients and servers of other TLS and SSH stacks.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY test/e2e/peer test/e2e/peer
RUN CGO_ENABLED=0 go build -trimpath -o /peer ./test/e2e/peer

FROM ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update && apt-get install -y --no-install-recommends openssl openssh-server openssh-client && rm -rf /var/lib/apt/lists/* \
	&& rm -f /etc/ssh/ssh_host_* && mkdir -p /run/sshd
COPY --from=build /peer /usr/local/bin/peer
ENTRYPOINT ["/usr/local/bin/peer"]
