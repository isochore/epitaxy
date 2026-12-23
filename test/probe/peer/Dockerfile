# SPDX-License-Identifier: Apache-2.0
# The Go peer of the probe kind test. The context is the repository root.
FROM docker.io/library/golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
COPY test/probe/peer test/probe/peer
RUN CGO_ENABLED=0 go build -trimpath -o /peer ./test/probe/peer

FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /peer /usr/bin/peer
ENTRYPOINT ["/usr/bin/peer"]
