# SPDX-License-Identifier: Apache-2.0
# Test peers of the engine kind test. Build from the repository root.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api api
COPY internal internal
COPY proto proto
COPY crates/cbom/test/peers crates/cbom/test/peers
RUN CGO_ENABLED=0 go build -trimpath -o /peers ./crates/cbom/test/peers

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /peers /peers
ENTRYPOINT ["/peers"]
