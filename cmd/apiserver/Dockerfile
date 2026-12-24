# SPDX-License-Identifier: Apache-2.0
# make image-apiserver sends only the files that the build needs.
FROM golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY api api
COPY internal/apiserver internal/apiserver
COPY cmd/apiserver cmd/apiserver
ARG SOURCE_DATE_EPOCH=0
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /epitaxy-apiserver ./cmd/apiserver

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /epitaxy-apiserver /epitaxy-apiserver
USER 65532:65532
ENTRYPOINT ["/epitaxy-apiserver"]
