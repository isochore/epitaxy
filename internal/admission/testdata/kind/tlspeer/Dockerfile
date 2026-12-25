# SPDX-License-Identifier: Apache-2.0
# The build context holds only the static tlspeer binary.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY tlspeer /tlspeer
ENTRYPOINT ["/tlspeer"]
