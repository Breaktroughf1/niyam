# niyam container image. Built by .github/workflows/container.yml from the
# Sigstore-verified release archives; nothing is compiled here.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

ARG TARGETOS
ARG TARGETARCH
COPY dist/${TARGETOS}_${TARGETARCH}/niyam /usr/local/bin/niyam

LABEL org.opencontainers.image.title="niyam" \
      org.opencontainers.image.description="CERT-In Directions and SEBI CSCRF evidence scanner for cloud exports, hosts and repositories" \
      org.opencontainers.image.source="https://github.com/Breaktroughf1/niyam" \
      org.opencontainers.image.licenses="Apache-2.0"

WORKDIR /src
ENTRYPOINT ["/usr/local/bin/niyam"]
CMD ["--help"]
