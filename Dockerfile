# Linux amd64 CLI image. Builder and runtime share Debian bookworm's glibc ABI.
FROM rust:1.99.1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY crates ./crates
COPY LICENSE README.md SECURITY.md CHANGELOG.md ./
RUN cargo build --locked --release --package mitnc-exec --bin mitnc-exec

FROM debian:bookworm-slim AS runtime
ARG SOURCE_REVISION
LABEL org.opencontainers.image.title="MITNC CLI" \
      org.opencontainers.image.version="0.1.0" \
      org.opencontainers.image.source="https://github.com/MrMarshalRF/mitnc-declaude" \
      org.opencontainers.image.revision="${SOURCE_REVISION}" \
      org.opencontainers.image.licenses="LicenseRef-MITNC"
COPY --from=builder /build/target/release/mitnc-exec /usr/local/bin/mitnc-exec
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/mitnc/
COPY .container-notices/third-party/ /usr/share/doc/mitnc/third-party/
USER 65532:65532
WORKDIR /tmp
ENTRYPOINT ["/usr/local/bin/mitnc-exec"]
CMD ["--help"]
