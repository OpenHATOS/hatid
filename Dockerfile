# Container image for hatid-server: a release binary on distroless, running as UID 65532.
#
# Build from the repository root:  podman build -t hatid:dev .
# Run it with the compose files in deploy/compose/ (see the README quick start).

FROM rust:1.100-bookworm AS builder
WORKDIR /src

# Build with the image's preinstalled toolchain (Rust 1.100.x). rust-toolchain.toml is deliberately
# not copied: its `channel = "stable"` would make rustup download a floating compiler. With
# auto-install disabled, a toolchain that is not preinstalled fails the build instead of fetching.
ENV RUSTUP_AUTO_INSTALL=0

# Only what cargo needs. The allowlist in .dockerignore keeps everything else out of the context.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN rustc --version && cargo --version \
    && cargo build --release --locked -p hatid-server --bin hatid-server \
    && install -d -o 65532 -g 65532 -m 0700 /var/lib/hatid

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /src/target/release/hatid-server /usr/local/bin/hatid-server
COPY --from=builder --chown=65532:65532 /var/lib/hatid /var/lib/hatid

ENV HATID_CONTAINER=1 \
    HATID_DATA_DIR=/var/lib/hatid \
    HATID_LISTEN=0.0.0.0:8080

# The master key file and the SQLite database live here. Keep this volume: without the master
# key, the sealed data cannot be read again.
VOLUME ["/var/lib/hatid"]
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/hatid-server"]
