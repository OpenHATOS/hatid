# Container image for hatid-server: a release binary on distroless, running as UID 65532.
#
# Build from the repository root:  podman build -t hatid:dev .
# Run it with the compose files in deploy/compose/ (see the README quick start).

FROM rust:1.100-bookworm AS builder
WORKDIR /src

# Only what cargo needs. The rest of the tree is excluded by .dockerignore.
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked -p hatid-server --bin hatid-server \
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
