# Container image for hatid-server: a release binary on distroless, running as UID 65532.
#
# Build from the repository root:
#   podman build --format docker -t hatid:dev .
# `--format docker` keeps the HEALTHCHECK and STOPSIGNAL instructions; the default OCI format drops
# HEALTHCHECK. The compose files in deploy/compose/ also declare the same healthcheck, so they work
# with either format. Run it with the compose files (see the README quick start).
#
# Base images are pinned by digest. The digests were read from the registries on 2026-12-21
# (`skopeo inspect`) and are the multi-arch index digests, so the platform is chosen by the pull.
# To update a base, resolve the new digest, change the pin here, and rebuild.

FROM docker.io/library/rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /src

# Build with the image's preinstalled toolchain (Rust 1.100.x). rust-toolchain.toml is deliberately
# not copied: its `channel = "stable"` would make rustup download a floating compiler. With
# auto-install disabled, a toolchain that is not preinstalled fails the build instead of fetching.
ENV RUSTUP_AUTO_INSTALL=0

# Only what cargo needs. The allowlist in .dockerignore keeps everything else out of the context.
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# The release build enables no feature. The `test-support` and `test-support-client` features are
# dev-only and stay out of this binary: they are not default features, and the self dev-dependency
# that enables them is not used by `cargo build`.
RUN rustc --version && cargo --version \
    && cargo build --release --locked -p hatid-server --bin hatid-server

# The data directory is staged as a child of a parent directory, and the final stage copies the
# parent's contents into the image's existing /var/lib. The earlier form copied /var/lib/hatid
# itself onto a missing destination. Hypothesis, not yet measured: that form let the Docker build
# leave the data directory root-owned, so uid 65532 could not write the master key. The hosted
# r1 logs did not show the owner. A child inside a copied tree keeps its own mode. The explicit
# --chown sets the owner on the copy instead of relying on the default, and only the copied
# entries get it: /var/lib itself is an existing directory and is not chowned.
RUN install -d -o 65532 -g 65532 -m 0700 /staging/hatid

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

# Release metadata. The publish workflow passes the real version and the full commit SHA; a local
# build keeps the defaults.
ARG HATID_VERSION=0.1.0
ARG HATID_REVISION=unknown

COPY --from=builder /src/target/release/hatid-server /usr/local/bin/hatid-server
COPY --from=builder --chown=65532:65532 /staging/ /var/lib/

# The license texts of this repository, byte for byte, for anyone who receives this image. The
# server and CLI are AGPL-3.0-only (LICENSE). The library crate is MIT OR Apache-2.0 (LICENSE-MIT and
# LICENSE-APACHE). They are copied from the build context, which allows only these three files at the
# top level. Notices that the base image ships are kept as they are. See docs/container-image.md.
COPY LICENSE LICENSE-MIT LICENSE-APACHE /usr/share/licenses/hatid/

ENV HATID_CONTAINER=1 \
    HATID_DATA_DIR=/var/lib/hatid \
    HATID_LISTEN=0.0.0.0:8080

LABEL org.opencontainers.image.title="hatid" \
      org.opencontainers.image.description="Self-hosted OpenID Connect identity provider" \
      org.opencontainers.image.source="https://github.com/OpenHATOS/hatid" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.version="${HATID_VERSION}" \
      org.opencontainers.image.revision="${HATID_REVISION}"

# The master key file and the SQLite database live here. Keep this volume: without the master
# key, the sealed data cannot be read again.
VOLUME ["/var/lib/hatid"]
USER 65532:65532
EXPOSE 8080

# `healthcheck` probes /readyz on the configured listen address and exits 0 only on HTTP 200. It
# prints nothing on success. It uses the image's HATID_LISTEN, so a custom --config that changes
# the listen address needs the same override in the healthcheck command.
HEALTHCHECK --interval=30s --timeout=10s --start-period=15s --retries=3 \
    CMD ["/usr/local/bin/hatid-server", "healthcheck"]

# hatid shuts down gracefully on SIGTERM.
STOPSIGNAL SIGTERM

ENTRYPOINT ["/usr/local/bin/hatid-server"]
