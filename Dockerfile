ARG BINARY_SOURCE=build
ARG RUST_IMAGE=docker.io/library/rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94
ARG RUNTIME_IMAGE=gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS build
ARG BUILDARCH
ARG TARGETARCH
ARG ZIG_VERSION=0.17.1
ARG ZIG_SHA256_AMD64=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
ARG ZIG_SHA256_ARM64=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795
ARG CARGO_ZIGBUILD_VERSION=0.24.1
ARG CARGO_AUDITABLE_VERSION=0.7.4
RUN set -eu; \
    case "$BUILDARCH" in \
      amd64) zarch=x86_64; zsum="$ZIG_SHA256_AMD64" ;; \
      arm64) zarch=aarch64; zsum="$ZIG_SHA256_ARM64" ;; \
      *) echo "unsupported build platform $BUILDARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/zig.tar.xz "https://ziglang.org/download/${ZIG_VERSION}/zig-${zarch}-linux-${ZIG_VERSION}.tar.xz"; \
    echo "${zsum}  /tmp/zig.tar.xz" | sha256sum -c -; \
    mkdir -p /opt/zig; \
    tar -xJf /tmp/zig.tar.xz -C /opt/zig --strip-components=1; \
    rm /tmp/zig.tar.xz
ENV PATH=/opt/zig:$PATH
RUN rustup target add x86_64-unknown-linux-musl aarch64-unknown-linux-musl \
    && cargo install --locked "cargo-zigbuild@${CARGO_ZIGBUILD_VERSION}" "cargo-auditable@${CARGO_AUDITABLE_VERSION}"
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    FASTWAF_AUDITABLE=1 ARCHS="$TARGETARCH" DIST_DIR=/out CARGO_TARGET_DIR=/src/target scripts/build-binaries.sh \
    && mv "/out/$TARGETARCH/fastwaf" /out/fastwaf

FROM scratch AS prebuilt
ARG TARGETARCH
COPY dist/${TARGETARCH}/fastwaf /out/fastwaf

FROM ${BINARY_SOURCE} AS binary

FROM ${RUNTIME_IMAGE}
ARG VERSION=0.1.0
LABEL org.opencontainers.image.title="fastwaf" \
      org.opencontainers.image.description="FastWAF: a web application firewall for Kubernetes Gateway API" \
      org.opencontainers.image.source="https://github.com/frans-hub-io/fastwaf" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.vendor="FransHub" \
      org.opencontainers.image.version="${VERSION}"
COPY --chmod=0444 LICENSE NOTICE /usr/share/doc/fastwaf/
COPY --chmod=0444 crates/fastwaf-libinjection/LICENSE-libinjection /usr/share/doc/fastwaf/LICENSE-libinjection
COPY --chmod=0444 rules/crs/v4.31.0/NOTICE /usr/share/doc/fastwaf/NOTICE-crs
COPY --from=binary --chmod=0555 /out/fastwaf /usr/local/bin/fastwaf
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/fastwaf"]
CMD ["version"]
