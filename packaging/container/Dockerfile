# The kite command line as a static binary in an empty image. Build from the repository root:
#   docker build -f packaging/container/Dockerfile -t kite .
# Usage: docs/docker.md.

# The build stage runs on the build machine and cross-compiles, so an arm64 image needs no emulation.
FROM --platform=$BUILDPLATFORM rust:1.100.0-slim-trixie@sha256:24516ae4487ab804e3db145c93f7240e58e225587ab9b7c62ea31a218727bf67 AS build
ARG TARGETARCH
WORKDIR /src
COPY . .
# rust-lld links against Rust's own musl. The only C is ring's, which needs a compiler for the target but
# nothing from its C library.
# libloading (through tun2proxy) asks for libdl, which musl keeps in libc.a and ships as an empty
# archive; Rust's copy of musl leaves that archive out, so an empty one stands in.
RUN case "$TARGETARCH" in \
        amd64) target=x86_64-unknown-linux-musl gcc=x86-64-linux-gnu ;; \
        arm64) target=aarch64-unknown-linux-musl gcc=aarch64-linux-gnu ;; \
        *) echo "no Rust target for $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && rustup target add "$target" \
    && apt-get update && apt-get install -y "gcc-$gcc" python3 \
    && export "CC_$(echo "$target" | tr - _)=$(echo "$gcc" | sed s/x86-64/x86_64/)-gcc" \
    && mkdir /stub && printf '!<arch>\n' >/stub/libdl.a \
    && cargo build --locked --release -p kite-cli --target "$target" \
        --config "target.$target.linker='rust-lld'" \
        --config "target.$target.rustflags=['-L', '/stub']" \
    && install -D -m 0755 "target/$target/release/kite" /out/usr/local/bin/kite \
    && install -D -m 0644 LICENSE /out/usr/share/doc/kite/LICENSE \
    && python3 scripts/third-party-licenses.py /out/usr/share/doc/kite/third-party.txt --target "$target" kite-cli \
    && install -d /out/data && install -d -m 0700 /out/run/user/65532

FROM scratch
COPY --from=build /out/usr /usr
# kite keeps its key and paired phones in /data/kite, which it creates owner-only and checks. A new
# named volume on /data starts as a copy of this directory, so it belongs to the image's user.
COPY --from=build --chown=65532:65532 /out/data /data
# COPY makes the directory it copies into 755 but keeps the modes of what it copies, so the
# runtime directory, which kite wants owner-only, comes in as an entry of /run/user.
COPY --from=build --chown=65532:65532 /out/run/user /run/user
LABEL org.opencontainers.image.title="kite" \
      org.opencontainers.image.description="Use a phone's internet connection, including its VPN, from a computer over USB or WiFi" \
      org.opencontainers.image.source="https://github.com/heidari-dev/kite" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
# Keys and paired phones go to /data/kite; the status socket of a running tunnel to the run directory.
ENV XDG_CONFIG_HOME=/data XDG_RUNTIME_DIR=/run/user/65532
USER 65532:65532
VOLUME /data
# There is no daemon in the container: every command runs in this process.
ENTRYPOINT ["/usr/local/bin/kite", "--foreground"]
CMD ["--help"]
