FROM rust:1.91-slim-bookworm@sha256:8514999d4786ef12efe89239e86b3d0a021b94b9d35108c8efe6c79ca7dc1a65 AS builder
COPY main.rs /src/main.rs
RUN rustc --edition 2021 -D warnings -O -C strip=symbols -C target-feature=+crt-static /src/main.rs -o /scan-listener

FROM clamav/clamav:1.4.7@sha256:e52e6f2993b54546561fc1f574e5ceba98c05f1b09fc74471f54297cabb3f89b
RUN apk add --no-cache --upgrade \
        musl=1.2.6-r7 musl-utils=1.2.6-r7 busybox=1.38.0-r13 busybox-binsh=1.38.0-r13 \
        ssl_client=1.38.0-r13 libcrypto3=3.5.10-r0 libssl3=3.5.10-r0 zlib=1.4-r0 \
        brotli-libs=1.2.1-r0 c-ares=1.34.9-r0 nghttp2-libs=1.71.0-r0 \
        libcurl=8.23.0-r0 libxml2=2.13.9-r5 pcre2=10.49-r0 \
    && sed -i '/^TCPSocket /d; /^LocalSocket /d; /^User /d' /etc/clamav/clamd.conf \
    && printf '%s\n' 'LocalSocket /tmp/clamd.sock' 'LocalSocketMode 600' \
        'MaxThreads 4' 'IdleTimeout 10' 'ConcurrentDatabaseReload no' \
        'FailIfCvdOlderThan 7' >> /etc/clamav/clamd.conf
COPY --from=builder /scan-listener /usr/local/bin/scan-listener
ARG GIT_REVISION
ARG GIT_SOURCE_TREE
LABEL org.opencontainers.image.revision=$GIT_REVISION org.opencontainers.image.source-tree=$GIT_SOURCE_TREE
USER 100:101
ENTRYPOINT ["/sbin/tini", "-g", "--", "/usr/local/bin/scan-listener"]
HEALTHCHECK --interval=30s --timeout=4s --start-period=10s --retries=3 CMD test "$(echo PING | nc -w 2 127.0.0.1 3310)" = PONG
