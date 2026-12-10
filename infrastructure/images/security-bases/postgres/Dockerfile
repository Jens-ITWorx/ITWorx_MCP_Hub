FROM docker.io/library/golang:1.26.8-bookworm@sha256:abe4f87f354c4f6d7ee3fb11b241c6b6c24a32ca50a2ebcc30493a2168e14048 AS gosu-build
ARG SOURCE_DATE_EPOCH
ARG GOSU_MODULE=github.com/tianon/gosu
ARG GOSU_MODULE_VERSION=v0.0.0-20250923190938-6456aaa0f3c8
ARG GOSU_MODULE_SUM=h1:HIpXk5mGBQGfOqcaBbRT4Vnss8NPICnMGlD5xTlPBdQ=
ARG GOSU_GOMOD_SUM=h1:SwhRwWsO6iqXZN9CpIaU9CnOrUqpWDINW16KaaSqnrU=
ARG GOSU_SOURCE_COMMIT=6456aaa0f3c854d199d0f037f068eb97515b7513
ENV CGO_ENABLED=0 GOTOOLCHAIN=local GOOS=linux GOARCH=amd64 GOBIN=/out/bin GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
COPY go-toolchain.tar.gz gosu-source.tar.gz verify-gosu-metadata.sh /tmp/
RUN set -eux; \
    printf '%s  %s\n' ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5 /tmp/go-toolchain.tar.gz | sha256sum -c -; \
    printf '%s  %s\n' 33d7537d588ea49458b9509bcf4554bdf5ceacc66da71e5caa1058ea3b689c3b /tmp/gosu-source.tar.gz | sha256sum -c -; \
    rm -rf /usr/local/go; tar -C /usr/local -xzf /tmp/go-toolchain.tar.gz; \
    test "$(go version)" = 'go version go1.26.10 linux/amd64'; \
    chmod 0555 /tmp/verify-gosu-metadata.sh; \
    module_info="$(go mod download -json "${GOSU_MODULE}@${GOSU_MODULE_VERSION}")"; \
    module_dir="$(go env GOMODCACHE)/${GOSU_MODULE}@${GOSU_MODULE_VERSION}"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field Path "$GOSU_MODULE"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field Version "$GOSU_MODULE_VERSION"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field Dir "$module_dir"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field Sum "$GOSU_MODULE_SUM"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field GoModSum "$GOSU_GOMOD_SUM"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field Hash "$GOSU_SOURCE_COMMIT"; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field VCS git; \
    printf '%s\n' "$module_info" | /tmp/verify-gosu-metadata.sh json-field URL https://github.com/tianon/gosu; \
    (cd "$module_dir" && go test -mod=readonly ./...); \
    go install -trimpath -buildvcs=false "${GOSU_MODULE}@${GOSU_MODULE_VERSION}"; \
    go version -m /out/bin/gosu > /tmp/gosu-build-info.txt; \
    test "$(head -n 1 /tmp/gosu-build-info.txt)" = '/out/bin/gosu: go1.26.10'; \
    /tmp/verify-gosu-metadata.sh module-row "$GOSU_MODULE" "$GOSU_MODULE_VERSION" "$GOSU_MODULE_SUM" < /tmp/gosu-build-info.txt; \
    mkdir -p /out/licenses; \
    install -m 0644 "$module_dir/LICENSE" /out/licenses/gosu-LICENSE; \
    install -m 0644 "$(go env GOMODCACHE)/github.com/moby/sys/user@v0.1.0/LICENSE" /out/licenses/moby-sys-user-LICENSE; \
    install -m 0644 "$(go env GOMODCACHE)/golang.org/x/sys@v0.1.0/LICENSE" /out/licenses/golang-x-sys-LICENSE; \
    install -m 0644 /usr/local/go/LICENSE /out/licenses/go-toolchain-LICENSE; \
    install -m 0644 /usr/local/go/PATENTS /out/licenses/go-toolchain-PATENTS

FROM docker.io/library/postgres:18.6-alpine3.24@sha256:77f585114c32fbca283dc835b0596f4e52b51b4c6662d7810b2f4084f60a1873
# Retain the Hub's existing on-disk ownership. This changes only a new image;
# production database volumes must not be attached during candidate checks.
# The exact Alpine parent reserves an empty, file-free GID 999 for ping.
# Relocate only that verified image group before assigning PostgreSQL GID 999.
RUN set -eu; \
    test "$(id -u postgres)" = '70'; \
    test "$(id -g postgres)" = '70'; \
    if grep -Eq '^[^:]+:[^:]*:999:' /etc/passwd; then exit 1; fi; \
    test "$(awk -F: '$3 == 999 {print}' /etc/group)" = 'ping:x:999:'; \
    if grep -Eq '^[^:]+:[^:]*:998:' /etc/group; then exit 1; fi; \
    if grep -Eq '^[^:]+:[^:]*:[^:]*:(998|999):' /etc/passwd; then exit 1; fi; \
    root_group_files="$(find / -xdev \( -group 998 -o -group 999 \) -print)"; \
    data_group_files="$(find /var/lib/postgresql -xdev \( -group 998 -o -group 999 \) -print)"; \
    test -z "$root_group_files"; \
    test -z "$data_group_files"; \
    sed -i 's/^ping:x:999:$/ping:x:998:/' /etc/group; \
    test "$(awk -F: '$3 == 998 {print}' /etc/group)" = 'ping:x:998:'; \
    if grep -Eq '^[^:]+:[^:]*:999:' /etc/group; then exit 1; fi; \
    sed -i 's/^postgres:x:70:70:/postgres:x:999:999:/' /etc/passwd; \
    sed -i 's/^postgres:x:70:/postgres:x:999:/' /etc/group; \
    test "$(id -u postgres)" = '999'; \
    test "$(id -g postgres)" = '999'; \
    chown -R 999:999 /var/lib/postgresql /var/run/postgresql
LABEL org.itworx.gosu.go.version="go1.26.10" \
      org.itworx.security-base.brotli-libs.version="1.2.1-r0" \
      org.itworx.security-base.libcurl.version="8.23.0-r0" \
      org.itworx.security-base.zlib.version="1.4-r0" \
      org.itworx.security-base.musl-utils.version="1.2.6-r3" \
      org.itworx.security-base.krb5-libs.version="1.22.3-r0" \
      org.itworx.security-base.libxslt.version="1.1.43-r4" \
      org.itworx.security-base.busybox.version="1.37.0-r32" \
      org.itworx.security-base.openssl.version="3.5.10-r0" \
      org.itworx.security-base.libxml2.version="2.13.9-r5" \
      org.itworx.gosu.go.archive.sha256="ccfe7ae822d2c2f41f4fe7c956199967a4dac22d0ee0d2b2bfdb440aab3b20c5"
COPY --from=gosu-build --chmod=0755 /out/bin/gosu /usr/local/bin/gosu
COPY --from=gosu-build /out/licenses/ /usr/share/doc/gosu/licenses/
# Alpine 3.24 security database fixes CVE-2026-111497 (brotli-libs) and
# CVE-2026-92392 (libcurl) in these exact packages. Without --upgrade only
# libcurl itself changes. zlib 1.4-r0 fixes CVE-2026-85091 and musl-utils
# 1.2.6-r3 fixes CVE-2026-107891; apk --simulate on the parent moves only
# libcurl, zlib and musl-utils in this step. krb5-libs 1.22.3-r0 fixes
# CVE-2026-40355 and the 15 related krb5 CVEs, and libxslt 1.1.43-r4 fixes
# CVE-2026-9947, CVE-2026-87636 and CVE-2026-125350. Both are runtime
# dependencies of PostgreSQL and depend only on sonames the parent provides.
RUN set -eux; \
    test "$(cut -d. -f1,2 /etc/alpine-release)" = '3.24'; \
    apk add --no-cache --upgrade 'brotli-libs=1.2.1-r0'; \
    apk add --no-cache 'libcurl=8.23.0-r0' 'zlib=1.4-r0' 'musl-utils=1.2.6-r3' \
        'krb5-libs=1.22.3-r0' 'libxslt=1.1.43-r4'; \
    apk add --no-cache --upgrade \
        'busybox=1.37.0-r32' 'busybox-binsh=1.37.0-r32' 'ssl_client=1.37.0-r32' \
        'libcrypto3=3.5.10-r0' 'libssl3=3.5.10-r0' 'libxml2=2.13.9-r5'; \
    apk info --exists 'brotli-libs=1.2.1-r0' >/dev/null; \
    apk info --exists 'libcurl=8.23.0-r0' >/dev/null; \
    apk info --exists 'zlib=1.4-r0' >/dev/null; \
    apk info --exists 'musl-utils=1.2.6-r3' >/dev/null; \
    apk info --exists 'krb5-libs=1.22.3-r0' >/dev/null; \
    apk info --exists 'libxslt=1.1.43-r4' >/dev/null; \
    apk info --exists 'busybox=1.37.0-r32' >/dev/null; \
    apk info --exists 'busybox-binsh=1.37.0-r32' >/dev/null; \
    apk info --exists 'ssl_client=1.37.0-r32' >/dev/null; \
    apk info --exists 'libcrypto3=3.5.10-r0' >/dev/null; \
    apk info --exists 'libssl3=3.5.10-r0' >/dev/null; \
    apk info --exists 'libxml2=2.13.9-r5' >/dev/null
