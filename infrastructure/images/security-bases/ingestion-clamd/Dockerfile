FROM clamav/clamav:1.4.6@sha256:a5f03c12a79dbe9f6d8a527b6bb1ea053fa8dd061d3738a26897f055ee2d9303
ARG SOURCE_DATE_EPOCH
COPY --chmod=0555 verify-pcre2.sh /usr/local/libexec/itworx-verify-pcre2
# Alpine 3.24 security database explicitly fixes CVE-2026-103111 (pcre2) and
# CVE-2026-111497 (brotli-libs) in these exact packages. libcurl 8.23.0-r0
# fixes CVE-2026-92392; without --upgrade only libcurl itself changes.
# zlib 1.4-r0 fixes CVE-2026-85091 and musl-utils 1.2.6-r3 fixes
# CVE-2026-107891; apk --simulate on the parent changes only these two.
RUN set -eux; \
    test "$(cut -d. -f1,2 /etc/alpine-release)" = '3.24'; \
    apk add --no-cache --upgrade 'pcre2=10.49-r0' 'brotli-libs=1.2.1-r0'; \
    apk add --no-cache 'libcurl=8.23.0-r0'; \
    apk add --no-cache 'zlib=1.4-r0' 'musl-utils=1.2.6-r3'; \
    /usr/local/libexec/itworx-verify-pcre2
LABEL org.itworx.security-base.pcre2.version="10.49-r0" \
      org.itworx.security-base.brotli-libs.version="1.2.1-r0" \
      org.itworx.security-base.libcurl.version="8.23.0-r0" \
      org.itworx.security-base.zlib.version="1.4-r0" \
      org.itworx.security-base.musl-utils.version="1.2.6-r3"
