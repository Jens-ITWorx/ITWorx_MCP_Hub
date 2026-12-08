FROM clamav/clamav:1.4.6@sha256:a5f03c12a79dbe9f6d8a527b6bb1ea053fa8dd061d3738a26897f055ee2d9303
ARG SOURCE_DATE_EPOCH
COPY --chmod=0555 verify-pcre2.sh /usr/local/libexec/itworx-verify-pcre2
# Alpine 3.24 security database explicitly fixes CVE-2026-103111 in this exact package.
RUN set -eux; \
    test "$(cut -d. -f1,2 /etc/alpine-release)" = '3.24'; \
    apk add --no-cache --upgrade 'pcre2=10.49-r0'; \
    /usr/local/libexec/itworx-verify-pcre2
LABEL org.itworx.security-base.pcre2.version="10.49-r0"
