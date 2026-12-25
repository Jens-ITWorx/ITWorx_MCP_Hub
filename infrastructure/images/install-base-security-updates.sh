#!/bin/sh
set -eu

# Keep the official Python/Alpine base and install only the exact Alpine 3.24
# fixes for the affected BusyBox, OpenSSL, musl, zlib and SQLite packages.
# Keep the complete APK database: scanners must see the actual installed code.
test "$(cat /etc/alpine-release)" = '3.24.2'
/usr/local/bin/python -c 'import sys; assert sys.version_info[:3] == (3, 13, 16)'

assert_package_version() {
  # APK3 info defaults to descriptions. The installed-dependency predicate
  # checks the exact version directly; never parse human-readable output.
  if ! apk info --exists "$1=$2" >/dev/null; then
    printf 'Required installed package %s=%s is unavailable\n' "$1" "$2" >&2
    exit 1
  fi
}

apk add --no-cache --upgrade \
  'busybox=1.37.0-r35' 'busybox-binsh=1.37.0-r35' 'ssl_client=1.37.0-r35' \
  'libssl3=3.5.10-r0' 'libcrypto3=3.5.10-r0' \
  'musl=1.2.6-r3' 'musl-utils=1.2.6-r3' 'zlib=1.4-r0' \
  'sqlite-libs=3.54.1-r1'
assert_package_version "busybox" "1.37.0-r35"
assert_package_version "busybox-binsh" "1.37.0-r35"
assert_package_version "ssl_client" "1.37.0-r35"
assert_package_version "libssl3" "3.5.10-r0"
assert_package_version "libcrypto3" "3.5.10-r0"
assert_package_version "libuuid" "2.42.3-r1"
assert_package_version "libncursesw" "6.6_p20260516-r0"
assert_package_version "sqlite-libs" "3.54.1-r1"
assert_package_version "musl" "1.2.6-r3"
assert_package_version "musl-utils" "1.2.6-r3"
assert_package_version "zlib" "1.4-r0"

