#!/bin/sh
set -eu

# The immutable official Python/Alpine base already contains these scanned
# versions. Assert them without pulling floating packages or mixing releases.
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

assert_package_version "libssl3" "3.5.9-r0"
assert_package_version "libcrypto3" "3.5.9-r0"
assert_package_version "libuuid" "2.42.3-r1"
assert_package_version "libncursesw" "6.6_p20260516-r0"
assert_package_version "sqlite-libs" "3.53.4-r0"
assert_package_version "musl" "1.2.6-r2"

