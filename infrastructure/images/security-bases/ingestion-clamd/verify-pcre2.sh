#!/bin/sh
set -eu

# Query the authoritative installed database, never apk-info's verbose display fields.
version=$(awk -v RS='' '
{
    name_count = 0; version_count = 0; selected = 0; package_version = ""
    count = split($0, lines, "\n")
    for (i = 1; i <= count; i++) {
        if (substr(lines[i], 1, 2) == "P:") {
            name_count++
            if (lines[i] == "P:pcre2") selected = 1
        }
        if (substr(lines[i], 1, 2) == "V:") {
            version_count++
            package_version = substr(lines[i], 3)
        }
    }
    if (selected) {
        matches++
        if (name_count != 1 || version_count != 1) invalid = 1
        selected_version = package_version
    }
}
END {
    if (matches != 1 || invalid || selected_version != "10.49-r0") exit 1
    print "10.49-r0"
}
' /lib/apk/db/installed)
test "$version" = '10.49-r0'
# brotli-libs: CVE-2026-111497, same authoritative installed-database query.
brotli_version=$(awk -v RS='' '
{
    name_count = 0; version_count = 0; selected = 0; package_version = ""
    count = split($0, lines, "\n")
    for (i = 1; i <= count; i++) {
        if (substr(lines[i], 1, 2) == "P:") {
            name_count++
            if (lines[i] == "P:brotli-libs") selected = 1
        }
        if (substr(lines[i], 1, 2) == "V:") {
            version_count++
            package_version = substr(lines[i], 3)
        }
    }
    if (selected) {
        matches++
        if (name_count != 1 || version_count != 1) invalid = 1
        selected_version = package_version
    }
}
END {
    if (matches != 1 || invalid || selected_version != "1.2.1-r0") exit 1
    print "1.2.1-r0"
}
' /lib/apk/db/installed)
test "$brotli_version" = '1.2.1-r0'
# libcurl: CVE-2026-92392, same authoritative installed-database query.
libcurl_version=$(awk -v RS='' '
{
    name_count = 0; version_count = 0; selected = 0; package_version = ""
    count = split($0, lines, "\n")
    for (i = 1; i <= count; i++) {
        if (substr(lines[i], 1, 2) == "P:") {
            name_count++
            if (lines[i] == "P:libcurl") selected = 1
        }
        if (substr(lines[i], 1, 2) == "V:") {
            version_count++
            package_version = substr(lines[i], 3)
        }
    }
    if (selected) {
        matches++
        if (name_count != 1 || version_count != 1) invalid = 1
        selected_version = package_version
    }
}
END {
    if (matches != 1 || invalid || selected_version != "8.23.0-r0") exit 1
    print "8.23.0-r0"
}
' /lib/apk/db/installed)
test "$libcurl_version" = '8.23.0-r0'
# zlib: CVE-2026-85091, same authoritative installed-database query.
zlib_version=$(awk -v RS='' '
{
    name_count = 0; version_count = 0; selected = 0; package_version = ""
    count = split($0, lines, "\n")
    for (i = 1; i <= count; i++) {
        if (substr(lines[i], 1, 2) == "P:") {
            name_count++
            if (lines[i] == "P:zlib") selected = 1
        }
        if (substr(lines[i], 1, 2) == "V:") {
            version_count++
            package_version = substr(lines[i], 3)
        }
    }
    if (selected) {
        matches++
        if (name_count != 1 || version_count != 1) invalid = 1
        selected_version = package_version
    }
}
END {
    if (matches != 1 || invalid || selected_version != "1.4-r0") exit 1
    print "1.4-r0"
}
' /lib/apk/db/installed)
test "$zlib_version" = '1.4-r0'
# musl-utils: CVE-2026-107891, same authoritative installed-database query.
musl_utils_version=$(awk -v RS='' '
{
    name_count = 0; version_count = 0; selected = 0; package_version = ""
    count = split($0, lines, "\n")
    for (i = 1; i <= count; i++) {
        if (substr(lines[i], 1, 2) == "P:") {
            name_count++
            if (lines[i] == "P:musl-utils") selected = 1
        }
        if (substr(lines[i], 1, 2) == "V:") {
            version_count++
            package_version = substr(lines[i], 3)
        }
    }
    if (selected) {
        matches++
        if (name_count != 1 || version_count != 1) invalid = 1
        selected_version = package_version
    }
}
END {
    if (matches != 1 || invalid || selected_version != "1.2.6-r3") exit 1
    print "1.2.6-r3"
}
' /lib/apk/db/installed)
test "$musl_utils_version" = '1.2.6-r3'
clamd --version | grep -Eq '^ClamAV 1\.4\.6(/|$)'
