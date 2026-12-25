#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo rustc --locked --release --bin hub-runtime -- -C target-feature=+crt-static
readelf -l target/release/hub-runtime > headers.txt
if grep -q INTERP headers.txt; then exit 1; fi
