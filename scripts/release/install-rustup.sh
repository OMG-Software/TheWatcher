#!/bin/sh
# Install a pinned rustup and, with it, the Rust toolchain named on the command
# line. linux-build.sh runs this as root in every Linux release container, so
# rustup-init is checked against a sha256 pinned below before it runs: a
# replaced installer stops the build instead of running.
#
# Usage: install-rustup.sh <toolchain>     (e.g. install-rustup.sh 1.91.0)
#
# rustup reads RUSTUP_HOME and CARGO_HOME from the environment.
#
# The version and the sha256 values come from
#   https://static.rust-lang.org/rustup/archive/<version>/<target>/rustup-init.sha256
# for each target below; bump them together. rustup itself then checks every
# toolchain component it downloads against the channel manifest.

set -eu

RUSTUP_VERSION="1.29.3"
SHA256_X86_64_GNU="b1c8cb14e30889e7e2999e6b69e62d9e9b9ffc0f4df8180564d306d9680e6c55"
SHA256_AARCH64_GNU="9f608c142e0e38a78957d0661ba1dfaf0b6fb37184cfaa4b9a0aa57af6184282"
SHA256_X86_64_MUSL="1552169aba2836777136ccff7a381e95c17233b5d8250cd5e10ae3cb971bfcfc"
SHA256_AARCH64_MUSL="956deacdc27ab82ae7ac821d5d3e9e95e4795d476d17efe99743bb8531ca1031"

toolchain="${1:?usage: install-rustup.sh <toolchain>}"

fail() {
    printf 'install-rustup: %s\n' "$*" >&2
    exit 1
}

machine="$(uname -m)"
case "${machine}" in
    x86_64) arch="x86_64" ;;
    aarch64 | arm64) arch="aarch64" ;;
    *) fail "unsupported machine ${machine}" ;;
esac

# musl's dynamic loader always lives here; on glibc distros it does not exist.
# Alpine is the only musl distro in the release.
if [ -e "/lib/ld-musl-${arch}.so.1" ]; then
    libc="musl"
else
    libc="gnu"
fi

case "${arch}-${libc}" in
    x86_64-gnu) expected="${SHA256_X86_64_GNU}" ;;
    aarch64-gnu) expected="${SHA256_AARCH64_GNU}" ;;
    x86_64-musl) expected="${SHA256_X86_64_MUSL}" ;;
    aarch64-musl) expected="${SHA256_AARCH64_MUSL}" ;;
esac
target="${arch}-unknown-linux-${libc}"

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# HTTPS only, including after redirects; see install-nfpm.sh for the retries.
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 6 --retry-all-errors \
    --output "${work}/rustup-init" \
    "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${target}/rustup-init"

# Compare by hand rather than with `sha256sum -c`, whose input format differs
# between coreutils and Alpine's busybox. A missing sha256sum leaves `actual`
# empty, which also fails the comparison.
actual="$(sha256sum "${work}/rustup-init" | cut -d ' ' -f 1)"
if [ "${actual}" != "${expected}" ]; then
    fail "rustup-init ${RUSTUP_VERSION} for ${target} has sha256 '${actual}', expected ${expected}"
fi

chmod 0755 "${work}/rustup-init"
"${work}/rustup-init" -y --profile minimal --default-toolchain "${toolchain}" --no-modify-path
