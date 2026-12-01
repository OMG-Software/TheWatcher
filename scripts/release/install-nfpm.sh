#!/bin/sh
# Install a pinned nfpm (https://nfpm.goreleaser.com) and verify its checksum.
#
# Usage: install-nfpm.sh [destination-dir]     (default: $HOME/.local/bin)
#
# nfpm builds .deb, .rpm, .apk and Arch packages from one configuration. The
# version and the tarball sha256 values below come from the upstream
# checksums.txt for that release; bump them together.

set -eu

NFPM_VERSION="2.49.0"
SHA256_LINUX_X86_64="2afaa5ffb5e3493402e31e7c67a5a1fb42133e3f66fc315ca0051934125561c7"
SHA256_LINUX_ARM64="d4eee71839e92c68cbd3b101640bad32d2856fc551acae0635be9118e48c9d9c"

dest="${1:-${HOME}/.local/bin}"

case "$(uname -m)" in
    x86_64)
        asset="Linux_x86_64"
        expected="${SHA256_LINUX_X86_64}"
        ;;
    aarch64 | arm64)
        asset="Linux_arm64"
        expected="${SHA256_LINUX_ARM64}"
        ;;
    *)
        printf 'install-nfpm: unsupported machine %s\n' "$(uname -m)" >&2
        exit 1
        ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

url="https://github.com/goreleaser/nfpm/releases/download/v${NFPM_VERSION}/nfpm_${NFPM_VERSION}_${asset}.tar.gz"
# HTTPS only, including after redirects (GitHub redirects downloads to its CDN).
# --retry-all-errors: the CDN sometimes answers with a non-standard status
# (618, "jwt:expired") that plain --retry does not retry; the next try works.
# No --retry-delay: curl then doubles the wait (1, 2, 4, 8, 16, 32 s), so six retries cover about
# a minute. A fixed 2 s delay gave up after 10 s, which a GitHub outage that answers 500 outlasts.
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 6 --retry-all-errors \
    --output "${work}/nfpm.tar.gz" "${url}"

# Verify before extracting anything from the archive.
printf '%s  %s\n' "${expected}" "${work}/nfpm.tar.gz" | sha256sum -c -

tar -xzf "${work}/nfpm.tar.gz" -C "${work}" nfpm
mkdir -p "${dest}"
install -m 0755 "${work}/nfpm" "${dest}/nfpm"
"${dest}/nfpm" --version
