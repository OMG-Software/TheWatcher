#!/bin/bash
# Download the Meson wrap source archives into subprojects/packagecache.
#
# The FreeBSD VM in the release workflow has no outbound network, so the host
# fetches every wrap's source (and patch) archive first and the VM builds from
# that cache. Each archive is checked against the sha256 in its .wrap file.
#
# `meson subprojects download` is not used: libzmq.wrap is a CMake-only wrap
# (no meson.build under packagefiles/libzmq/), and modern Meson's
# post-download validation exits 1 for it even when the tarball downloads
# cleanly. This is the same logic the FreeBSD job in ci.yml carries inline.
#
# Usage: scripts/release/prefetch-wraps.sh   (from the repository root)

set -euo pipefail

cache="subprojects/packagecache"
mkdir -p "${cache}"

# Value of `key = value` in a .wrap file.
field() { awk -v key="$1" '$1==key && $2=="="{print $3; exit}' "$2"; }

# Download $url to $cache/$file unless cached, then verify $hash.
fetch() {
    local name="$1" label="$2" url="$3" file="$4" hash="$5"
    local dest="${cache}/${file}"
    if [[ -f "${dest}" ]]; then
        echo "[${name}] cache hit: ${dest}"
    else
        echo "[${name}] fetching ${label} ${url}"
        # Every wrap URL is HTTPS; refuse to follow a redirect to anything else.
        # --retry-all-errors: GitHub's CDN sometimes answers with a non-standard
        # status (618, "jwt:expired") that plain --retry does not retry.
        curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fL --retry 5 --retry-all-errors --retry-delay 2 \
            --output "${dest}" "${url}"
    fi
    if [[ -n "${hash}" ]]; then
        echo "${hash}  ${dest}" | sha256sum -c -
    fi
}

for wrap in subprojects/*.wrap; do
    name="$(basename "${wrap}" .wrap)"

    src_url="$(field source_url "${wrap}")"
    if [[ -n "${src_url}" ]]; then
        fetch "${name}" source "${src_url}" \
            "$(field source_filename "${wrap}")" "$(field source_hash "${wrap}")"
    fi

    patch_url="$(field patch_url "${wrap}")"
    if [[ -n "${patch_url}" ]]; then
        fetch "${name}" patch "${patch_url}" \
            "$(field patch_filename "${wrap}")" "$(field patch_hash "${wrap}")"
    fi
done

ls -la "${cache}"
