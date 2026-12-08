#!/bin/sh
# Build, test and stage TheWatcher inside a Linux distro container.
#
# Called by .github/workflows/release.yml as
#   docker run ... <distro image> sh scripts/release/linux-build.sh
# as root, with the repository checkout as the current directory.
#
# Environment:
#   HOST_UID, HOST_GID   owner for every file this script leaves behind, so the
#                        runner (not root) can cache and upload them.
#   RUST_VERSION         the Rust toolchain that builds the agent (required;
#                        release.yml sets it once for the whole workflow).
#
# Output: release-stage/TheWatcherServer and release-stage/TheWatcherAgent,
# stripped and ready for nfpm. The server is the Meson build. The agent is the
# Rust one (agent-rs/); the Meson-built C++ agent is still built and tested
# here, but it is not packaged on Linux. The build fails if the server does not
# link libpq: Linux releases are meant to include PostgreSQL support, and the
# setup script only warns when libpq's headers are missing.

set -eu

: "${RUST_VERSION:?RUST_VERSION is required}"

BUILD_DIR="builddir-release"
STAGE_DIR="release-stage"

log() { printf '[release-build] %s\n' "$*"; }

# Hand the files back to the runner user even when the build fails, so the
# cache and artifact steps that follow can read them.
fix_ownership() {
    if [ -n "${HOST_UID:-}" ]; then
        chown -R "${HOST_UID}:${HOST_GID:-${HOST_UID}}" . || true
    fi
}
trap fix_ownership EXIT

# The project's setup script is bash; Alpine images only ship busybox sh.
if ! command -v bash >/dev/null 2>&1; then
    log "Installing bash"
    apk add --no-cache bash
fi

# Arch is rolling: installing packages against stale databases (a partial
# upgrade) can break the toolchain, so bring the whole image up to date first.
if command -v pacman >/dev/null 2>&1; then
    log "Updating Arch"
    pacman -Syu --noconfirm
fi

log "Installing the build toolchain"
bash scripts/setup-build-env-linux.sh --skip-node

# The setup script installs meson and ninja with pipx into ~/.local/bin.
PATH="${HOME}/.local/bin:${PATH}"
export PATH

# -Dwerror=false: ci.yml keeps -Werror as the quality gate on one compiler.
# Rolling distros ship newer compilers whose new warnings must not stop a
# release; they still show in this log.
log "Configuring"
meson setup "${BUILD_DIR}" --buildtype=release --default-library=static --backend=ninja -Dwerror=false

log "Compiling"
meson compile -C "${BUILD_DIR}"

log "Testing"
meson test -C "${BUILD_DIR}" --print-errorlogs

server_bin="${BUILD_DIR}/server/TheWatcherServer"
agent_bin="agent-rs/target/release/TheWatcherAgent"

# The Rust agent. The toolchain lives outside the workspace, so the ownership
# fix-up above never touches it. The setup script has already installed what the
# build needs besides Rust: a C/C++ compiler and make (libzmq and libsodium are
# compiled from source by agent-rs/vendor/zmq-sys and libsodium-sys-stable) and
# curl.
export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
log "Installing Rust ${RUST_VERSION}"
rustup_init="$(mktemp)"
# HTTPS only, including after redirects; --retry-all-errors rides out a
# download that fails once (as in install-nfpm.sh).
curl --proto '=https' --proto-redir '=https' --tlsv1.2 -fsSL --retry 6 --retry-all-errors \
    --output "${rustup_init}" https://sh.rustup.rs
sh "${rustup_init}" -y --profile minimal --default-toolchain "${RUST_VERSION}" --no-modify-path
rm -f "${rustup_init}"
PATH="${CARGO_HOME}/bin:${PATH}"
export PATH

# Alpine (musl): Rust's musl targets link statically by default, which would
# also need a static libstdc++ for libzmq. Link dynamically instead, so the
# agent depends on the distro's libstdc++ package like the C++ agent does (the
# catalogue's `depends` for Alpine already lists it).
case "$(rustc -vV)" in
    *"host: "*-musl*)
        RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=-crt-static"
        export RUSTFLAGS
        ;;
esac

# --locked: build exactly what agent-rs/Cargo.lock records.
log "Building the Rust agent"
(cd agent-rs && cargo build --release --locked)

log "Testing the Rust agent"
(cd agent-rs && cargo test --release --locked)

# libpq is linked dynamically, so its soname is in the binary's dependency list.
if ! grep -aq 'libpq\.so' "${server_bin}"; then
    log "ERROR: ${server_bin} does not link libpq; PostgreSQL support is missing." >&2
    exit 1
fi

# libzmq and libsodium are linked statically. A shared one in the binary's
# NEEDED list would be a runtime dependency that no package declares.
if readelf -d "${agent_bin}" | grep -E 'NEEDED.*(libzmq|libsodium)'; then
    log "ERROR: ${agent_bin} links libzmq or libsodium dynamically; it must be static." >&2
    exit 1
fi

log "Staging"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"
install -m 0755 "${server_bin}" "${STAGE_DIR}/TheWatcherServer"
install -m 0755 "${agent_bin}" "${STAGE_DIR}/TheWatcherAgent"
strip "${STAGE_DIR}/TheWatcherServer" "${STAGE_DIR}/TheWatcherAgent"

log "Done"
