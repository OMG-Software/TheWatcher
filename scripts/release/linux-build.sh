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
#   RUST_VERSION         the Rust toolchain that builds the server and the agent
#                        (required; release.yml sets it once for the whole
#                        workflow).
#
# Output: release-stage/TheWatcherServer and release-stage/TheWatcherAgent,
# stripped and ready for nfpm. Both are the Rust builds (rust/), built and
# tested as one workspace. The server is built with its `postgres` feature, which
# links the system libpq dynamically: Linux releases include PostgreSQL support.
# Without libpq's development files the server does not link, and a check below
# makes sure the binary really depends on libpq. libzmq and libsodium are
# compiled from source and linked statically into both.
# Meson still builds and tests the C++ agent here, but it is not packaged on
# Linux.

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

server_bin="rust/target/release/TheWatcherServer"
agent_bin="rust/target/release/TheWatcherAgent"

# The Rust server and agent. The toolchain lives outside the workspace, so the
# ownership fix-up above never touches it. The setup script has already
# installed what the build needs besides Rust: a C/C++ compiler and make
# (libzmq and libsodium are compiled from source by rust/vendor/zmq-sys and
# libsodium-sys-stable), curl, and libpq's development files (pq-sys asks
# pg_config where libpq is; the link fails without them). install-rustup.sh
# only runs a rustup-init whose sha256 it has pinned.
export RUSTUP_HOME=/opt/rustup CARGO_HOME=/opt/cargo
log "Installing Rust ${RUST_VERSION}"
sh scripts/release/install-rustup.sh "${RUST_VERSION}"
PATH="${CARGO_HOME}/bin:${PATH}"
export PATH

# Alpine (musl): Rust's musl targets link statically by default, which would
# also need a static libstdc++ for libzmq, and a static libpq. Link
# dynamically instead, so the server and the agent depend on the distro's
# libstdc++ and libpq packages (the catalogue's `depends` for Alpine already
# lists them).
case "$(rustc -vV)" in
    *"host: "*-musl*)
        RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=-crt-static"
        export RUSTFLAGS
        ;;
esac

# --locked: build exactly what rust/Cargo.lock records. The postgres feature is
# the server's; the agent has none. The PostgreSQL tests skip themselves without
# THEWATCHER_POSTGRES_TEST_DSN, which no release container provides.
log "Building the Rust server and agent"
(cd rust && cargo build --release --locked --features thewatcher-server/postgres)

log "Testing the Rust server and agent"
(cd rust && cargo test --release --locked --features thewatcher-server/postgres)

# libpq is linked dynamically, so its soname is in the binary's dependency list.
if ! grep -aq 'libpq\.so' "${server_bin}"; then
    log "ERROR: ${server_bin} does not link libpq; PostgreSQL support is missing." >&2
    exit 1
fi

# libzmq and libsodium are linked statically. A shared one in a binary's
# NEEDED list would be a runtime dependency that no package declares.
for binary in "${server_bin}" "${agent_bin}"; do
    if readelf -d "${binary}" | grep -E 'NEEDED.*(libzmq|libsodium)'; then
        log "ERROR: ${binary} links libzmq or libsodium dynamically; they must be static." >&2
        exit 1
    fi
done

log "Staging"
rm -rf "${STAGE_DIR}"
mkdir -p "${STAGE_DIR}"
install -m 0755 "${server_bin}" "${STAGE_DIR}/TheWatcherServer"
install -m 0755 "${agent_bin}" "${STAGE_DIR}/TheWatcherAgent"
strip "${STAGE_DIR}/TheWatcherServer" "${STAGE_DIR}/TheWatcherAgent"

log "Done"
