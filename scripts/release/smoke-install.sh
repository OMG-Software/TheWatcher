#!/bin/sh
# Prove a built Linux package installs and runs on its own distro.
#
# Called by .github/workflows/release.yml inside a clean container of the
# package's distro, with the packages mounted at /pkgs:
#   docker run ... -v release-out:/pkgs:ro -v scripts/release:/release:ro \
#     -e INSTALL_CMD=... -e EXPECTED_VERSION=... <image> sh /release/smoke-install.sh
#
# Installing from a clean image checks the dependency list in the package
# metadata: a missing runtime library shows up here, not on a user's machine.
#
# Environment:
#   INSTALL_CMD        distro-specific command that installs /pkgs/* (from
#                      packaging/linux/distros.json)
#   EXPECTED_VERSION   the project version both binaries must report
#   DASHBOARD_INDEX    where the server package puts the dashboard's index.html
#                      (default /usr/share/thewatcher/dashboard/index.html)

set -eu

: "${INSTALL_CMD:?INSTALL_CMD is required}"
: "${EXPECTED_VERSION:?EXPECTED_VERSION is required}"
DASHBOARD_INDEX="${DASHBOARD_INDEX:-/usr/share/thewatcher/dashboard/index.html}"

# INSTALL_CMD contains a /pkgs/* glob and && chains, so it needs a shell.
sh -c "${INSTALL_CMD}"

for binary in TheWatcherServer TheWatcherAgent; do
    reported="$("${binary}" --version)"
    printf '%s\n' "${reported}"
    # Whole-word match on the first line: padding it with spaces makes
    # " 0.10.1 " match "TheWatcherAgent 0.10.1" but not "... 0.10.10".
    first_line="$(printf '%s\n' "${reported}" | head -n 1)"
    case " ${first_line} " in
        *" ${EXPECTED_VERSION} "*) ;;
        *)
            printf 'smoke-install: %s reported "%s", expected version %s\n' \
                "${binary}" "${first_line}" "${EXPECTED_VERSION}" >&2
            exit 1
            ;;
    esac
done

# The server package carries the dashboard bundle.
if [ ! -f "${DASHBOARD_INDEX}" ]; then
    printf 'smoke-install: dashboard bundle missing from the server package\n' >&2
    exit 1
fi

printf 'smoke-install: ok\n'
