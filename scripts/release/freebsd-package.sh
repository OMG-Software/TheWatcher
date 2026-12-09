#!/bin/sh
# Package the FreeBSD build as a native .pkg file.
#
# FreeBSD releases the agent only: the server supports Linux and Windows only
# (docs/adr/0010). Runs inside the FreeBSD VM of
# .github/workflows/release.yml after meson-build-bsd.sh has built and tested
# the C++ agent in builddir-release/. Needs python3
# (for scripts/release/release_tool.py) and pkg.
#
# Environment:
#   THEWATCHER_VERSION   project version (from meson.build)
#   THEWATCHER_RELEASE   build number; becomes the package's _<revision>
#
# Output: release-out/thewatcher-agent-freebsd-14-amd64.pkg
#
# The package installs under /usr/local, with an rc.d script and the pkg
# post-install / post-deinstall scripts that set the service up and stop it (see
# packaging/freebsd/service-setup.sh), and depends on nothing outside the base
# system (libc++ and libc are part of FreeBSD).

set -eu

: "${THEWATCHER_VERSION:?THEWATCHER_VERSION is required}"
: "${THEWATCHER_RELEASE:?THEWATCHER_RELEASE is required}"

tool="python3 scripts/release/release_tool.py"
stage_root="release-stage"
out_dir="release-out"
abi="$(pkg config ABI)" # e.g. FreeBSD:14:amd64

rm -rf "${stage_root}" "${out_dir}"
mkdir -p "${stage_root}" "${out_dir}"

for component in agent; do
    binary="TheWatcherAgent"

    stage="${stage_root}/${component}"
    doc_dir="${stage}/usr/local/share/doc/thewatcher-${component}"
    install -d "${stage}/usr/local/bin" "${doc_dir}"
    install -m 0755 "builddir-release/${component}/${binary}" "${stage}/usr/local/bin/${binary}"
    strip "${stage}/usr/local/bin/${binary}"
    install -m 0644 LICENSE "${doc_dir}/LICENSE"

    # The rc.d script runs the service; the helper is what the pkg post-install
    # script (in the manifest) calls to set it up. The post-deinstall script stops the
    # service without it: the files are gone by then.
    install -d "${stage}/usr/local/etc/rc.d" "${stage}/usr/local/libexec/thewatcher"
    install -m 0555 "packaging/freebsd/thewatcher_${component}" "${stage}/usr/local/etc/rc.d/thewatcher_${component}"
    install -m 0755 packaging/freebsd/service-setup.sh "${stage}/usr/local/libexec/thewatcher/service-setup-${component}"

    # The manifest lives outside the staged tree so it is not packaged itself.
    manifest="${stage_root}/${component}.MANIFEST"
    ${tool} freebsd-manifest \
        --component "${component}" \
        --version "${THEWATCHER_VERSION}" \
        --release "${THEWATCHER_RELEASE}" \
        --stage-dir "${stage}" \
        --abi "${abi}" >"${manifest}"

    pkg create -M "${manifest}" -r "${stage}" -o "${stage_root}/pkg-${component}"

    asset="$(${tool} asset-name --component "${component}" --platform freebsd-14 --arch amd64 --ext pkg)"
    # pkg names its output <name>-<version>.pkg; there is exactly one per component.
    mv "${stage_root}/pkg-${component}"/*.pkg "${out_dir}/${asset}"
    echo "packaged ${out_dir}/${asset}"
done

ls -la "${out_dir}"
