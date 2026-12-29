#!/usr/bin/env python3
"""Helpers for the rolling `latest` release (see docs/releases.md).

The release workflow (.github/workflows/release.yml) keeps its YAML thin and
calls this file for everything that can be tested without a CI runner:

  version           print the project version from meson.build
  matrix            print the Linux build matrix as {"include": [...]} JSON
  nfpm-config       print the nfpm package configuration for one package
  package-scripts   write the maintainer scripts that set the service up
  asset-name        print a release asset's file name
  checksums         print SHA256SUMS lines for every file in a directory
  stale-assets      print release assets the new build no longer produces
  notes             print the release notes (Markdown)
  freebsd-manifest  print the FreeBSD +MANIFEST for the staged agent package

Standard library only. Paths given on the command line are read, never run.
Exit status: 0 on success, 2 on invalid input (message on stderr).
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# Release components. Server and agent are always separate packages on every
# platform; nothing bundles the two.
COMPONENTS = ("server", "agent")
# FreeBSD packages the agent only: the server is written in Rust for Linux and
# Windows (docs/adr/0010), so there is no FreeBSD server package.
FREEBSD_COMPONENTS = ("agent",)

# Package format -> file extension of the package nfpm writes.
FORMAT_EXTENSIONS = {"deb": "deb", "rpm": "rpm", "apk": "apk", "archlinux": "pkg.tar.zst"}

# CPU architecture -> GitHub runner that builds it natively, and nfpm's name for it.
ARCHES = {
    "x86_64": {"runner": "ubuntu-24.04", "nfpm": "amd64"},
    "aarch64": {"runner": "ubuntu-24.04-arm", "nfpm": "arm64"},
}

BINARY_NAMES = {"server": "TheWatcherServer", "agent": "TheWatcherAgent"}
CHECKSUM_FILE = "SHA256SUMS"

# Where the packages install packaging/linux/service-setup.sh. Every maintainer
# script calls it, and it does the actual service setup (user, config, enable,
# start, firewall); see the header of that file. Each package installs its own
# copy under its own name: the server and the agent are installed side by side
# on a host that monitors itself, and dpkg, pacman, apk and pkg refuse to install
# a package that ships a file another installed package owns.
SERVICE_HELPER_DIR = "/usr/lib/thewatcher"
# The same for FreeBSD (packaging/freebsd/service-setup.sh), called from the pkg
# scripts in the package manifest.
FREEBSD_SERVICE_HELPER_DIR = "/usr/local/libexec/thewatcher"
# Package format -> the init system its service definition is written for. The
# service-setup helper manages whichever of the two the package ships.
INIT_SYSTEMS = {"deb": "systemd", "rpm": "systemd", "archlinux": "systemd", "apk": "openrc"}
# These formats run a different script when a package is upgraded; deb and rpm
# call the one postinstall script for both and say which through its arguments.
SEPARATE_UPGRADE_SCRIPT_FORMATS = ("apk", "archlinux")

HOMEPAGE = "https://github.com/OMG-Software/TheWatcher"
VENDOR = "OMG-Software"
# Placeholder until a real contact exists (tracked in the plan's follow-ups).
MAINTAINER = "OMG-Software <noreply@github.com>"
LICENSE_NAME = "GPL-3.0"
DESCRIPTIONS = {
    "server": "TheWatcher monitoring server and REST API",
    "agent": "TheWatcher monitoring agent (user-space metrics collector)",
}

# Anything that ends up in a file name must match this: no slashes, spaces or "..".
_SAFE_PART = re.compile(r"^[a-z0-9][a-z0-9._-]*$")
# An absolute path that is safe to put, unquoted, in a shell script.
_SAFE_SHELL_PATH = re.compile(r"^/[A-Za-z0-9._/-]+$")
_DISTRO_FIELDS = ("id", "image", "format", "arches", "depends", "server_depends", "install_cmd")
# Same pattern scripts/check_version_consistency.py uses: meson.build is the
# single source of truth for the version.
_VERSION = re.compile(r"project\((?:[^)]*?)version:\s*'([^']+)'", re.S)


def read_project_version(meson_build_text):
    """The version in meson.build's project() call."""
    match = _VERSION.search(meson_build_text)
    if not match:
        raise ValueError("no project version found in meson.build")
    return match.group(1)


def validate_distros(distros):
    """Raise ValueError unless every catalogue entry is complete, safe and unique."""
    seen = set()
    for entry in distros:
        for field in _DISTRO_FIELDS:
            if field not in entry:
                raise ValueError(f"distro {entry.get('id', '?')!r} is missing '{field}'")
        distro_id = entry["id"]
        if not isinstance(distro_id, str) or not _SAFE_PART.match(distro_id):
            raise ValueError(f"distro id {distro_id!r} is not safe in a file name")
        if distro_id in seen:
            raise ValueError(f"duplicate distro id {distro_id!r}")
        seen.add(distro_id)
        if entry["format"] not in FORMAT_EXTENSIONS:
            raise ValueError(f"distro {distro_id!r}: unknown package format {entry['format']!r}")
        arches = entry["arches"]
        if not isinstance(arches, list) or not arches or any(arch not in ARCHES for arch in arches):
            raise ValueError(f"distro {distro_id!r}: arches must be a non-empty list from {sorted(ARCHES)}")
        for field in ("depends", "server_depends"):
            deps = entry[field]
            # A bare string is iterable, so without the list check every
            # character of "libc6" would pass as a package name.
            if not isinstance(deps, list) or not all(isinstance(dep, str) and dep for dep in deps):
                raise ValueError(f"distro {distro_id!r}: '{field}' must be a list of package names")


def load_distros(path):
    """Read and validate packaging/linux/distros.json."""
    distros = json.loads(Path(path).read_text(encoding="utf-8"))["distros"]
    validate_distros(distros)
    return distros


def linux_matrix(distros):
    """Expand distro x architecture into one GitHub matrix entry per build."""
    validate_distros(distros)
    return [
        {
            "distro": entry["id"],
            "image": entry["image"],
            "format": entry["format"],
            "ext": FORMAT_EXTENSIONS[entry["format"]],
            "arch": arch,
            "runner": ARCHES[arch]["runner"],
            "install_cmd": entry["install_cmd"],
        }
        for entry in distros
        for arch in entry["arches"]
    ]


def asset_name(component, platform, arch, ext):
    """Stable release asset name: thewatcher-<component>-<platform>-<arch>.<ext>."""
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    for label, part in (("platform", platform), ("arch", arch), ("ext", ext)):
        if not _SAFE_PART.match(part):
            raise ValueError(f"{label} {part!r} is not safe in a file name")
    return f"thewatcher-{component}-{platform}-{arch}.{ext}"


def _sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def checksum_lines(paths):
    """`sha256sum`-format lines for the given files, sorted by name.

    The checksum file itself is never listed, so the output can be written next
    to the files it covers.
    """
    files = sorted((Path(p) for p in paths if Path(p).is_file() and Path(p).name != CHECKSUM_FILE), key=lambda p: p.name)
    return "".join(f"{_sha256(path)}  {path.name}\n" for path in files)


def stale_assets(existing, new):
    """Names on the release that the new build no longer produces."""
    return sorted(set(existing) - set(new))


def _join(directory, name):
    # POSIX-style join on purpose: the result is read by nfpm on a Linux runner.
    return f"{str(directory).rstrip('/' + chr(92))}/{name}"


def service_helper_path(component):
    """Where the Linux package of a component installs its setup helper."""
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    return f"{SERVICE_HELPER_DIR}/service-setup-{component}"


def _require_freebsd_component(component):
    """Refuses the components that have no FreeBSD package, saying why."""
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    if component not in FREEBSD_COMPONENTS:
        raise ValueError(
            f"there is no FreeBSD {component} package; the server supports Linux and Windows only "
            f"(FreeBSD packages: {list(FREEBSD_COMPONENTS)})"
        )


def freebsd_service_helper_path(component):
    """Where the FreeBSD package of a component installs its setup helper."""
    _require_freebsd_component(component)
    return f"{FREEBSD_SERVICE_HELPER_DIR}/service-setup-{component}"


def render_package_scripts(component, package_format, helper_path=None):
    """Maintainer scripts for one package: {nfpm script name: script text}.

    Every package manager calls its scripts differently, so each script only
    translates that into the three actions service-setup understands: install,
    upgrade and remove. They always run the helper and return its status, so a
    failure to create the user or the config is seen by the package manager.

    deb and rpm run one postinstall script for both a first install and an
    upgrade and say which through arguments ("configure <previous version>" and
    the instance count). apk and Arch run a separate script on upgrade.
    """
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    if package_format not in INIT_SYSTEMS:
        raise ValueError(f"unknown package format {package_format!r}; choose from {sorted(INIT_SYSTEMS)}")
    if helper_path is None:
        helper_path = service_helper_path(component)
    if not _SAFE_SHELL_PATH.fullmatch(helper_path):
        raise ValueError(f"helper path {helper_path!r} is not an absolute path that is safe in a shell script")

    call = f"{helper_path} {component}"
    if package_format == "deb":
        return {
            "postinstall": (
                "#!/bin/sh\n"
                "set -e\n"
                '# dpkg calls "postinst configure <previous version>"; the version is empty\n'
                "# on a first install.\n"
                'case "$1" in\n'
                "    configure)\n"
                '        if [ -z "${2:-}" ]; then\n'
                f"            {call} install\n"
                "        else\n"
                f"            {call} upgrade\n"
                "        fi\n"
                "        ;;\n"
                "esac\n"
                "exit 0\n"
            ),
            "preremove": (
                "#!/bin/sh\n"
                "set -e\n"
                '# "prerm upgrade" runs on the old version during an upgrade: leave the service\n'
                "# alone, the new package's postinst restarts it. \"prerm deconfigure\" is left\n"
                "# alone too: dpkg undoes it with \"postinst abort-deconfigure\", which does\n"
                "# nothing, so stopping the service here could leave it off for good.\n"
                'case "$1" in\n'
                "    remove)\n"
                f"        {call} remove\n"
                "        ;;\n"
                "esac\n"
                "exit 0\n"
            ),
        }
    if package_format == "rpm":
        return {
            "postinstall": (
                "#!/bin/sh\n"
                "# $1 is the number of copies of the package installed once this one is in\n"
                "# place: 1 for a first install, 2 or more for an upgrade.\n"
                'if [ "${1:-1}" -ge 2 ]; then\n'
                f"    {call} upgrade\n"
                "else\n"
                f"    {call} install\n"
                "fi\n"
            ),
            "preremove": (
                "#!/bin/sh\n"
                "# $1 is the number of copies left: 0 when the last one is erased, 1 while an\n"
                "# upgrade removes the old one (the new package's script restarts the service).\n"
                'if [ "${1:-}" = 0 ]; then\n'
                f"    {call} remove\n"
                "fi\n"
            ),
        }
    # apk and Arch: one script per event; the upgrade and removal hooks never
    # run together with a first install.
    return {
        "postinstall": f"#!/bin/sh\n{call} install\n",
        "postupgrade": f"#!/bin/sh\n{call} upgrade\n",
        "preremove": f"#!/bin/sh\n{call} remove\n",
    }


def write_package_scripts(component, package_format, out_dir):
    """Write render_package_scripts' output into out_dir as executable files."""
    scripts = render_package_scripts(component, package_format)
    directory = Path(out_dir)
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in scripts.items():
        path = directory / name
        # Written as bytes so a Windows host cannot turn the line endings into
        # CRLF, which breaks the interpreter line (Path.write_text(newline=)
        # needs Python 3.10, and Rocky 9 has 3.9).
        path.write_bytes(text.encode("utf-8"))
        path.chmod(0o755)
    return sorted(scripts)


def _service_contents(component, package_format, packaging_dir):
    """Files that make the package's service work: the setup helper and the
    unit (systemd) or init script (OpenRC) the format's distros use."""
    service = f"thewatcher-{component}"
    contents = [
        {
            "src": _join(packaging_dir, "service-setup.sh"),
            "dst": service_helper_path(component),
            "file_info": {"mode": 0o755},
        },
    ]
    if INIT_SYSTEMS[package_format] == "systemd":
        contents.append(
            {
                "src": _join(packaging_dir, f"systemd/{service}.service"),
                "dst": f"/usr/lib/systemd/system/{service}.service",
                "file_info": {"mode": 0o644},
            }
        )
    else:
        contents.append(
            {
                "src": _join(packaging_dir, f"openrc/{service}"),
                "dst": f"/etc/init.d/{service}",
                "file_info": {"mode": 0o755},
            }
        )
    return contents


def render_nfpm_config(
    component, distro, arch, version, release, stage_dir, dashboard_dir, license_file, packaging_dir, scripts_dir
):
    """nfpm configuration for one package, as JSON (valid YAML nfpm reads with -f).

    JSON rather than hand-written YAML so quoting is never ambiguous and tests
    can parse the result with the standard library. packaging_dir is
    packaging/linux (the helper, units and OpenRC scripts); scripts_dir holds the
    files write_package_scripts wrote for this component and format.
    """
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    if arch not in ARCHES:
        raise ValueError(f"unknown arch {arch!r}; choose from {sorted(ARCHES)}")
    package_format = distro["format"]
    if package_format not in INIT_SYSTEMS:
        raise ValueError(f"unknown package format {package_format!r}; choose from {sorted(INIT_SYSTEMS)}")

    binary = BINARY_NAMES[component]
    depends = list(distro["depends"])
    contents = [
        {"src": _join(stage_dir, binary), "dst": f"/usr/bin/{binary}"},
        {"src": str(license_file), "dst": f"/usr/share/doc/thewatcher-{component}/copyright"},
    ]
    contents += _service_contents(component, package_format, packaging_dir)
    if component == "server":
        # PostgreSQL support is linked dynamically on Linux (see scripts/release/linux-build.sh).
        depends += distro["server_depends"]
        contents.append({"src": str(dashboard_dir), "dst": "/usr/share/thewatcher/dashboard", "type": "tree"})

    if component == "agent":
        # The setup helper copies it to /etc when the install is given no server address (ADR-0025).
        contents.append(
            {
                "src": _join(packaging_dir, "TheWatcherAgent.conf"),
                "dst": "/usr/share/thewatcher-agent/TheWatcherAgent.conf",
                "file_info": {"mode": 0o644},
            }
        )

    config = {
        "name": f"thewatcher-{component}",
        "arch": ARCHES[arch]["nfpm"],
        "platform": "linux",
        "version": version,
        "release": str(release),
        "section": "admin",
        "priority": "optional",
        "maintainer": MAINTAINER,
        "vendor": VENDOR,
        "homepage": HOMEPAGE,
        "license": LICENSE_NAME,
        "description": DESCRIPTIONS[component],
        "depends": depends,
        "contents": contents,
        "scripts": {"postinstall": _join(scripts_dir, "postinstall"), "preremove": _join(scripts_dir, "preremove")},
    }
    if package_format in SEPARATE_UPGRADE_SCRIPT_FORMATS:
        # apk and pacman run this on upgrade instead of postinstall.
        config[package_format] = {"scripts": {"postupgrade": _join(scripts_dir, "postupgrade")}}
    return json.dumps(config, indent=2) + "\n"


def render_release_notes(version, sha, run_url, assets):
    """Markdown body for the rolling pre-release."""
    listing = "".join(f"- `{name}`\n" for name in assets)
    return (
        "# TheWatcher rolling release\n\n"
        "This is a **rolling pre-release**. It is rebuilt from `main` on every push, "
        "so it always holds the latest build and its assets are replaced each time.\n\n"
        f"- Version: `{version}`\n"
        f"- Commit: `{sha}`\n"
        f"- Build: {run_url}\n\n"
        "## Assets\n\n"
        f"{listing}\n"
        f"Verify a download with `sha256sum -c {CHECKSUM_FILE} --ignore-missing`.\n"
    )


def render_freebsd_scripts(component):
    """pkg scripts of a FreeBSD package: {script name: text}.

    post-install sets the service up and post-deinstall stops it. The helper
    decides from state (user, rc.conf) and not from which script called it,
    because pkg's order of old and new scripts during an upgrade differs between
    versions; see packaging/freebsd/service-setup.sh.

    The stop is in post-deinstall, not pre-deinstall, on purpose. pkg-script(5):
    an upgrade runs the new pre-install, the OLD pre-deinstall, replaces the files
    and runs the new post-install, and never the old post-deinstall. post-install
    cannot start the service again (pkg ends what a script leaves running), so a
    stop in pre-deinstall left every upgraded service down. A removal runs both.
    """
    _require_freebsd_component(component)
    call = f"{freebsd_service_helper_path(component)} {component}"
    return {
        # pkg ends every process a script leaves running, so the service cannot be
        # started from here: the helper only enables it and says how to start it.
        "post-install": f"#!/bin/sh\nTHEWATCHER_NO_START=1 {call} setup\n",
        "post-deinstall": _FREEBSD_STOP_SCRIPT.replace("@COMPONENT@", component).replace("@NAME@", component.capitalize()),
    }


# The files are gone by the time post-deinstall runs, so it can use neither the rc script nor
# the helper. It signals the supervisor that daemon(8) recorded in the pid file, which forwards
# SIGTERM to the service: what `service ... stop` sends. THEWATCHER_ROOT and
# THEWATCHER_STOP_WAIT (seconds, default 30) are for the tests.
_FREEBSD_STOP_SCRIPT = """#!/bin/sh
pidfile="${THEWATCHER_ROOT:-}/var/run/thewatcher_@COMPONENT@.pid"
[ -r "${pidfile}" ] || exit 0
pid=$(cat "${pidfile}")
case "${pid}" in '' | *[!0-9]*) exit 0 ;; esac
# A pid file left by a crash or a power cut can name an unrelated process that has the number now,
# even another service's daemon(8). daemon(8) retitles its own process (setproctitle) to
# "daemon: <the program it runs>[<child pid>] (daemon)", so the supervisor of this service is the one
# whose title names this service's binary, which another service's supervisor does not. Its original
# argument list, with the -P file, is not what ps shows for it.
[ "$(ps -o comm= -p "${pid}" 2>/dev/null)" = daemon ] || exit 0
case "$(ps -ww -o command= -p "${pid}" 2>/dev/null)" in
    "daemon: /usr/local/bin/TheWatcher@NAME@["*) ;;
    *) exit 0 ;;
esac
kill -TERM "${pid}" 2>/dev/null || exit 0
limit="${THEWATCHER_STOP_WAIT:-30}"
i=0
while kill -0 "${pid}" 2>/dev/null && [ "${i}" -lt "${limit}" ]; do
    sleep 1
    i=$((i + 1))
done
if kill -0 "${pid}" 2>/dev/null; then
    # Removing the package must not fail because of this, but the service is still running with its
    # files gone, and the rc script that could stop it is gone too.
    echo "thewatcher_@COMPONENT@: the service (supervisor pid ${pid}) did not stop within ${limit} seconds; stop it with: kill -TERM ${pid}" >&2
fi
exit 0
"""


def render_freebsd_manifest(component, version, release, stage_dir, abi):
    """FreeBSD +MANIFEST (JSON) for a package staged under stage_dir.

    `pkg create -M` is given every file with its sha256: the pkg-create(8) page
    documents no scan of the root directory, so the list is explicit.
    """
    _require_freebsd_component(component)
    root = Path(stage_dir)
    files = sorted(p for p in root.rglob("*") if p.is_file())
    if not files:
        raise ValueError(f"nothing staged under {stage_dir}")

    manifest = {
        "name": f"thewatcher-{component}",
        # FreeBSD orders versions as <version>_<port revision>; the build number is the revision.
        "version": f"{version}_{release}",
        "origin": f"sysutils/thewatcher-{component}",
        "comment": DESCRIPTIONS[component],
        "desc": DESCRIPTIONS[component],
        "maintainer": MAINTAINER,
        "www": HOMEPAGE,
        # Newer pkg reads `abi`; older pkg reads `arch`. Both carry the same value.
        "abi": abi,
        "arch": abi,
        "prefix": "/usr/local",
        "licenselogic": "single",
        "licenses": ["GPLv3"],
        "flatsize": sum(p.stat().st_size for p in files),
        "files": {"/" + p.relative_to(root).as_posix(): _sha256(p) for p in files},
        "scripts": render_freebsd_scripts(component),
    }
    return json.dumps(manifest, indent=2) + "\n"


# --- command line ---------------------------------------------------------


def _names_in(directory):
    return sorted(p.name for p in Path(directory).iterdir() if p.is_file())


def _cmd_version(args):
    print(read_project_version(Path(args.meson_build).read_text(encoding="utf-8")))


def _cmd_matrix(args):
    print(json.dumps({"include": linux_matrix(load_distros(args.catalogue))}, separators=(",", ":")))


def _cmd_nfpm_config(args):
    by_id = {d["id"]: d for d in load_distros(args.catalogue)}
    if args.distro not in by_id:
        raise ValueError(f"unknown distro {args.distro!r}; choose from {sorted(by_id)}")
    sys.stdout.write(
        render_nfpm_config(
            args.component, by_id[args.distro], args.arch, args.version, args.release,
            args.stage_dir, args.dashboard_dir, args.license_file, args.packaging_dir, args.scripts_dir,
        )
    )


def _cmd_package_scripts(args):
    write_package_scripts(args.component, args.format, args.out_dir)


def _cmd_asset_name(args):
    print(asset_name(args.component, args.platform, args.arch, args.ext))


def _cmd_checksums(args):
    sys.stdout.write(checksum_lines(sorted(Path(args.directory).iterdir())))


def _cmd_stale_assets(args):
    existing = [line.strip() for line in Path(args.existing).read_text(encoding="utf-8").splitlines() if line.strip()]
    for name in stale_assets(existing, _names_in(args.new_dir)):
        print(name)


def _cmd_notes(args):
    sys.stdout.write(render_release_notes(args.version, args.sha, args.run_url, _names_in(args.assets_dir)))


def _cmd_freebsd_manifest(args):
    sys.stdout.write(render_freebsd_manifest(args.component, args.version, args.release, args.stage_dir, args.abi))


def build_parser():
    parser = argparse.ArgumentParser(description="Rolling-release helper for TheWatcher.")
    commands = parser.add_subparsers(dest="command", required=True)

    def command(name, handler, *options, positional=()):
        sub = commands.add_parser(name)
        for arg in positional:
            sub.add_argument(arg)
        for option in options:
            sub.add_argument(f"--{option}", required=True)
        sub.set_defaults(handler=handler)

    command("version", _cmd_version, "meson-build")
    command("matrix", _cmd_matrix, "catalogue")
    command(
        "nfpm-config", _cmd_nfpm_config,
        "component", "distro", "arch", "version", "release", "stage-dir", "dashboard-dir", "license-file", "catalogue",
        "packaging-dir", "scripts-dir",
    )
    command("package-scripts", _cmd_package_scripts, "component", "format", "out-dir")
    command("asset-name", _cmd_asset_name, "component", "platform", "arch", "ext")
    command("checksums", _cmd_checksums, positional=("directory",))
    command("stale-assets", _cmd_stale_assets, "existing", "new-dir")
    command("notes", _cmd_notes, "version", "sha", "run-url", "assets-dir")
    command("freebsd-manifest", _cmd_freebsd_manifest, "component", "version", "release", "stage-dir", "abi")
    return parser


def main(argv=None):
    try:
        args = build_parser().parse_args(argv)
        args.handler(args)
        return 0
    except SystemExit as exc:
        # argparse exits 2 on bad usage (after printing to stderr) and 0 for --help.
        return exc.code if isinstance(exc.code, int) else 2
    except (ValueError, OSError, KeyError) as exc:
        print(f"release_tool: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
