#!/usr/bin/env python3
"""Helpers for the rolling `latest` release (see docs/releases.md).

The release workflow (.github/workflows/release.yml) keeps its YAML thin and
calls this file for everything that can be tested without a CI runner:

  version           print the project version from meson.build
  matrix            print the Linux build matrix as {"include": [...]} JSON
  nfpm-config       print the nfpm package configuration for one package
  asset-name        print a release asset's file name
  checksums         print SHA256SUMS lines for every file in a directory
  stale-assets      print release assets the new build no longer produces
  notes             print the release notes (Markdown)
  freebsd-manifest  print the FreeBSD +MANIFEST for one staged package

Standard library only. Paths given on the command line are read, never run.
Exit status: 0 on success, 2 on invalid input (message on stderr).
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

# Release components. "installer" is the Windows setup program that bundles both.
COMPONENTS = ("server", "agent")
ASSET_COMPONENTS = COMPONENTS + ("installer",)

# Package format -> file extension of the package nfpm writes.
FORMAT_EXTENSIONS = {"deb": "deb", "rpm": "rpm", "apk": "apk", "archlinux": "pkg.tar.zst"}

# CPU architecture -> GitHub runner that builds it natively, and nfpm's name for it.
ARCHES = {
    "x86_64": {"runner": "ubuntu-24.04", "nfpm": "amd64"},
    "aarch64": {"runner": "ubuntu-24.04-arm", "nfpm": "arm64"},
}

BINARY_NAMES = {"server": "TheWatcherServer", "agent": "TheWatcherAgent"}
CHECKSUM_FILE = "SHA256SUMS"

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
    if component not in ASSET_COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(ASSET_COMPONENTS)}")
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


def render_nfpm_config(component, distro, arch, version, release, stage_dir, dashboard_dir, license_file):
    """nfpm configuration for one package, as JSON (valid YAML nfpm reads with -f).

    JSON rather than hand-written YAML so quoting is never ambiguous and tests
    can parse the result with the standard library.
    """
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
    if arch not in ARCHES:
        raise ValueError(f"unknown arch {arch!r}; choose from {sorted(ARCHES)}")

    binary = BINARY_NAMES[component]
    depends = list(distro["depends"])
    contents = [
        {"src": _join(stage_dir, binary), "dst": f"/usr/bin/{binary}"},
        {"src": str(license_file), "dst": f"/usr/share/doc/thewatcher-{component}/copyright"},
    ]
    if component == "server":
        # PostgreSQL support is linked dynamically on Linux (see scripts/release/linux-build.sh).
        depends += distro["server_depends"]
        contents.append({"src": str(dashboard_dir), "dst": "/usr/share/thewatcher/dashboard", "type": "tree"})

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
    }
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


def render_freebsd_manifest(component, version, release, stage_dir, abi):
    """FreeBSD +MANIFEST (JSON) for a package staged under stage_dir.

    `pkg create -M` is given every file with its sha256: the pkg-create(8) page
    documents no scan of the root directory, so the list is explicit.
    """
    if component not in COMPONENTS:
        raise ValueError(f"unknown component {component!r}; choose from {list(COMPONENTS)}")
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
            args.stage_dir, args.dashboard_dir, args.license_file,
        )
    )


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
    )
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
