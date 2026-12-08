#!/usr/bin/env python3
"""Fail unless every file that carries a version agrees with meson.build.

meson.build is the single source of truth. Checked against it:
  dashboard/package.json, dashboard/package-lock.json (both occurrences),
  packaging/windows/TheWatcher.iss (default AppVersion), the newest released
  section of CHANGELOG.md, and the Rust workspace (agent and server):
  [workspace.package] version in rust/Cargo.toml and the `thewatcher`,
  `thewatcher-host`, `thewatcher-agent` and `thewatcher-server` entries of
  rust/Cargo.lock. The workspace crates inherit that one version, so a lock
  file that was not regenerated after a version bump is caught here.

Usage: check_version_consistency.py

The repository root is derived from this file's location, not from arguments.
The tests call main(root) with a scratch tree instead.
"""
import json
import pathlib
import re
import sys


def read(root, rel):
    return (root / rel).read_text(encoding="utf-8")


def read_or_empty(root, rel):
    """The file's text, or "" when it is absent, so a missing file is reported
    as a missing version (a FAIL line) rather than as a traceback."""
    try:
        return read(root, rel)
    except FileNotFoundError:
        return ""


def workspace_package_version(cargo_toml):
    """`version` from the [workspace.package] table of a Cargo.toml, or None.

    Regexes rather than tomllib, which Python 3.10 and older lack. The table
    runs to the next `[` header or the end of the file, so a `version` key in a
    later table is not read."""
    header = re.search(r"^\[workspace\.package\][ \t]*$", cargo_toml, re.M)
    if not header:
        return None
    rest = cargo_toml[header.end() :]
    next_header = re.search(r"^\[", rest, re.M)
    table = rest[: next_header.start()] if next_header else rest
    version = re.search(r'^version\s*=\s*"([^"]+)"', table, re.M)
    return version.group(1) if version else None


def locked_version(cargo_lock, package):
    """The version Cargo.lock records for the package with exactly this name, or None."""
    entry = re.search(r'^name = "' + re.escape(package) + r'"\nversion = "([^"]+)"', cargo_lock, re.M)
    return entry.group(1) if entry else None


def main(root=None):
    if root is None:
        root = pathlib.Path(__file__).resolve().parents[1]
    match = re.search(r"project\((?:[^)]*?)version:\s*'([^']+)'", read(root, "meson.build"), re.S)
    if not match:
        print("could not find the project version in meson.build", file=sys.stderr)
        return 2
    expected = match.group(1)
    found = {}

    package = json.loads(read(root, "dashboard/package.json"))
    found["dashboard/package.json"] = package.get("version")

    lock = json.loads(read(root, "dashboard/package-lock.json"))
    found["dashboard/package-lock.json (version)"] = lock.get("version")
    found["dashboard/package-lock.json (packages[''])"] = lock.get("packages", {}).get("", {}).get("version")

    iss_text = read(root, "packaging/windows/TheWatcher.iss")
    default = re.search(r'#define\s+AppVersion\s+"([^"]+)"', iss_text)
    found["packaging/windows/TheWatcher.iss"] = default.group(1) if default else None

    changelog = re.search(r"^## \[(\d+\.\d+\.\d+)\]", read(root, "CHANGELOG.md"), re.M)
    found["CHANGELOG.md (newest section)"] = changelog.group(1) if changelog else None

    found["rust/Cargo.toml"] = workspace_package_version(read_or_empty(root, "rust/Cargo.toml"))
    lock_text = read_or_empty(root, "rust/Cargo.lock")
    for package in ("thewatcher", "thewatcher-host", "thewatcher-agent", "thewatcher-server"):
        found[f"rust/Cargo.lock ({package})"] = locked_version(lock_text, package)

    bad = {name: value for name, value in found.items() if value != expected}
    for name, value in found.items():
        print(f"{'ok  ' if name not in bad else 'FAIL'} {name}: {value}")
    if bad:
        print(f"meson.build says {expected}; update the files above to match.", file=sys.stderr)
        return 1
    print(f"all versions match meson.build ({expected})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
