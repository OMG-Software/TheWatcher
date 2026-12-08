#!/usr/bin/env python3
"""Check that built binaries report the project version.

Usage: check_binary_version.py <expected-version> <target> [<target> ...]

<target> is a fixed name; the script maps it to a path relative to the current
directory. No command-line value is ever used as a program path. Each binary is
run as `<binary> --version` and must exit 0 and print the expected version as a
whole word on its first line.

  agent                the Meson-built C++ agent, relative to the Meson build
                       root (a `meson test` sets that through `workdir`)
  rust-server-debug    rust/target/debug/TheWatcherServer
  rust-server-release  rust/target/release/TheWatcherServer
                       (the two Rust ones are relative to the rust/ directory,
                       so run the script with rust/ as the working directory)
"""
import pathlib
import re
import subprocess
import sys

# Working-directory-relative locations of the binaries. The server is the Rust
# one (rust/); the agent is still the one Meson builds.
TARGETS = {
    "agent": pathlib.Path("agent") / "TheWatcherAgent",
    "rust-server-debug": pathlib.Path("target") / "debug" / "TheWatcherServer",
    "rust-server-release": pathlib.Path("target") / "release" / "TheWatcherServer",
}
SUFFIX = ".exe" if sys.platform == "win32" else ""


def main(argv):
    if len(argv) < 3:
        print(__doc__, file=sys.stderr)
        return 2
    expected = argv[1]
    names = argv[2:]
    unknown = [name for name in names if name not in TARGETS]
    if unknown:
        print(f"unknown target(s) {unknown}; choose from {sorted(TARGETS)}", file=sys.stderr)
        return 2
    pattern = re.compile(r"(?<![\w.])" + re.escape(expected) + r"(?![\w.])")
    failed = False
    for name in names:
        binary = pathlib.Path.cwd() / (str(TARGETS[name]) + SUFFIX)
        # List form, no shell; the path comes from the constant table above.
        result = subprocess.run([str(binary), "--version"], capture_output=True, text=True, timeout=60, check=False)
        lines = result.stdout.splitlines()
        first = lines[0] if lines else ""
        ok = result.returncode == 0 and pattern.search(first) is not None
        print(f"{name} --version -> rc={result.returncode} {first!r}")
        if not ok:
            print(f"FAIL: expected exit 0 and version {expected} on the first line", file=sys.stderr)
            failed = True
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
