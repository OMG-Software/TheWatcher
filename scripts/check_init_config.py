#!/usr/bin/env python3
"""Behavioural test of `--init-config` on the built server and agent.

Package scripts and the Windows installers call `--init-config` to create the
first config, and call it again on every upgrade. This runs the real binaries
in a temporary directory and checks, in GIVEN / WHEN / THEN form:

  * a missing config is created with the packaging defaults;
  * an existing config is left byte for byte unchanged;
  * bad input is refused and nothing is written.

Usage: check_init_config.py          (run from the build root, as a `meson test`)

Binaries are resolved from a fixed table relative to the current directory,
which Meson sets to the build root through `workdir`. Nothing from the command
line is used as a program path.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

TARGETS = {
    "server": pathlib.Path("server") / "TheWatcherServer",
    "agent": pathlib.Path("agent") / "TheWatcherAgent",
}
SUFFIX = ".exe" if sys.platform == "win32" else ""
SERVER_CONF = "TheWatcherServer.conf"
AGENT_CONF = "TheWatcherAgent.conf"

failures = []


def check(condition, message):
    """Record a failed expectation and keep going so one run shows them all."""
    print(("ok   " if condition else "FAIL ") + message)
    if not condition:
        failures.append(message)


def run(name, *args):
    binary = pathlib.Path.cwd() / (str(TARGETS[name]) + SUFFIX)
    # List form, no shell; the program path comes from the constant table.
    return subprocess.run([str(binary), *args], capture_output=True, text=True, timeout=60, check=False)


def values(path):
    """KEY=VALUE lines of a config file as a dict."""
    found = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, _, value = line.partition("=")
            found[key.strip()] = value.strip()
    return found


def server_scenarios(root):
    config = root / "server" / SERVER_CONF

    # GIVEN no server config WHEN --init-config THEN a secure config is created.
    result = run("server", "--init-config", "--config", str(config))
    check(result.returncode == 0, f"server: --init-config exits 0 (rc={result.returncode}, stderr={result.stderr.strip()!r})")
    check(config.is_file(), "server: the config file was created")
    if config.is_file():
        found = values(config)
        check(found.get("API_HOST") == "127.0.0.1", "server: the API listens on loopback only")
        check(re.fullmatch(r"[0-9a-f]{48}", found.get("ENROLLMENT_TOKEN", "")) is not None,
              "server: a 48 character hex ENROLLMENT_TOKEN was generated")
        check(len(found.get("SERVER_PUBLIC_KEY", "")) == 40 and len(found.get("SERVER_SECRET_KEY", "")) == 40,
              "server: a CURVE key pair was generated")
        check([p.name for p in config.parent.iterdir()] == [SERVER_CONF],
              "server: nothing but the config was written (no log file)")
        # The token must not appear on stdout/stderr: package managers log both.
        check(found.get("ENROLLMENT_TOKEN", "x") not in result.stdout + result.stderr,
              "server: the token is not printed")

        # GIVEN that config WHEN --init-config runs again THEN it is untouched.
        before = config.read_bytes()
        again = run("server", "--init-config", "--config", str(config))
        check(again.returncode == 0, "server: --init-config on an existing config exits 0")
        check(config.read_bytes() == before, "server: an existing config is byte for byte unchanged")

    # GIVEN a database path WHEN --init-config THEN the config points at it, so
    # the database is not left in the config directory.
    with_db = root / "server-db" / SERVER_CONF
    database = root / "server-db-data" / "thewatcher.db"
    result = run("server", "--init-config", "--config", str(with_db), "--db-path", str(database))
    check(result.returncode == 0 and with_db.is_file(),
          f"server: --init-config --db-path creates the config (rc={result.returncode}, stderr={result.stderr.strip()!r})")
    if with_db.is_file():
        check(pathlib.Path(values(with_db).get("DB_PATH", "")) == database, "server: DB_PATH is the given database path")

    # GIVEN a relative database path WHEN --init-config THEN it is refused.
    relative = root / "server-relative-db" / SERVER_CONF
    result = run("server", "--init-config", "--config", str(relative), "--db-path", "data/thewatcher.db")
    check(result.returncode != 0 and not relative.exists(),
          "server: a relative --db-path is refused and nothing is written")

    # GIVEN --db-path without --init-config THEN it is refused rather than ignored.
    result = run("server", "--db-path", str(database))
    check(result.returncode != 0, "server: --db-path without --init-config is refused")


def agent_scenarios(root):
    config = root / "agent" / AGENT_CONF

    # GIVEN no agent config WHEN --init-config with a host and token THEN created.
    result = run("agent", "--init-config", "--config", str(config),
                 "--server-host", "monitor.example.internal", "--enrollment-token", "abc123")
    check(result.returncode == 0, f"agent: --init-config exits 0 (rc={result.returncode}, stderr={result.stderr.strip()!r})")
    check(config.is_file(), "agent: the config file was created")
    if config.is_file():
        found = values(config)
        check(found.get("THEWATCHER_SERVER") == "monitor.example.internal", "agent: THEWATCHER_SERVER is the given host")
        check(found.get("ENROLLMENT_TOKEN") == "abc123", "agent: ENROLLMENT_TOKEN is the given token")
        check(bool(found.get("AGENT_ID")) and len(found.get("AGENT_SECRET_KEY", "")) == 40,
              "agent: an identity and CURVE key pair were generated")
        check([p.name for p in config.parent.iterdir()] == [AGENT_CONF],
              "agent: nothing but the config was written (no log file)")

        # GIVEN that config WHEN --init-config runs with other values THEN untouched.
        before = config.read_bytes()
        again = run("agent", "--init-config", "--config", str(config), "--server-host", "other.example.internal")
        check(again.returncode == 0, "agent: --init-config on an existing config exits 0")
        check(config.read_bytes() == before, "agent: an existing config is byte for byte unchanged")

    # GIVEN no --server-host WHEN --init-config THEN it is refused: a default of
    # 127.0.0.1 would leave an agent that looks configured and monitors nothing.
    missing = root / "agent-no-host" / AGENT_CONF
    result = run("agent", "--init-config", "--config", str(missing))
    check(result.returncode != 0 and not missing.exists(), "agent: --init-config without --server-host fails and writes nothing")

    # GIVEN a host or token with a line break WHEN --init-config THEN refused,
    # because the line break would start a new KEY=VALUE line in the file.
    for label, args in (
        ("host", ["--server-host", "evil.example\nENROLLMENT_TOKEN=x"]),
        ("token", ["--server-host", "monitor.example.internal", "--enrollment-token", "a\nALLOW_INSECURE=1"]),
    ):
        injected = root / f"agent-injected-{label}" / AGENT_CONF
        result = run("agent", "--init-config", "--config", str(injected), *args)
        check(result.returncode != 0 and not injected.exists(), f"agent: a line break in the {label} is refused and nothing is written")


def scratch_base():
    """A directory whose every ancestor the server accepts as private.

    The server refuses a config under a directory that other users can replace
    (ensure_private_directory), and a user's %TEMP% often grants that to other
    accounts. C:\\ProgramData passes on Windows; on POSIX the system temp
    directory is a root-owned sticky directory and the child is created 0700,
    as in common_tests/private_directory_test.cpp.
    """
    if sys.platform == "win32":
        return os.environ.get("PROGRAMDATA")
    return None


def main():
    with tempfile.TemporaryDirectory(prefix="thewatcher-init-", dir=scratch_base()) as tmp:
        root = pathlib.Path(tmp)
        server_scenarios(root)
        agent_scenarios(root)
    if failures:
        print(f"\n{len(failures)} expectation(s) failed", file=sys.stderr)
        return 1
    print("\nall --init-config expectations hold")
    return 0


if __name__ == "__main__":
    sys.exit(main())
