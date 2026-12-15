#!/usr/bin/env python3
"""Behavioural test of `--init-config` on the built agent and server.

Package scripts and the Windows installers call `--init-config` to create the
first config, and call it again on every upgrade. This runs the real binaries
in a temporary directory and checks, in GIVEN / WHEN / THEN form:

  * a missing config is created with the packaging defaults;
  * a new server config gets the built-in admin's first password beside it,
    unless its database exists, and the password is never printed (ADR-0016);
  * a new server config has no enrollment token: each tenant's is in the
    database, and `--print-enrollment-token` creates no database (ADR-0021);
  * an existing config is left byte for byte unchanged;
  * bad input is refused and nothing is written.

Usage: check_init_config.py [<target> ...]

A target is a fixed name; with none, the Meson-built C++ agent is checked:

  agent                relative to the Meson build root (a `meson test` sets
                       that through `workdir`)
  rust-server-debug    target/debug/TheWatcherServer
  rust-server-release  target/release/TheWatcherServer
                       (Cargo's output, relative to the repository root:
                       run the script from there)

Binaries are resolved from a fixed table relative to the current directory.
Nothing from the command line is used as a program path.
"""
import os
import pathlib
import re
import subprocess
import sys
import tempfile

TARGETS = {
    "agent": pathlib.Path("agent") / "TheWatcherAgent",
    "rust-server-debug": pathlib.Path("target") / "debug" / "TheWatcherServer",
    "rust-server-release": pathlib.Path("target") / "release" / "TheWatcherServer",
}
# The server scenarios run against whichever Rust server target is named.
SERVER_TARGETS = ("rust-server-debug", "rust-server-release")
SUFFIX = ".exe" if sys.platform == "win32" else ""
SERVER_CONF = "TheWatcherServer.conf"
AGENT_CONF = "TheWatcherAgent.conf"
# The built-in admin's first password (ADR-0016): six groups of four from an
# alphabet without the look-alike l and o, written beside a new server config.
INITIAL_PASSWORD_FILE = "initial-admin-password.txt"
INITIAL_PASSWORD_FORM = re.compile(r"[a-km-np-z2-9]{4}(?:-[a-km-np-z2-9]{4}){5}")

failures = []
server_target = None


def check(condition, message):
    """Record a failed expectation and keep going so one run shows them all."""
    print(("ok   " if condition else "FAIL ") + message)
    if not condition:
        failures.append(message)


def run(name, *args):
    # The server scenarios say "server"; it is the Rust target that was named.
    name = server_target if name == "server" else name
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
        check("ENROLLMENT_TOKEN" not in found,
              "server: no ENROLLMENT_TOKEN is written: each tenant's is in the database (ADR-0021)")
        check(len(found.get("SERVER_PUBLIC_KEY", "")) == 40 and len(found.get("SERVER_SECRET_KEY", "")) == 40,
              "server: a CURVE key pair was generated")
        check(sorted(p.name for p in config.parent.iterdir()) == sorted([SERVER_CONF, INITIAL_PASSWORD_FILE]),
              "server: nothing but the config and the first password was written (no log file)")

        # AND --print-enrollment-token, before any server has set the database up, fails
        # with nothing on stdout and creates no database: the token is made with it.
        before_print = sorted(p.name for p in config.parent.iterdir())
        printed = run("server", "--print-enrollment-token", "--config", str(config))
        check(printed.returncode != 0 and printed.stdout == "",
              f"server: --print-enrollment-token fails before the database exists (rc={printed.returncode}, "
              f"stdout={printed.stdout.strip()!r})")
        check(sorted(p.name for p in config.parent.iterdir()) == before_print,
              "server: --print-enrollment-token created nothing")

    # AND the built-in admin's first password is beside it, in its generated form, named
    # on stdout but never printed: the installers show it themselves.
    password_file = config.parent / INITIAL_PASSWORD_FILE
    check(password_file.is_file(), "server: the first admin password was written beside the config")
    if password_file.is_file():
        password = password_file.read_text(encoding="utf-8").strip()
        check(INITIAL_PASSWORD_FORM.fullmatch(password) is not None,
              "server: the first admin password has the generated form")
        check(password not in result.stdout + result.stderr, "server: the first admin password is not printed")
        check(INITIAL_PASSWORD_FILE in result.stdout, "server: the output names the first admin password's file")
        if os.name == "posix":
            check(password_file.stat().st_mode & 0o077 == 0, "server: only the owner can read the first admin password")

    if config.is_file():
        # GIVEN that config WHEN --init-config runs again THEN it is untouched, and so is
        # the first password: only a new config gets one.
        before = config.read_bytes()
        password_before = password_file.read_bytes() if password_file.is_file() else None
        again = run("server", "--init-config", "--config", str(config))
        check(again.returncode == 0, "server: --init-config on an existing config exits 0")
        check(config.read_bytes() == before, "server: an existing config is byte for byte unchanged")
        check((password_file.read_bytes() if password_file.is_file() else None) == password_before,
              "server: the first admin password is left alone when the config exists")

    # GIVEN a database that already exists WHEN --init-config creates a config for it
    # THEN no password is written: its accounts keep theirs.
    existing = root / "server-existing-db" / SERVER_CONF
    existing_db = root / "server-existing-db-data" / "thewatcher.db"
    existing_db.parent.mkdir(parents=True)
    existing_db.write_bytes(b"SQLite format 3\x00")
    result = run("server", "--init-config", "--config", str(existing), "--db-path", str(existing_db))
    check(result.returncode == 0 and existing.is_file(),
          f"server: --init-config creates a config for an existing database (rc={result.returncode}, "
          f"stderr={result.stderr.strip()!r})")
    check(not (existing.parent / INITIAL_PASSWORD_FILE).exists(),
          "server: no first admin password is written when the database exists")

    # GIVEN an empty file at the database path THEN it is a new database (SQLite makes one in
    # it), so a first password is written.
    empty = root / "server-empty-db" / SERVER_CONF
    empty_db = root / "server-empty-db-data" / "thewatcher.db"
    empty_db.parent.mkdir(parents=True)
    empty_db.write_bytes(b"")
    result = run("server", "--init-config", "--config", str(empty), "--db-path", str(empty_db))
    check(result.returncode == 0 and (empty.parent / INITIAL_PASSWORD_FILE).is_file(),
          "server: an empty database file gets a first admin password")

    # GIVEN a directory at the database path THEN it is refused and nothing is written: no
    # database can be there.
    directory = root / "server-directory-db" / SERVER_CONF
    directory_db = root / "server-directory-db-data" / "thewatcher.db"
    directory_db.mkdir(parents=True)
    result = run("server", "--init-config", "--config", str(directory), "--db-path", str(directory_db))
    check(result.returncode != 0 and not directory.exists()
          and not (directory.parent / INITIAL_PASSWORD_FILE).exists(),
          "server: a --db-path that is a directory is refused and nothing is written")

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
    as in the C++ common_tests/private_directory_test.cpp.
    """
    if sys.platform == "win32":
        return os.environ.get("PROGRAMDATA")
    return None


def main(argv):
    global server_target
    names = argv[1:] or ["agent"]
    unknown = [name for name in names if name not in TARGETS]
    if unknown:
        print(f"unknown target(s) {unknown}; choose from {sorted(TARGETS)}", file=sys.stderr)
        return 2
    servers = [name for name in names if name in SERVER_TARGETS]
    if len(servers) > 1:
        print("name at most one Rust server target", file=sys.stderr)
        return 2
    server_target = servers[0] if servers else None
    with tempfile.TemporaryDirectory(prefix="thewatcher-init-", dir=scratch_base()) as tmp:
        root = pathlib.Path(tmp)
        if server_target:
            server_scenarios(root)
        if "agent" in names:
            agent_scenarios(root)
    if failures:
        print(f"\n{len(failures)} expectation(s) failed", file=sys.stderr)
        return 1
    print("\nall --init-config expectations hold")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
