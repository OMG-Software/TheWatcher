#!/usr/bin/env python3
"""Behaviour tests for packaging/linux/service-setup.sh.

The helper runs from the maintainer scripts of every Linux package and sets the
installed component up as a service (user, directories, config, enable, start,
firewall). These tests run it against a fake root directory with stand-in
commands on PATH, so nothing on the machine is touched: no user is created, no
service is started and no firewall rule is added. Each test is one
GIVEN / WHEN / THEN case.

Run directly (python3 scripts/release/service_setup_test.py) or through
`meson test --suite release`.
"""

import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
HELPER = REPO_ROOT / "packaging" / "linux" / "service-setup.sh"
AGENT_TEMPLATE = REPO_ROOT / "packaging" / "linux" / "TheWatcherAgent.conf"

# Needs a POSIX shell. Linux and FreeBSD always have one; on Windows opt in with
# Git Bash, as for release_tool_test.py.
needs_posix_shell = unittest.skipIf(
    sys.platform == "win32" and not os.environ.get("RELEASE_TOOL_SHELL_TESTS"),
    "needs a POSIX shell; set RELEASE_TOOL_SHELL_TESTS=1 to run with Git Bash",
)

# Stand-ins for the commands the helper calls. Every call is logged to
# $CALL_LOG as "<command> <arguments>". State lives in files under $STATE so a
# later command sees what an earlier one did, as on a real host.
STUBS = {
    # A user exists once useradd or adduser has created it.
    "id": '[ -e "$STATE/users/$1" ]',
    # Like the real useradd, --user-group fails when the group exists and makes it when not.
    "useradd": """
for last; do :; done
case " $* " in
  *" --user-group "*)
    [ ! -e "$STATE/groups/$last" ] || { echo "useradd: group $last exists - if you want to add this user to that group, use -g." >&2; exit 9; }
    mkdir -p "$STATE/groups"; : > "$STATE/groups/$last" ;;
esac
mkdir -p "$STATE/users"; : > "$STATE/users/$last"
""",
    "adduser": 'for last; do :; done; mkdir -p "$STATE/users"; : > "$STATE/users/$last"',
    # Like the real addgroup, adding a group that exists is an error.
    "addgroup": """
for last; do :; done
[ ! -e "$STATE/groups/$last" ] || { echo "addgroup: group '$last' in use" >&2; exit 1; }
mkdir -p "$STATE/groups"; : > "$STATE/groups/$last"
""",
    "getent": '[ "$1" = group ] && [ -e "$STATE/groups/$2" ]',
    "restorecon": "exit 0",
    # FAIL_HANDOVER makes only the recursive hand-over to the service user fail.
    # FAIL_HANDBACK makes only that of a single directory fail.
    "chown": """
case "$*" in
  -R*) [ -z "${FAIL_HANDOVER:-}" ] || exit 1 ;;
  root:*) ;;
  *) [ -z "${FAIL_HANDBACK:-}" ] || exit 1 ;;
esac
exit 0
""",
    "systemctl": """
for last; do :; done
case "$1" in
  is-active) [ -e "$STATE/active/$last" ] ;;
  start|restart)
    [ -z "${FAIL_START:-}" ] || exit 1
    mkdir -p "$STATE/active"; : > "$STATE/active/$last" ;;
  stop|disable) rm -f "$STATE/active/$last" ;;
  *) exit 0 ;;
esac
""",
    # Like the real one, it says nothing of note when the policy denies the action, or
    # when a disabled unit (DISABLED) is not running and so is not started.
    "deb-systemd-invoke": """
for last; do :; done
[ -z "${POLICY_DENIES:-}" ] || exit 0
[ -z "${DISABLED:-}" ] || [ -e "$STATE/active/$last" ] || exit 0
[ "$1" != stop ] || { rm -f "$STATE/active/$last"; exit 0; }
[ -z "${FAIL_START:-}" ] || exit 1
mkdir -p "$STATE/active"; : > "$STATE/active/$last"
""",
    "rc-update": "exit 0",
    "rc-service": """
svc="$1"
case "$2" in
  status) [ -e "$STATE/active/$svc" ] ;;
  start|restart)
    [ -z "${FAIL_START:-}" ] || exit 1
    mkdir -p "$STATE/active"; : > "$STATE/active/$svc" ;;
  stop) rm -f "$STATE/active/$svc" ;;
  *) exit 0 ;;
esac
""",
    "ufw": """
case "$1" in
  status) echo "Status: ${UFW_STATE:-inactive}"; [ -z "${UFW_RULES:-}" ] || echo "${UFW_RULES}" ;;
  *) exit 0 ;;
esac
""",
    "firewall-cmd": """
# FW_ZONE is the default zone; FW_PERM_HAS and FW_RUN_HAS list ports ("5555/tcp") that are
# already open in the permanent and the running configuration. FAIL_PERMANENT and FAIL_RUNTIME
# refuse to add or remove a port in that configuration.
case "$*" in
  *--query-port=*)
    [ -z "${FW_QUERY_FAIL:-}" ] || exit 252
    case "$*" in *--permanent*) [ -z "${FW_PERM_QUERY_FAIL:-}" ] || exit 252 ;; esac
    all="$*"; port="${all##*--query-port=}"; port="${port%% *}"
    case "$*" in *--permanent*) has="${FW_PERM_HAS:-}" ;; *) has="${FW_RUN_HAS:-}" ;; esac
    case " $has " in *" $port "*) exit 0 ;; *) exit 1 ;; esac ;;
  *--get-default-zone*) [ -z "${FW_ZONE_FAIL:-}" ] || exit 1; echo "${FW_ZONE:-public}"; exit 0 ;;
esac
case "$1" in
  --state) [ "${FIREWALLD_STATE:-not running}" = running ] && echo running || { echo "not running"; exit 252; } ;;
  --permanent) case "$*" in *--add-port*|*--remove-port*) [ -z "${FAIL_PERMANENT:-}" ] || exit 1 ;; esac ;;
  --zone=*) case "$*" in *--add-port*|*--remove-port*) [ -z "${FAIL_RUNTIME:-}" ] || exit 1 ;; esac ;;
  *) exit 0 ;;
esac
""",
}

# Stand-in for the installed binaries. Like the real --init-config it writes
# the config only when none exists, and never touches an existing one. Like the
# real server's, a new config gets the built-in admin's first password beside
# it, a new one each time, unless the database it names exists (ADR-0016). The
# database path is the real one, so it is looked up under THEWATCHER_ROOT.
FAKE_BINARY = """#!/bin/sh
echo "$(basename "$0") $*" >> "$CALL_LOG"
[ -z "${FAIL_INIT:-}" ] || { echo "cannot create the config" >&2; exit 1; }
[ "$1" = "--init-config" ] || exit 0
shift
conf=""
db=""
while [ $# -gt 0 ]; do
  [ "$1" = "--config" ] && conf="$2"
  [ "$1" = "--db-path" ] && db="$2"
  shift
done
[ ! -e "$conf" ] || exit 0
mkdir -p "$(dirname "$conf")"
echo "created by --init-config" > "$conf"
[ "$(basename "$0")" = TheWatcherServer ] || exit 0
[ -n "$db" ] && [ -f "$THEWATCHER_ROOT$db" ] && [ -s "$THEWATCHER_ROOT$db" ] && exit 0
echo "first-$$-$(od -An -N4 -tx4 /dev/urandom | tr -d ' ')" > "$(dirname "$conf")/initial-admin-password.txt"
"""


def write_script(path, body):
    path.parent.mkdir(parents=True, exist_ok=True)
    text = body if body.startswith("#!") else "#!/bin/sh\n" + body
    path.write_bytes((text.replace("\r\n", "\n")).encode("utf-8"))
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


class FakeHost:
    """A root directory laid out like a host the package was just unpacked on."""

    def __init__(self, flavour="systemd", running=True):
        self.dir = Path(tempfile.mkdtemp(prefix="thewatcher-setup-"))
        self.root = self.dir / "root"
        self.state = self.dir / "state"
        self.stubs = self.dir / "stubs"
        self.call_log = self.dir / "calls.log"
        self.call_log.write_text("", encoding="utf-8")
        self.env_extra = {}

        # The package ships one service definition, chosen by its format.
        for component in ("server", "agent"):
            service = f"thewatcher-{component}"
            write_script(self.root / "usr/bin" / f"TheWatcher{component.capitalize()}", FAKE_BINARY)
            if flavour == "systemd":
                (self.root / "usr/lib/systemd/system").mkdir(parents=True, exist_ok=True)
                (self.root / f"usr/lib/systemd/system/{service}.service").write_text("[Unit]\n", encoding="utf-8")
            elif flavour == "openrc":
                write_script(self.root / "etc/init.d" / service, "exit 0")
        template = self.root / "usr/share/thewatcher-agent/TheWatcherAgent.conf"
        template.parent.mkdir(parents=True)
        shutil.copy(AGENT_TEMPLATE, template)
        if running:
            run_dir = "run/systemd/system" if flavour == "systemd" else "run/openrc"
            (self.root / run_dir).mkdir(parents=True, exist_ok=True)

        for name, body in STUBS.items():
            write_script(self.stubs / name, f'echo "{name} $*" >> "$CALL_LOG"\n{body}')

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def add_user(self, name):
        (self.state / "users").mkdir(parents=True, exist_ok=True)
        (self.state / "users" / name).write_text("", encoding="utf-8")

    def add_group(self, name):
        (self.state / "groups").mkdir(parents=True, exist_ok=True)
        (self.state / "groups" / name).write_text("", encoding="utf-8")

    def mark_active(self, service):
        (self.state / "active").mkdir(parents=True, exist_ok=True)
        (self.state / "active" / service).write_text("", encoding="utf-8")

    def add_config(self, directory, name, text="edited by the administrator\n"):
        path = self.root / directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run(self, component, action, cwd=None, **env):
        environment = dict(os.environ)
        # The caller's own settings must not leak into the helper.
        for name in ("THEWATCHER_SERVER", "ENROLLMENT_TOKEN"):
            environment.pop(name, None)
        environment.update(
            {
                "PATH": str(self.stubs) + os.pathsep + environment["PATH"],
                "THEWATCHER_ROOT": str(self.root),
                "STATE": str(self.state),
                "CALL_LOG": str(self.call_log),
            }
        )
        environment.update(self.env_extra)
        environment.update(env)
        return subprocess.run(
            ["sh", str(HELPER), component, action],
            capture_output=True, text=True, env=environment, cwd=cwd, timeout=60, check=False,
        )

    def calls(self):
        # Forward slashes throughout, so a Windows path from Git Bash compares like a POSIX one.
        return self.call_log.read_text(encoding="utf-8").replace(chr(92), "/").splitlines()

    def called(self, prefix):
        """True when a logged call starts with prefix (a command and its leading arguments)."""
        prefix = prefix.replace(chr(92), "/")
        return any(line == prefix or line.startswith(prefix + " ") for line in self.calls())

    def calls_to(self, command):
        return [line for line in self.calls() if line.split(" ", 1)[0] == command]


class HostCase(unittest.TestCase):
    flavour = "systemd"
    running = True

    def setUp(self):
        self.host = FakeHost(self.flavour, self.running)
        self.addCleanup(self.host.cleanup)


@needs_posix_shell
class GivenAServerPackageJustInstalledOnASystemdHost(HostCase):
    def test_when_it_is_installed_then_a_system_user_is_created_for_the_service(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        user_calls = self.host.calls_to("useradd")
        self.assertEqual(len(user_calls), 1)
        self.assertIn("--system", user_calls[0])
        self.assertIn("thewatcher", user_calls[0].split())

    def test_when_it_is_installed_then_the_config_is_created_by_the_binary_with_init_config(self):
        self.host.run("server", "install")
        conf = self.host.root / "etc/thewatcher/TheWatcherServer.conf"
        self.assertTrue(conf.is_file())
        self.assertTrue(
            self.host.called(f"TheWatcherServer --init-config --config {conf} --db-path /var/lib/thewatcher/thewatcher.db"),
            self.host.calls(),
        )

    def test_when_it_is_installed_then_the_database_goes_in_the_data_directory_not_the_config_directory(self):
        self.host.run("server", "install")
        init_call = next(c for c in self.host.calls() if "--init-config" in c)
        self.assertIn("--db-path /var/lib/thewatcher/thewatcher.db", init_call)
        self.assertNotIn("etc/thewatcher/thewatcher.db", init_call)

    def test_when_it_is_installed_then_the_config_and_data_directories_belong_to_the_service_user(self):
        self.host.run("server", "install")
        chowns = self.host.calls_to("chown")
        self.assertTrue(any("thewatcher:thewatcher" in c and "etc/thewatcher" in c for c in chowns), chowns)
        self.assertTrue(any("thewatcher:thewatcher" in c and "var/lib/thewatcher" in c for c in chowns), chowns)

    @unittest.skipIf(os.name != "posix", "file modes are only meaningful on POSIX")
    def test_when_it_is_installed_then_the_config_directory_is_private(self):
        self.host.run("server", "install")
        mode = stat.S_IMODE((self.host.root / "etc/thewatcher").stat().st_mode)
        self.assertEqual(mode, 0o700)

    def test_when_it_is_installed_then_the_service_is_enabled_and_started(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())
        self.assertTrue(self.host.called("systemctl start thewatcher-server"), self.host.calls())

    def test_when_it_is_installed_then_the_agent_ports_are_not_opened_without_a_firewall(self):
        self.host.run("server", "install")
        self.assertFalse(self.host.called("ufw allow"))
        self.assertFalse(self.host.called("firewall-cmd --permanent"))

    def test_when_the_install_runs_twice_then_the_user_and_config_are_not_created_again(self):
        self.host.run("server", "install")
        before = (self.host.root / "etc/thewatcher/TheWatcherServer.conf").read_text(encoding="utf-8")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.host.calls_to("useradd")), 1)
        self.assertEqual(len([c for c in self.host.calls() if "--init-config" in c]), 1)
        self.assertEqual((self.host.root / "etc/thewatcher/TheWatcherServer.conf").read_text(encoding="utf-8"), before)


@needs_posix_shell
class GivenAServerPackageInstalledForTheFirstTime(HostCase):
    """The built-in admin's first password (ADR-0016): --init-config writes it
    beside a new config, and the install shows it last, in a banner, where the
    package manager's other output cannot scroll it away."""

    def password_file(self):
        return self.host.root / "etc/thewatcher/initial-admin-password.txt"

    def test_when_it_is_installed_then_the_new_password_is_the_last_thing_shown_in_a_banner(self):
        result = self.host.run("server", "install", UFW_STATE="active")
        self.assertEqual(result.returncode, 0, result.stderr)
        password = self.password_file().read_text(encoding="utf-8").strip()
        lines = result.stdout.rstrip("\n").splitlines()
        rule = "=" * 78
        self.assertEqual(lines[-1], rule, result.stdout)
        start = len(lines) - 1 - lines[::-1].index(rule, 1)
        banner = "\n".join(lines[start:])
        self.assertIn("user:      thewatcher", banner)
        self.assertIn(f"password:  {password}", banner)
        self.assertIn("/etc/thewatcher/initial-admin-password.txt", banner)
        # Every other message comes before the banner.
        self.assertNotIn("ufw", banner)
        self.assertNotIn(password, "\n".join(lines[:start]) + result.stderr)

    def test_when_the_config_already_exists_then_no_password_is_shown(self):
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.password_file().exists())
        self.assertNotIn("password:", result.stdout)

    def test_when_the_database_exists_then_no_password_is_written_or_shown(self):
        database = self.host.root / "var/lib/thewatcher/thewatcher.db"
        database.parent.mkdir(parents=True)
        database.write_bytes(b"SQLite format 3\x00")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.password_file().exists())
        self.assertNotIn("password:", result.stdout)

    def test_when_the_install_runs_twice_then_the_password_is_shown_only_the_first_time(self):
        first = self.host.run("server", "install")
        password = self.password_file().read_text(encoding="utf-8").strip()
        second = self.host.run("server", "install")
        self.assertIn(password, first.stdout)
        self.assertEqual(second.returncode, 0, second.stderr)
        self.assertNotIn(password, second.stdout)
        self.assertNotIn("password:", second.stdout)

    def test_when_a_step_after_the_config_fails_then_the_new_password_is_still_shown(self):
        result = self.host.run("server", "install", FAIL_HANDOVER="1")
        self.assertNotEqual(result.returncode, 0)
        password = self.password_file().read_text(encoding="utf-8").strip()
        self.assertIn(f"password:  {password}", result.stdout)

    def test_when_the_agent_is_installed_then_no_password_is_shown(self):
        result = self.host.run("agent", "install", THEWATCHER_SERVER="watcher.example")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("password:", result.stdout)


@needs_posix_shell
class GivenAServerPackageInstalledOnAHostWithAFirewall(HostCase):
    def record(self):
        path = self.host.root / "var/lib/thewatcher-setup/server.firewall"
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    def test_when_ufw_is_active_then_the_data_and_enrollment_ports_are_allowed_and_recorded(self):
        self.host.run("server", "install", UFW_STATE="active")
        self.assertTrue(self.host.called("ufw allow 5555/tcp"), self.host.calls())
        self.assertTrue(self.host.called("ufw allow 5556/tcp"), self.host.calls())
        self.assertEqual(self.record(), ["ufw 5555/tcp", "ufw 5556/tcp"])

    def test_when_ufw_is_installed_but_inactive_then_no_rule_is_added(self):
        self.host.run("server", "install", UFW_STATE="inactive")
        self.assertFalse(self.host.called("ufw allow"))

    def test_when_ufw_already_allows_a_port_then_that_rule_is_left_alone_and_not_recorded(self):
        self.host.run("server", "install", UFW_STATE="active", UFW_RULES="5555/tcp                   ALLOW       10.0.0.0/8")
        self.assertFalse(self.host.called("ufw allow 5555/tcp"), self.host.calls())
        self.assertTrue(self.host.called("ufw allow 5556/tcp"), self.host.calls())
        self.assertEqual(self.record(), ["ufw 5556/tcp"])

    def test_when_firewalld_is_running_then_both_ports_are_opened_in_the_running_and_permanent_zone(self):
        self.host.run("server", "install", FIREWALLD_STATE="running")
        calls = self.host.calls()
        for port in ("5555/tcp", "5556/tcp"):
            self.assertIn(f"firewall-cmd --permanent --zone=public --add-port={port}", calls)
            self.assertIn(f"firewall-cmd --zone=public --add-port={port}", calls)
        self.assertEqual(self.record(), ["firewalld public 5555/tcp", "firewalld public 5556/tcp"])

    def test_when_firewalld_is_running_then_it_is_never_reloaded(self):
        """A reload replaces the running rules with the permanent ones, which would throw away
        every runtime-only change the administrator made for other services."""
        self.host.run("server", "install", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("firewall-cmd --reload"), self.host.calls())

    def test_when_the_default_zone_is_not_public_then_that_zone_is_used_and_recorded(self):
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_ZONE="internal")
        self.assertIn("firewall-cmd --permanent --zone=internal --add-port=5555/tcp", self.host.calls())
        self.assertEqual(self.record()[0], "firewalld internal 5555/tcp")

    def test_when_firewalld_already_allows_a_port_then_it_is_left_alone_and_not_recorded(self):
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_PERM_HAS="5555/tcp")
        self.assertNotIn("firewall-cmd --permanent --zone=public --add-port=5555/tcp", self.host.calls())
        self.assertEqual(self.record(), ["firewalld public 5556/tcp"])

    def test_when_the_permanent_rule_exists_but_the_running_one_does_not_then_the_running_firewall_is_opened(self):
        """The administrator's permanent rule is not loaded yet: the port would stay closed otherwise.
        The rule is theirs, so it is not recorded and package removal does not take it away."""
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_PERM_HAS="5555/tcp")
        self.assertIn("firewall-cmd --zone=public --add-port=5555/tcp", self.host.calls())
        self.assertNotIn("firewall-cmd --permanent --zone=public --add-port=5555/tcp", self.host.calls())
        self.assertEqual(self.record(), ["firewalld public 5556/tcp"])

    def test_when_the_port_is_open_only_in_the_running_firewall_then_only_the_permanent_rule_is_recorded(self):
        """The running rule is the administrator's: removal must not close it."""
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_RUN_HAS="5555/tcp")
        self.assertIn("firewall-cmd --permanent --zone=public --add-port=5555/tcp", self.host.calls())
        self.assertNotIn("firewall-cmd --zone=public --add-port=5555/tcp", self.host.calls())
        self.assertEqual(self.record(), ["firewalld-permanent public 5555/tcp", "firewalld public 5556/tcp"])

    def test_when_the_permanent_rule_fails_but_the_running_rule_is_added_then_only_the_running_rule_is_recorded(self):
        """An administrator may add the permanent rule later: removal must not take it away."""
        self.host.run("server", "install", FIREWALLD_STATE="running", FAIL_PERMANENT="1")
        self.assertEqual(self.record(), ["firewalld-runtime public 5555/tcp", "firewalld-runtime public 5556/tcp"])

    def test_when_only_the_running_rule_is_pending_then_a_removed_permanent_rule_is_not_added_back(self):
        """The permanent rule worked and the running one failed. The administrator then removed the
        permanent rule: that is a choice, so the retry neither adds it back nor opens the port."""
        first = self.host.run("server", "install", FIREWALLD_STATE="running", FAIL_RUNTIME="1")
        self.assertEqual(first.returncode, 0, first.stderr)
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "running", "public", "5556", "running", "public"])
        before = len(self.host.calls())
        result = self.host.run("server", "upgrade", FIREWALLD_STATE="running")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("--add-port" in call for call in self.host.calls()[before:]), self.host.calls()[before:])
        self.assertFalse(pending.exists())
        self.assertEqual(self.record(), [])

    def test_when_the_permanent_query_fails_but_the_running_one_says_absent_then_the_running_rule_is_recorded(self):
        """The running rule was added by this install, so removal must take it back, and the
        permanent configuration, whose state is unknown, stays pending until it can be told."""
        first = self.host.run("server", "install", FIREWALLD_STATE="running", FW_PERM_QUERY_FAIL="1")
        self.assertEqual(first.returncode, 0, first.stderr)
        calls = self.host.calls()
        self.assertIn("firewall-cmd --zone=public --add-port=5555/tcp", calls)
        self.assertNotIn("firewall-cmd --permanent --zone=public --add-port=5555/tcp", calls)
        self.assertEqual(self.record(), ["firewalld-runtime public 5555/tcp", "firewalld-runtime public 5556/tcp"])
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "permanent", "public", "5556", "permanent", "public"])
        # The retry works: the permanent rule is added and the record covers both configurations.
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_RUN_HAS="5555/tcp 5556/tcp")
        self.assertEqual(self.record(), ["firewalld public 5555/tcp", "firewalld public 5556/tcp"])
        self.assertFalse(pending.exists())

    def write_pending(self, *lines):
        path = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("".join(line + chr(10) for line in lines)).encode("utf-8"))
        return path

    def prepare_upgrade(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")

    def write_record(self, *lines):
        path = self.host.root / "var/lib/thewatcher-setup/server.firewall"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("".join(line + chr(10) for line in lines)).encode("utf-8"))

    def test_when_only_firewalld_runs_at_the_retry_then_a_pending_ufw_entry_is_kept(self):
        """Each entry is cleared only by its own firewall: ufw is not running, so its entry waits."""
        self.prepare_upgrade()
        pending = self.write_pending("5556 ufw")
        result = self.host.run("server", "upgrade", FIREWALLD_STATE="running", UFW_STATE="inactive")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5556", "ufw"])
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())

    def test_when_a_new_firewalld_failure_is_recorded_then_an_unattempted_ufw_entry_is_kept_with_it(self):
        self.prepare_upgrade()
        pending = self.write_pending("5555 ufw", "5556 permanent public")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", UFW_STATE="inactive", FAIL_PERMANENT="1")
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "ufw", "5556", "permanent", "public"])

    def test_when_ufw_starts_between_the_check_and_the_end_of_the_run_then_its_entry_is_still_kept(self):
        """ufw was not running when the run looked, so its entry was not tried. That it is running a moment
        later must not make the run think the entry was handled and drop it."""
        self.prepare_upgrade()
        pending = self.write_pending("5556 ufw")
        write_script(
            self.host.stubs / "ufw",
            'echo "ufw $*" >> "$CALL_LOG"' + chr(10) + 'mkdir -p "$STATE"' + chr(10)
            + 'case "$1" in status) n=$(cat "$STATE/ufw-calls" 2>/dev/null || echo 0); echo $((n + 1)) > "$STATE/ufw-calls";'
            + ' if [ "$n" -eq 0 ]; then echo "Status: inactive"; else echo "Status: active"; fi ;; *) exit 0 ;; esac',
        )
        result = self.host.run("server", "upgrade", FIREWALLD_STATE="running")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5556", "ufw"])
        self.assertFalse(self.host.called("ufw allow"), self.host.calls())

    def test_when_ports_are_opened_in_different_zones_then_each_is_reported_with_its_own_zone(self):
        self.prepare_upgrade()
        self.write_pending("5555 running internal", "5556 running public")
        result = self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_ZONE="public")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5555/tcp (zone internal)", result.stdout)
        self.assertIn("5556/tcp (zone public)", result.stdout)

    def test_when_the_default_zone_cannot_be_read_then_a_retry_keeps_its_original_scope(self):
        self.prepare_upgrade()
        pending = self.write_pending("5555 running")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_ZONE_FAIL="1")
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "running"])
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())

    def test_when_a_zone_was_stored_then_the_retry_works_in_that_zone_even_if_the_default_changed(self):
        self.prepare_upgrade()
        self.write_pending("5555 running internal")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_ZONE="public")
        calls = self.host.calls()
        self.assertIn("firewall-cmd --zone=internal --add-port=5555/tcp", calls)
        self.assertNotIn("firewall-cmd --zone=public --add-port=5555/tcp", calls)

    def test_when_the_owned_permanent_rule_cannot_be_queried_then_the_running_retry_waits(self):
        """If the administrator removed the permanent rule, opening the port would undo that; a
        failed query cannot say, so nothing is opened and the entry stays pending."""
        self.prepare_upgrade()
        self.write_record("firewalld-permanent public 5555/tcp")
        pending = self.write_pending("5555 running public")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_PERM_QUERY_FAIL="1")
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "running", "public"])

    def test_when_the_running_rule_is_gone_then_the_permanent_retry_waits_instead_of_being_cancelled(self):
        """A firewalld reload drops running rules as well as an administrator's removal does, so the
        two cannot be told apart: the port is not opened and the entry is not dropped."""
        self.prepare_upgrade()
        self.write_record("firewalld-runtime public 5555/tcp")
        pending = self.write_pending("5555 permanent public")
        result = self.host.run("server", "upgrade", FIREWALLD_STATE="running")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "permanent", "public", "runtime-gone"])
        self.assertIn("a reload or a removal", result.stderr)
        # The running rule is confirmed absent, so it is no longer owned: an administrator who adds
        # it later must not lose it when the package is removed.
        self.assertFalse((self.host.root / "var/lib/thewatcher-setup/server.firewall").exists() and self.record(), self.record())

    def test_when_the_running_rule_stays_gone_then_the_permanent_retry_keeps_waiting(self):
        self.prepare_upgrade()
        pending = self.write_pending("5555 permanent public runtime-gone")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running")
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "permanent", "public", "runtime-gone"])

    def test_when_the_administrator_adds_the_running_rule_later_then_it_is_not_owned_and_the_permanent_retry_proceeds(self):
        self.prepare_upgrade()
        self.write_pending("5555 permanent public runtime-gone")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_RUN_HAS="5555/tcp")
        calls = self.host.calls()
        self.assertIn("firewall-cmd --permanent --zone=public --add-port=5555/tcp", calls)
        self.assertNotIn("firewall-cmd --zone=public --add-port=5555/tcp", calls)
        self.assertEqual(self.record(), ["firewalld-permanent public 5555/tcp"])
        # Removing the package takes back the permanent rule only: the running one is the administrator's.
        self.host.run("server", "remove", FIREWALLD_STATE="running")
        self.assertNotIn("firewall-cmd --zone=public --remove-port=5555/tcp", self.host.calls())

    def test_when_both_configurations_already_allow_a_port_then_nothing_is_added(self):
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_PERM_HAS="5555/tcp", FW_RUN_HAS="5555/tcp")
        self.assertFalse(any("--add-port=5555/tcp" in call for call in self.host.calls()), self.host.calls())

    def test_when_only_one_port_failed_then_the_retry_opens_only_that_port(self):
        """5555 opened and 5556 failed. The administrator may have removed the 5555 rule since, and
        that choice must stand: only the failed port is tried again."""
        write_script(
            self.host.stubs / "ufw",
            'echo "ufw $*" >> "$CALL_LOG"' + chr(10) + '[ "$1" = status ] && echo "Status: active"' + chr(10)
            + '[ "$1" = allow ] && [ "$2" = 5556/tcp ] && exit 1' + chr(10) + 'exit 0',
        )
        self.host.run("server", "install")
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5556", "ufw"])
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"' + chr(10) + '[ "$1" = status ] && echo "Status: active"' + chr(10) + "exit 0")
        before = [c for c in self.host.calls() if c.startswith("ufw allow")]
        self.host.run("server", "upgrade", UFW_STATE="active")
        retried = [c for c in self.host.calls() if c.startswith("ufw allow")][len(before):]
        self.assertEqual(retried, ["ufw allow 5556/tcp comment TheWatcher agents"], retried)
        # The rule the retry added is recorded, or removing the package would leave it open.
        self.assertEqual(self.record(), ["ufw 5555/tcp", "ufw 5556/tcp"])

    def test_when_no_firewall_is_running_at_the_retry_then_the_failed_ports_are_kept(self):
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"' + chr(10) + '[ "$1" = status ] && echo "Status: active"' + chr(10) + '[ "$1" = status ] || exit 1')
        self.host.run("server", "install")
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertTrue(pending.exists())
        # The upgrade finds neither ufw nor firewalld running: nothing could be tried.
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"' + chr(10) + 'case "$1" in status) echo "Status: ${UFW_STATE:-inactive}" ;; *) exit 0 ;; esac')
        result = self.host.run("server", "upgrade", UFW_STATE="inactive")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(pending.exists(), "the list was cleared although no rule was opened")
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "ufw", "5556", "ufw"])

    def test_when_only_firewalld_failed_then_the_retry_does_not_add_back_a_ufw_rule_the_administrator_deleted(self):
        """ufw worked and firewalld's permanent add failed. The administrator then deleted the broad
        ufw rule: the retry is about firewalld, so ufw is left alone."""
        self.host.run("server", "install", UFW_STATE="active", FIREWALLD_STATE="running", FAIL_PERMANENT="1")
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "permanent", "public", "5556", "permanent", "public"])
        before = len([c for c in self.host.calls() if c.startswith("ufw allow")])
        # The administrator deleted the ufw rules (the stand-in lists none), then the upgrade runs.
        self.host.run("server", "upgrade", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertEqual(len([c for c in self.host.calls() if c.startswith("ufw allow")]), before)

    def test_when_the_service_cannot_be_started_at_install_then_the_install_still_finishes_with_a_warning(self):
        for environment in ({"DPKG_MAINTSCRIPT_NAME": "postinst"}, {}):
            with self.subTest(environment=environment):
                host = FakeHost("systemd", True)
                self.addCleanup(host.cleanup)
                result = host.run("server", "install", FAIL_START="1", **environment)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("could not start thewatcher-server", result.stderr)
                # The install is complete, so no marker makes every later upgrade run it again.
                self.assertFalse((host.root / "var/lib/thewatcher-setup/server.incomplete").exists())

    def test_when_ufw_only_has_outbound_or_routed_rules_for_a_port_then_the_inbound_rule_is_added(self):
        self.host.run("server", "install", UFW_STATE="active", UFW_RULES="5555/tcp ALLOW OUT Anywhere\n5556/tcp ALLOW FWD Anywhere")
        self.assertTrue(self.host.called("ufw allow 5555/tcp"), self.host.calls())
        self.assertTrue(self.host.called("ufw allow 5556/tcp"), self.host.calls())

    def test_when_the_permanent_rule_was_added_by_this_install_then_a_retry_records_the_running_rule_too(self):
        """The permanent add worked and the running add failed, so only the permanent rule was
        recorded. A retry must own the running rule it adds now, or removal leaves the port open."""
        first = self.host.run("server", "install", FIREWALLD_STATE="running", FAIL_RUNTIME="1")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertEqual(self.record(), ["firewalld-permanent public 5555/tcp", "firewalld-permanent public 5556/tcp"])
        # The retry: the permanent rule exists now (the stand-in is told so) and the running one is added.
        self.host.run("server", "upgrade", FIREWALLD_STATE="running", FW_PERM_HAS="5555/tcp 5556/tcp")
        self.assertEqual(self.record(), ["firewalld public 5555/tcp", "firewalld public 5556/tcp"])

    def test_when_firewalld_cannot_say_whether_a_port_is_open_then_nothing_is_added_for_it(self):
        """A query that fails is not "absent": the rule may be the administrator's, and a rule
        added blindly would never be recorded, so removal would leave it open."""
        result = self.host.run("server", "install", FIREWALLD_STATE="running", FW_QUERY_FAIL="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not tell whether 5555/tcp is already open", result.stderr)
        self.assertFalse(any("--add-port" in call for call in self.host.calls()), self.host.calls())
        self.assertEqual(self.record(), [])
        pending = self.host.root / "var/lib/thewatcher-setup/server.firewall-pending"
        self.assertEqual(pending.read_text(encoding="utf-8").split(), ["5555", "both", "public", "5556", "both", "public"])

    def test_when_a_failed_query_is_followed_by_a_successful_retry_then_the_rules_are_added_recorded_and_removable(self):
        self.host.run("server", "install", FIREWALLD_STATE="running", FW_QUERY_FAIL="1")
        self.host.run("server", "upgrade", FIREWALLD_STATE="running")
        self.assertEqual(self.record(), ["firewalld public 5555/tcp", "firewalld public 5556/tcp"])
        self.assertFalse((self.host.root / "var/lib/thewatcher-setup/server.firewall-pending").exists())
        self.host.run("server", "remove", FIREWALLD_STATE="running")
        calls = self.host.calls()
        for port in ("5555/tcp", "5556/tcp"):
            self.assertIn(f"firewall-cmd --permanent --zone=public --remove-port={port}", calls)
            self.assertIn(f"firewall-cmd --zone=public --remove-port={port}", calls)

    def test_when_every_port_already_has_a_rule_then_nothing_is_said_to_be_opened_from_anywhere(self):
        result = self.host.run("server", "install", UFW_STATE="active", UFW_RULES="5555/tcp ALLOW 10.0.0.0/8\n5556/tcp ALLOW 10.0.0.0/8")
        self.assertNotIn("from anywhere", result.stdout)

    def test_when_a_firewall_rule_could_not_be_added_then_the_next_upgrade_tries_again_without_enabling_the_service(self):
        """The failure is remembered on its own. Otherwise a refused rule would never be retried
        and agents could not enroll, and retrying the whole install would re-enable a service the
        administrator has stopped."""
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\n[ "$1" = status ] || exit 1')
        first = self.host.run("server", "install")
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue((self.host.root / "var/lib/thewatcher-setup/server.firewall-pending").exists())
        self.assertFalse((self.host.root / "var/lib/thewatcher-setup/server.incomplete").exists())
        self.assertIn("tries again", first.stderr)
        before = len([c for c in self.host.calls() if c.startswith("ufw allow")])
        enables = len([c for c in self.host.calls() if c.startswith("systemctl enable")])
        # ufw works again by the time of the upgrade.
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\nexit 0')
        self.host.run("server", "upgrade", UFW_STATE="active")
        self.assertGreater(len([c for c in self.host.calls() if c.startswith("ufw allow")]), before)
        self.assertEqual(len([c for c in self.host.calls() if c.startswith("systemctl enable")]), enables)
        self.assertEqual(self.record(), ["ufw 5555/tcp", "ufw 5556/tcp"], "the retried rules must be recorded for removal")
        self.assertFalse((self.host.root / "var/lib/thewatcher-setup/server.firewall-pending").exists())

    def test_when_the_http_api_port_is_considered_then_it_is_never_opened(self):
        self.host.run("server", "install", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertNotIn("8080", " ".join(self.host.calls()))

    def test_when_the_firewall_rule_fails_then_the_install_still_succeeds(self):
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\n[ "$1" = status ] || exit 1')
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning", (result.stdout + result.stderr).lower())

    def test_when_a_ufw_rule_fails_then_the_ports_are_not_reported_as_allowed_or_recorded(self):
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\n[ "$1" = status ] || exit 1')
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not allow 5555/tcp in ufw", result.stderr)
        self.assertNotIn("from anywhere", result.stdout, "claimed the ports were allowed after ufw refused")
        self.assertEqual(self.record(), [])

    def test_when_firewalld_refuses_the_permanent_rule_then_the_warning_says_it_will_not_survive_a_reload(self):
        result = self.host.run("server", "install", FIREWALLD_STATE="running", FAIL_PERMANENT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not add 5555/tcp to the permanent configuration of firewalld zone public", result.stderr)
        self.assertIn("firewall-cmd --zone=public --add-port=5555/tcp", self.host.calls(), "the running rule was still tried")
        self.assertNotIn("from anywhere", result.stdout)

    def test_when_firewalld_refuses_the_running_rule_then_the_warning_says_it_is_not_open_yet(self):
        result = self.host.run("server", "install", FIREWALLD_STATE="running", FAIL_RUNTIME="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not open 5555/tcp in the running firewalld zone public", result.stderr)
        self.assertNotIn("from anywhere", result.stdout)


@needs_posix_shell
class GivenAServerPackageRemovedFromAHostWithAFirewall(HostCase):
    """The helper opens 5555 and 5556 for the server it installs and records what it added.
    Removing the server takes back exactly that, as the Windows uninstaller does with its own
    rule, so no inbound rule is left for software that is gone and none the administrator
    owns is deleted."""

    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")

    def write_record(self, *lines):
        path = self.host.root / "var/lib/thewatcher-setup/server.firewall"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(("".join(line + chr(10) for line in lines)).encode("utf-8"))
        return path

    def test_when_ufw_rules_were_recorded_then_they_are_deleted(self):
        self.write_record("ufw 5555/tcp", "ufw 5556/tcp")
        result = self.host.run("server", "remove", UFW_STATE="active")
        self.assertEqual(result.returncode, 0, result.stderr)
        # --force: without it ufw asks for a confirmation that no package script can answer.
        self.assertTrue(self.host.called("ufw --force delete allow 5555/tcp"), self.host.calls())
        self.assertTrue(self.host.called("ufw --force delete allow 5556/tcp"), self.host.calls())

    def test_when_only_one_port_was_recorded_then_only_that_rule_is_deleted(self):
        """The other rule was already there before the install, so it is not ours to delete."""
        self.write_record("ufw 5556/tcp")
        self.host.run("server", "remove", UFW_STATE="active")
        self.assertFalse(self.host.called("ufw --force delete allow 5555/tcp"), self.host.calls())
        self.assertTrue(self.host.called("ufw --force delete allow 5556/tcp"), self.host.calls())

    def test_when_nothing_was_recorded_then_no_rule_is_deleted(self):
        self.host.run("server", "remove", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("ufw --force delete"))
        self.assertFalse(any("--remove-port" in call for call in self.host.calls()), self.host.calls())

    def test_when_ufw_is_not_running_then_the_rule_is_kept_and_the_warning_says_how_to_remove_it(self):
        record = self.write_record("ufw 5555/tcp")
        result = self.host.run("server", "remove", UFW_STATE="inactive")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.host.called("ufw --force delete"))
        self.assertIn("ufw delete allow 5555/tcp", result.stderr)
        self.assertTrue(record.exists(), "the record is the only memory of what to remove")

    def test_when_firewalld_rules_were_recorded_then_they_are_removed_from_the_recorded_zone_without_a_reload(self):
        self.write_record("firewalld public 5555/tcp", "firewalld public 5556/tcp")
        # The default zone changed since the install: the rules are still in "public".
        result = self.host.run("server", "remove", FIREWALLD_STATE="running", FW_ZONE="internal")
        self.assertEqual(result.returncode, 0, result.stderr)
        calls = self.host.calls()
        for port in ("5555/tcp", "5556/tcp"):
            self.assertIn(f"firewall-cmd --permanent --zone=public --remove-port={port}", calls)
            self.assertIn(f"firewall-cmd --zone=public --remove-port={port}", calls)
        self.assertFalse(self.host.called("firewall-cmd --reload"), calls)

    def test_when_only_the_permanent_rule_was_recorded_then_the_running_rule_is_left_open(self):
        self.write_record("firewalld-permanent public 5555/tcp")
        self.host.run("server", "remove", FIREWALLD_STATE="running")
        calls = self.host.calls()
        self.assertIn("firewall-cmd --permanent --zone=public --remove-port=5555/tcp", calls)
        self.assertNotIn("firewall-cmd --zone=public --remove-port=5555/tcp", calls)

    def test_when_the_permanent_removal_fails_then_the_removal_still_succeeds_with_a_warning(self):
        self.write_record("firewalld public 5555/tcp")
        result = self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_PERMANENT="1", FW_PERM_HAS="5555/tcp")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not remove 5555/tcp from the permanent configuration of firewalld zone public", result.stderr)

    def test_when_the_running_removal_fails_then_it_is_reported_and_the_record_is_kept(self):
        record = self.write_record("firewalld public 5555/tcp")
        result = self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_RUNTIME="1", FW_RUN_HAS="5555/tcp")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not close 5555/tcp in the running firewalld zone public", result.stderr)
        self.assertNotIn("removed 5555/tcp from firewalld", result.stdout)
        self.assertTrue(record.exists(), "the record is the only memory of what is still open")

    def test_when_firewalld_is_not_running_at_removal_then_a_running_only_record_is_dropped_and_no_permanent_removal_is_advised(self):
        record = self.write_record("firewalld-runtime public 5555/tcp")
        result = self.host.run("server", "remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("--permanent", result.stderr)
        self.assertFalse(record.exists(), "a running rule is gone with firewalld; nothing is left to take back")

    def test_when_firewalld_is_not_running_at_removal_then_only_the_permanent_rule_stays_recorded(self):
        record = self.write_record("firewalld public 5555/tcp")
        result = self.host.run("server", "remove")
        self.assertIn("firewall-cmd --permanent --zone=public --remove-port=5555/tcp", result.stderr)
        self.assertEqual(record.read_text(encoding="utf-8").splitlines(), ["firewalld-permanent public 5555/tcp"])

    def test_when_only_the_running_rule_was_recorded_then_the_permanent_rule_is_left_alone(self):
        self.write_record("firewalld-runtime public 5555/tcp")
        self.host.run("server", "remove", FIREWALLD_STATE="running")
        calls = self.host.calls()
        self.assertIn("firewall-cmd --zone=public --remove-port=5555/tcp", calls)
        self.assertNotIn("firewall-cmd --permanent --zone=public --remove-port=5555/tcp", calls)

    def test_when_firewalld_stops_answering_then_the_removal_is_reported_as_unknown_and_the_record_is_kept(self):
        record = self.write_record("firewalld public 5555/tcp")
        result = self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_RUNTIME="1", FAIL_PERMANENT="1", FW_QUERY_FAIL="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not tell whether 5555/tcp is still open in the running firewalld zone public", result.stderr)
        self.assertNotIn("removed 5555/tcp from firewalld", result.stdout)
        self.assertTrue(record.exists())

    def test_when_one_configuration_fails_to_clear_then_only_that_one_stays_in_the_record(self):
        """The running rule is gone, so the record must not claim it: an administrator may add
        it again, and a later removal would delete it."""
        record = self.write_record("firewalld public 5555/tcp")
        self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_PERMANENT="1", FW_PERM_HAS="5555/tcp")
        self.assertEqual(record.read_text(encoding="utf-8").splitlines(), ["firewalld-permanent public 5555/tcp"])

    def test_when_one_port_fails_then_the_port_that_was_removed_leaves_the_record(self):
        record = self.write_record("firewalld public 5555/tcp", "firewalld public 5556/tcp")
        self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_RUNTIME="1", FW_RUN_HAS="5556/tcp")
        self.assertEqual(record.read_text(encoding="utf-8").splitlines(), ["firewalld-runtime public 5556/tcp"])

    def test_when_a_ufw_rule_cannot_be_deleted_then_it_stays_in_the_record(self):
        record = self.write_record("ufw 5555/tcp")
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\n[ "$1" = status ] || exit 1')
        self.host.run("server", "remove")
        self.assertEqual(record.read_text(encoding="utf-8").splitlines(), ["ufw 5555/tcp"])

    def test_when_the_port_is_already_gone_then_a_failing_removal_is_not_reported(self):
        self.write_record("firewalld public 5555/tcp")
        result = self.host.run("server", "remove", FIREWALLD_STATE="running", FAIL_RUNTIME="1", FAIL_PERMANENT="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("could not", result.stderr)

    def test_when_a_rule_cannot_be_deleted_then_the_removal_still_succeeds_with_a_warning(self):
        self.write_record("ufw 5555/tcp")
        write_script(self.host.stubs / "ufw", 'echo "ufw $*" >> "$CALL_LOG"\n[ "$1" = status ] && echo "Status: active"\n[ "$1" = status ] || exit 1')
        result = self.host.run("server", "remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not remove the ufw rule for 5555/tcp", result.stderr)

    def test_when_the_rules_are_removed_then_the_record_is_deleted(self):
        record = self.write_record("ufw 5555/tcp")
        self.host.run("server", "remove", UFW_STATE="active")
        self.assertFalse(record.exists())

    def test_when_the_agent_is_removed_then_the_firewall_is_not_touched(self):
        self.host.add_user("thewatcher-agent")
        self.write_record("ufw 5555/tcp", "firewalld public 5556/tcp")
        self.host.run("agent", "remove", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("ufw --force delete"))
        self.assertFalse(any("--remove-port" in call for call in self.host.calls()), self.host.calls())

    def test_when_the_server_is_upgraded_then_the_rules_stay(self):
        self.write_record("ufw 5555/tcp", "ufw 5556/tcp")
        self.host.run("server", "upgrade", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("ufw --force delete"))
        self.assertFalse(any("--remove-port" in call for call in self.host.calls()), self.host.calls())


@needs_posix_shell
class GivenAServerPackageInstalledByDpkg(HostCase):
    """dpkg sets DPKG_MAINTSCRIPT_NAME. Inside a maintainer script the service is driven through
    deb-systemd-invoke, which honours policy-rc.d (a container or image build denies services
    starting at install time). Run by hand, the helper calls systemctl directly."""

    def test_when_a_maintainer_script_installs_the_package_then_the_service_is_started_through_deb_systemd_invoke(self):
        result = self.host.run("server", "install", DPKG_MAINTSCRIPT_NAME="postinst")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("deb-systemd-invoke start thewatcher-server"), self.host.calls())
        self.assertFalse(self.host.called("systemctl start"), self.host.calls())

    def test_when_a_maintainer_script_upgrades_a_running_service_then_it_is_restarted_through_deb_systemd_invoke(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.mark_active("thewatcher-server")
        self.host.run("server", "upgrade", DPKG_MAINTSCRIPT_NAME="postinst")
        self.assertTrue(self.host.called("deb-systemd-invoke restart thewatcher-server"), self.host.calls())
        self.assertFalse(self.host.called("systemctl restart"), self.host.calls())

    def test_when_deb_systemd_invoke_fails_then_the_upgrade_still_succeeds_with_a_warning(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.mark_active("thewatcher-server")
        result = self.host.run("server", "upgrade", DPKG_MAINTSCRIPT_NAME="postinst", FAIL_START="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not restart thewatcher-server", result.stderr)

    def test_when_an_administrator_runs_the_helper_by_hand_then_systemctl_is_called_directly(self):
        self.host.run("server", "install")
        self.assertTrue(self.host.called("systemctl start thewatcher-server"), self.host.calls())
        self.assertFalse(self.host.called("deb-systemd-invoke"), self.host.calls())


@needs_posix_shell
class GivenAConfigThatIsASymbolicLink(HostCase):
    @unittest.skipIf(os.name != "posix", "symbolic links need POSIX")
    def test_when_the_config_is_a_symbolic_link_then_its_target_is_not_changed(self):
        self.host.add_user("thewatcher")
        target = self.host.root / "elsewhere"
        target.write_text("not ours" + chr(10), encoding="utf-8")
        target.chmod(0o644)
        conf = self.host.root / "etc/thewatcher/TheWatcherServer.conf"
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.symlink_to(target)
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        self.assertIn("symbolic link", result.stderr)

    def test_when_the_config_exists_then_the_directory_is_taken_back_before_the_config_is_touched(self):
        """The service user owns the directory, so it must not be able to swap the file under root."""
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.run("server", "upgrade")
        conf_dir = str(self.host.root / "etc/thewatcher").replace(chr(92), "/")
        chowns = [c for c in self.host.calls_to("chown") if conf_dir in c]
        self.assertTrue(chowns and chowns[0].startswith("chown root:root"), chowns)
        # ...and given back to the service user afterwards, or the service could not write its config.
        self.assertTrue(chowns[-1].startswith("chown -R thewatcher:thewatcher"), chowns)


@needs_posix_shell
class GivenAnAgentInstalledWithoutAServerAddress(HostCase):
    def test_when_the_agent_has_no_server_address_then_the_message_mentions_the_enrollment_token_for_the_manual_route(self):
        result = self.host.run("agent", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        # The manual route names the token itself: the helper command below it already names the
        # variable, so a bare containment check would pass without it.
        self.assertRegex(result.stdout + result.stderr, r"replace YOUR_SERVER and YOUR_TOKEN in the config[^\n]*\n[^\n]*TheWatcherAgent.conf")
        # Every tenant has a token, and the message says where its admins find it (ADR-0021).
        self.assertIn("the dashboard's Agents page", result.stdout + result.stderr)


@needs_posix_shell
class GivenAnEarlierRunThatCreatedTheGroupButNotTheUser(HostCase):
    """An install that stopped between creating the group and the user leaves the group behind, and
    neither addgroup nor useradd --user-group accepts a group that exists. The retry has to use it."""

    def test_when_the_group_exists_then_the_user_is_created_in_it_instead_of_failing(self):
        self.host.add_group("thewatcher")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        user_calls = self.host.calls_to("useradd")
        self.assertEqual(len(user_calls), 1)
        self.assertIn("--gid thewatcher", user_calls[0])
        self.assertNotIn("--user-group", user_calls[0])
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())

    def test_when_the_agent_group_exists_then_the_agent_user_is_created_in_it(self):
        self.host.add_group("thewatcher-agent")
        result = self.host.run("agent", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--gid thewatcher-agent", self.host.calls_to("useradd")[0])

    def test_when_no_group_exists_then_the_user_gets_a_group_of_its_own(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("--user-group", self.host.calls_to("useradd")[0])
        self.assertNotIn("--gid", self.host.calls_to("useradd")[0])


@needs_posix_shell
class GivenAnEarlierRunOnOpenRCThatCreatedTheGroupButNotTheUser(HostCase):
    flavour = "openrc"

    def test_when_the_group_exists_then_the_user_is_created_in_it_and_the_group_is_not_added_again(self):
        self.host.add_group("thewatcher")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.calls_to("addgroup"), [])
        adduser_calls = self.host.calls_to("adduser")
        self.assertEqual(len(adduser_calls), 1)
        self.assertIn("-G thewatcher", adduser_calls[0])

    def test_when_no_group_exists_then_it_is_added_first(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.host.calls_to("addgroup")), 1)


@needs_posix_shell
class GivenAServerPackageUpgraded(HostCase):
    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher")
        self.conf = self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")

    def test_when_the_service_is_running_then_it_is_restarted_onto_the_new_binary(self):
        self.host.mark_active("thewatcher-server")
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl restart thewatcher-server"), self.host.calls())

    def test_when_the_administrator_stopped_the_service_then_it_stays_stopped(self):
        self.host.run("server", "upgrade")
        self.assertFalse(self.host.called("systemctl start"))
        self.assertFalse(self.host.called("systemctl restart"))

    def test_when_the_administrator_disabled_the_service_then_it_is_not_enabled_again(self):
        self.host.run("server", "upgrade")
        self.assertFalse(self.host.called("systemctl enable"))

    def test_when_upgraded_then_the_existing_config_is_left_alone(self):
        self.host.run("server", "upgrade")
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "edited by the administrator\n")
        self.assertFalse(any("--init-config" in c for c in self.host.calls()))

    def test_when_upgraded_then_a_firewall_rule_the_administrator_removed_is_not_added_back(self):
        self.host.run("server", "upgrade", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("ufw allow"))
        self.assertFalse(self.host.called("firewall-cmd --permanent"))

    def test_when_upgraded_then_the_unit_files_are_reloaded_first(self):
        self.host.mark_active("thewatcher-server")
        self.host.run("server", "upgrade")
        calls = self.host.calls()
        reload_at = next(i for i, c in enumerate(calls) if c == "systemctl daemon-reload")
        restart_at = next(i for i, c in enumerate(calls) if c.startswith("systemctl restart"))
        self.assertLess(reload_at, restart_at)

    def test_when_the_restart_fails_then_the_upgrade_still_succeeds_with_a_warning(self):
        self.host.mark_active("thewatcher-server")
        result = self.host.run("server", "upgrade", FAIL_START="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning", (result.stdout + result.stderr).lower())


@needs_posix_shell
class GivenAnUpgradeFromAPackageThatNeverSetUpTheService(HostCase):
    """Packages before 0.10.3 installed only binaries, so there is no service user yet."""

    def test_when_there_is_no_service_user_then_the_upgrade_sets_the_service_up_like_an_install(self):
        old_conf = self.host.add_config("etc/thewatcher", "TheWatcherServer.conf", "created by hand as root\n")
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.host.calls_to("useradd")), 1)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())
        self.assertEqual(old_conf.read_text(encoding="utf-8"), "created by hand as root\n")
        self.assertTrue(any("thewatcher:thewatcher" in c and "etc/thewatcher" in c for c in self.host.calls_to("chown")))


@needs_posix_shell
class GivenAnInstallThatFailedPartWay(HostCase):
    """ensure_user runs before the config is created, so a failure to create the config leaves a
    service user and no config. The package manager then retries, and a retry is an upgrade."""

    MARKER = "var/lib/thewatcher-setup/server.incomplete"

    def test_when_the_user_was_made_by_hand_and_has_no_config_then_an_upgrade_adds_a_secure_config_but_enables_nothing(self):
        """No marker: nothing here says this package began an install, so what the administrator
        chose about the service is theirs. The config is still created, because a server that
        starts without one writes its own with the API on every interface and no token."""
        self.host.add_user("thewatcher")
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.host.root / "etc/thewatcher/TheWatcherServer.conf").is_file())
        self.assertFalse(self.host.called("systemctl enable"))
        self.assertFalse(self.host.called("systemctl start"))

    def test_when_an_install_finishes_then_it_leaves_no_marker(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.host.root / self.MARKER).exists())

    def test_when_an_install_fails_then_it_leaves_a_marker_so_the_retry_is_an_install(self):
        self.host.run("server", "install", FAIL_INIT="1")
        self.assertTrue((self.host.root / self.MARKER).exists())

    def test_when_the_handover_fails_after_the_config_was_created_then_a_retried_upgrade_finishes_the_install(self):
        """The user and the config both exist by then, so only the marker says it is unfinished."""
        first = self.host.run("server", "install", FAIL_HANDOVER="1")
        self.assertNotEqual(first.returncode, 0)
        self.assertTrue((self.host.root / "etc/thewatcher/TheWatcherServer.conf").is_file())
        self.assertFalse(self.host.called("systemctl enable"))

        retry = self.host.run("server", "upgrade")
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())
        self.assertTrue(self.host.called("systemctl start thewatcher-server"), self.host.calls())
        self.assertFalse((self.host.root / self.MARKER).exists())

    def test_when_the_retry_is_finished_then_the_next_upgrade_leaves_the_service_alone_again(self):
        self.host.run("server", "install", FAIL_HANDOVER="1")
        self.host.run("server", "upgrade")
        enables = len([c for c in self.host.calls() if c == "systemctl enable thewatcher-server"])
        self.host.run("server", "upgrade")
        self.assertEqual(len([c for c in self.host.calls() if c == "systemctl enable thewatcher-server"]), enables)

    def test_when_an_agent_without_a_server_address_was_installed_and_then_disabled_then_an_upgrade_does_not_enable_it_again(self):
        """A config that is not filled in is the normal state of that agent, so it cannot be the sign of an unfinished install."""
        self.host.run("agent", "install")
        self.assertFalse((self.host.root / "var/lib/thewatcher-setup/agent.incomplete").exists())
        enables = len([c for c in self.host.calls() if c == "systemctl enable thewatcher-agent"])
        self.assertEqual(enables, 1)
        # The administrator disables it; nothing the helper sees records that, so the point is
        # that an upgrade must not run the install steps again.
        self.host.run("agent", "upgrade")
        self.assertEqual(len([c for c in self.host.calls() if c == "systemctl enable thewatcher-agent"]), 1)

    def test_when_the_failed_install_is_retried_as_an_install_then_it_also_succeeds(self):
        self.host.run("server", "install", FAIL_INIT="1")
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())

    def test_when_the_failed_install_is_retried_as_an_upgrade_then_the_service_is_enabled_and_started(self):
        first = self.host.run("server", "install", FAIL_INIT="1")
        self.assertNotEqual(first.returncode, 0)
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())
        self.assertTrue(self.host.called("systemctl start thewatcher-server"), self.host.calls())

    def test_when_the_user_and_the_config_both_exist_then_an_upgrade_still_leaves_the_service_alone(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.run("server", "upgrade")
        self.assertFalse(self.host.called("systemctl enable"))
        self.assertFalse(self.host.called("systemctl start"))


@needs_posix_shell
class GivenAServiceUserThatCanWriteItsOwnDirectories(HostCase):
    """The service user owns its config and data directories, so a path inside them that root
    writes to or reads is one the service user can aim: a symlink named like the file turns a root
    `: > file` into truncating whatever the link names. The install marker therefore lives where
    only root can write."""

    STATE_DIR = "var/lib/thewatcher-setup"

    def state_dir(self):
        return self.host.root / self.STATE_DIR

    def test_when_an_install_fails_then_the_marker_is_outside_the_directories_given_to_the_service_user(self):
        self.host.run("server", "install", FAIL_INIT="1")
        marker = self.state_dir() / "server.incomplete"
        self.assertTrue(marker.exists())
        for owned in ("etc/thewatcher", "var/lib/thewatcher"):
            self.assertNotIn(self.host.root / owned, marker.parents)
        for call in self.host.calls_to("chown"):
            # The fake host's own temp directory is also called thewatcher-setup-*, so match the real path.
            self.assertNotIn(self.STATE_DIR, call, "the marker's directory must stay root's")

    def test_when_the_service_user_plants_a_file_named_like_the_old_marker_then_an_upgrade_ignores_it(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.add_config("etc/thewatcher", ".setup-incomplete", "")
        result = self.host.run("server", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.host.called("systemctl enable"), "a file the service user can create started an install")

    def test_when_the_service_user_plants_a_symlink_named_like_the_old_marker_then_the_file_it_names_is_left_alone(self):
        for action in ("upgrade", "install"):
            with self.subTest(action=action):
                victim = self.host.root / "etc/passwd"  # stands in for any file only root may change
                victim.parent.mkdir(parents=True, exist_ok=True)
                victim.write_text("root:x:0:0:root:/root:/bin/sh\n", encoding="utf-8")
                self.host.add_user("thewatcher")
                self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
                link = self.host.root / "etc/thewatcher/.setup-incomplete"
                link.unlink(missing_ok=True)
                try:
                    link.symlink_to(victim)
                except (OSError, NotImplementedError):
                    self.skipTest("this host cannot create symbolic links")
                result = self.host.run("server", action)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(victim.read_text(encoding="utf-8"), "root:x:0:0:root:/root:/bin/sh\n")

    @unittest.skipIf(sys.platform == "win32", "Windows has no POSIX file modes")
    def test_when_the_marker_directory_is_created_then_no_one_but_root_can_write_to_it_whatever_the_umask(self):
        previous = os.umask(0)
        self.addCleanup(os.umask, previous)
        self.host.run("server", "install", FAIL_INIT="1")
        self.assertEqual(stat.S_IMODE(self.state_dir().stat().st_mode) & 0o022, 0)

    def test_when_a_package_with_an_unfinished_install_is_removed_then_its_marker_and_the_empty_directory_go(self):
        self.host.run("server", "install", FAIL_INIT="1")
        self.assertTrue((self.state_dir() / "server.incomplete").exists(), "the install left no marker to remove")
        result = self.host.run("server", "remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.state_dir() / "server.incomplete").exists())
        self.assertFalse(self.state_dir().exists())

    def test_when_one_of_two_packages_is_removed_then_the_other_ones_marker_stays(self):
        self.host.run("server", "install", FAIL_INIT="1")
        self.host.run("agent", "install", FAIL_INIT="1", THEWATCHER_SERVER="monitor.example")
        self.host.run("server", "remove")
        self.assertFalse((self.state_dir() / "server.incomplete").exists())
        self.assertTrue((self.state_dir() / "agent.incomplete").exists())


@needs_posix_shell
class GivenTheCommandsTheHelperPrints(HostCase):
    """A hint that is pasted into a shell must work there: an unquoted <host> is a redirection."""

    def test_when_the_agent_has_no_server_address_then_the_command_it_prints_is_safe_to_paste(self):
        result = self.host.run("agent", "install")
        output = result.stdout + result.stderr
        commands = [line for line in output.splitlines() if "service-setup-agent" in line]
        self.assertTrue(commands, output)
        for line in commands:
            self.assertNotIn("<", line)
            self.assertNotIn(">", line)
        self.assertIn("/usr/lib/thewatcher/service-setup-agent agent install", output)


@needs_posix_shell
class GivenAServerPackageOnAHostWithoutARunningInitSystem(HostCase):
    """A container, a chroot or an image build: units can be enabled but nothing can start."""

    running = False

    def test_when_it_is_installed_then_the_service_is_enabled_but_not_started(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-server"), self.host.calls())
        self.assertFalse(self.host.called("systemctl start"))

    def test_when_it_is_installed_then_the_config_is_still_created(self):
        self.host.run("server", "install")
        self.assertTrue((self.host.root / "etc/thewatcher/TheWatcherServer.conf").is_file())


@needs_posix_shell
class GivenAServerPackageThatCannotCreateItsConfig(HostCase):
    def test_when_init_config_fails_then_the_install_fails_and_nothing_is_started(self):
        result = self.host.run("server", "install", FAIL_INIT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.host.called("systemctl start"))
        self.assertIn("cannot create the config", result.stderr)


@needs_posix_shell
class GivenAServerPackageThatIsRemoved(HostCase):
    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher")
        self.conf = self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.mark_active("thewatcher-server")

    def test_when_removed_then_the_service_is_stopped_and_disabled(self):
        result = self.host.run("server", "remove")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl disable --now thewatcher-server"), self.host.calls())

    def test_when_removed_then_the_config_and_the_user_are_kept(self):
        self.host.run("server", "remove")
        self.assertTrue(self.conf.is_file())
        self.assertFalse(self.host.called("userdel"))

    def test_when_the_service_is_already_gone_then_removal_still_succeeds(self):
        write_script(self.host.stubs / "systemctl", 'echo "systemctl $*" >> "$CALL_LOG"\nexit 1')
        result = self.host.run("server", "remove")
        self.assertEqual(result.returncode, 0, result.stderr)


@needs_posix_shell
class GivenAnAgentPackageJustInstalled(HostCase):
    def test_when_the_server_address_is_in_the_environment_then_the_agent_config_is_created_from_it(self):
        result = self.host.run(
            "agent", "install", THEWATCHER_SERVER="monitor.example.internal", ENROLLMENT_TOKEN="abc123"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        conf = self.host.root / "etc/thewatcher-agent/TheWatcherAgent.conf"
        self.assertTrue(
            self.host.called(
                f"TheWatcherAgent --init-config --config {conf} --server-host monitor.example.internal "
                "--enrollment-token abc123"
            ),
            self.host.calls(),
        )

    def test_when_there_is_no_token_then_none_is_passed(self):
        self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example.internal")
        init_calls = [c for c in self.host.calls() if "--init-config" in c]
        self.assertEqual(len(init_calls), 1)
        self.assertNotIn("--enrollment-token", init_calls[0])

    def test_when_there_is_no_token_then_the_install_warns_that_the_agent_cannot_enroll(self):
        result = self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example.internal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning: no ENROLLMENT_TOKEN was given, so this agent cannot enroll", result.stderr)
        self.assertIn("TheWatcherAgent.conf", result.stderr)

    def test_when_a_token_is_given_then_the_install_does_not_warn_about_it(self):
        result = self.host.run(
            "agent", "install", THEWATCHER_SERVER="monitor.example.internal", ENROLLMENT_TOKEN="abc123"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("no ENROLLMENT_TOKEN", result.stderr)

    def test_when_the_server_address_is_known_then_the_agent_runs_as_its_own_user_and_starts(self):
        self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example.internal")
        self.assertIn("thewatcher-agent", self.host.calls_to("useradd")[0].split())
        self.assertTrue(any("thewatcher-agent:thewatcher-agent" in c for c in self.host.calls_to("chown")))
        self.assertTrue(self.host.called("systemctl enable thewatcher-agent"), self.host.calls())
        self.assertTrue(self.host.called("systemctl start thewatcher-agent"), self.host.calls())

    def test_when_the_administrator_already_wrote_a_config_then_it_is_kept_and_used(self):
        conf = self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.conf", "THEWATCHER_SERVER=chosen.example\n")
        result = self.host.run("agent", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(conf.read_text(encoding="utf-8"), "THEWATCHER_SERVER=chosen.example\n")
        self.assertFalse(any("--init-config" in c for c in self.host.calls()))
        # The directory holding the administrator's file is handed to the agent user,
        # which has to read the config and rewrite it after enrollment.
        self.assertTrue(any("-R thewatcher-agent:thewatcher-agent" in c and c.endswith("etc/thewatcher-agent") for c in self.host.calls_to("chown")), self.host.calls_to("chown"))
        self.assertTrue(self.host.called("systemctl start thewatcher-agent"), self.host.calls())

    def test_when_the_server_address_is_unknown_then_the_service_is_enabled_but_not_started(self):
        result = self.host.run("agent", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("systemctl enable thewatcher-agent"), self.host.calls())
        self.assertFalse(self.host.called("systemctl start"))
        self.assertFalse(any("--init-config" in c for c in self.host.calls()))

    def test_when_the_server_address_is_unknown_then_the_message_says_how_to_finish_the_setup(self):
        result = self.host.run("agent", "install")
        output = result.stdout + result.stderr
        self.assertIn("THEWATCHER_SERVER=", output)
        self.assertIn("TheWatcherAgent.conf", output)
        self.assertIn("systemctl start thewatcher-agent", output)

    def test_when_the_setup_is_finished_later_with_the_server_address_then_the_agent_starts(self):
        self.host.run("agent", "install")
        self.assertFalse(self.host.called("systemctl start"))

        result = self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example.internal", ENROLLMENT_TOKEN="abc123")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.host.root / "etc/thewatcher-agent/TheWatcherAgent.conf").is_file())
        self.assertTrue(self.host.called("systemctl start thewatcher-agent"), self.host.calls())
        self.assertEqual(len(self.host.calls_to("useradd")), 1, "the user is created only once")

    def test_when_the_agent_is_installed_then_no_firewall_rule_is_added(self):
        self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example.internal", UFW_STATE="active", FIREWALLD_STATE="running")
        self.assertFalse(self.host.called("ufw allow"))
        self.assertFalse(self.host.called("firewall-cmd --permanent"))

    def test_when_the_agent_binary_rejects_the_server_address_then_the_install_fails_and_nothing_starts(self):
        result = self.host.run("agent", "install", THEWATCHER_SERVER="bad host", FAIL_INIT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.host.called("systemctl start"))


@needs_posix_shell
class GivenAnAgentConfigToFillIn(HostCase):
    """An agent installed without a server address gets a config with two placeholders (ADR-0025)."""

    def setUp(self):
        super().setUp()
        result = self.host.run("agent", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.conf = self.host.root / "etc/thewatcher-agent/TheWatcherAgent.conf"

    def fill_in(self, server="monitor.example", token="abc123"):
        text = self.conf.read_text(encoding="utf-8")
        self.conf.write_text(text.replace("YOUR_SERVER\n", server + "\n").replace("YOUR_TOKEN\n", token + "\n"), encoding="utf-8")

    def test_when_it_is_installed_then_only_the_two_settings_of_a_first_start_are_in_it(self):
        lines = [line for line in self.conf.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")]
        self.assertEqual(lines, ["THEWATCHER_SERVER=YOUR_SERVER", "ENROLLMENT_TOKEN=YOUR_TOKEN"])
        # It will hold the token and the agent's secret key.
        self.assertEqual(stat.S_IMODE(self.conf.stat().st_mode), 0o600)

    def test_when_either_placeholder_is_left_then_the_service_may_not_start(self):
        for server, token in (("YOUR_SERVER", "YOUR_TOKEN"), ("monitor.example", "YOUR_TOKEN"), ("YOUR_SERVER", "abc123")):
            self.conf.write_text(f"THEWATCHER_SERVER={server}\nENROLLMENT_TOKEN = {token} \n", encoding="utf-8")
            result = self.host.run("agent", "configured")
            self.assertEqual(result.returncode, 1, (server, token))
            self.assertIn("TheWatcherAgent.conf", result.stderr)

    def test_when_it_is_filled_in_then_the_service_may_start_and_the_setup_keeps_the_file(self):
        self.fill_in()
        filled = self.conf.read_text(encoding="utf-8")
        self.assertEqual(self.host.run("agent", "configured").returncode, 0)

        result = self.host.run("agent", "install", THEWATCHER_SERVER="other.example", ENROLLMENT_TOKEN="other")

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), filled)
        self.assertTrue(self.host.called("systemctl start thewatcher-agent"), self.host.calls())

    def test_when_the_package_is_upgraded_or_installed_again_then_a_filled_in_config_is_not_touched(self):
        self.fill_in()
        filled = self.conf.read_text(encoding="utf-8")
        for action in ("upgrade", "remove", "install"):
            self.assertEqual(self.host.run("agent", action).returncode, 0, action)
            self.assertEqual(self.conf.read_text(encoding="utf-8"), filled, action)

    def test_when_the_setup_is_given_the_values_then_the_untouched_template_is_replaced(self):
        self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example", ENROLLMENT_TOKEN="abc123")
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "created by --init-config\n")
        self.assertEqual([p.name for p in self.conf.parent.iterdir()], ["TheWatcherAgent.conf"])

    def test_when_the_setup_is_given_the_values_then_an_edited_template_is_kept_beside_the_new_config(self):
        self.fill_in(token="YOUR_TOKEN")
        self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example", ENROLLMENT_TOKEN="abc123")
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "created by --init-config\n")
        [kept] = self.conf.parent.glob("TheWatcherAgent.conf.unfinished.*")
        self.assertIn("THEWATCHER_SERVER=monitor.example", kept.read_text(encoding="utf-8"))

    def test_when_the_configs_cannot_be_compared_then_the_edited_template_is_kept(self):
        self.fill_in(token="YOUR_TOKEN")
        write_script(self.host.stubs / "cksum", "exit 127")
        result = self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example", ENROLLMENT_TOKEN="abc123")
        self.assertEqual(result.returncode, 0, result.stderr)
        [kept] = self.conf.parent.glob("TheWatcherAgent.conf.unfinished.*")
        self.assertIn("THEWATCHER_SERVER=monitor.example", kept.read_text(encoding="utf-8"))

    def test_when_an_edited_template_is_set_aside_then_no_earlier_file_or_link_is_in_its_way(self):
        elsewhere = self.host.root / "elsewhere"
        elsewhere.mkdir()
        link = self.conf.with_name("TheWatcherAgent.conf.unfinished")
        link.symlink_to(elsewhere)
        for server in ("first.example", "second.example"):
            self.conf.write_text(f"THEWATCHER_SERVER={server}\nENROLLMENT_TOKEN=YOUR_TOKEN\n", encoding="utf-8")
            result = self.host.run("agent", "install", THEWATCHER_SERVER="monitor.example", ENROLLMENT_TOKEN="abc123")
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(list(elsewhere.iterdir()), [])
        kept = sorted(p.read_text(encoding="utf-8") for p in self.conf.parent.glob("TheWatcherAgent.conf.unfinished.*"))
        self.assertEqual([text.splitlines()[0] for text in kept], ["THEWATCHER_SERVER=first.example", "THEWATCHER_SERVER=second.example"])

    def test_when_the_values_are_refused_then_the_template_is_still_there(self):
        before = self.conf.read_text(encoding="utf-8")
        result = self.host.run("agent", "install", THEWATCHER_SERVER="bad host", FAIL_INIT="1")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), before)

    def test_when_there_is_no_config_at_all_then_the_check_leaves_that_to_the_service_definition(self):
        self.conf.unlink()
        self.assertEqual(self.host.run("agent", "configured").returncode, 0)

    def test_when_the_server_is_asked_the_same_then_that_is_a_usage_error(self):
        self.assertEqual(self.host.run("server", "configured").returncode, 2)


@needs_posix_shell
class GivenLogsBesideTheConfig(HostCase):
    """Packages before 0.13.0 logged into /etc; the logs belong in /var/log."""

    def test_when_upgraded_then_the_logs_move_to_the_log_directory_and_the_config_stays(self):
        for component, directory, name in (
            ("server", "thewatcher", "TheWatcherServer"),
            ("agent", "thewatcher-agent", "TheWatcherAgent"),
        ):
            self.host.add_user(directory)
            conf = self.host.add_config(f"etc/{directory}", f"{name}.conf", "THEWATCHER_SERVER=chosen.example\n")
            self.host.add_config(f"etc/{directory}", f"{name}.log", "live\n")
            self.host.add_config(f"etc/{directory}", f"{name}.log.1", "rotated\n")

            result = self.host.run(component, "upgrade")

            self.assertEqual(result.returncode, 0, result.stderr)
            logs = self.host.root / "var/log" / directory
            self.assertEqual((logs / f"{name}.log").read_text(encoding="utf-8"), "live\n")
            self.assertEqual((logs / f"{name}.log.1").read_text(encoding="utf-8"), "rotated\n")
            self.assertEqual([p.name for p in conf.parent.iterdir()], [conf.name])
            # A moved file would keep the SELinux label of /etc.
            self.assertTrue(any(c.startswith("restorecon -R") and c.endswith(f"var/log/{directory}") for c in self.host.calls()), self.host.calls())
            self.assertNotIn("not found", result.stderr)
            self.assertEqual(stat.S_IMODE(logs.stat().st_mode), 0o750)
            self.assertTrue(any(f"-R {directory}:{directory}" in c and c.endswith(f"var/log/{directory}") for c in self.host.calls_to("chown")))

    def add_running_agent_with_a_log(self):
        self.host.add_user("thewatcher-agent")
        self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.conf", "THEWATCHER_SERVER=chosen.example\n")
        self.host.mark_active("thewatcher-agent")
        return self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.log", "live\n")

    def service_calls(self, command="systemctl"):
        verbs = tuple(f"{command} {verb} " for verb in ("stop", "start", "restart"))
        return [call for call in self.host.calls() if call.startswith(verbs)]

    def test_when_the_service_runs_then_it_is_stopped_for_the_move_and_started_once(self):
        """Its later lines would go to the removed file when /var/log is another filesystem."""
        old = self.add_running_agent_with_a_log()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertFalse(old.exists())
        self.assertEqual(self.service_calls(), ["systemctl stop thewatcher-agent", "systemctl start thewatcher-agent"])
        # With nothing left to move, the next upgrade only restarts it.
        self.host.call_log.write_text("", encoding="utf-8")
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertEqual(self.service_calls(), ["systemctl restart thewatcher-agent"])

    def test_when_the_setup_fails_then_the_service_was_never_stopped(self):
        """A retry would find it stopped and leave it so."""
        old = self.add_running_agent_with_a_log()
        self.assertNotEqual(self.host.run("agent", "upgrade", FAIL_HANDOVER="1").returncode, 0)
        self.assertEqual(self.service_calls(), [])
        self.assertTrue(old.exists())

    def test_when_the_config_directory_cannot_be_given_back_then_it_says_so_and_starts_the_service(self):
        self.add_running_agent_with_a_log()
        result = self.host.run("agent", "upgrade", FAIL_HANDBACK="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("cannot read its config", result.stderr)
        self.assertEqual(self.service_calls(), ["systemctl stop thewatcher-agent", "systemctl start thewatcher-agent"])

    def test_when_the_service_ends_soon_after_because_it_cannot_read_its_config_then_the_next_upgrade_starts_it(self):
        self.add_running_agent_with_a_log()
        active = self.host.state / "active" / "thewatcher-agent"
        self.assertEqual(self.host.run("agent", "upgrade", FAIL_HANDBACK="1").returncode, 0)
        # It looked active when the setup checked, and then it ended.
        active.unlink()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertTrue(active.exists())
        self.assertEqual(list((self.host.root / "var/lib/thewatcher-setup").iterdir()), [])

    def test_when_a_log_name_has_a_line_break_then_no_other_file_is_touched(self):
        """The service user chooses the names, and root moves the files."""
        self.add_running_agent_with_a_log()
        elsewhere = self.host.dir / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "entry").write_text("not a log\n", encoding="utf-8")
        name = "TheWatcherAgent.log.\nentry"
        self.host.add_config("etc/thewatcher-agent", name, "odd\n")
        result = self.host.run("agent", "upgrade", cwd=elsewhere)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((elsewhere / "entry").read_text(encoding="utf-8"), "not a log\n")
        logs = self.host.root / "var/log/thewatcher-agent"
        self.assertEqual(sorted(p.name for p in logs.iterdir()), ["TheWatcherAgent.log", name])

    def stub_failing_move(self, body):
        """An mv that runs body when it moves to a directory, and else renames as usual."""
        stub = self.host.stubs / "mv"
        write_script(stub, f'for last; do :; done\ncase "$last" in */) {body}; exit 1 ;; esac\nexec /bin/mv "$@"')
        return stub

    def test_when_a_move_fails_part_way_then_the_partial_copy_goes_and_the_next_upgrade_retries(self):
        """Between filesystems mv copies, and a full disk ends it with part of the file."""
        old = self.add_running_agent_with_a_log()
        logs = self.host.root / "var/log/thewatcher-agent"
        stub = self.stub_failing_move('printf li > "$last/$(basename "$1")"')
        # The second failure keeps the name that the first one gave.
        for _ in range(2):
            result = self.host.run("agent", "upgrade")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("could not move", result.stderr)
            self.assertEqual(list(logs.iterdir()), [])
            self.assertEqual(
                sorted(p.name for p in old.parent.iterdir()), ["TheWatcherAgent.conf", "TheWatcherAgent.log.earlier"]
            )
        # The service has started since, and with it a new log.
        (logs / old.name).write_text("new\n", encoding="utf-8")

        stub.unlink()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertEqual((logs / old.name).read_text(encoding="utf-8"), "new\n")
        self.assertEqual((logs / f"{old.name}.earlier").read_text(encoding="utf-8"), "live\n")
        self.assertEqual([p.name for p in old.parent.iterdir()], ["TheWatcherAgent.conf"])

    def test_when_earlier_logs_have_the_name_then_one_that_cannot_be_moved_gets_a_free_one(self):
        old = self.add_running_agent_with_a_log()
        logs = self.host.root / "var/log/thewatcher-agent"
        # One that was moved before, and one that could not be moved yet.
        self.host.add_config("var/log/thewatcher-agent", f"{old.name}.earlier", "first\n")
        self.host.add_config("etc/thewatcher-agent", f"{old.name}.earlier.2", "second\n")
        stub = self.stub_failing_move(":")
        # Again under the names they have by then.
        for _ in range(2):
            self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        (logs / old.name).write_text("new\n", encoding="utf-8")

        stub.unlink()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertEqual(
            {p.name: p.read_text(encoding="utf-8") for p in logs.iterdir()},
            {
                old.name: "new\n",
                f"{old.name}.earlier": "first\n",
                f"{old.name}.earlier.2": "second\n",
                f"{old.name}.earlier.3": "live\n",
            },
        )
        self.assertEqual([p.name for p in old.parent.iterdir()], ["TheWatcherAgent.conf"])

    def test_when_a_move_is_killed_after_its_work_is_done_then_the_log_is_kept(self):
        old = self.add_running_agent_with_a_log()
        self.stub_failing_move('/bin/mv "$@"')
        result = self.host.run("agent", "upgrade")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("could not move", result.stderr)
        moved = self.host.root / "var/log/thewatcher-agent" / old.name
        self.assertEqual(moved.read_text(encoding="utf-8"), "live\n")

    def test_when_the_logs_move_then_the_service_starts_only_after_its_directories_are_its_own(self):
        self.add_running_agent_with_a_log()
        self.host.run("agent", "upgrade")
        calls = self.host.calls()
        started = calls.index("systemctl start thewatcher-agent")
        stopped = calls.index("systemctl stop thewatcher-agent")
        for directory in ("etc/thewatcher-agent", "var/log/thewatcher-agent"):
            owners = [(i, c) for i, c in enumerate(calls) if c.startswith("chown ") and c.endswith(directory)]
            self.assertTrue(any(stopped < i < started and " root:root " in c for i, c in owners), directory)
            index, last = owners[-1]
            self.assertLess(index, started)
            self.assertIn("thewatcher-agent:thewatcher-agent", last)

    def test_when_a_disabled_service_runs_then_a_debian_upgrade_starts_it_again(self):
        """deb-systemd-invoke does not start a disabled unit, and does not say so."""
        old = self.add_running_agent_with_a_log()
        result = self.host.run("agent", "upgrade", DPKG_MAINTSCRIPT_NAME="postinst", DISABLED="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(old.exists())
        self.assertTrue((self.host.state / "active" / "thewatcher-agent").exists())

    def test_when_the_service_does_not_start_again_then_it_says_so_and_the_next_upgrade_starts_it(self):
        """The next upgrade must not take it for a service the administrator stopped."""
        self.add_running_agent_with_a_log()
        active = self.host.state / "active" / "thewatcher-agent"
        state = self.host.root / "var/lib/thewatcher-setup"
        result = self.host.run("agent", "upgrade", FAIL_START="1", FAIL_HANDBACK="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("could not start thewatcher-agent again", result.stderr)
        self.assertFalse(active.exists())
        self.assertEqual([p.name for p in state.iterdir()], ["agent.restart"])

        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertTrue(active.exists())
        self.assertEqual(list(state.iterdir()), [])

        # Once it ran again, a service the administrator stops stays stopped.
        active.unlink()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertFalse(active.exists())

    def test_when_the_service_was_started_by_hand_then_the_next_upgrade_restarts_and_forgets(self):
        self.add_running_agent_with_a_log()
        self.host.run("agent", "upgrade", FAIL_START="1")
        self.host.mark_active("thewatcher-agent")
        self.host.call_log.write_text("", encoding="utf-8")
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertEqual(self.service_calls(), ["systemctl restart thewatcher-agent"])
        self.assertEqual(list((self.host.root / "var/lib/thewatcher-setup").iterdir()), [])

    def test_when_the_service_was_stopped_then_the_logs_move_and_it_stays_stopped(self):
        old = self.add_running_agent_with_a_log()
        (self.host.state / "active" / "thewatcher-agent").unlink()
        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)
        self.assertFalse(old.exists())
        self.assertEqual(self.service_calls(), [])

    def test_when_policy_does_not_let_the_service_stop_then_its_log_is_left_alone(self):
        old = self.add_running_agent_with_a_log()
        result = self.host.run("agent", "upgrade", DPKG_MAINTSCRIPT_NAME="postinst", POLICY_DENIES="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(old.read_text(encoding="utf-8"), "live\n")
        self.assertIn("could not stop thewatcher-agent", result.stdout + result.stderr)
        self.assertEqual(list((self.host.root / "var/lib/thewatcher-setup").iterdir()), [])

    def test_when_the_new_log_exists_or_the_old_one_is_a_link_then_neither_is_moved(self):
        self.host.add_user("thewatcher-agent")
        self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.conf", "THEWATCHER_SERVER=chosen.example\n")
        old = self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.log", "old\n")
        new = self.host.add_config("var/log/thewatcher-agent", "TheWatcherAgent.log", "new\n")
        link = old.with_name("TheWatcherAgent.log.1")
        link.symlink_to(self.host.root / "elsewhere")

        self.assertEqual(self.host.run("agent", "upgrade").returncode, 0)

        self.assertEqual(new.read_text(encoding="utf-8"), "new\n")
        self.assertEqual(old.read_text(encoding="utf-8"), "old\n")
        self.assertTrue(link.is_symlink())


@needs_posix_shell
class GivenAnAgentPackageUpgraded(HostCase):
    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher-agent")
        self.conf = self.host.add_config("etc/thewatcher-agent", "TheWatcherAgent.conf", "THEWATCHER_SERVER=chosen.example\n")

    def test_when_the_agent_is_running_then_it_is_restarted(self):
        self.host.mark_active("thewatcher-agent")
        self.host.run("agent", "upgrade", THEWATCHER_SERVER="ignored.example")
        self.assertTrue(self.host.called("systemctl restart thewatcher-agent"), self.host.calls())

    def test_when_upgraded_then_the_environment_does_not_replace_an_existing_config(self):
        self.host.run("agent", "upgrade", THEWATCHER_SERVER="ignored.example")
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "THEWATCHER_SERVER=chosen.example\n")


@needs_posix_shell
class GivenAServerPackageOnAnOpenRCHost(HostCase):
    flavour = "openrc"

    def test_when_it_is_installed_then_the_user_is_created_with_the_busybox_tools(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.calls_to("useradd"), [])
        self.assertTrue(self.host.called("addgroup -S thewatcher"), self.host.calls())
        adduser = self.host.calls_to("adduser")
        self.assertEqual(len(adduser), 1)
        self.assertIn("-S", adduser[0].split())
        self.assertIn("thewatcher", adduser[0].split())

    def test_when_it_is_installed_then_the_service_is_added_to_the_default_runlevel_and_started(self):
        self.host.run("server", "install")
        self.assertTrue(self.host.called("rc-update add thewatcher-server default"), self.host.calls())
        self.assertTrue(self.host.called("rc-service thewatcher-server start"), self.host.calls())
        self.assertEqual(self.host.calls_to("systemctl"), [])

    def test_when_upgraded_and_running_then_it_is_restarted_through_openrc(self):
        self.host.add_user("thewatcher")
        self.host.add_config("etc/thewatcher", "TheWatcherServer.conf")
        self.host.mark_active("thewatcher-server")
        self.host.run("server", "upgrade")
        self.assertTrue(self.host.called("rc-service thewatcher-server restart"), self.host.calls())

    def test_when_removed_then_it_is_stopped_and_taken_out_of_the_runlevel(self):
        self.host.add_user("thewatcher")
        self.host.run("server", "remove")
        self.assertTrue(self.host.called("rc-service thewatcher-server stop"), self.host.calls())
        self.assertTrue(self.host.called("rc-update del thewatcher-server default"), self.host.calls())


@needs_posix_shell
class GivenAnOpenRCHostThatIsNotRunning(HostCase):
    flavour = "openrc"
    running = False

    def test_when_it_is_installed_then_the_service_is_added_but_not_started(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("rc-update add thewatcher-server default"), self.host.calls())
        self.assertFalse(self.host.called("rc-service thewatcher-server start"))


@needs_posix_shell
class GivenAPackageWithoutAServiceDefinition(HostCase):
    flavour = "none"
    running = False

    def test_when_it_is_installed_then_it_warns_and_still_creates_the_config_without_failing(self):
        result = self.host.run("server", "install")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning", (result.stdout + result.stderr).lower())
        self.assertTrue((self.host.root / "etc/thewatcher/TheWatcherServer.conf").is_file())


@needs_posix_shell
class GivenBadArguments(HostCase):
    def test_when_the_component_is_unknown_then_it_is_refused_before_anything_changes(self):
        result = self.host.run("proxy", "install")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.host.calls(), [])

    def test_when_the_action_is_unknown_then_it_is_refused_before_anything_changes(self):
        result = self.host.run("server", "purge")
        self.assertEqual(result.returncode, 2)
        self.assertEqual(self.host.calls(), [])

    def test_when_an_argument_is_missing_then_the_usage_is_printed(self):
        environment = dict(os.environ, THEWATCHER_ROOT=str(self.host.root))
        result = subprocess.run(["sh", str(HELPER), "server"], capture_output=True, text=True, env=environment, timeout=60, check=False)
        self.assertEqual(result.returncode, 2)
        self.assertIn("usage", result.stderr.lower())


@needs_posix_shell
class GivenTheHelperScript(unittest.TestCase):
    def test_when_it_is_parsed_by_a_strict_posix_shell_then_it_has_no_syntax_errors(self):
        for shell in ("dash", "sh"):
            if shutil.which(shell):
                result = subprocess.run([shell, "-n", str(HELPER)], capture_output=True, text=True, check=False)
                self.assertEqual(result.returncode, 0, f"{shell} -n: {result.stderr}")

    def test_when_the_config_directory_is_prepared_then_root_takes_it_before_its_mode_is_set(self):
        """Mode first would let the service user, still the owner, make the directory writable
        (0777) in the gap, and the chown would keep that mode."""
        text = HELPER.read_text(encoding="utf-8")
        self.assertIn('chown root:root "$1" && chmod "$2" "$1"', text[text.index("take_back() {"):])
        prepare = text[text.index("prepare_files() {"):]
        self.assertLess(prepare.index('take_back "${conf_dir}" 0700'), prepare.index("create_config"))

    def test_when_it_is_read_then_it_uses_no_bashisms(self):
        text = HELPER.read_text(encoding="utf-8")
        for bashism in ("[[", "function ", "local ", "source ", "<<<", "$'", "${!", "=~"):
            self.assertNotIn(bashism, text, f"bash-only syntax {bashism!r} breaks Alpine's busybox sh")
        # diffutils is not on a minimal openSUSE, and the packages do not depend on it.
        self.assertNotRegex(text, r"(?m)^[^#\n]*\b(cmp|diff) ")

    def test_when_it_is_read_then_it_keeps_unix_line_endings(self):
        self.assertNotIn(b"\r", HELPER.read_bytes())


SYSTEMD_DIR = REPO_ROOT / "packaging" / "linux" / "systemd"
OPENRC_DIR = REPO_ROOT / "packaging" / "linux" / "openrc"


def helper_setting(component, name):
    """A per-component variable from the helper's `case` block, e.g. user=thewatcher."""
    text = HELPER.read_text(encoding="utf-8")
    block = text.split(f"    {component})", 1)[1].split(";;", 1)[0]
    for line in block.splitlines():
        line = line.strip()
        if line.startswith(name + "="):
            return line.split("=", 1)[1]
    raise AssertionError(f"{name} not set for {component} in {HELPER.name}")


def unit_settings(path):
    """The KEY=VALUE lines of a systemd unit as a dict (the last one wins)."""
    settings = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith(("#", "[")):
            key, _, value = line.partition("=")
            settings[key.strip()] = value.strip()
    return settings


class GivenTheSystemdUnits(unittest.TestCase):
    def unit(self, component):
        return unit_settings(SYSTEMD_DIR / f"thewatcher-{component}.service")

    def test_when_a_unit_is_read_then_it_runs_as_the_user_the_helper_creates(self):
        for component in ("server", "agent"):
            unit = self.unit(component)
            self.assertEqual(unit["User"], helper_setting(component, "user"))
            self.assertEqual(unit["Group"], helper_setting(component, "user"))

    def test_when_a_unit_is_read_then_it_never_runs_as_root(self):
        for component in ("server", "agent"):
            self.assertNotIn(self.unit(component)["User"], ("root", "0"))

    def test_when_a_unit_is_read_then_it_starts_the_installed_binary_with_the_config_the_helper_creates(self):
        for component in ("server", "agent"):
            expected = "/usr/bin/{} --config {}/{} --log-dir {}".format(
                helper_setting(component, "binary_name"),
                helper_setting(component, "config_dir"),
                helper_setting(component, "config_name"),
                helper_setting(component, "log_dir"),
            )
            self.assertEqual(self.unit(component)["ExecStart"], expected)
            self.assertEqual("/var/log/" + self.unit(component)["LogsDirectory"], helper_setting(component, "log_dir"))

    def test_when_the_agent_unit_is_read_then_it_asks_the_helper_whether_the_config_is_filled_in(self):
        self.assertEqual(
            self.unit("agent")["ExecCondition"], "/bin/sh /usr/lib/thewatcher/service-setup-agent agent configured"
        )

    def test_when_a_unit_is_read_then_it_may_write_only_the_directories_the_component_owns(self):
        server = self.unit("server")["ReadWritePaths"].split()
        self.assertEqual(sorted(server), sorted([helper_setting("server", "config_dir"), helper_setting("server", "data_dir")]))
        self.assertEqual(self.unit("agent")["ReadWritePaths"].split(), [helper_setting("agent", "config_dir")])

    def test_when_a_unit_is_read_then_it_is_hardened_and_restarts_after_a_failure(self):
        for component in ("server", "agent"):
            unit = self.unit(component)
            self.assertEqual(unit["NoNewPrivileges"], "true")
            self.assertEqual(unit["ProtectSystem"], "strict")
            self.assertEqual(unit["PrivateTmp"], "true")
            self.assertEqual(unit["Restart"], "on-failure")
            self.assertEqual(unit["WantedBy"], "multi-user.target")

    def test_when_the_agent_has_no_config_yet_then_the_unit_is_skipped_instead_of_failing_every_boot(self):
        agent = self.unit("agent")
        self.assertEqual(agent["ConditionPathExists"], "{}/{}".format(helper_setting("agent", "config_dir"), helper_setting("agent", "config_name")))

    def test_when_the_server_unit_is_read_then_it_has_no_condition_because_it_creates_its_own_config(self):
        self.assertNotIn("ConditionPathExists", self.unit("server"))


class GivenTheOpenRCScripts(unittest.TestCase):
    def script(self, component):
        return (OPENRC_DIR / f"thewatcher-{component}").read_text(encoding="utf-8")

    def setting(self, component, name):
        for line in self.script(component).splitlines():
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip().strip('"')
        raise AssertionError(f"{name} missing from the {component} OpenRC script")

    def function(self, component, name):
        """The body of a shell function defined at the left margin: 'name() {' to the closing '}'."""
        lines = self.script(component).splitlines()
        start = next((i for i, line in enumerate(lines) if line.startswith(name + "()")), None)
        self.assertIsNotNone(start, f"{name}() missing from the {component} OpenRC script")
        end = next(i for i in range(start + 1, len(lines)) if lines[i] == "}")
        return "\n".join(lines[start:end + 1])

    def test_when_a_script_is_read_then_it_is_an_openrc_run_script(self):
        for component in ("server", "agent"):
            self.assertTrue(self.script(component).startswith("#!/sbin/openrc-run" + chr(10)))

    def test_when_a_script_is_read_then_it_runs_as_the_user_the_helper_creates(self):
        for component in ("server", "agent"):
            user = helper_setting(component, "user")
            self.assertEqual(self.setting(component, "command_user"), f"{user}:{user}")

    def test_when_a_script_is_read_then_it_starts_the_installed_binary_with_the_helpers_config(self):
        for component in ("server", "agent"):
            self.assertEqual(self.setting(component, "command"), "/usr/bin/" + helper_setting(component, "binary_name"))
            self.assertEqual(
                self.setting(component, "command_args"),
                "--config {}/{} --log-dir {}".format(
                    helper_setting(component, "config_dir"),
                    helper_setting(component, "config_name"),
                    helper_setting(component, "log_dir"),
                ),
            )

    def test_when_the_server_script_is_read_then_openrc_supervises_and_restarts_the_process(self):
        self.assertEqual(self.setting("server", "supervisor"), "supervise-daemon")

    def test_when_the_agent_script_is_read_then_it_runs_unsupervised_so_a_disconnect_command_ends_it(self):
        """supervise-daemon restarts a process however it exits, which would undo the
        server's DISCONNECT command (issue #85). systemd's Restart=on-failure has no
        OpenRC equivalent, so the agent is not restarted at all, as on FreeBSD."""
        script = self.script("agent")
        self.assertFalse(any(line.startswith(("supervisor=", "respawn_")) for line in script.splitlines()))
        self.assertEqual(self.setting("agent", "command_background"), "true")
        self.assertEqual(self.setting("agent", "pidfile"), "/run/${RC_SVCNAME}.pid")

    def test_when_the_agent_has_no_config_yet_then_openrc_refuses_to_start_it(self):
        body = self.function("agent", "start_pre")
        config = "{}/{}".format(helper_setting("agent", "config_dir"), helper_setting("agent", "config_name"))
        self.assertIn(config, body)
        self.assertIn("return 1", body)

    def test_when_the_agent_script_is_read_then_it_has_no_required_files(self):
        """openrc-run checks required_files for every command, stop and status included
        (0.62.6, sh/openrc-run.sh.in). A missing config would then make `rc-service stop` fail
        before it signals anything, and package removal ignores that failure and leaves the
        agent running. Only start has to be refused."""
        for component in ("server", "agent"):
            self.assertFalse(
                any(line.startswith("required_files") for line in self.script(component).splitlines()),
                component,
            )

    @needs_posix_shell
    def test_when_a_script_is_parsed_by_a_posix_shell_then_it_has_no_syntax_errors(self):
        for component in ("server", "agent"):
            result = subprocess.run(["sh", "-n", str(OPENRC_DIR / f"thewatcher-{component}")], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_when_a_script_is_read_then_it_keeps_unix_line_endings(self):
        for component in ("server", "agent"):
            self.assertNotIn(bytes([13]), (OPENRC_DIR / f"thewatcher-{component}").read_bytes())


if __name__ == "__main__":
    # Each case is named as it starts and its result printed as it ends, so a
    # stall is named in the log even when meson ends the file (meson.build).
    unittest.main(verbosity=2)
