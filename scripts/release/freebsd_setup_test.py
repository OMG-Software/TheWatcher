#!/usr/bin/env python3
"""Behaviour tests for packaging/freebsd/service-setup.sh and the rc.d scripts.

The helper runs from the pkg scripts of the FreeBSD packages (post-install and
pre-deinstall). Like service_setup_test.py, these run it against a fake root
with stand-in pw, sysrc and service commands, so nothing on the machine is
touched. FreeBSD's pkg runs its old and new scripts in an order that differs
between versions, so the helper decides from state (is the user there? what does
rc.conf say?) and the tests check exactly that. Each test is one
GIVEN / WHEN / THEN case.

Run directly (python3 scripts/release/freebsd_setup_test.py) or through
`meson test --suite release`.
"""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import service_setup_test as common  # noqa: E402  (path set up above; module, so its tests are not collected here)

HELPER = common.REPO_ROOT / "packaging" / "freebsd" / "service-setup.sh"
RCD_DIR = common.REPO_ROOT / "packaging" / "freebsd"
needs_posix_shell = common.needs_posix_shell

# The agent only gets a config, and so only starts, when it is told where the server is.
ADDRESS = {"THEWATCHER_SERVER": "monitor.example.internal"}

# Variables live in $STATE/rc/<name>; an unset variable makes sysrc fail, as on a real host.
STUBS = {
    "id": '[ -e "$STATE/users/$1" ]',
    "pw": """
if [ "$1" = useradd ]; then
  shift
  while [ $# -gt 0 ]; do
    [ "$1" = -n ] && { mkdir -p "$STATE/users"; : > "$STATE/users/$2"; }
    shift
  done
fi
exit 0
""",
    # FAIL_HANDOVER makes only the recursive hand-over to the service user fail.
    "chown": """
case "$*" in -R*) [ -z "${FAIL_HANDOVER:-}" ] || exit 1 ;; esac
exit 0
""",
    "sysrc": """
# -s <service> scopes the lookup to rc.conf.d/<service>; the fake keeps one value per variable.
[ "$1" = -s ] && shift 2
if [ "$1" = -n ]; then
  [ -e "$STATE/rc/$2" ] && cat "$STATE/rc/$2" && exit 0
  echo "sysrc: unknown variable '$2'" >&2
  exit 1
fi
name="${1%%=*}"
value="${1#*=}"
# FAIL_SYSRC_WRITE: a read-only rc.conf, as in an image build or a restricted jail.
[ -z "${FAIL_SYSRC_WRITE:-}" ] || { echo "sysrc: cannot write /etc/rc.conf" >&2; exit 1; }
mkdir -p "$STATE/rc"
echo "$value" > "$STATE/rc/$name"
""",
    "service": """
svc="$1"
case "$2" in
  onestatus) [ -e "$STATE/running/$svc" ] ;;
  start|restart|onestart|onerestart)
    [ -z "${FAIL_START:-}" ] || exit 1
    mkdir -p "$STATE/running"; : > "$STATE/running/$svc" ;;
  onestop|stop) rm -f "$STATE/running/$svc" ;;
  *) exit 0 ;;
esac
""",
}


class FakeBSDHost:
    def __init__(self):
        self.dir = Path(tempfile.mkdtemp(prefix="thewatcher-bsd-setup-"))
        self.root = self.dir / "root"
        self.state = self.dir / "state"
        self.stubs = self.dir / "stubs"
        self.call_log = self.dir / "calls.log"
        self.call_log.write_text("", encoding="utf-8")
        common.write_script(self.root / "usr/local/bin" / "TheWatcherAgent", common.FAKE_BINARY)
        common.write_script(self.root / "usr/local/etc/rc.d" / "thewatcher_agent", "exit 0")
        for name, body in STUBS.items():
            common.write_script(self.stubs / name, f'echo "{name} $*" >> "$CALL_LOG"\n{body}')

    def cleanup(self):
        shutil.rmtree(self.dir, ignore_errors=True)

    def add_user(self, name):
        (self.state / "users").mkdir(parents=True, exist_ok=True)
        (self.state / "users" / name).write_text("", encoding="utf-8")

    def set_rc(self, name, value):
        (self.state / "rc").mkdir(parents=True, exist_ok=True)
        # newline="\n": on Windows a CR written here would stay in the value the shell reads back.
        (self.state / "rc" / name).write_bytes((value + "\n").encode("utf-8"))

    def mark_running(self, service):
        (self.state / "running").mkdir(parents=True, exist_ok=True)
        (self.state / "running" / service).write_text("", encoding="utf-8")

    def add_config(self, directory, name, text="edited by the administrator\n"):
        path = self.root / directory / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def run(self, component, action, **env):
        environment = dict(os.environ)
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
        environment.update(env)
        return subprocess.run(
            ["sh", str(HELPER), component, action],
            capture_output=True, text=True, env=environment, timeout=60, check=False,
        )

    def calls(self):
        return self.call_log.read_text(encoding="utf-8").replace(chr(92), "/").splitlines()

    def called(self, prefix):
        prefix = prefix.replace(chr(92), "/")
        return any(line == prefix or line.startswith(prefix + " ") for line in self.calls())

    def calls_to(self, command):
        return [line for line in self.calls() if line.split(" ", 1)[0] == command]

    def rc(self, name):
        path = self.state / "rc" / name
        return path.read_text(encoding="utf-8").strip() if path.exists() else None


class HostCase(unittest.TestCase):
    def setUp(self):
        self.host = FakeBSDHost()
        self.addCleanup(self.host.cleanup)


@needs_posix_shell
class GivenAnAgentPackageJustInstalledOnFreeBSD(HostCase):
    def test_when_it_is_installed_then_the_service_user_and_group_are_created(self):
        result = self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("pw groupadd -n thewatcher-agent"), self.host.calls())
        user = self.host.calls_to("pw")[-1]
        self.assertIn("useradd", user)
        self.assertIn("-n thewatcher-agent", user)
        self.assertIn("/usr/sbin/nologin", user)

    def test_when_it_is_installed_then_the_binary_creates_the_config_for_the_given_server(self):
        self.host.run("agent", "setup", **ADDRESS)
        conf = self.host.root / "usr/local/etc/thewatcher-agent/TheWatcherAgent.conf"
        self.assertTrue(conf.is_file())
        self.assertTrue(
            self.host.called(f"TheWatcherAgent --init-config --config {conf} --server-host monitor.example.internal"),
            self.host.calls(),
        )

    def test_when_it_is_installed_then_the_directories_belong_to_the_service_user(self):
        self.host.run("agent", "setup", **ADDRESS)
        chowns = self.host.calls_to("chown")
        self.assertTrue(any("thewatcher-agent:thewatcher-agent" in c and "usr/local/etc/thewatcher-agent" in c for c in chowns), chowns)
        self.assertFalse(any("var/db" in c for c in chowns), "the agent has no data directory")

    def test_when_it_is_installed_for_the_first_time_then_it_is_enabled_in_rc_conf_and_started(self):
        result = self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_the_package_script_runs_it_then_the_service_is_enabled_but_not_started(self):
        """pkg kills every process a package script leaves running, so starting here would be undone."""
        result = self.host.run("agent", "setup", **ADDRESS, THEWATCHER_NO_START="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertFalse(self.host.called("service thewatcher_agent start"), self.host.calls())
        self.assertIn("service thewatcher_agent start", result.stdout)

    def test_when_the_rc_setting_is_read_then_it_is_the_one_for_this_service(self):
        """rc.conf.d/<service> counts for rc.d, so the helper must read it too."""
        self.host.run("agent", "setup", **ADDRESS)
        self.assertTrue(self.host.called("sysrc -s thewatcher_agent -n thewatcher_agent_enable"), self.host.calls())

    def test_when_it_is_set_up_twice_then_the_user_and_config_are_created_once(self):
        self.host.run("agent", "setup", **ADDRESS)
        self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(len(self.host.calls_to("pw")), 2, "one groupadd and one useradd, from the first run only")
        self.assertEqual(len([c for c in self.host.calls() if "--init-config" in c]), 1)


@needs_posix_shell
class GivenAnAgentPackageUpgradedOnFreeBSD(HostCase):
    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher-agent")
        self.conf = self.host.add_config("usr/local/etc/thewatcher-agent", "TheWatcherAgent.conf")

    def test_when_the_service_is_enabled_and_running_then_it_is_restarted_onto_the_new_binary(self):
        self.host.set_rc("thewatcher_agent_enable", "YES")
        self.host.mark_running("thewatcher_agent")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertTrue(self.host.called("service thewatcher_agent restart"), self.host.calls())

    def test_when_pkg_stopped_the_enabled_service_for_the_upgrade_then_it_is_started_again(self):
        self.host.set_rc("thewatcher_agent_enable", "YES")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_the_package_script_upgrades_a_running_service_then_it_is_left_running(self):
        self.host.set_rc("thewatcher_agent_enable", "YES")
        self.host.mark_running("thewatcher_agent")
        result = self.host.run("agent", "setup", **ADDRESS, THEWATCHER_NO_START="1")
        self.assertFalse(self.host.called("service thewatcher_agent restart"), self.host.calls())
        self.assertIn("service thewatcher_agent restart", result.stdout)

    def test_when_the_enable_setting_is_empty_then_it_is_kept_and_the_service_is_not_started(self):
        """An empty value is the administrator's choice, not a variable that was never set."""
        self.host.set_rc("thewatcher_agent_enable", "")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "")
        self.assertFalse(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_the_config_exists_then_the_directory_is_taken_back_before_the_config_is_touched(self):
        """The service user owns the directory, so it must not be able to swap the file under root."""
        self.host.run("agent", "setup", **ADDRESS)
        conf_dir = str(self.host.root / "usr/local/etc/thewatcher-agent").replace(chr(92), "/")
        chowns = [c for c in self.host.calls_to("chown") if conf_dir in c]
        self.assertTrue(chowns and chowns[0].startswith("chown root:wheel"), chowns)

    @unittest.skipIf(os.name != "posix", "symbolic links need POSIX")
    def test_when_the_config_is_a_symbolic_link_then_its_target_is_not_changed(self):
        target = self.host.root / "elsewhere"
        target.write_text("not ours\n", encoding="utf-8")
        target.chmod(0o644)
        self.conf.unlink()
        self.conf.symlink_to(target)
        result = self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.stat().st_mode & 0o777, 0o644)
        self.assertIn("symbolic link", result.stderr)

    def test_when_the_config_directory_is_prepared_then_root_takes_it_before_its_mode_is_set(self):
        """Mode first would let the service user, still the owner, make the directory writable
        (0777) in the gap, and the chown would keep that mode."""
        text = HELPER.read_text(encoding="utf-8")
        prepare = text[text.index("prepare_files() {"):]
        self.assertLess(prepare.index('chown root:wheel "${conf_dir}"'), prepare.index('chmod 0700 "${conf_dir}"'))

    def test_when_the_service_is_started_again_then_a_stopped_one_is_not_asked_to_restart(self):
        self.host.set_rc("thewatcher_agent_enable", "YES")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertFalse(self.host.called("service thewatcher_agent restart"))

    def test_when_the_administrator_disabled_the_service_then_it_stays_disabled_and_stopped(self):
        self.host.set_rc("thewatcher_agent_enable", "NO")
        result = self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "NO")
        self.assertFalse(self.host.called("service thewatcher_agent start"))
        self.assertFalse(self.host.called("service thewatcher_agent restart"))

    def test_when_the_service_was_never_enabled_then_this_is_treated_as_a_first_setup(self):
        """Packages before 0.10.3 shipped only binaries, so rc.conf has no entry."""
        self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_upgraded_then_the_existing_config_is_left_alone(self):
        self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "edited by the administrator\n")
        self.assertFalse(any("--init-config" in c for c in self.host.calls()))

    def test_when_the_user_is_missing_but_a_config_exists_then_the_user_is_created_and_the_config_adopted(self):
        shutil.rmtree(self.host.state / "users")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertTrue(self.host.called("pw groupadd -n thewatcher-agent"))
        self.assertTrue(any("thewatcher-agent:thewatcher-agent" in c and "usr/local/etc/thewatcher-agent" in c for c in self.host.calls_to("chown")))
        self.assertEqual(self.conf.read_text(encoding="utf-8"), "edited by the administrator\n")

    def test_when_the_service_cannot_start_then_the_package_still_installs_with_a_warning(self):
        self.host.set_rc("thewatcher_agent_enable", "YES")
        result = self.host.run("agent", "setup", **ADDRESS, FAIL_START="1")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning", (result.stdout + result.stderr).lower())


@needs_posix_shell
class GivenAnAgentPackageThatCannotCreateItsConfigOnFreeBSD(HostCase):
    def test_when_init_config_fails_then_setup_fails_and_nothing_is_started(self):
        result = self.host.run("agent", "setup", FAIL_INIT="1", **ADDRESS)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(self.host.called("service thewatcher_agent start"))
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), None)


@needs_posix_shell
class GivenASetupThatStoppedPartWayOnFreeBSD(HostCase):
    """The rc.conf variable is written only after every step that can stop the setup, and an
    administrator's NO is kept, so no separate marker is needed here (the Linux helper needs
    one because nothing it can read records the administrator's choice)."""

    def test_when_the_handover_fails_after_the_config_was_created_then_a_retry_completes_the_setup(self):
        first = self.host.run("agent", "setup", **ADDRESS, FAIL_HANDOVER="1")
        self.assertNotEqual(first.returncode, 0)
        self.assertTrue((self.host.root / "usr/local/etc/thewatcher-agent/TheWatcherAgent.conf").is_file())
        self.assertIsNone(self.host.rc("thewatcher_agent_enable"))
        self.assertFalse(self.host.called("service thewatcher_agent start"))

        retry = self.host.run("agent", "setup", **ADDRESS)
        self.assertEqual(retry.returncode, 0, retry.stderr)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_an_agent_without_a_server_address_is_disabled_then_a_later_setup_keeps_it_disabled(self):
        self.host.run("agent", "setup")
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.host.set_rc("thewatcher_agent_enable", "NO")  # the administrator's choice
        self.host.run("agent", "setup")
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "NO")
        self.assertFalse(self.host.called("service thewatcher_agent start"))


@needs_posix_shell
class GivenAnRcConfThatCannotBeWrittenOnFreeBSD(HostCase):
    """A read-only rc.conf (an image build, a restricted jail) makes sysrc fail. Nothing was recorded, so
    the helper must not say it enabled the service, and must not say an administrator disabled it either:
    that would be a choice nobody made."""

    def run_setup(self, with_address=True, **env):
        address = ADDRESS if with_address else {}
        return self.host.run("agent", "setup", FAIL_SYSRC_WRITE="1", **address, **env)

    def test_when_the_write_fails_then_the_service_is_not_reported_as_enabled(self):
        result = self.run_setup()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("enabled in rc.conf", result.stdout + result.stderr)
        self.assertIsNone(self.host.rc("thewatcher_agent_enable"))

    def test_when_the_write_fails_then_it_is_not_reported_as_an_administrators_choice(self):
        result = self.run_setup()
        self.assertNotIn("disabled in rc.conf", result.stdout + result.stderr)

    def test_when_the_write_fails_then_it_says_how_to_enable_the_service_by_hand(self):
        result = self.run_setup()
        self.assertIn("could not set thewatcher_agent_enable=YES in rc.conf", result.stderr)
        self.assertIn("sysrc thewatcher_agent_enable=YES", result.stderr)

    def test_when_the_write_fails_then_the_service_is_not_started(self):
        self.run_setup()
        self.assertFalse(self.host.called("service thewatcher_agent start"))
        self.assertFalse(self.host.called("service thewatcher_agent restart"))

    def test_when_the_write_fails_then_the_user_and_the_config_are_still_set_up(self):
        self.run_setup()
        self.assertTrue(self.host.called("pw useradd"), self.host.calls())
        self.assertTrue((self.host.root / "usr/local/etc/thewatcher-agent/TheWatcherAgent.conf").is_file())

    def test_when_the_write_fails_for_an_agent_without_a_server_address_then_the_message_still_says_how_to_finish(self):
        result = self.run_setup(with_address=False)
        self.assertIn("sysrc thewatcher_agent_enable=YES", result.stderr)
        self.assertIn("THEWATCHER_SERVER=YOUR_SERVER", result.stdout)


@needs_posix_shell
class GivenAnAgentPackageRemovedOnFreeBSD(HostCase):
    def setUp(self):
        super().setUp()
        self.host.add_user("thewatcher-agent")
        self.conf = self.host.add_config("usr/local/etc/thewatcher-agent", "TheWatcherAgent.conf")
        self.host.set_rc("thewatcher_agent_enable", "YES")

    def test_when_the_service_is_running_then_it_is_stopped(self):
        self.host.mark_running("thewatcher_agent")
        result = self.host.run("agent", "stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("service thewatcher_agent onestop"), self.host.calls())

    def test_when_the_service_is_not_running_then_nothing_is_stopped(self):
        result = self.host.run("agent", "stop")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.host.called("service thewatcher_agent onestop"))

    def test_when_stopped_then_the_rc_conf_choice_the_config_and_the_user_are_kept(self):
        self.host.mark_running("thewatcher_agent")
        self.host.run("agent", "stop")
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertTrue(self.conf.is_file())
        self.assertFalse(self.host.called("pw userdel"))

    def test_when_the_package_is_installed_again_then_the_kept_rc_conf_choice_starts_it(self):
        self.host.mark_running("thewatcher_agent")
        self.host.run("agent", "stop")
        self.host.run("agent", "setup", **ADDRESS)
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())


@needs_posix_shell
class GivenAnAgentPackageOnFreeBSD(HostCase):
    def test_when_the_server_address_is_in_the_environment_then_the_config_is_created_and_the_agent_starts(self):
        result = self.host.run("agent", "setup", THEWATCHER_SERVER="monitor.example.internal", ENROLLMENT_TOKEN="abc123")
        self.assertEqual(result.returncode, 0, result.stderr)
        conf = self.host.root / "usr/local/etc/thewatcher-agent/TheWatcherAgent.conf"
        self.assertTrue(
            self.host.called(
                f"TheWatcherAgent --init-config --config {conf} --server-host monitor.example.internal "
                "--enrollment-token abc123"
            ),
            self.host.calls(),
        )
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())
        self.assertNotIn("no ENROLLMENT_TOKEN", result.stderr)

    def test_when_there_is_no_token_then_the_setup_warns_that_the_agent_cannot_enroll(self):
        result = self.host.run("agent", "setup", THEWATCHER_SERVER="monitor.example.internal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("warning: no ENROLLMENT_TOKEN was given, so this agent cannot enroll", result.stderr)
        self.assertIn("TheWatcherAgent.conf", result.stderr)

    def test_when_the_agent_runs_then_it_has_its_own_user(self):
        self.host.run("agent", "setup", THEWATCHER_SERVER="monitor.example.internal")
        self.assertTrue(self.host.called("pw groupadd -n thewatcher-agent"), self.host.calls())
        self.assertTrue(any("thewatcher-agent:thewatcher-agent" in c for c in self.host.calls_to("chown")))

    def test_when_the_administrator_already_wrote_a_config_then_it_is_kept_and_used(self):
        conf = self.host.add_config("usr/local/etc/thewatcher-agent", "TheWatcherAgent.conf", "THEWATCHER_SERVER=chosen.example\n")
        self.host.run("agent", "setup")
        self.assertEqual(conf.read_text(encoding="utf-8"), "THEWATCHER_SERVER=chosen.example\n")
        self.assertFalse(any("--init-config" in c for c in self.host.calls()))
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())

    def test_when_the_server_address_is_unknown_then_it_is_enabled_but_not_started_and_the_message_says_how_to_finish(self):
        result = self.host.run("agent", "setup")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.host.rc("thewatcher_agent_enable"), "YES")
        self.assertFalse(self.host.called("service thewatcher_agent start"))
        output = result.stdout + result.stderr
        self.assertIn("THEWATCHER_SERVER=", output)
        self.assertIn("/usr/local/libexec/thewatcher/service-setup-agent agent setup", output)
        # onestart: a plain start is refused by rc.subr while the service is not enabled.
        self.assertIn("service thewatcher_agent onestart", output)
        self.assertRegex(output, r"or create [^\n]*\n[^\n]*ENROLLMENT_TOKEN=YOUR_TOKEN, and run:")
        # Every tenant has a token, and the message says where its admins find it (ADR-0021).
        self.assertIn("the dashboard's Agents page", output)

    def test_when_the_agent_has_no_server_address_then_the_command_it_prints_is_safe_to_paste(self):
        result = self.host.run("agent", "setup")
        commands = [line for line in (result.stdout + result.stderr).splitlines() if "service-setup-agent" in line]
        self.assertTrue(commands)
        for line in commands:
            self.assertNotIn("<", line)
            self.assertNotIn(">", line)

    def test_when_the_setup_is_finished_later_with_the_server_address_then_the_agent_starts(self):
        self.host.run("agent", "setup")
        result = self.host.run("agent", "setup", THEWATCHER_SERVER="monitor.example.internal")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.host.called("service thewatcher_agent start"), self.host.calls())


@needs_posix_shell
class GivenBadArgumentsOnFreeBSD(HostCase):
    def test_when_the_component_or_action_is_unknown_then_it_is_refused_before_anything_changes(self):
        for component, action in (("proxy", "setup"), ("agent", "install")):
            result = self.host.run(component, action)
            self.assertEqual(result.returncode, 2, f"{component} {action}")
        self.assertEqual(self.host.calls(), [])


@needs_posix_shell
class GivenAServerPackageRequestedOnFreeBSD(HostCase):
    """The server supports Linux and Windows only (docs/adr/0010): FreeBSD ships the agent alone."""

    def test_when_the_helper_is_asked_to_set_up_or_stop_the_server_then_it_refuses_and_changes_nothing(self):
        # GIVEN a FreeBSD host
        for action in ("setup", "stop"):
            # WHEN the server is asked for
            result = self.host.run("server", action, **ADDRESS)
            # THEN it is refused with the reason, as a usage error
            self.assertEqual(result.returncode, 2, action)
            self.assertIn("no FreeBSD server package", result.stderr)
            self.assertIn("Linux and Windows", result.stderr)
        self.assertEqual(self.host.calls(), [])

    def test_when_the_files_are_listed_then_there_is_no_rc_script_for_the_server(self):
        self.assertFalse((RCD_DIR / "thewatcher_server").exists())
        self.assertTrue((RCD_DIR / "thewatcher_agent").is_file())

    def test_when_the_helper_is_read_then_it_has_no_server_service_or_data_directory(self):
        text = HELPER.read_text(encoding="utf-8")
        for leftover in ("thewatcher_server", "TheWatcherServer", "/var/db/thewatcher", "--db-path"):
            self.assertNotIn(leftover, text)


@needs_posix_shell
class GivenTheFreeBSDFiles(unittest.TestCase):
    def files(self):
        return [HELPER] + [RCD_DIR / f"thewatcher_{component}" for component in ("agent",)]

    def test_when_they_are_parsed_by_a_posix_shell_then_they_have_no_syntax_errors(self):
        for path in self.files():
            result = subprocess.run(["sh", "-n", str(path)], capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, f"{path.name}: {result.stderr}")

    def test_when_they_are_read_then_they_keep_unix_line_endings(self):
        for path in self.files():
            self.assertNotIn(bytes([13]), path.read_bytes(), path.name)

    def test_when_the_helper_is_read_then_it_uses_no_bashisms(self):
        text = HELPER.read_text(encoding="utf-8")
        for bashism in ("[[", "function ", "local ", "source ", "<<<", "${!", "=~"):
            self.assertNotIn(bashism, text)


class GivenTheRcdScripts(unittest.TestCase):
    def script(self, component):
        return (RCD_DIR / f"thewatcher_{component}").read_text(encoding="utf-8")

    def helper_setting(self, component, name):
        text = HELPER.read_text(encoding="utf-8")
        block = text.split(f"    {component})", 1)[1].split(";;", 1)[0]
        for line in block.splitlines():
            line = line.strip()
            if line.startswith(name + "="):
                return line.split("=", 1)[1].strip('"')
        raise AssertionError(f"{name} not set for {component}")

    def default(self, component, variable):
        """The value of `: ${variable:="value"}` in an rc.d script."""
        prefix = ': ${' + variable + ':="'
        for line in self.script(component).splitlines():
            if line.startswith(prefix):
                return line[len(prefix):].split('"', 1)[0]
        raise AssertionError(f"{variable} has no default in thewatcher_{component}")

    def test_when_a_script_is_read_then_it_is_an_rc_subr_script_named_after_its_service(self):
        for component in ("agent",):
            text = self.script(component)
            self.assertTrue(text.startswith("#!/bin/sh\n"))
            self.assertIn(f"# PROVIDE: thewatcher_{component}\n", text)
            self.assertIn(f'name="thewatcher_{component}"\n', text)
            self.assertIn(f'rcvar="thewatcher_{component}_enable"\n', text)
            self.assertIn("run_rc_command", text)

    def test_when_a_script_is_read_then_it_is_disabled_until_rc_conf_enables_it(self):
        for component in ("agent",):
            self.assertEqual(self.default(component, f"thewatcher_{component}_enable"), "NO")

    def test_when_a_script_is_read_then_it_runs_as_the_user_the_helper_creates(self):
        for component in ("agent",):
            self.assertEqual(self.default(component, f"thewatcher_{component}_account"), self.helper_setting(component, "user"))

    def test_when_a_script_is_read_then_it_uses_the_config_the_helper_creates(self):
        for component in ("agent",):
            expected = "{}/{}".format(self.helper_setting(component, "config_dir"), self.helper_setting(component, "config_name"))
            self.assertEqual(self.default(component, f"thewatcher_{component}_config"), expected)

    def test_when_a_script_is_read_then_it_starts_the_installed_binary_under_daemon(self):
        for component in ("agent",):
            text = self.script(component)
            self.assertIn('command="/usr/sbin/daemon"', text)
            self.assertIn("/usr/local/bin/" + self.helper_setting(component, "binary_name"), text)
            self.assertIn("-u ${thewatcher_" + component + "_account}", text)

    def test_when_a_script_is_read_then_it_defines_no_name_user_variable(self):
        """rc.subr treats ${name}_user specially: it runs the whole command through su(1)
        (FreeBSD 14.2, libexec/rc/rc.subr, run_rc_command). daemon would then run as the service
        user and could not create its pid file in /var/run, so the service would never start.
        The account for daemon -u has a different name."""
        for component in ("agent",):
            # Comments may name it (the one next to the account variable says why it is not
            # called that); the code must not define or use it.
            code = "\n".join(line for line in self.script(component).splitlines() if not line.lstrip().startswith("#"))
            self.assertFalse(f"thewatcher_{component}_user" in code, f"thewatcher_{component}_user is used in the code")

    def test_when_the_agent_has_no_config_yet_then_rc_refuses_to_start_it(self):
        text = self.script("agent")
        self.assertIn('start_precmd="thewatcher_agent_prestart"', text)
        self.assertIn('[ ! -r "${thewatcher_agent_config}" ]', text)

    def test_when_a_config_path_has_a_space_then_it_is_checked_and_passed_as_one_word(self):
        """rc.subr splits required_files and the evaluated command line on spaces, so a path under
        /usr/local/etc/site config/ would be refused or cut in two. The path is read quoted and given to
        the binary as one quoted --config argument."""
        for component in ("agent",):
            with self.subTest(component=component):
                text = self.script(component)
                self.assertNotIn("required_files=", "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#")))
                self.assertIn(f'[ ! -r "${{thewatcher_{component}_config}}" ]', text)
                line = next(line for line in text.splitlines() if line.startswith("command_args="))
                self.assertIn(f'--config \\"${{thewatcher_{component}_config_escaped}}\\"', line)

    @needs_posix_shell
    def test_when_a_config_path_has_shell_characters_then_the_evaluated_command_line_keeps_it_literal(self):
        """rc.subr evaluates command_args, so a path with a dollar sign, a quote, a backtick or a backslash
        would be expanded inside the double quotes unless it is escaped first. This runs the escaping line
        from each script and evaluates the quoted argument the way rc.subr does."""
        sh = shutil.which("sh")
        for component in ("agent",):
            with self.subTest(component=component):
                variable = f"thewatcher_{component}_config"
                escaping = next(line for line in self.script(component).splitlines() if line.startswith(f"{variable}_escaped="))
                for path in ("/usr/local/etc/site config/a.conf", "/usr/local/etc/site $prod/a.conf", "/etc/q\"x/`id`/a\\b.conf"):
                    program = (
                        f"{variable}=$WATCHER_CONFIG_PATH\n{escaping}\n"
                        f'eval "set -- --config \\"${{{variable}_escaped}}\\""\n'
                        'printf "%s|%s" "$1" "$2"\n'
                    )
                    # From a file, not "sh -c": on Windows the command line of a spawned MSYS shell loses doubled
                    # backslashes, which are exactly what the escaping adds.
                    with tempfile.TemporaryDirectory() as tmp:
                        program_file = Path(tmp) / "escape.sh"
                        program_file.write_bytes(program.encode("utf-8"))
                        result = subprocess.run(
                            [sh, str(program_file)], capture_output=True, text=True, timeout=30, check=False,
                            # In the environment, not argv: Windows rewrites a double quote in an argument.
                            env=dict(os.environ, WATCHER_CONFIG_PATH=path),
                        )
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, f"--config|{path}")

    def test_when_the_agent_is_stopped_by_the_server_then_it_is_not_restarted(self):
        """A DISCONNECT command ends the agent on purpose (issue #85); daemon -r would bring it back."""
        text = self.script("agent")
        for flag in (" -r ", " -R "):
            self.assertNotIn(flag, text.split("command_args=", 1)[1].split("\n", 1)[0])

    def command_args(self, component):
        line = next(line for line in self.script(component).splitlines() if line.startswith("command_args="))
        return line.split("=", 1)[1].strip('"').split()

    def test_when_a_service_is_started_then_it_does_not_keep_its_callers_output_open(self):
        """Without -f, daemon leaves the service's stdout and stderr on the starter's. `service ... start`
        run over ssh, or in a CI step, then does not return until the service exits: the first complete
        run of the FreeBSD job hung for 75 minutes after its smoke test had passed."""
        for component in ("agent",):
            self.assertIn("-f", self.command_args(component), f"thewatcher_{component} starts daemon without -f")

    def test_when_a_service_cannot_start_then_what_it_printed_to_stderr_still_reaches_syslog(self):
        """-f sends the output to /dev/null. The binaries report a bad config or argument on stderr, and
        write everything else to their own log, so stderr alone is routed to syslog (-S, -m 2)."""
        for component in ("agent",):
            args = self.command_args(component)
            self.assertIn("-S", args)
            self.assertEqual(args[args.index("-m") + 1], "2")


if __name__ == "__main__":
    # Each case is named as it starts and its result printed as it ends, so a
    # stall is named in the log even when meson ends the file (meson.build).
    unittest.main(verbosity=2)
