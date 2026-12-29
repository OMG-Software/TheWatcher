#!/usr/bin/env python3
"""Behaviour tests for release_tool.py, the rolling-release helper.

Run directly (python3 scripts/release/release_tool_test.py) or through
`meson test --suite release`. Each test is one GIVEN / WHEN / THEN case.
"""

import ast
import hashlib
import io
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import release_tool as tool  # noqa: E402  (path set up above)

REPO_ROOT = Path(__file__).resolve().parents[2]
REAL_CATALOGUE = REPO_ROOT / "packaging" / "linux" / "distros.json"

# Tests that run a shell script need a POSIX shell with extensionless scripts on
# PATH. Linux and FreeBSD always have it; on Windows opt in with Git Bash.
needs_posix_shell = unittest.skipIf(
    sys.platform == "win32" and not os.environ.get("RELEASE_TOOL_SHELL_TESTS"),
    "needs a POSIX shell; set RELEASE_TOOL_SHELL_TESTS=1 to run with Git Bash",
)

def shell_path(path):
    """A path as the POSIX shell sees it: C:/dir becomes /c/dir under Git Bash on Windows."""
    text = Path(path).as_posix()
    if len(text) > 1 and text[1] == ":":
        text = "/" + text[0].lower() + text[2:]
    return text


# A stand-in for the GitHub CLI: logs every call and answers the few the publish
# script depends on. FAKE_LOOKUP chooses what a release lookup returns.
FAKE_GH = """#!/bin/sh
echo "$*" >> "$GH_LOG"
case "$*" in
  *commits/main*) echo "$FAKE_MAIN_SHA" ;;
  *releases/tags/*)
    case "$FAKE_LOOKUP" in
      found) ;;
      missing) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
      *) echo "gh: Service Unavailable (HTTP 503)" >&2; exit 1 ;;
    esac ;;
  *git/ref/tags/*) exit 1 ;;
esac
exit 0
"""


def distro(**overrides):
    """A valid catalogue entry; tests override only what they care about."""
    entry = {
        "id": "debian-12",
        "image": "docker.io/library/debian:12",
        "format": "deb",
        "arches": ["x86_64", "aarch64"],
        "depends": ["libc6", "libstdc++6"],
        "server_depends": ["libpq5"],
        "install_cmd": "apt-get update && apt-get install -y /pkgs/*.deb",
    }
    entry.update(overrides)
    return entry


def run_cli(*argv):
    """(exit code, stdout, stderr) of one release_tool command line."""
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        code = tool.main(list(argv))
    return code, out.getvalue(), err.getvalue()


def make_tree(root, files):
    """Create {relative path: bytes} under root and return root."""
    for rel, data in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return Path(root)


class GivenAMesonBuildFile(unittest.TestCase):
    MESON = (
        "project(\n"
        "  'thewatcher',\n"
        "  ['c', 'cpp'],\n"
        "  version: '1.2.3',\n"
        "  default_options: [\n"
        "    'cpp_std=c++20',\n"
        "    'libcbor:warning_level=0',\n"
        "  ],\n"
        ")\n"
        "dependency('x', version: '9.9.9')\n"
    )

    def test_when_the_version_is_read_then_the_project_version_is_returned(self):
        self.assertEqual(tool.read_project_version(self.MESON), "1.2.3")

    def test_when_there_is_no_project_version_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            tool.read_project_version("project('thewatcher', 'cpp')\n")

    def test_when_the_real_file_is_read_then_it_matches_the_dashboard_package(self):
        real = tool.read_project_version((REPO_ROOT / "meson.build").read_text(encoding="utf-8"))
        package = json.loads((REPO_ROOT / "dashboard" / "package.json").read_text(encoding="utf-8"))
        self.assertEqual(real, package["version"])


class GivenADistroCatalogue(unittest.TestCase):
    def test_when_a_distro_lists_two_arches_then_each_gets_its_own_runner(self):
        entries = tool.linux_matrix([distro()])
        by_arch = {e["arch"]: e["runner"] for e in entries}
        self.assertEqual(by_arch, {"x86_64": "ubuntu-24.04", "aarch64": "ubuntu-24.04-arm"})

    def test_when_a_distro_is_limited_to_x86_64_then_no_aarch64_entry_exists(self):
        entries = tool.linux_matrix([distro(id="arch", format="archlinux", arches=["x86_64"])])
        self.assertEqual([e["arch"] for e in entries], ["x86_64"])

    def test_when_expanded_then_an_entry_carries_what_the_workflow_needs(self):
        (entry,) = tool.linux_matrix([distro(arches=["x86_64"])])
        self.assertEqual(entry["distro"], "debian-12")
        self.assertEqual(entry["image"], "docker.io/library/debian:12")
        self.assertEqual(entry["format"], "deb")
        self.assertIn("apt-get install", entry["install_cmd"])

    def test_when_two_distros_share_an_id_then_validation_fails(self):
        with self.assertRaises(ValueError):
            tool.validate_distros([distro(), distro()])

    def test_when_an_id_is_unsafe_in_a_file_name_then_validation_fails(self):
        for bad in ("Debian 12", "../x", "deb/12", ""):
            with self.subTest(id=bad), self.assertRaises(ValueError):
                tool.validate_distros([distro(id=bad)])

    def test_when_the_format_is_unknown_then_validation_fails(self):
        with self.assertRaises(ValueError):
            tool.validate_distros([distro(format="snap")])

    def test_when_the_architecture_is_unknown_then_validation_fails(self):
        with self.assertRaises(ValueError):
            tool.validate_distros([distro(arches=["riscv64"])])

    def test_when_a_dependency_field_is_a_bare_string_then_validation_fails(self):
        # A string is iterable, so every character would otherwise pass as a
        # package name and nfpm would be told to depend on "l", "i", "b", ...
        for field in ("depends", "server_depends"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                tool.validate_distros([distro(**{field: "libc6"})])

    def test_when_a_dependency_list_is_empty_then_validation_passes(self):
        tool.validate_distros([distro(depends=[], server_depends=[])])

    def test_when_arches_is_a_bare_string_then_validation_fails(self):
        with self.assertRaises(ValueError):
            tool.validate_distros([distro(arches="x86_64")])

    def test_when_a_required_field_is_missing_then_validation_fails(self):
        entry = distro()
        del entry["install_cmd"]
        with self.assertRaises(ValueError):
            tool.validate_distros([entry])

    def test_when_the_real_catalogue_is_loaded_then_every_package_format_is_covered(self):
        distros = tool.load_distros(REAL_CATALOGUE)
        self.assertEqual({d["format"] for d in distros}, {"deb", "rpm", "apk", "archlinux"})

    def test_when_the_real_catalogue_is_expanded_then_both_architectures_are_built(self):
        entries = tool.linux_matrix(tool.load_distros(REAL_CATALOGUE))
        self.assertEqual({e["arch"] for e in entries}, {"x86_64", "aarch64"})

    def test_when_the_real_catalogue_is_loaded_then_the_major_families_are_present(self):
        ids = {d["id"] for d in tool.load_distros(REAL_CATALOGUE)}
        for family in ("debian", "ubuntu", "fedora", "rocky", "opensuse", "alpine", "arch"):
            self.assertTrue(any(i.startswith(family) for i in ids), family)


class GivenAssetNaming(unittest.TestCase):
    def test_when_a_distro_package_is_named_then_it_carries_distro_and_arch(self):
        name = tool.asset_name("server", "debian-12", "x86_64", "deb")
        self.assertEqual(name, "thewatcher-server-debian-12-x86_64.deb")

    def test_when_an_arch_package_uses_a_compound_extension_then_it_is_kept(self):
        name = tool.asset_name("agent", "arch", "x86_64", "pkg.tar.zst")
        self.assertEqual(name, "thewatcher-agent-arch-x86_64.pkg.tar.zst")

    def test_when_the_component_is_unknown_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            tool.asset_name("dashboard", "debian-12", "x86_64", "deb")

    def test_when_a_combined_package_is_requested_then_value_error_is_raised(self):
        # Server and agent are always separate packages; there is no "installer"
        # or other bundle that holds both.
        for combined in ("installer", "all", "bundle"):
            with self.subTest(component=combined), self.assertRaises(ValueError):
                tool.asset_name(combined, "windows", "x86_64", "exe")

    def test_when_a_part_could_escape_the_file_name_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            tool.asset_name("server", "../etc", "x86_64", "deb")

    def test_when_a_format_is_given_then_its_extension_is_known(self):
        self.assertEqual(tool.FORMAT_EXTENSIONS["archlinux"], "pkg.tar.zst")
        self.assertEqual(tool.FORMAT_EXTENSIONS["deb"], "deb")


class GivenFilesToChecksum(unittest.TestCase):
    def test_when_checksummed_then_each_line_is_sha256sum_format_sorted_by_name(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(tmp, {"b.deb": b"bbb", "a.rpm": b"aaa"})
            text = tool.checksum_lines(sorted(root.iterdir()))
        expected = (
            f"{hashlib.sha256(b'aaa').hexdigest()}  a.rpm\n"
            f"{hashlib.sha256(b'bbb').hexdigest()}  b.deb\n"
        )
        self.assertEqual(text, expected)

    def test_when_the_checksum_file_is_among_the_inputs_then_it_is_not_listed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = make_tree(tmp, {"a.rpm": b"aaa", "SHA256SUMS": b"old"})
            text = tool.checksum_lines(sorted(root.iterdir()))
        self.assertNotIn("SHA256SUMS", text)
        self.assertIn("a.rpm", text)


class GivenAPreviousReleaseWithAssets(unittest.TestCase):
    def test_when_stale_assets_are_computed_then_only_dropped_names_are_returned(self):
        stale = tool.stale_assets(["a", "b", "old-distro.deb"], ["a", "b", "c"])
        self.assertEqual(stale, ["old-distro.deb"])

    def test_when_nothing_changed_then_nothing_is_stale(self):
        self.assertEqual(tool.stale_assets(["a", "b"], ["b", "a"]), [])

    def test_when_there_was_no_previous_release_then_nothing_is_stale(self):
        self.assertEqual(tool.stale_assets([], ["a"]), [])


class GivenAServerPackageForADistro(unittest.TestCase):
    def render(self, component, d=None, arch="x86_64", release="7"):
        return json.loads(
            tool.render_nfpm_config(
                component=component,
                distro=d or distro(),
                arch=arch,
                version="0.10.1",
                release=release,
                stage_dir="/stage",
                dashboard_dir="/dash",
                license_file="/repo/LICENSE",
                packaging_dir="/repo/packaging/linux",
                scripts_dir="/scripts",
            )
        )

    def destinations(self, config):
        return {c["dst"]: c for c in config["contents"]}

    def test_when_rendered_then_the_binary_and_dashboard_are_installed_where_documented(self):
        dst = self.destinations(self.render("server"))
        self.assertEqual(dst["/usr/bin/TheWatcherServer"]["src"], "/stage/TheWatcherServer")
        self.assertEqual(dst["/usr/share/thewatcher/dashboard"]["src"], "/dash")
        self.assertEqual(dst["/usr/share/thewatcher/dashboard"]["type"], "tree")

    def test_when_rendered_then_the_licence_is_shipped(self):
        dst = self.destinations(self.render("server"))
        self.assertEqual(dst["/usr/share/doc/thewatcher-server/copyright"]["src"], "/repo/LICENSE")

    def test_when_rendered_then_package_identity_is_name_version_release(self):
        config = self.render("server")
        self.assertEqual(config["name"], "thewatcher-server")
        self.assertEqual(config["version"], "0.10.1")
        self.assertEqual(config["release"], "7")
        self.assertEqual(config["platform"], "linux")

    def test_when_rendered_then_the_server_depends_on_the_distro_libraries_and_libpq(self):
        config = self.render("server")
        self.assertEqual(config["depends"], ["libc6", "libstdc++6", "libpq5"])

    def test_when_rendered_then_the_service_helper_is_installed_executable(self):
        helper = self.destinations(self.render("server"))["/usr/lib/thewatcher/service-setup-server"]
        self.assertEqual(helper["src"], "/repo/packaging/linux/service-setup.sh")
        self.assertEqual(helper["file_info"]["mode"], 0o755)

    def test_when_the_format_is_deb_rpm_or_archlinux_then_a_systemd_unit_is_installed(self):
        for package_format in ("deb", "rpm", "archlinux"):
            dst = self.destinations(self.render("server", distro(format=package_format)))
            unit = dst["/usr/lib/systemd/system/thewatcher-server.service"]
            self.assertEqual(unit["src"], "/repo/packaging/linux/systemd/thewatcher-server.service", package_format)
            self.assertEqual(unit["file_info"]["mode"], 0o644, package_format)
            self.assertNotIn("/etc/init.d/thewatcher-server", dst, package_format)

    def test_when_the_format_is_apk_then_an_openrc_script_is_installed_instead(self):
        dst = self.destinations(self.render("server", distro(format="apk")))
        script = dst["/etc/init.d/thewatcher-server"]
        self.assertEqual(script["src"], "/repo/packaging/linux/openrc/thewatcher-server")
        self.assertEqual(script["file_info"]["mode"], 0o755)
        self.assertNotIn("/usr/lib/systemd/system/thewatcher-server.service", dst)

    def test_when_rendered_then_the_install_and_remove_scripts_are_attached(self):
        scripts = self.render("server")["scripts"]
        self.assertEqual(scripts, {"postinstall": "/scripts/postinstall", "preremove": "/scripts/preremove"})

    def test_when_the_format_is_deb_or_rpm_then_one_postinstall_script_covers_install_and_upgrade(self):
        for package_format in ("deb", "rpm"):
            config = self.render("server", distro(format=package_format))
            self.assertNotIn("apk", config, package_format)
            self.assertNotIn("archlinux", config, package_format)

    def test_when_the_format_is_apk_then_a_separate_upgrade_script_is_attached(self):
        config = self.render("server", distro(format="apk"))
        self.assertEqual(config["apk"]["scripts"], {"postupgrade": "/scripts/postupgrade"})

    def test_when_the_format_is_archlinux_then_a_separate_upgrade_script_is_attached(self):
        config = self.render("server", distro(format="archlinux"))
        self.assertEqual(config["archlinux"]["scripts"], {"postupgrade": "/scripts/postupgrade"})

    def test_when_the_arch_is_aarch64_then_nfpm_gets_arm64(self):
        self.assertEqual(self.render("server", arch="aarch64")["arch"], "arm64")

    def test_when_the_arch_is_x86_64_then_nfpm_gets_amd64(self):
        self.assertEqual(self.render("server", arch="x86_64")["arch"], "amd64")

    def test_when_the_arch_is_unknown_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            self.render("server", arch="riscv64")

    def test_when_the_component_is_unknown_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            self.render("dashboard")


class GivenAnAgentPackageForADistro(unittest.TestCase):
    def render(self):
        return json.loads(
            tool.render_nfpm_config(
                component="agent",
                distro=distro(),
                arch="x86_64",
                version="0.10.1",
                release="7",
                stage_dir="/stage",
                dashboard_dir="/dash",
                license_file="/repo/LICENSE",
                packaging_dir="/repo/packaging/linux",
                scripts_dir="/scripts",
            )
        )

    def test_when_rendered_then_it_installs_the_agent_binary(self):
        dst = {c["dst"]: c for c in self.render()["contents"]}
        self.assertEqual(dst["/usr/bin/TheWatcherAgent"]["src"], "/stage/TheWatcherAgent")

    def test_when_rendered_then_it_has_no_dashboard_content(self):
        for content in self.render()["contents"]:
            self.assertNotIn("dashboard", content["dst"])

    def test_when_rendered_then_it_does_not_depend_on_libpq(self):
        self.assertEqual(self.render()["depends"], ["libc6", "libstdc++6"])

    def test_when_rendered_then_it_installs_the_agent_unit_and_never_the_server_one(self):
        dst = {c["dst"]: c for c in self.render()["contents"]}
        self.assertEqual(
            dst["/usr/lib/systemd/system/thewatcher-agent.service"]["src"],
            "/repo/packaging/linux/systemd/thewatcher-agent.service",
        )
        self.assertNotIn("/usr/lib/systemd/system/thewatcher-server.service", dst)

    def test_when_rendered_then_it_ships_the_config_to_fill_in_outside_etc(self):
        """In /etc it would be the package's file: rpm renames an edited one away on removal, and
        the config must outlive the package (ADR-0025)."""
        dst = {c["dst"]: c for c in self.render()["contents"]}
        self.assertEqual(
            dst["/usr/share/thewatcher-agent/TheWatcherAgent.conf"]["src"], "/repo/packaging/linux/TheWatcherAgent.conf"
        )
        self.assertFalse([path for path in dst if path.startswith("/etc/thewatcher")])

    def test_when_the_service_definitions_are_read_then_each_logs_to_var_log(self):
        linux = REPO_ROOT / "packaging" / "linux"
        for service in ("thewatcher-server", "thewatcher-agent"):
            directory = {"thewatcher-server": "thewatcher"}.get(service, service)
            unit = (linux / "systemd" / f"{service}.service").read_text(encoding="utf-8")
            self.assertRegex(unit, rf"(?m)^ExecStart=.* --log-dir /var/log/{directory}$")
            self.assertRegex(unit, rf"(?m)^LogsDirectory={directory}$")
            script = (linux / "openrc" / service).read_text(encoding="utf-8")
            self.assertRegex(script, rf'(?m)^command_args=".* --log-dir /var/log/{directory}"$')

    def test_when_rendered_then_it_has_the_service_helper_and_the_install_scripts(self):
        config = self.render()
        destinations = {c["dst"] for c in config["contents"]}
        self.assertIn("/usr/lib/thewatcher/service-setup-agent", destinations)
        self.assertNotIn("/usr/lib/thewatcher/service-setup-server", destinations)
        self.assertEqual(config["scripts"], {"postinstall": "/scripts/postinstall", "preremove": "/scripts/preremove"})


@needs_posix_shell
class GivenTheMaintainerScriptsOfAPackage(unittest.TestCase):
    """Each package manager calls its scripts differently; the service helper only
    knows install, upgrade and remove. These run the generated scripts against a
    stand-in helper that records how it was called."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="thewatcher-scripts-"))
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.helper = self.tmp / "service-setup"
        self.log = Path(str(self.helper) + ".log")
        self.write_helper('echo "$*" >> "$0.log"')

    def write_helper(self, body):
        self.helper.write_bytes(("#!/bin/sh\n" + body + "\n").encode("utf-8"))
        self.helper.chmod(0o755)

    def run_script(self, package_format, name, *args, component="server", expect=0):
        """Run one generated script with the package manager's arguments; return what the helper saw."""
        scripts = tool.render_package_scripts(component, package_format, helper_path=shell_path(self.helper))
        path = self.tmp / f"{package_format}-{name}"
        path.write_bytes(scripts[name].encode("utf-8"))
        self.log.unlink(missing_ok=True)
        result = subprocess.run(["sh", shell_path(path), *args], capture_output=True, text=True, check=False)
        self.assertEqual(result.returncode, expect, result.stderr)
        return self.log.read_text(encoding="utf-8").splitlines() if self.log.exists() else []

    def test_when_dpkg_configures_a_package_with_no_earlier_version_then_it_is_an_install(self):
        self.assertEqual(self.run_script("deb", "postinstall", "configure"), ["server install"])

    def test_when_dpkg_configures_over_an_earlier_version_then_it_is_an_upgrade(self):
        self.assertEqual(self.run_script("deb", "postinstall", "configure", "0.10.1"), ["server upgrade"])

    def test_when_dpkg_runs_postinst_for_anything_but_configure_then_nothing_happens(self):
        for action in ("abort-upgrade", "abort-remove", "abort-deconfigure"):
            self.assertEqual(self.run_script("deb", "postinstall", action, "0.10.1"), [], action)

    def test_when_dpkg_removes_the_package_then_the_service_is_stopped_and_disabled(self):
        self.assertEqual(self.run_script("deb", "preremove", "remove"), ["server remove"])

    def test_when_dpkg_upgrades_the_package_then_the_old_prerm_leaves_the_service_running(self):
        self.assertEqual(self.run_script("deb", "preremove", "upgrade", "0.10.3"), [])

    def test_when_dpkg_deconfigures_the_package_then_the_service_and_its_firewall_rules_are_left_alone(self):
        # "prerm deconfigure" can be undone by "postinst abort-deconfigure", which does
        # nothing here, so a removal on deconfigure would leave the service off for good.
        self.assertEqual(self.run_script("deb", "preremove", "deconfigure", "in-favour", "other", "1.0"), [])

    def test_when_the_helper_path_ends_in_a_newline_then_it_is_refused(self):
        # The regex must match the whole path: a trailing newline would end the
        # command and put the component and action on the next shell line.
        with self.assertRaises(ValueError):
            tool.render_package_scripts("server", "deb", helper_path="/usr/lib/thewatcher/helper\n")

    def test_when_rpm_installs_the_first_copy_then_it_is_an_install(self):
        self.assertEqual(self.run_script("rpm", "postinstall", "1"), ["server install"])

    def test_when_rpm_installs_a_second_copy_during_an_upgrade_then_it_is_an_upgrade(self):
        self.assertEqual(self.run_script("rpm", "postinstall", "2"), ["server upgrade"])

    def test_when_rpm_erases_the_last_copy_then_the_service_is_stopped_and_disabled(self):
        self.assertEqual(self.run_script("rpm", "preremove", "0"), ["server remove"])

    def test_when_rpm_removes_the_old_copy_during_an_upgrade_then_the_service_is_left_alone(self):
        self.assertEqual(self.run_script("rpm", "preremove", "1"), [])

    def test_when_apk_or_pacman_installs_then_the_postinstall_script_is_an_install(self):
        for package_format in ("apk", "archlinux"):
            self.assertEqual(self.run_script(package_format, "postinstall"), ["server install"], package_format)

    def test_when_apk_or_pacman_upgrades_then_the_postupgrade_script_is_an_upgrade(self):
        for package_format in ("apk", "archlinux"):
            self.assertEqual(self.run_script(package_format, "postupgrade"), ["server upgrade"], package_format)

    def test_when_apk_or_pacman_removes_then_the_preremove_script_is_a_remove(self):
        for package_format in ("apk", "archlinux"):
            self.assertEqual(self.run_script(package_format, "preremove"), ["server remove"], package_format)

    def test_when_the_package_is_the_agent_then_the_helper_is_called_for_the_agent(self):
        self.assertEqual(self.run_script("rpm", "postinstall", "1", component="agent"), ["agent install"])

    def test_when_the_helper_fails_then_the_script_fails_so_the_package_manager_notices(self):
        self.write_helper("exit 3")
        self.run_script("deb", "postinstall", "configure", expect=3)


class GivenTheGeneratedScriptSet(unittest.TestCase):
    def test_when_the_format_has_no_separate_upgrade_hook_then_no_postupgrade_script_is_made(self):
        for package_format in ("deb", "rpm"):
            self.assertEqual(sorted(tool.render_package_scripts("server", package_format)), ["postinstall", "preremove"])

    def test_when_the_format_has_a_separate_upgrade_hook_then_a_postupgrade_script_is_made(self):
        for package_format in ("apk", "archlinux"):
            self.assertEqual(
                sorted(tool.render_package_scripts("server", package_format)), ["postinstall", "postupgrade", "preremove"]
            )

    def test_when_a_script_is_made_then_it_is_a_posix_shell_script_with_unix_line_endings(self):
        for package_format in ("deb", "rpm", "apk", "archlinux"):
            for text in tool.render_package_scripts("agent", package_format).values():
                self.assertTrue(text.startswith("#!/bin/sh\n"))
                self.assertNotIn("\r", text)

    def test_when_the_default_helper_path_is_used_then_it_is_where_the_package_installs_it(self):
        text = tool.render_package_scripts("server", "deb")["postinstall"]
        self.assertIn("/usr/lib/thewatcher/service-setup-server", text)
        self.assertNotIn("/usr/lib/thewatcher/service-setup-agent", text)

    def test_when_the_format_or_component_is_unknown_then_value_error_is_raised(self):
        with self.assertRaises(ValueError):
            tool.render_package_scripts("server", "msi")
        with self.assertRaises(ValueError):
            tool.render_package_scripts("dashboard", "deb")

    def test_when_a_helper_path_could_break_out_of_the_script_then_it_is_refused(self):
        for bad in ("/tmp/a b", "/tmp/a;rm -rf /", "/tmp/$(id)", "relative/helper"):
            with self.assertRaises(ValueError, msg=bad):
                tool.render_package_scripts("server", "deb", helper_path=bad)


class GivenTheInnoSetupCompiler(unittest.TestCase):
    """The Windows installers are compiled with a pinned, verified Inno Setup 7. The
    runner image only ships Inno Setup 6, and a download that is not pinned could
    change what ships between two runs (docs/adr/0006)."""

    SCRIPT = REPO_ROOT / "scripts" / "release" / "install-inno-setup.ps1"

    @classmethod
    def setUpClass(cls):
        cls.script = cls.SCRIPT.read_text(encoding="utf-8")
        cls.workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    def setting(self, name):
        match = re.search(r"\$" + name + r"\s*=\s*'([^']*)'", self.script)
        self.assertIsNotNone(match, f"${name} is not set to a literal in {self.SCRIPT.name}")
        return match.group(1)

    def test_when_the_compiler_is_pinned_then_it_is_inno_setup_7(self):
        self.assertRegex(self.setting("Version"), r"^7\.\d+\.\d+$")

    def test_when_the_checksum_is_pinned_then_it_is_a_sha256(self):
        self.assertRegex(self.setting("Sha256"), r"^[0-9A-Fa-f]{64}$")

    def test_when_the_download_is_made_then_it_is_https_from_the_vendors_release_of_the_pinned_version(self):
        self.assertIn("https://github.com/jrsoftware/issrc/releases/download/is-$($Version -replace '\\.', '_')/", self.script)
        self.assertIn("innosetup-$Version-x64.exe", self.script)
        self.assertNotIn("http://", self.script)

    def test_when_the_installer_is_downloaded_then_it_is_checked_before_it_is_run(self):
        checks = [self.script.index(marker) for marker in ("Get-FileHash", "Get-AuthenticodeSignature")]
        self.assertLess(max(checks), self.script.index("Start-Process"))

    def test_when_the_installer_is_checked_then_the_publisher_must_be_the_vendors(self):
        self.assertIn("Pyrsys B.V.", self.script)
        self.assertIn("'Valid'", self.script)

    def test_when_the_installer_runs_then_it_is_silent(self):
        for flag in ("/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"):
            self.assertIn(flag, self.script)

    def test_when_a_download_fails_then_it_is_retried(self):
        self.assertRegex(self.script, r"(?s)for \(\$attempt = 1; \$attempt -le \d+; \$attempt\+\+\).*Invoke-WebRequest")

    def test_when_the_workflow_compiles_an_installer_then_it_uses_the_pinned_compiler(self):
        self.assertEqual(self.workflow.count("scripts/release/install-inno-setup.ps1"), 2)
        self.assertNotIn("Inno Setup 6", self.workflow)
        self.assertNotIn("choco install innosetup", self.workflow)

    def test_when_the_docs_name_the_compiler_then_they_say_version_7(self):
        for name in ("docs/installation.md", "docs/releases.md", "README.md"):
            text = (REPO_ROOT / name).read_text(encoding="utf-8")
            # assertFalse, not assertNotIn: its failure message would print the whole file.
            self.assertFalse("Inno Setup 6" in text, f"{name} still names Inno Setup 6")
        self.assertTrue(
            "Inno Setup 7" in (REPO_ROOT / "docs" / "installation.md").read_text(encoding="utf-8"),
            "docs/installation.md does not name Inno Setup 7",
        )

    def test_when_the_script_is_parsed_by_powershell_then_it_has_no_syntax_errors(self):
        shell = shutil.which("pwsh") or shutil.which("powershell")
        if shell is None:
            self.skipTest("no PowerShell on this machine")
        command = (
            "$errors = $null; "
            "[System.Management.Automation.Language.Parser]::ParseFile($env:THEWATCHER_ISS, [ref]$null, [ref]$errors) | Out-Null; "
            "if ($errors.Count) { $errors | ForEach-Object { $_.Message }; exit 1 }"
        )
        # The path travels as data in the environment: a checkout directory such as
        # "Developer's Checkout" would break a single-quoted PowerShell string.
        environment = dict(os.environ, THEWATCHER_ISS=str(self.SCRIPT))
        result = subprocess.run(
            [shell, "-NoProfile", "-NonInteractive", "-Command", command],
            capture_output=True, text=True, check=False, env=environment,
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


class GivenTheAgentInstallerArguments(unittest.TestCase):
    """Inno Setup is not available here, so these read the script (CI compiles it and runs the
    installers). The quoting was checked against the real agent with awkward tokens when it was
    written; these keep the properties that check relied on."""

    @classmethod
    def setUpClass(cls):
        cls.script = (REPO_ROOT / "packaging" / "windows" / "TheWatcher.iss").read_text(encoding="utf-8")
        cls.workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    def function(self, name):
        match = re.search(rf"^(?:function|procedure) {name}\b.*?^end;", self.script, re.S | re.M)
        self.assertIsNotNone(match, f"{name} is not in TheWatcher.iss")
        return match.group(0)

    def test_when_the_arguments_are_quoted_then_the_backslash_literals_are_intact(self):
        """A tool that strips backslashes turns '\\' into '' and the function into a no-op that still compiles."""
        body = self.function("QuoteArgument")
        self.assertIn("if C = '\\' then", body)
        self.assertEqual(body.count("StringOfChar('\\', "), 3)
        self.assertNotIn("''", body.replace("Result := '\"'", ""))

    def test_when_an_argument_is_quoted_then_a_quote_is_escaped_and_the_trailing_backslashes_are_doubled(self):
        body = self.function("QuoteArgument")
        self.assertIn("Backslashes * 2 + 1", body)  # backslashes before a quote, plus the escape
        self.assertIn("Backslashes * 2) + '\"'", body)  # backslashes before the closing quote

    def test_when_the_agent_is_set_up_then_every_value_on_its_command_line_is_quoted_by_the_function(self):
        body = self.function("SetUpAgent")
        for value in ("Conf", "AgentHost", "AgentToken"):
            self.assertIn(f"QuoteArgument({value})", body)
        self.assertNotIn("--enrollment-token \"'", body)

    def test_when_a_token_is_validated_then_spaces_and_quotes_are_allowed_but_line_breaks_are_not(self):
        token = self.function("TokenProblem")
        self.assertIn("< 32", token)
        self.assertNotIn("<= 32", token)
        self.assertNotIn("'\"'", token)
        self.assertIn("<= 32", self.function("HostProblem"))

    def test_when_the_token_is_taken_then_it_comes_from_the_environment_and_never_from_a_switch(self):
        self.assertIn("GetEnv('ENROLLMENT_TOKEN')", self.script)
        self.assertNotIn("{param:TOKEN", self.script)
        # Setup's /LOG= writes its whole command line to the log, which a switch would put the token in.
        self.assertNotIn("/TOKEN=", self.workflow)
        self.assertIn("the setup log does not contain the enrollment token", self.workflow)

    def test_when_no_server_address_was_given_then_the_manual_command_carries_the_token(self):
        """The agent reads its token from --enrollment-token only, never from ENROLLMENT_TOKEN, and every
        tenant has a token (ADR-0021): a config made without one is refused by the server, and rerunning
        the installer keeps it. So the manual command itself carries the token."""
        body = self.function("SetUpAgent")
        commands = [line for line in body.splitlines() if "--server-host YOUR_SERVER" in line]
        self.assertTrue(commands, "the manual command is gone")
        for line in commands:
            self.assertIn("--enrollment-token YOUR_TOKEN", line)
            self.assertNotIn("[", line)
        self.assertIn("Agents page", body)

    def test_when_a_config_exists_and_a_server_address_is_given_then_the_installer_says_it_was_not_applied(self):
        """An upgrade keeps the config, which holds the agent's identity. A /SERVER= that is dropped
        without a word looks like it worked: exit code 0, and a service still on the old server."""
        body = self.function("SetUpAgent")
        note = "The existing agent config was kept"
        self.assertIn(note, body)
        before = body[: body.index(note)]
        guard = before[-400:]
        self.assertIn("FileExists(Conf)", guard)
        self.assertIn("AgentHost <> ''", guard)
        self.assertIn("/SERVER=", body[body.index(note):][:200])

    def test_when_setup_fails_before_the_service_is_registered_then_the_advice_creates_the_config_first(self):
        """--install-service registers a service and nothing else: after a failed --init-config, or a token
        refused before anything was written, it would leave a registered service with no config."""
        body = self.function("ReportPostInstallProblems")
        # The command fragments, not the bare options: a comment may name them too.
        self.assertIn("--init-config --config", body)
        self.assertIn("FileExists(", body, "the config step is advised even when the config exists")
        self.assertLess(body.index("--init-config --config"), body.index("--install-service --config"))
        self.assertIn("--server-host YOUR_SERVER", body)
        self.assertIn("--enrollment-token YOUR_TOKEN", body)


class GivenTheInstallerRemembersUnfinishedSteps(unittest.TestCase):
    """Inno Setup is not available here, so these read the script (CI compiles it and runs the
    installers). A step that failed after the service was registered must be finished by the
    next run, which sees an existing service and would otherwise treat it as an upgrade."""

    @classmethod
    def setUpClass(cls):
        cls.script = (REPO_ROOT / "packaging" / "windows" / "TheWatcher.iss").read_text(encoding="utf-8")
        cls.workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    def function(self, name):
        match = re.search(rf"^(?:function|procedure) {name}\b.*?^end;", self.script, re.S | re.M)
        self.assertIsNotNone(match, f"{name} is not in TheWatcher.iss")
        return match.group(0)

    def test_when_the_firewall_rule_failed_then_the_next_run_tries_again(self):
        body = self.function("RegisterAll")
        self.assertIn("PendingFile('TheWatcherFirewall')", body)
        # A setup that stopped after the service was registered still owes the rule.
        self.assertIn("if (not ServerRegistered) and (not ServerExisted) then", body)
        # The marker is written before the attempt and removed only after the rule is in place.
        # The write that matters is the last one before the call: an earlier one belongs to the
        # failed-registration path and says nothing about a call that raises.
        attempt = body.index("OpenFirewall(")
        guard = body.index("if (not ServerExisted) or FileExists(PendingFile('TheWatcherFirewall'))")
        before_attempt = body.rfind("SetPending('TheWatcherFirewall', True)", 0, attempt)
        self.assertGreater(before_attempt, guard, "the marker is not written between the guard and the attempt")
        self.assertLess(attempt, body.index("SetPending('TheWatcherFirewall', False)"))

    def test_when_setup_failed_after_registration_then_the_intent_to_start_is_kept_for_the_next_run(self):
        body = self.function("RegisterAll")
        for service in ("TheWatcherServer", "TheWatcherAgent"):
            with self.subTest(service=service):
                self.assertIn(f"FileExists(PendingFile('{service}'))", body)
                # The marker is written before the start is tried and cleared only after it worked.
                first_marker = body.index(f"SetPending('{service}', True)")
                start = body.index(f"StartServiceAgain('{service}')")
                cleared = body.index(f"SetPending('{service}', False)")
                self.assertLess(first_marker, start)
                self.assertLess(start, cleared)
                # A start that failed writes the marker again, in the failure branch: without it the
                # next run, which sees a registered and stopped service, would never start it. A
                # write on the success path only (before the marker is cleared) must not pass.
                branch = body[start:body.index(f"AddStartError('{service}')", start)]
                self.assertIn("else", branch, "the start has no failure branch")
                failure = branch[branch.index("else"):]
                self.assertIn(f"SetPending('{service}', True)", failure, "the marker is not re-armed after a failed start")
                self.assertNotIn(f"SetPending('{service}', False)", failure)

    def test_when_the_service_is_already_registered_then_the_message_does_not_advise_registering_it_again(self):
        body = self.function("ReportPostInstallProblems")
        self.assertIn("if not ServiceExists('TheWatcherServer') then", body)
        self.assertIn("if not ServiceExists('TheWatcherAgent') then", body)
        self.assertIn("RecoveryCommands('TheWatcherServer', ", body)
        self.assertIn("RecoveryCommands('TheWatcherAgent', ", body)

    def test_when_the_recovery_commands_are_given_then_they_include_the_failure_actions_and_the_start(self):
        body = self.function("RecoveryCommands")
        # "sc.exe failureflag" contains "sc.exe failure": the command itself needs its own check.
        self.assertRegex(body, r"sc\.exe failure(?!flag) ")
        self.assertIn("sc.exe failureflag", body)
        self.assertIn("sc.exe start", body)

    def test_when_an_agent_already_has_a_config_then_the_address_and_token_are_not_validated(self):
        """They are only used to create a config; a token inherited from the environment must not
        stop the upgrade of an agent that does not use it, after the service was stopped."""
        body = self.function("SetUpAgent")
        creation = body.index("else if AgentHost <> '' then")
        # Inside the branch that creates the config: after its opening and before the service is
        # registered. Anywhere else it would run for an upgrade too.
        self.assertGreater(body.index("AgentSettingsProblem()"), creation)
        self.assertLess(body.index("AgentSettingsProblem()"), body.index("--init-config", creation))
        self.assertLess(body.index("AgentSettingsProblem()"), body.index("RegisterService("))

    def test_when_a_running_service_is_stopped_for_the_upgrade_then_its_start_is_recorded_before_anything_is_replaced(self):
        """A setup cut off after the old registration was removed leaves a service that is not running, which
        the next run cannot tell from one the administrator stopped, unless the owed start was written first."""
        body = self.function("PrepareToInstall")
        for service, flag in (("TheWatcherServer", "ServerWasRunning"), ("TheWatcherAgent", "AgentWasRunning")):
            with self.subTest(service=service):
                write = f"SaveStringToFile(PendingFile('{service}')"
                self.assertIn(write, body)
                # Only for a service that was running: one the administrator had stopped stays stopped.
                self.assertLess(body.rindex(f"if {flag} then", 0, body.index(write)), body.index(write))
                self.assertGreater(body.index(write), body.index("SecureConfigDir()"))
        # It is used before it is defined otherwise.
        self.assertLess(self.script.index("function PendingFile("), self.script.index("function PrepareToInstall("))

    def test_when_a_later_step_fails_after_a_start_was_recorded_then_the_restart_clears_it(self):
        """A failed prepare starts the stopped services again and resets the flags, so DeinitializeSetup finds
        nothing to clear: the restart has to clear what was recorded. (Each installer handles one component, so
        this guards a step added after the records are written, not a two-service case.)"""
        body = self.function("PrepareToInstall")
        restart = body.index("RestartStoppedService('TheWatcherServer', ServerWasRunning)")
        for service, owed in (("TheWatcherServer", "ServerOwed"), ("TheWatcherAgent", "AgentOwed")):
            with self.subTest(service=service):
                clear = f"if {owed} and ServiceIsRunning('{service}') then"
                self.assertIn(clear, body)
                self.assertGreater(body.index(clear), restart)
                self.assertLess(body.index(clear), body.rindex("ServerWasRunning := False;"))

    def test_when_the_install_is_cancelled_before_the_files_are_replaced_then_the_recorded_start_is_cleared(self):
        body = self.function("DeinitializeSetup")
        for service, owed in (("TheWatcherServer", "ServerOwed"), ("TheWatcherAgent", "AgentOwed")):
            with self.subTest(service=service):
                clear = f"SetPending('{service}', False)"
                self.assertIn(clear, body)
                # Cleared only for a service that is positively running again: RestartStoppedService returns a
                # message whether or not the start worked, and "not stopped" would also be true when the query
                # itself failed. A failed restart, or a state that cannot be told, keeps the reminder.
                guard = f"if {owed} and ServiceIsRunning('{service}') then"
                self.assertIn(guard, body)
                self.assertLess(body.index(guard), body.index(clear))
        self.assertNotIn("Note = ''", body)
        self.assertNotIn("not ServiceIsStopped", body)
        running = self.function("ServiceIsRunning")
        self.assertIn('find "RUNNING"', running)
        self.assertIn("ResultCode = 0", running)

    def test_when_a_service_could_not_be_started_then_the_message_says_to_remove_its_reminder(self):
        body = self.function("ReportPostInstallProblems")
        self.assertIn("remove its reminder", body)
        self.assertIn(".pending", body)

    def test_when_the_recovery_commands_are_given_then_they_remove_the_reminder_after_the_start(self):
        body = self.function("RecoveryCommands")
        self.assertIn("PendingFile(Name)", body)
        self.assertLess(body.index("sc.exe start"), body.index("PendingFile(Name)"))

    def test_when_the_server_of_an_existing_agent_is_to_change_then_all_three_endpoint_keys_are_named(self):
        body = self.function("SetUpAgent")
        for key in ("THEWATCHER_SERVER", "SERVER_ADDRESS", "ENROLLMENT_ADDRESS"):
            self.assertIn(key, body)

    def test_when_a_token_has_a_character_outside_ascii_then_it_is_refused(self):
        """The agent reads its arguments through the process code page, which would change it."""
        body = self.function("TokenProblem")
        self.assertIn("> 127", body)
        self.assertIn("ASCII", body)

    def test_when_a_replacement_stopped_half_way_then_the_next_run_still_counts_as_an_upgrade(self):
        """RegisterService tells the administrator to close services.msc and run the installer again. By
        then the old service is gone, and a run that went by the service alone would take itself for a
        first install: it would put back a firewall rule the administrator narrowed and start a service
        they had stopped."""
        was = self.function("WasInstalled")
        self.assertIn("ServiceExists(Name)", was)
        self.assertIn("FileExists(ReplacingFile(Name))", was)
        prepare = self.function("PrepareToInstall")
        self.assertIn("WasInstalled('TheWatcherServer')", prepare)
        self.assertIn("WasInstalled('TheWatcherAgent')", prepare)
        self.assertNotIn("ServiceExists('TheWatcherServer')", prepare, "an upgrade is still told by the service alone")

    def test_when_a_registration_is_replaced_then_the_marker_outlives_the_old_one_and_goes_with_the_new_one(self):
        body = self.function("RegisterService")
        # Before the old registration is removed ... and written for real: a log line naming the file would
        # not do, and a write that fails must stop the replacement before anything is removed.
        self.assertIn("if not SaveStringToFile(ReplacingFile(Name)", body)
        self.assertLess(body.index("SaveStringToFile(ReplacingFile(Name)"), body.index("RaiseException('Could not record"))
        self.assertLess(body.index("RaiseException('Could not record"), body.index("--uninstall-service"))
        # ... and dropped only once the new one is in place, after the check that raises when it is not.
        self.assertGreater(body.rindex("DeleteFile(ReplacingFile(Name))"), body.index("Could not register"))

    def test_when_the_installer_is_uninstalled_then_a_leftover_replacement_marker_goes_with_it(self):
        section = self.script.split("[UninstallDelete]", 1)[1].split("\n[", 1)[0]
        self.assertIn(".replacing", section)

    def test_when_the_windows_job_installs_over_a_replaced_service_then_it_checks_the_narrowed_rule_stays(self):
        self.assertIn("an interrupted replacement keeps the firewall rule the administrator narrowed", self.workflow)


class GivenTheReinstallGuidance(unittest.TestCase):
    """Removing a package and installing it again: dpkg remembers the removed version and reports the
    install as an upgrade, which leaves the service as removal left it. RPM, Arch and Alpine run the
    install again and enable the service. Alpine has no systemctl, so the command is not for it."""

    FILES = ("CHANGELOG.md", "docs/installation.md")

    def command_sentence(self, name):
        text = (REPO_ROOT / name).read_text(encoding="utf-8")
        block = next((b for b in re.split(r"\n\s*\n", text) if "enable --now thewatcher-server" in b), None)
        self.assertIsNotNone(block, f"{name} no longer says how to enable the service after a reinstall")
        flat = " ".join(block.split())
        return next(s for s in re.split(r"(?<=[.;])\s+", flat) if "systemctl" in s)

    def test_when_the_systemctl_command_is_given_then_it_is_for_debian_and_ubuntu_only(self):
        for name in self.FILES:
            with self.subTest(file=name):
                sentence = self.command_sentence(name)
                self.assertIn("Debian", sentence)
                for other in ("Alpine", "RPM", "Arch", "Fedora"):
                    self.assertNotIn(other, sentence)

    def test_when_a_package_is_installed_again_then_the_guidance_says_the_other_formats_set_it_up_again(self):
        for name in self.FILES:
            with self.subTest(file=name):
                text = " ".join((REPO_ROOT / name).read_text(encoding="utf-8").split())
                self.assertRegex(text, r"(RPM, Arch and Alpine|Alpine, RPM and Arch)[^.]*(again|new install)")


class GivenTheRestartPolicyGuidance(unittest.TestCase):
    """The Windows installers register restart-on-failure recovery actions for the agent too, so a
    sentence saying only systemd restarts it is wrong for anyone reading on Windows."""

    FILES = ("CHANGELOG.md", "docs/installation.md")

    def test_when_the_agent_restart_policy_is_described_then_it_names_systemd_and_the_windows_recovery_actions(self):
        for name in self.FILES:
            with self.subTest(file=name):
                text = " ".join((REPO_ROOT / name).read_text(encoding="utf-8").split())
                self.assertNotIn("by systemd only", text)
                match = re.search(r"The agent is restarted after a failure by [^.]*\.", text)
                self.assertIsNotNone(match, f"{name} no longer describes when the agent is restarted")
                self.assertIn("systemd", match.group(0))
                self.assertIn("Windows", match.group(0))


class GivenTheRemovalGuidance(unittest.TestCase):
    """Removing the Linux server package takes back the firewall rules the install added, like the
    Windows uninstaller; the guidance has to say so, or an administrator looks for rules that are gone."""

    def test_when_a_package_is_removed_then_the_guidance_says_the_firewall_rules_it_added_are_removed(self):
        for name in ("CHANGELOG.md", "docs/installation.md"):
            with self.subTest(file=name):
                text = " ".join((REPO_ROOT / name).read_text(encoding="utf-8").split())
                self.assertRegex(text, r"(?i)removal[^.]*(ufw|firewall)|removing[^.]*(ufw|firewall)[^.]*(rules|ports)")


@needs_posix_shell
class GivenTheServiceSmokeScript(unittest.TestCase):
    """smoke-service.sh runs the installed binaries as their service users inside a clean
    container, and a minimal image may have only some of the tools that can do that: Fedora's has
    neither runuser nor su (the first CI run failed with "failed to run command 'su'"). start_as
    is run here with only the named tools on PATH, and `timeout` replaced by one that records
    what it was asked to run."""

    SCRIPT = REPO_ROOT / "scripts" / "release" / "smoke-service.sh"

    def run_start_as(self, tools):
        text = self.SCRIPT.read_text(encoding="utf-8")
        function = re.search(r"^start_as\(\) \{.*?^\}", text, re.S | re.M)
        self.assertIsNotNone(function, "start_as is not in smoke-service.sh")
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            log = Path(tmp) / "timeout.log"
            for name, body in [("timeout", '#!/bin/sh\necho "$*" >> "$TIMEOUT_LOG"\n')] + [(t, "#!/bin/sh\nexit 0\n") for t in tools]:
                stub = bin_dir / name
                stub.write_bytes(body.encode("utf-8"))
                stub.chmod(0o755)
            script = (
                'fail() { echo "smoke-service: $*" >&2; exit 1; }\n'
                + function.group(0)
                + '\nstart_as thewatcher 5 "$OUT" /usr/bin/TheWatcherServer --config /etc/thewatcher/TheWatcherServer.conf\nwait\n'
            )
            env = {"PATH": shell_path(bin_dir), "TIMEOUT_LOG": shell_path(log), "OUT": shell_path(Path(tmp) / "out")}
            # An absolute path: with env= given, POSIX looks a bare "sh" up in the child's PATH, which
            # here holds only the stubs (Windows uses the parent's, which hid this until Linux CI).
            sh = shutil.which("sh")
            self.assertIsNotNone(sh, "no sh on PATH")
            result = subprocess.run([sh, "-c", script], env=env, capture_output=True, text=True, check=False)
            ran = log.read_text(encoding="utf-8").strip() if log.exists() else ""
        return result, ran

    # A /proc/net/tcp as the kernel writes it: state 0A is LISTEN, 01 is ESTABLISHED.
    PROC_NET_TCP = (
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000:15B4 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 11111 1 0000 100 0 0 10 0\n"
        "   1: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   998        0 22222 1 0000 100 0 0 10 0\n"
        "   2: 0100007F:15B3 0100007F:A2C4 01 00000000:00000000 00:00000000 00000000   998        0 33333 1 0000 100 0 0 10 0\n"
    )
    PROC_NET_TCP6 = (
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
        "   0: 00000000000000000000000000000000:2328 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1 0000 100 0 0 10 0\n"
    )

    def is_listening(self, port, *tables):
        """Whether the script's is_listening sees `port` in the given /proc/net/tcp-style tables."""
        text = self.SCRIPT.read_text(encoding="utf-8")
        function = re.search(r"^is_listening\(\) \{.*?^\}", text, re.S | re.M)
        self.assertIsNotNone(function, "is_listening is not in smoke-service.sh")
        with tempfile.TemporaryDirectory() as tmp:
            paths = []
            for index, content in enumerate(tables):
                path = Path(tmp) / f"tcp{index}"
                path.write_bytes(content.encode("utf-8"))
                paths.append(shell_path(path))
            script = function.group(0) + f"\nis_listening {port} " + " ".join(f"'{p}'" for p in paths) + "\n"
            return subprocess.run(["sh", "-c", script], capture_output=True, text=True, check=False).returncode == 0

    def test_when_a_socket_is_listening_on_the_port_then_it_is_seen(self):
        self.assertTrue(self.is_listening(5556, self.PROC_NET_TCP))  # on every interface
        self.assertTrue(self.is_listening(8080, self.PROC_NET_TCP))  # on loopback only

    def test_when_the_only_socket_on_the_port_is_an_established_connection_then_it_is_not_listening(self):
        self.assertFalse(self.is_listening(5555, self.PROC_NET_TCP))

    def test_when_nothing_uses_the_port_then_it_is_not_listening(self):
        self.assertFalse(self.is_listening(9999, self.PROC_NET_TCP))

    def test_when_the_socket_is_in_the_ipv6_table_then_it_is_seen(self):
        self.assertTrue(self.is_listening(9000, self.PROC_NET_TCP, self.PROC_NET_TCP6))  # 0x2328

    def test_when_a_table_cannot_be_read_then_it_is_skipped_and_the_port_is_not_listening(self):
        self.assertFalse(self.is_listening(5556))

    def test_when_the_server_is_waited_for_then_the_script_does_not_depend_on_a_flushed_info_line(self):
        """The logger flushes only NOTICE and above at once (common/SingleLog.hpp), so INFO lines such
        as "Running" stay in a buffer while stdout is redirected to a file, and a wait for them fails on
        a healthy server."""
        text = self.SCRIPT.read_text(encoding="utf-8")
        self.assertNotIn("wait_for_text /tmp/smoke-server.out 'Running'", text)
        self.assertIn("wait_for_listen 5556", text)

    def test_when_runuser_exists_then_it_is_used(self):
        result, ran = self.run_start_as(["runuser", "su", "chroot"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            ran, "5 runuser -u thewatcher -- /usr/bin/TheWatcherServer --config /etc/thewatcher/TheWatcherServer.conf"
        )

    def test_when_only_su_exists_then_it_is_used_as_on_alpine(self):
        result, ran = self.run_start_as(["su"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(ran.startswith("5 su -s /bin/sh thewatcher -c exec /usr/bin/TheWatcherServer"), ran)

    def test_when_neither_runuser_nor_su_exists_then_coreutils_chroot_runs_it_as_the_user(self):
        """The Fedora container: coreutils is there, util-linux's runuser and su are not."""
        result, ran = self.run_start_as(["chroot"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            ran,
            "5 chroot --userspec=thewatcher:thewatcher / /usr/bin/TheWatcherServer --config /etc/thewatcher/TheWatcherServer.conf",
        )

    def test_when_no_tool_can_switch_user_then_it_fails_and_says_so_instead_of_running_as_root(self):
        result, ran = self.run_start_as([])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no way to run", result.stderr)
        self.assertEqual(ran, "", "a command must never be run as root when the user switch is impossible")


class GivenTheRealCatalogueAndPackagingFiles(unittest.TestCase):
    def test_when_the_catalogue_is_loaded_then_every_non_alpine_distro_depends_on_what_provides_useradd(self):
        providers = {"passwd", "shadow-utils", "shadow"}
        for entry in tool.load_distros(REAL_CATALOGUE):
            if entry["format"] == "apk":
                continue  # busybox has adduser and addgroup
            self.assertTrue(providers & set(entry["depends"]), f"{entry['id']} lacks a package that provides useradd")

    def test_when_both_packages_of_a_distro_are_rendered_then_no_file_is_shipped_by_both(self):
        """The server and the agent are installed side by side on a host that monitors itself, and
        dpkg, pacman, apk and pkg refuse to install a package that ships a file another installed
        package owns (rpm only tolerates it when the contents match). The smoke test installs both."""
        for entry in tool.load_distros(REAL_CATALOGUE):
            destinations = {}
            for component in ("server", "agent"):
                config = json.loads(
                    tool.render_nfpm_config(
                        component, entry, "x86_64", "0.0.0", "1", "/stage", "/dash", "/repo/LICENSE",
                        packaging_dir="/repo/packaging/linux", scripts_dir="/scripts",
                    )
                )
                destinations[component] = {c["dst"] for c in config["contents"]}
            shared = destinations["server"] & destinations["agent"]
            self.assertEqual(shared, set(), f"{entry['id']}: both packages ship {sorted(shared)}")

    def test_when_the_catalogue_is_loaded_then_the_alpine_package_depends_on_openrc_because_it_ships_an_openrc_script(self):
        for entry in tool.load_distros(REAL_CATALOGUE):
            if entry["format"] == "apk":
                self.assertIn("openrc", entry["depends"], entry["id"])

    def test_when_the_smoke_scripts_are_parsed_by_a_posix_shell_then_they_have_no_syntax_errors(self):
        for name in ("smoke-install.sh", "smoke-service.sh", "freebsd-smoke.sh", "freebsd-package.sh"):
            for shell in ("dash", "sh"):
                if shutil.which(shell):
                    path = REPO_ROOT / "scripts" / "release" / name
                    result = subprocess.run([shell, "-n", str(path)], capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 0, f"{shell} -n {name}: {result.stderr}")

    def test_when_the_release_workflow_runs_the_freebsd_job_then_the_packages_are_smoke_tested(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("sh scripts/release/freebsd-smoke.sh", workflow)

    def test_when_the_release_workflow_installs_a_linux_package_then_the_service_setup_is_checked_too(self):
        workflow = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("sh /release/smoke-install.sh && sh /release/smoke-service.sh", workflow)
        # The agent package can only finish its setup when it is told where the server is.
        self.assertIn("--env THEWATCHER_SERVER=localhost --env ENROLLMENT_TOKEN=smoke-token", workflow)

    def test_when_every_real_package_is_rendered_then_each_packaging_file_it_names_is_in_the_repository(self):
        packaging_dir = REPO_ROOT / "packaging" / "linux"
        for entry in tool.load_distros(REAL_CATALOGUE):
            for component in ("server", "agent"):
                config = json.loads(
                    tool.render_nfpm_config(
                        component, entry, "x86_64", "0.0.0", "1", "/stage", "/dash", "/repo/LICENSE",
                        packaging_dir=packaging_dir.as_posix(), scripts_dir="/scripts",
                    )
                )
                packaged = [c for c in config["contents"] if str(c["src"]).startswith(packaging_dir.as_posix())]
                self.assertGreaterEqual(len(packaged), 2, f"{entry['id']} {component}: helper and service file")
                for content in packaged:
                    self.assertTrue(Path(content["src"]).is_file(), f"{entry['id']} {component}: {content['src']}")


class GivenReleaseNotes(unittest.TestCase):
    def test_when_rendered_then_they_identify_the_build_and_list_every_asset(self):
        notes = tool.render_release_notes(
            version="0.10.1",
            sha="0123456789abcdef0123456789abcdef01234567",
            run_url="https://github.com/o/r/actions/runs/42",
            assets=["thewatcher-agent-arch-x86_64.pkg.tar.zst", "SHA256SUMS"],
        )
        for needle in (
            "0.10.1",
            "0123456",
            "https://github.com/o/r/actions/runs/42",
            "thewatcher-agent-arch-x86_64.pkg.tar.zst",
            "SHA256SUMS",
        ):
            self.assertIn(needle, notes)

    def test_when_rendered_then_the_full_sha_is_not_truncated_into_a_wrong_ref(self):
        notes = tool.render_release_notes("1.0.0", "a" * 40, "u", [])
        self.assertIn("a" * 40, notes)
        self.assertIn("rolling", notes.lower())


class GivenAStagedFreeBSDTree(unittest.TestCase):
    def test_when_the_manifest_is_rendered_then_every_file_is_listed_with_its_sha256(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(
                tmp,
                {
                    "usr/local/bin/TheWatcherAgent": b"binary",
                    "usr/local/share/doc/thewatcher-agent/LICENSE": b"licence",
                },
            )
            manifest = json.loads(
                tool.render_freebsd_manifest(
                    component="agent", version="0.10.1", release="7", stage_dir=tmp, abi="FreeBSD:14:amd64"
                )
            )
        self.assertEqual(
            manifest["files"],
            {
                "/usr/local/bin/TheWatcherAgent": hashlib.sha256(b"binary").hexdigest(),
                "/usr/local/share/doc/thewatcher-agent/LICENSE": hashlib.sha256(b"licence").hexdigest(),
            },
        )
        self.assertEqual(manifest["flatsize"], len(b"binary") + len(b"licence"))

    def test_when_rendered_then_identity_follows_freebsd_conventions(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"usr/local/bin/TheWatcherAgent": b"x"})
            manifest = json.loads(
                tool.render_freebsd_manifest("agent", "0.10.1", "7", tmp, "FreeBSD:14:amd64")
            )
        self.assertEqual(manifest["name"], "thewatcher-agent")
        self.assertEqual(manifest["version"], "0.10.1_7")
        self.assertEqual(manifest["prefix"], "/usr/local")
        self.assertEqual(manifest["abi"], "FreeBSD:14:amd64")
        self.assertEqual(manifest["origin"], "sysutils/thewatcher-agent")

    def test_when_the_stage_is_empty_then_value_error_is_raised(self):
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            tool.render_freebsd_manifest("agent", "0.10.1", "7", tmp, "FreeBSD:14:amd64")

    def manifest(self, component):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"usr/local/bin/TheWatcherAgent": b"x"})
            return json.loads(tool.render_freebsd_manifest(component, "0.10.1", "7", tmp, "FreeBSD:14:amd64"))

    def test_when_rendered_then_pkg_sets_the_service_up_after_install_and_stops_it_after_removal(self):
        scripts = self.manifest("agent")["scripts"]
        self.assertEqual(sorted(scripts), ["post-deinstall", "post-install"])
        self.assertIn("/usr/local/libexec/thewatcher/service-setup-agent agent setup", scripts["post-install"])
        # pkg kills what a script leaves running, so the hook asks the helper not to start it.
        self.assertIn("THEWATCHER_NO_START=1 /usr/local/libexec", scripts["post-install"])

    def test_when_a_package_is_upgraded_then_no_script_stops_the_service(self):
        """pkg-script(5): an upgrade runs the new pre-install, the OLD pre-deinstall, replaces the files and
        runs the new post-install; the old post-deinstall does not run. post-install cannot start the
        service again (pkg kills what a script leaves running), so a stop in pre-deinstall would leave
        every upgraded service down until an administrator notices. Only a removal may stop it."""
        self.assertNotIn("pre-deinstall", self.manifest("agent")["scripts"])

    def test_when_the_package_is_removed_then_the_service_is_stopped_through_the_pid_file_not_through_removed_files(self):
        text = self.manifest("agent")["scripts"]["post-deinstall"]
        # The rc script and the helper are package files, gone before post-deinstall runs.
        self.assertNotIn("service-setup", text)
        self.assertNotIn("service thewatcher", text)
        self.assertIn("/var/run/thewatcher_agent.pid", text)

    def test_when_a_freebsd_server_package_is_asked_for_then_it_is_refused_with_the_reason(self):
        # GIVEN a staged tree
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"usr/local/bin/TheWatcherServer": b"x"})
            # WHEN a manifest for the server is rendered
            with self.assertRaises(ValueError) as raised:
                tool.render_freebsd_manifest("server", "0.10.1", "7", tmp, "FreeBSD:14:amd64")
        # THEN it says why there is none
        self.assertIn("no FreeBSD server package", str(raised.exception))
        self.assertIn("Linux and Windows", str(raised.exception))

    def test_when_the_freebsd_scripts_or_helper_of_the_server_are_asked_for_then_they_are_refused(self):
        with self.assertRaisesRegex(ValueError, "no FreeBSD server package"):
            tool.render_freebsd_scripts("server")
        with self.assertRaisesRegex(ValueError, "no FreeBSD server package"):
            tool.freebsd_service_helper_path("server")

    def test_when_the_freebsd_manifest_command_is_run_for_the_server_then_it_fails_clearly(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"usr/local/bin/TheWatcherServer": b"x"})
            code, out, err = run_cli(
                "freebsd-manifest", "--component", "server", "--version", "0.10.1", "--release", "7",
                "--stage-dir", tmp, "--abi", "FreeBSD:14:amd64",
            )
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("no FreeBSD server package", err)

    def test_when_the_freebsd_component_is_unknown_then_it_is_still_refused_as_unknown(self):
        with self.assertRaisesRegex(ValueError, "unknown component"):
            tool.freebsd_service_helper_path("dashboard")

    def test_when_the_freebsd_components_are_listed_then_only_the_agent_is_in_them(self):
        self.assertEqual(tool.FREEBSD_COMPONENTS, ("agent",))

    def test_when_a_script_is_rendered_then_it_is_a_posix_shell_script_with_unix_line_endings(self):
        for text in tool.render_freebsd_scripts("agent").values():
            self.assertTrue(text.startswith("#!/bin/sh\n"))
            self.assertNotIn("\r", text)

    def test_when_the_component_is_unknown_then_no_scripts_are_rendered(self):
        with self.assertRaises(ValueError):
            tool.render_freebsd_scripts("dashboard")


@needs_posix_shell
class GivenAPackageRemovedWhileItsServiceRuns(unittest.TestCase):
    """The generated post-deinstall script is what stops a FreeBSD service when its package is removed.
    It runs after pkg deleted the files, so it cannot use the rc script or the helper: it signals the
    supervisor daemon(8) recorded in the pid file, which forwards SIGTERM to the service. These run the
    real generated text against a fake root and a real background process."""

    def run_script(self, component, state, comm="daemon", command=None, wait=None):
        """Runs post-deinstall with a pid file in `state` (live: names a running process, stubborn: names one
        that ignores SIGTERM, junk: holds no number, none: absent); returns (the script's exit status, whether
        that process was still alive). What the script wrote to stderr is left in self.stderr. `comm` and
        `command` are what ps reports for that process: the supervisor of this service by default."""
        sh = shutil.which("sh")
        self.assertIsNotNone(sh, "no sh on PATH")
        text = tool.render_freebsd_scripts(component)["post-deinstall"]
        if command is None:
            # What FreeBSD's ps shows for a daemon(8) supervisor: daemon retitles itself, so the -P argument
            # is not in it (the first version of this hook looked for it, and left every service running).
            command = f"daemon: /usr/local/bin/TheWatcher{component.capitalize()}[1234] (daemon)"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            (root / "var" / "run").mkdir(parents=True)
            stubs = Path(tmp) / "bin"
            stubs.mkdir()
            # ps -o comm= -p <pid> and ps -ww -o command= -p <pid>: what the process is called and how it was
            # started, to tell a pid file left behind from a live one, and another service's supervisor from ours.
            (stubs / "ps").write_bytes(b'#!/bin/sh\ncase "$*" in *command=*) echo "${STUB_COMMAND}" ;; *) echo "${STUB_COMM}" ;; esac\n')
            (stubs / "ps").chmod(0o755)
            script = Path(tmp) / "post-deinstall"
            script.write_bytes(text.encode("utf-8"))
            errors = Path(tmp) / "stderr"
            # The process runs under a subshell that waits for it, so it is reaped the moment it dies: a
            # process whose parent has gone and that nothing reaps stays a zombie, and kill -0 still finds it.
            driver = (
                'pidfile="$1/var/run/thewatcher_$5.pid"\n'
                'case "$4" in\n'
                '  live) ( sleep 300 >/dev/null 2>&1 </dev/null & spid=$!; echo $spid >"$pidfile"; wait $spid ) & ;;\n'
                # The stubborn process writes its own pid once it ignores SIGTERM: written by its parent at
                # the fork, the pid could reach the script under test before the trap was set, and the
                # SIGTERM meant to be ignored would end it.
                "  stubborn) ( sh -c 'trap \"\" TERM; echo $$ >\"$1\"; while :; do sleep 1; done' stubborn \"$pidfile\" >/dev/null 2>&1 </dev/null & wait $! ) & ;;\n"
                '  junk) echo "not a pid" >"$pidfile" ;;\n'
                'esac\n'
                'n=0; while [ "$4" != none ] && [ ! -s "$pidfile" ] && [ "$n" -lt 50 ]; do n=$((n + 1)); sleep 0.1; done\n'
                'pid=$(cat "$pidfile" 2>/dev/null || true)\n'
                'THEWATCHER_ROOT="$1" PATH="$2:$PATH" STUB_COMM="$6" STUB_COMMAND="$7" THEWATCHER_STOP_WAIT="$8" sh "$3" 2>"$9"\n'
                'status=$?\n'
                'lived=no\n'
                'case "$pid" in ""|*[!0-9]*) ;; *) if kill -0 "$pid" 2>/dev/null; then lived=yes; kill -KILL "$pid" 2>/dev/null; fi ;; esac\n'
                'echo "status=$status lived=$lived"\n'
            )
            result = subprocess.run(
                [sh, "-c", driver, "driver", shell_path(root), shell_path(stubs), shell_path(script), state, component, comm,
                 command, str(wait if wait is not None else 30), shell_path(errors)],
                capture_output=True, text=True, timeout=120, check=False,
            )
            self.stderr = errors.read_text(encoding="utf-8") if errors.exists() else ""
        self.assertEqual(result.returncode, 0, result.stderr)
        fields = dict(part.split("=") for part in result.stdout.split())
        return int(fields["status"]), fields["lived"] == "yes"

    def test_when_the_service_runs_then_its_supervisor_is_stopped(self):
        status, lived = self.run_script("agent", "live")
        self.assertEqual(status, 0)
        self.assertFalse(lived, "the process named in the pid file was left running")

    def test_when_the_pid_file_names_something_else_then_it_is_left_alone(self):
        """A pid file the service did not remove (a crash, a power cut) can name a process that
        has the same number now; it is only signalled when it is a daemon."""
        status, lived = self.run_script("agent", "live", comm="sleep")
        self.assertEqual(status, 0)
        self.assertTrue(lived, "a process that is not a daemon was killed")

    def test_when_the_pid_file_names_another_services_supervisor_then_it_is_left_alone(self):
        """comm is "daemon" for every daemon(8) supervisor, so a stale pid file whose number now belongs to
        another service's supervisor passes that check. Its title names the program it runs, not ours."""
        other = "daemon: /usr/local/bin/other_service[99] (daemon)"
        status, lived = self.run_script("agent", "live", command=other)
        self.assertEqual(status, 0)
        self.assertTrue(lived, "another service's supervisor was signalled")

    def test_when_the_service_does_not_stop_then_removal_goes_on_but_says_so(self):
        """If the service ignores SIGTERM the package is still removed (its files and rc script go), so the
        administrator is told how to stop it instead of finding it running with its binary deleted."""
        status, lived = self.run_script("agent", "stubborn", wait=2)
        self.assertEqual(status, 0)
        self.assertTrue(lived)
        self.assertIn("did not stop within 2 seconds", self.stderr)
        self.assertIn("kill -TERM", self.stderr)

    def test_when_the_service_stops_in_time_then_nothing_is_said(self):
        self.run_script("agent", "live")
        self.assertEqual(self.stderr, "")

    def test_when_there_is_no_pid_file_then_removal_goes_on(self):
        self.assertEqual(self.run_script("agent", "none")[0], 0)

    def test_when_the_pid_file_holds_no_number_then_removal_goes_on(self):
        self.assertEqual(self.run_script("agent", "junk")[0], 0)


class GivenTheFreeBSDSmokeScript(unittest.TestCase):
    """freebsd-smoke.sh only runs in the FreeBSD VM. Two things it has to do were found there."""

    def setUp(self):
        self.text = (REPO_ROOT / "scripts" / "release" / "freebsd-smoke.sh").read_text(encoding="utf-8")

    def test_when_a_package_is_installed_over_itself_then_a_running_service_is_still_running(self):
        """pkg runs the old pre-deinstall during an upgrade; a package that stopped the service there left
        every upgraded service down. `pkg add -f` takes the same upgrade path for a package that is installed."""
        self.assertRegex(self.text, r"pkg add -f ")
        self.assertIn("still running after the package was installed over itself", self.text)

    def test_when_the_test_is_over_then_the_services_are_stopped_so_the_vm_session_can_end(self):
        """A service that is left running can hold the session's output open, and the job then waits for it
        for as long as the job lasts (the first full run did, for 75 minutes, after the test had passed)."""
        tail = self.text[self.text.rindex("freebsd-smoke: ok") - 400 :]
        self.assertIn("onestop", tail)


class GivenTheFreeBSDPackagingScript(unittest.TestCase):
    """freebsd-package.sh only runs in the FreeBSD VM, so check here that it stages
    what the manifest and the pkg scripts rely on."""

    def setUp(self):
        self.text = (REPO_ROOT / "scripts" / "release" / "freebsd-package.sh").read_text(encoding="utf-8")

    def test_when_it_stages_a_package_then_the_helper_goes_where_the_pkg_scripts_call_it(self):
        self.assertIn("packaging/freebsd/service-setup.sh", self.text)
        # One helper per package: pkg refuses to install a package that ships a file
        # another installed package already owns, and both are installed on one host.
        self.assertIn("usr/local/libexec/thewatcher/service-setup-${component}", self.text)

    def test_when_the_agent_package_is_staged_then_its_pkg_script_calls_the_agent_helper(self):
        agent = tool.render_freebsd_scripts("agent")["post-install"]
        self.assertIn("/usr/local/libexec/thewatcher/service-setup-agent ", agent)

    def test_when_freebsd_is_packaged_then_nothing_in_the_script_builds_or_ships_the_server(self):
        # GIVEN the packaging script
        # WHEN it is read
        # THEN it neither stages a server binary nor the dashboard, and mentions no server package
        self.assertNotIn("TheWatcherServer", self.text)
        self.assertNotIn("dashboard", self.text)
        self.assertNotIn("thewatcher_server", self.text)

    def test_when_it_stages_a_package_then_the_rc_script_goes_in_the_rc_d_directory(self):
        self.assertIn("packaging/freebsd/thewatcher_${component}", self.text)
        self.assertIn("usr/local/etc/rc.d", self.text)


class GivenTheCommandLine(unittest.TestCase):
    def test_when_the_matrix_command_runs_then_stdout_is_a_fromjson_include_list(self):
        code, out, _ = run_cli("matrix", "--catalogue", str(REAL_CATALOGUE))
        self.assertEqual(code, 0)
        include = json.loads(out)["include"]
        self.assertGreater(len(include), 0)
        self.assertTrue(all({"distro", "image", "format", "arch", "runner", "install_cmd"} <= e.keys() for e in include))

    def test_when_the_version_command_runs_then_the_meson_version_is_printed(self):
        code, out, _ = run_cli("version", "--meson-build", str(REPO_ROOT / "meson.build"))
        self.assertEqual(code, 0)
        self.assertRegex(out.strip(), r"^\d+\.\d+\.\d+$")

    def test_when_the_asset_name_command_runs_then_the_name_is_printed(self):
        code, out, _ = run_cli(
            "asset-name", "--component", "server", "--platform", "windows", "--arch", "x86_64", "--ext", "zip"
        )
        self.assertEqual((code, out.strip()), (0, "thewatcher-server-windows-x86_64.zip"))

    def test_when_the_checksums_command_runs_then_the_directory_is_summed(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"a.deb": b"a"})
            code, out, _ = run_cli("checksums", tmp)
        self.assertEqual(code, 0)
        self.assertEqual(out, f"{hashlib.sha256(b'a').hexdigest()}  a.deb\n")

    def test_when_the_stale_assets_command_runs_then_dropped_names_are_printed_one_per_line(self):
        with tempfile.TemporaryDirectory() as tmp:
            make_tree(tmp, {"new.deb": b"n"})
            existing = Path(tmp) / "existing.txt"
            existing.write_text("new.deb\nold.rpm\n", encoding="utf-8")
            code, out, _ = run_cli("stale-assets", "--existing", str(existing), "--new-dir", tmp)
        self.assertEqual(code, 0)
        # existing.txt itself sits in --new-dir here, so it is "new"; only old.rpm is stale.
        self.assertEqual(out.split(), ["old.rpm"])

    def test_when_the_package_scripts_command_runs_then_the_scripts_are_written(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "scripts"
            code, _, err = run_cli(
                "package-scripts", "--component", "server", "--format", "apk", "--out-dir", str(out_dir)
            )
            written = sorted(p.name for p in out_dir.iterdir())
            executable = os.access(out_dir / "postinstall", os.X_OK)
        self.assertEqual((code, err), (0, ""))
        self.assertEqual(written, ["postinstall", "postupgrade", "preremove"])
        self.assertTrue(executable or sys.platform == "win32")

    def test_when_the_nfpm_config_command_runs_then_it_refers_to_the_scripts_and_packaging_directories(self):
        code, out, err = run_cli(
            "nfpm-config", "--component", "agent", "--distro", "debian-12", "--arch", "x86_64", "--version", "0.0.0",
            "--release", "1", "--stage-dir", "stage", "--dashboard-dir", "dash", "--license-file", "LICENSE",
            "--catalogue", str(REAL_CATALOGUE), "--packaging-dir", "packaging/linux", "--scripts-dir", "stage/scripts-agent",
        )
        self.assertEqual((code, err), (0, ""))
        config = json.loads(out)
        self.assertEqual(config["scripts"]["postinstall"], "stage/scripts-agent/postinstall")
        self.assertIn("packaging/linux/service-setup.sh", {c["src"] for c in config["contents"]})

    def test_when_the_command_is_unknown_then_the_exit_code_is_2(self):
        code, _, err = run_cli("bogus")
        self.assertEqual(code, 2)
        self.assertTrue(err)

    def test_when_input_is_invalid_then_the_exit_code_is_2_with_a_message(self):
        code, _, err = run_cli(
            "asset-name", "--component", "dashboard", "--platform", "windows", "--arch", "x86_64", "--ext", "zip"
        )
        self.assertEqual(code, 2)
        self.assertIn("component", err)


class GivenTheReleaseWorkflow(unittest.TestCase):
    """Safety properties of release.yml. The stdlib has no YAML parser, so these
    look at the text; the workflow keeps one job per two-space-indented key."""

    @classmethod
    def setUpClass(cls):
        cls.text = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")

    def job_text(self, name):
        """The text of one top-level job: from '  <name>:' to the next job."""
        lines = self.text.splitlines()
        start = next(i for i, line in enumerate(lines) if line == f"  {name}:")
        end = next(
            (i for i in range(start + 1, len(lines)) if lines[i][:3] != "   " and lines[i].strip() and not lines[i].startswith("  #")),
            len(lines),
        )
        return "\n".join(lines[start:end])

    def test_when_the_token_scope_is_read_then_the_workflow_default_is_read_only(self):
        self.assertRegex(self.text, r"(?m)^permissions:\n  contents: read\n")

    def test_when_write_access_is_granted_then_only_the_publish_job_has_it(self):
        self.assertEqual(self.text.count("contents: write"), 1)
        self.assertIn("contents: write", self.job_text("publish"))

    def test_when_the_publish_job_is_scheduled_then_it_runs_only_for_pushes_to_main(self):
        publish = self.job_text("publish")
        self.assertIn("refs/heads/main", publish)
        self.assertIn("github.event_name != 'pull_request'", publish)

    def test_when_the_workflow_is_triggered_then_untrusted_pr_code_never_gets_a_write_token(self):
        self.assertNotIn("pull_request_target", self.text)

    def test_when_tags_move_then_the_workflow_does_not_retrigger_itself(self):
        self.assertNotRegex(self.text, r"(?m)^\s+tags:")

    def test_when_runs_overlap_then_a_concurrency_group_serialises_them(self):
        self.assertRegex(self.text, r"(?m)^concurrency:\n  group: ")

    def test_when_the_release_is_published_then_every_build_job_must_have_succeeded(self):
        needs = self.job_text("publish")
        for job in ("prepare", "linux", "windows", "freebsd"):
            self.assertIn(job, needs.split("steps:")[0])

    def test_when_a_pull_request_changes_what_the_packages_are_built_from_then_the_release_build_runs(self):
        # Otherwise a broken package first shows on the push to main, where it
        # blocks publishing (docs/releases.md).
        trigger = self.text.split("  pull_request:\n", 1)[1].split("  workflow_dispatch:", 1)[0]
        for path in (
            "meson.build",
            "agent/**",
            "common/**",
            "subprojects/**",
            "meson-build-bsd.sh",
            "scripts/setup-build-env-bsd.sh",
            "dashboard/**",
            "agent-rs/**",
            "server-rs/**",
            "common-rs/**",
            "Cargo.toml",
            "Cargo.lock",
            "packaging/**",
            "scripts/release/**",
        ):
            with self.subTest(path=path):
                self.assertIn(f"      - {path}\n", trigger)

    def test_when_the_windows_job_packages_then_it_bundles_the_msvc_runtime_from_the_toolchain(self):
        # The binaries are built with /MD, so they import vcruntime140.dll and
        # msvcp140.dll; a clean Windows machine does not have them.
        windows = self.job_text("windows")
        self.assertIn("VCToolsRedistDir", windows)
        self.assertIn("Microsoft.VC*.CRT", windows)

    def test_when_the_windows_job_packages_then_server_and_agent_get_separate_installers_and_no_zips(self):
        windows = self.job_text("windows")
        self.assertIn("THEWATCHER_COMPONENT", windows)
        self.assertIn("'server', 'agent'", windows)
        self.assertNotIn("Compress-Archive", windows)

    def test_when_the_installer_script_is_checked_then_both_installers_compile_before_the_long_windows_build(self):
        # A syntax error in TheWatcher.iss should fail in a minute, not after
        # the 25-minute Windows build.
        installers = self.job_text("installers")
        self.assertIn("THEWATCHER_COMPONENT", installers)
        self.assertIn("'server', 'agent'", installers)
        self.assertIn("ISCC", installers)
        self.assertRegex(self.job_text("windows"), r"needs:\s*\[[^\]]*\binstallers\b")

    def test_when_the_linux_job_packages_then_server_and_agent_are_separate_packages(self):
        linux = self.job_text("linux")
        self.assertIn("for component in server agent", linux)
        self.assertIn("nfpm package", linux)

    def test_when_npm_installs_dependencies_then_lifecycle_scripts_are_disabled(self):
        # No dependency's install script may run: the dashboard bundle ships
        # inside every published server package.
        installs = [line for line in self.text.splitlines() if re.search(r"\bnpm (ci|install)\b", line)]
        self.assertTrue(installs)
        for line in installs:
            self.assertIn("--ignore-scripts", line)


class GivenEveryWorkflow(unittest.TestCase):
    """Properties every workflow under .github/workflows keeps, not only release.yml."""

    WORKFLOWS = sorted((REPO_ROOT / ".github" / "workflows").glob("*.yml"))

    def test_when_a_third_party_action_is_used_then_it_is_pinned_to_a_full_commit_sha(self):
        # A moving tag lets the action's owner change what runs with our token.
        # GitHub's own actions/* are exempt, as in SonarCloud's rule S7637.
        self.assertTrue(self.WORKFLOWS)
        for workflow in self.WORKFLOWS:
            text = workflow.read_text(encoding="utf-8")
            for action, ref in re.findall(r"uses:\s+([\w.-]+/[\w./-]+)@(\S+)", text):
                if action.split("/")[0] in ("actions", "github"):
                    continue
                with self.subTest(workflow=workflow.name, action=action):
                    self.assertRegex(ref, r"^[0-9a-f]{40}$")

    def test_when_meson_or_ninja_is_installed_with_pip_then_its_version_is_pinned(self):
        # An unpinned build tool can change the build between two runs of the same commit.
        installs = []
        for workflow in self.WORKFLOWS:
            for line in workflow.read_text(encoding="utf-8").splitlines():
                if re.search(r"\bpip3?\"?\s+install\b", line):
                    installs.append((workflow.name, line.strip()))
        self.assertTrue(installs)
        for name, line in installs:
            for tool in re.findall(r"(?<![\w-])(meson|ninja)(?![\w-])(?!==)", line):
                with self.subTest(workflow=name, line=line):
                    self.fail(f"{tool} is installed without a pinned version")


class GivenTheRustDependencyChecks(unittest.TestCase):
    """The locked Rust crates are checked for advisories, licences and sources
    on every CI run (weekly too), and Dependabot proposes their updates."""

    @classmethod
    def setUpClass(cls):
        cls.ci = (REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        cls.deny = (REPO_ROOT / "deny.toml").read_text(encoding="utf-8")
        cls.dependabot = (REPO_ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")

    def test_when_ci_runs_then_cargo_deny_checks_the_workspace(self):
        self.assertRegex(self.ci, r"uses: EmbarkStudios/cargo-deny-action@[0-9a-f]{40}")

    def test_when_ci_is_scheduled_then_new_advisories_are_found_without_a_code_change(self):
        self.assertRegex(self.ci, r"(?m)^  schedule:\n    - cron: ")

    def test_when_a_crate_has_an_advisory_or_is_yanked_then_the_check_fails(self):
        self.assertIn("[advisories]", self.deny)
        self.assertRegex(self.deny, r'(?m)^yanked = "deny"$')

    def test_when_a_crate_comes_from_anywhere_but_crates_io_then_the_check_fails(self):
        self.assertRegex(self.deny, r'(?m)^unknown-registry = "deny"$')
        self.assertRegex(self.deny, r'(?m)^unknown-git = "deny"$')

    def test_when_licences_are_checked_then_only_listed_permissive_ones_pass(self):
        licenses = self.deny.split("[licenses]", 1)[1]
        allow = re.search(r"(?ms)^allow = \[(.*?)\]", licenses).group(1)
        names = re.findall(r'"([^"]+)"', allow)
        self.assertIn("MIT", names)
        self.assertIn("Apache-2.0", names)
        for name in names:
            with self.subTest(licence=name):
                self.assertNotRegex(name, r"GPL|MPL|EUPL|SSPL")

    def test_when_dependabot_runs_then_it_proposes_cargo_and_action_updates_weekly(self):
        for ecosystem in ("cargo", "github-actions"):
            with self.subTest(ecosystem=ecosystem):
                block = self.dependabot.split(f"package-ecosystem: {ecosystem}\n", 1)[1]
                block = block.split("package-ecosystem:", 1)[0]
                self.assertIn("interval: weekly", block)

    def test_when_ci_builds_the_linux_server_then_it_also_builds_it_without_postgresql(self):
        # The default-feature Linux build docs/build-environment.md describes.
        rust_linux = self.ci.split("\n  rust-linux:\n", 1)[1].split("\n  rust-windows:\n", 1)[0]
        self.assertIn("cargo clippy -p thewatcher-server --all-targets --locked -- -D warnings", rust_linux)


class GivenTheRustServerAndAgentInTheRelease(unittest.TestCase):
    """The Linux packages and the Windows installers ship the Rust server and
    agent (agent-rs/, server-rs/); FreeBSD keeps the C++ agent and has no server. None of the
    builds can run here, so these pin how the workflow, the Linux build script
    and the installer script are wired together."""

    WORKFLOW = (REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    LINUX_BUILD = (REPO_ROOT / "scripts" / "release" / "linux-build.sh").read_text(encoding="utf-8")
    INSTALLER = (REPO_ROOT / "packaging" / "windows" / "TheWatcher.iss").read_text(encoding="utf-8")

    job_text = GivenTheReleaseWorkflow.job_text

    @classmethod
    def setUpClass(cls):
        cls.text = cls.WORKFLOW

    # -- one pinned toolchain --------------------------------------------------

    def test_when_the_rust_version_is_chosen_then_it_is_set_once_for_the_whole_workflow(self):
        self.assertEqual(len(re.findall(r"RUST_VERSION:", self.WORKFLOW)), 1)
        self.assertRegex(self.WORKFLOW, r'(?m)^env:\n(  #.*\n)*  RUST_VERSION: "\d+\.\d+\.\d+"\n')

    def test_when_a_linux_build_runs_then_the_container_gets_the_pinned_rust_version(self):
        self.assertIn("--env RUST_VERSION", self.job_text("linux"))

    # -- Linux -----------------------------------------------------------------

    def test_when_the_linux_build_needs_a_toolchain_then_it_refuses_to_run_without_a_version(self):
        self.assertIn('${RUST_VERSION:?', self.LINUX_BUILD)

    def test_when_the_linux_build_installs_rust_then_it_uses_the_pinned_rustup_installer(self):
        # The unpinned sh.rustup.rs script would run as root unverified; see
        # GivenTheRustupInstaller for the checks the pinned one makes.
        self.assertIn('sh scripts/release/install-rustup.sh "${RUST_VERSION}"', self.LINUX_BUILD)
        self.assertNotIn("sh.rustup.rs", self.LINUX_BUILD)

    def test_when_the_linux_build_installs_rust_then_the_toolchain_stays_outside_the_workspace(self):
        # The workspace is handed back to the runner user (and cached or
        # uploaded); a root-owned toolchain in it would only get in the way.
        self.assertRegex(self.LINUX_BUILD, r"RUSTUP_HOME=/\S+")
        self.assertRegex(self.LINUX_BUILD, r"CARGO_HOME=/\S+")

    def test_when_the_linux_build_runs_then_the_rust_workspace_is_built_and_tested_after_the_meson_tests(self):
        meson_tests = self.LINUX_BUILD.index('meson test -C "${BUILD_DIR}"')
        build = self.LINUX_BUILD.index("cargo build --release --locked")
        test = self.LINUX_BUILD.index("cargo test --release --locked")
        self.assertLess(meson_tests, build)
        self.assertLess(build, test)
        # The whole workspace: no -p, so the server and the agent are both built.
        self.assertNotRegex(self.LINUX_BUILD, r"cargo (build|test) [^\n]*\s-p\s")

    def test_when_the_linux_build_runs_then_the_server_is_built_with_postgresql_support(self):
        # Linux releases include PostgreSQL (libpq, linked dynamically); the feature is off by default.
        self.assertIn("cargo build --release --locked --features thewatcher-server/postgres", self.LINUX_BUILD)
        self.assertIn("cargo test --release --locked --features thewatcher-server/postgres", self.LINUX_BUILD)

    def test_when_the_linux_build_runs_cargo_then_it_runs_at_the_repository_root_where_the_workspace_is(self):
        # The workspace's Cargo.toml is at the root, so cargo is not run from a subdirectory.
        self.assertNotRegex(self.LINUX_BUILD, r"cd [^&]*&& *cargo")
        self.assertNotIn("rust/", self.LINUX_BUILD)

    def test_when_the_packages_are_staged_then_they_hold_the_rust_binaries_not_the_meson_ones(self):
        self.assertIn('server_bin="target/release/TheWatcherServer"', self.LINUX_BUILD)
        self.assertIn('agent_bin="target/release/TheWatcherAgent"', self.LINUX_BUILD)
        self.assertIn('install -m 0755 "${server_bin}" "${STAGE_DIR}/TheWatcherServer"', self.LINUX_BUILD)
        self.assertIn('install -m 0755 "${agent_bin}" "${STAGE_DIR}/TheWatcherAgent"', self.LINUX_BUILD)
        self.assertNotIn("${BUILD_DIR}/server", self.LINUX_BUILD)
        self.assertNotIn("${BUILD_DIR}/agent/TheWatcherAgent", self.LINUX_BUILD)

    def test_when_the_rust_server_is_staged_then_it_must_link_libpq(self):
        self.assertRegex(self.LINUX_BUILD, r"grep -aq 'libpq\\\.so' \"\$\{server_bin\}\"")

    def test_when_the_rust_binaries_are_staged_then_they_must_not_need_libzmq_or_libsodium_at_run_time(self):
        # Both are linked statically; a shared one would be a missing dependency
        # of the package. Same check as the server's libpq one, inverted, for each binary.
        self.assertRegex(self.LINUX_BUILD, r'for binary in "\$\{server_bin\}" "\$\{agent_bin\}"')
        self.assertRegex(self.LINUX_BUILD, r"readelf -d .*binary.*\| grep -E 'NEEDED\.\*\(libzmq\|libsodium\)'")

    def test_when_the_build_runs_on_musl_then_the_binaries_link_dynamically_like_the_cpp_agent(self):
        # Alpine's musl target is static by default, which needs a static
        # libstdc++ for libzmq. -crt-static off keeps the dependency on the
        # distro's libstdc++ package that the catalogue already lists.
        self.assertIn("-musl", self.LINUX_BUILD)
        self.assertIn("-C target-feature=-crt-static", self.LINUX_BUILD)

    def test_when_a_distro_package_depends_on_libraries_then_the_agent_does_not_name_libzmq_or_libsodium(self):
        catalogue = json.loads(REAL_CATALOGUE.read_text(encoding="utf-8"))
        for distro in catalogue["distros"]:
            for dependency in distro["depends"]:
                with self.subTest(distro=distro["id"], dependency=dependency):
                    self.assertNotRegex(dependency, r"zmq|zeromq|sodium")

    def test_when_the_release_machinery_changes_then_a_change_to_the_rust_workspace_runs_the_release_build(self):
        # The workspace: the agent, the server, what they share, and its manifest and lock file.
        for path in ("agent-rs/**", "server-rs/**", "common-rs/**", "Cargo.toml", "Cargo.lock"):
            with self.subTest(path=path):
                self.assertRegex(self.WORKFLOW, rf"(?m)^      - {re.escape(path)}$")

    # -- Windows ---------------------------------------------------------------

    def test_when_the_windows_job_builds_then_the_rust_workspace_follows_the_meson_build_in_the_same_environment(self):
        windows = self.job_text("windows")
        meson = windows.index("meson-build.cmd")
        build = windows.index("cargo build --release --locked")
        test = windows.index("cargo test --release --locked")
        package = windows.index("- name: Package")
        self.assertLess(meson, build)
        self.assertLess(build, test)
        self.assertLess(test, package)
        # The whole workspace, and without the PostgreSQL feature: the Windows server is SQLite-only.
        self.assertNotRegex(windows, r"cargo (build|test) [^\n]*\s-p\s")
        self.assertNotIn("thewatcher-server/postgres", windows)

    def test_when_the_windows_job_builds_rust_then_it_uses_the_pinned_msvc_toolchain(self):
        windows = self.job_text("windows")
        self.assertIn("$env:RUST_VERSION-x86_64-pc-windows-msvc", windows)
        self.assertIn("--profile minimal", windows)

    def test_when_the_windows_job_stages_the_executables_then_the_installers_find_the_rust_ones(self):
        windows = self.job_text("windows")
        self.assertIn("Copy-Item target/release/TheWatcherAgent.exe release-stage/agent/", windows)
        self.assertIn("Copy-Item target/release/TheWatcherServer.exe release-stage/server/", windows)
        self.assertNotIn("Push-Location rust", windows)
        self.assertIn("release-stage/agent/", windows)
        self.assertIn("release-stage/server/", windows)

    def test_when_the_agent_installer_is_compiled_then_it_installs_the_staged_rust_executable(self):
        agent = GivenTheWindowsInstallerScript.packaging_sections("agent")
        self.assertIn(r'Source: "..\..\release-stage\agent\TheWatcherAgent.exe"', agent)
        self.assertNotIn(r"builddir-release\agent", agent)

    def test_when_the_server_installer_is_compiled_then_it_installs_the_staged_rust_executable(self):
        server = GivenTheWindowsInstallerScript.packaging_sections("server")
        self.assertIn(r'Source: "..\..\release-stage\server\TheWatcherServer.exe"', server)
        self.assertNotIn("builddir-release", server)

    def test_when_the_installer_scripts_are_compiled_early_then_the_stand_in_is_where_the_script_looks(self):
        installers = self.job_text("installers")
        self.assertIn("release-stage/agent/TheWatcherAgent.exe", installers)
        self.assertIn("release-stage/server/TheWatcherServer.exe", installers)
        self.assertNotIn("builddir-release", installers)

    # -- FreeBSD ---------------------------------------------------------------

    def test_when_freebsd_is_released_then_it_keeps_the_cpp_agent(self):
        freebsd = self.job_text("freebsd")
        package = (REPO_ROOT / "scripts" / "release" / "freebsd-package.sh").read_text(encoding="utf-8")
        for text in (freebsd, package):
            self.assertNotRegex(text, r"(?i)cargo|rustup|rust|RUST_VERSION")
        # The agent package is staged from the Meson build tree.
        self.assertIn('"builddir-release/${component}/${binary}"', package)

    def test_when_freebsd_is_released_then_the_server_is_neither_built_staged_nor_packaged(self):
        # GIVEN the FreeBSD job and its scripts
        freebsd = self.job_text("freebsd")
        scripts = [(REPO_ROOT / "scripts" / "release" / name).read_text(encoding="utf-8") for name in ("freebsd-package.sh", "freebsd-smoke.sh")]
        # WHEN they are read
        # THEN none of them names the server binary or its service, and the job needs no dashboard bundle
        for text in [freebsd] + scripts:
            self.assertNotIn("TheWatcherServer", text)
            self.assertNotIn("thewatcher_server", text)
            self.assertNotIn("thewatcher-server", text)
        self.assertNotIn("dashboard", freebsd.replace("no dashboard bundle", ""))
        self.assertNotRegex(freebsd, r"needs:\s*\[[^\]]*dashboard")


class GivenTheRustupInstaller(unittest.TestCase):
    """install-rustup.sh runs rustup-init as root in every Linux release container, so the
    binary must be the one whose sha256 is pinned in the script. The download is replaced by a
    stub here: the real one cannot be checked without the network, and a tampered one is the
    case that matters."""

    SCRIPT = REPO_ROOT / "scripts" / "release" / "install-rustup.sh"
    # Every target a release container can be: x86_64 and aarch64, glibc and (Alpine) musl.
    TARGETS = ("X86_64_GNU", "AARCH64_GNU", "X86_64_MUSL", "AARCH64_MUSL")

    # The script picks musl or glibc by whether musl's loader is on disk, a file test that no
    # stub can answer, so only this host's own C library can be checked. The release runs
    # these tests on Alpine (musl) and on glibc distros, which covers both. HOST_ARCH is None
    # on a machine with no pinned rustup-init.
    HOST_ARCH = {"x86_64": "x86_64", "amd64": "x86_64", "aarch64": "aarch64", "arm64": "aarch64"}.get(
        platform.machine().lower()
    )
    HOST_IS_MUSL = (
        sys.platform.startswith("linux") and HOST_ARCH is not None and Path(f"/lib/ld-musl-{HOST_ARCH}.so.1").exists()
    )

    @classmethod
    def setUpClass(cls):
        cls.text = cls.SCRIPT.read_text(encoding="utf-8")

    def run_installer(self, machine):
        """Runs the script with `uname -m` answering `machine` and a curl that saves an
        impostor rustup-init, which leaves a marker file behind if it is ever run."""
        with tempfile.TemporaryDirectory() as tmp:
            stubs = Path(tmp) / "bin"
            stubs.mkdir()
            marker = Path(tmp) / "impostor-ran"
            curl_log = Path(tmp) / "curl.log"
            impostor = '#!/bin/sh\\ntouch "$MARKER"\\n'
            stub_bodies = {
                "uname": f'#!/bin/sh\necho "{machine}"\n',
                # Writes the impostor to the path after --output.
                "curl": (
                    '#!/bin/sh\necho "$*" >> "$CURL_LOG"\n'
                    'while [ $# -gt 0 ]; do\n'
                    f'  if [ "$1" = "--output" ]; then printf \'{impostor}\' > "$2"; fi\n'
                    "  shift\n"
                    "done\n"
                ),
            }
            for name, body in stub_bodies.items():
                stub = stubs / name
                stub.write_bytes(body.encode("utf-8"))
                stub.chmod(0o755)
            env = dict(os.environ)
            env.update(
                {
                    "STUBS": shell_path(stubs),
                    "SCRIPT": shell_path(self.SCRIPT),
                    "MARKER": shell_path(marker),
                    "CURL_LOG": shell_path(curl_log),
                }
            )
            sh = shutil.which("sh")
            self.assertIsNotNone(sh, "no sh on PATH")
            result = subprocess.run(
                [sh, "-c", 'PATH="$STUBS:$PATH" exec sh "$SCRIPT" 1.0.0'],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            downloads = curl_log.read_text(encoding="utf-8") if curl_log.exists() else ""
            return result, marker.exists(), downloads

    # -- what is pinned -----------------------------------------------------------

    def test_when_rustup_is_installed_then_its_version_is_pinned(self):
        self.assertRegex(self.text, r'(?m)^RUSTUP_VERSION="\d+\.\d+\.\d+"$')

    def test_when_rustup_is_installed_then_every_release_target_has_a_pinned_sha256(self):
        for target in self.TARGETS:
            with self.subTest(target=target):
                self.assertRegex(self.text, rf'(?m)^SHA256_{target}="[0-9a-f]{{64}}"$')

    def test_when_rustup_init_is_downloaded_then_it_comes_from_the_versioned_archive(self):
        self.assertIn(
            "https://static.rust-lang.org/rustup/archive/${RUSTUP_VERSION}/${target}/rustup-init", self.text
        )

    def test_when_the_toolchain_is_installed_then_it_is_the_requested_one_with_the_minimal_profile(self):
        self.assertIn('--default-toolchain "${toolchain}"', self.text)
        self.assertIn("--profile minimal", self.text)
        self.assertIn("--no-modify-path", self.text)

    # -- behaviour ----------------------------------------------------------------

    @needs_posix_shell
    def test_when_the_download_does_not_match_the_pinned_sha256_then_it_is_never_run(self):
        # GIVEN a download that is not the pinned rustup-init
        # WHEN the installer runs on an x86_64 host
        result, impostor_ran, downloads = self.run_installer("x86_64")

        # THEN it stops with an error after the download, and the downloaded file never ran
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("sha256", result.stderr)
        self.assertIn("/rustup-init", downloads)
        self.assertFalse(impostor_ran)

    @needs_posix_shell
    def test_when_the_host_is_not_musl_then_the_glibc_build_is_fetched(self):
        if self.HOST_ARCH is None or self.HOST_IS_MUSL:
            self.skipTest("needs an x86_64 or aarch64 host without musl")
        # GIVEN a host whose C library is not musl
        # WHEN the installer runs
        result, _, downloads = self.run_installer(self.HOST_ARCH)

        # THEN it fetches the glibc rustup-init for the host's architecture
        self.assertIn(f"/{self.HOST_ARCH}-unknown-linux-gnu/rustup-init", downloads, result.stderr)

    @needs_posix_shell
    def test_when_the_host_is_musl_then_the_musl_build_is_fetched(self):
        if not self.HOST_IS_MUSL:
            self.skipTest("needs a musl host (Alpine)")
        # GIVEN a host whose C library is musl
        # WHEN the installer runs
        result, _, downloads = self.run_installer(self.HOST_ARCH)

        # THEN it fetches the musl rustup-init for the host's architecture
        self.assertIn(f"/{self.HOST_ARCH}-unknown-linux-musl/rustup-init", downloads, result.stderr)

    def test_when_the_tests_run_on_alpine_then_the_musl_test_is_not_skipped(self):
        # Alpine's release jobs are the only place the musl test can run (linux-build.sh runs
        # `meson test`, which includes this file), and meson sees only this file's exit status,
        # so a test skipped inside it still shows as OK.
        # /etc/alpine-release is checked here because it does not depend on HOST_IS_MUSL's
        # loader test, so a broken check fails here instead of quietly skipping that test.
        if not Path("/etc/alpine-release").exists():
            self.skipTest("not Alpine")
        # GIVEN the tests run on Alpine
        # THEN the host is seen as musl on a release architecture, so the musl test runs
        self.assertIsNotNone(self.HOST_ARCH, platform.machine())
        self.assertTrue(self.HOST_IS_MUSL, f"no /lib/ld-musl-{self.HOST_ARCH}.so.1")

    @needs_posix_shell
    def test_when_the_machine_is_not_a_release_architecture_then_nothing_is_downloaded(self):
        # GIVEN a machine with no pinned rustup-init
        # WHEN the installer runs
        result, impostor_ran, downloads = self.run_installer("riscv64")

        # THEN it stops before downloading anything
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unsupported machine riscv64", result.stderr)
        self.assertEqual(downloads, "")
        self.assertFalse(impostor_ran)


class GivenTheLinuxSetupScript(unittest.TestCase):
    """The release builds install their toolchain with scripts/setup-build-env-linux.sh,
    so a distro it cannot set up cannot be released. The distro itself is only
    reachable in CI; these pin the cause of a failure seen there."""

    @staticmethod
    def function_body(name):
        text = (REPO_ROOT / "scripts" / "setup-build-env-linux.sh").read_text(encoding="utf-8")
        start = text.index(f"{name}() {{")
        return text[start : text.index("\n}\n", start)]

    def test_when_installing_on_a_rhel_family_distro_then_the_build_repo_is_enabled_before_ninja_is_requested(self):
        # Rocky/Alma/CentOS keep ninja-build in a repository that is off by
        # default; asking for it first fails the whole dnf transaction.
        body = self.function_body("install_packages_rhel")
        self.assertIn("enable_rhel_build_repo", body)
        self.assertLess(body.index("enable_rhel_build_repo"), body.index("ninja-build"))

    def test_when_the_build_repo_is_enabled_then_crb_is_tried_before_powertools_and_fedora_is_skipped(self):
        body = self.function_body("enable_rhel_build_repo")
        self.assertIn('"fedora"', body)
        self.assertLess(body.index("crb"), body.index("powertools"))

    def test_when_installing_on_opensuse_then_findutils_is_requested(self):
        # libtool gathers a convenience library's objects with `find` when it
        # builds a static library. The openSUSE image has no `find`, so the Rust
        # agent's libsodium.a lost its CPU-specific code and the link failed.
        self.assertRegex(self.function_body("install_packages_suse"), r"\bfindutils\b")

    def test_when_installing_on_a_rhel_family_distro_then_findutils_is_requested(self):
        # Minimal RHEL-family images can lack it too.
        self.assertRegex(self.function_body("install_packages_rhel"), r"\bfindutils\b")

    def test_when_the_environment_is_verified_then_find_is_a_required_tool(self):
        # Without `find` libtool fails silently, so the setup must stop instead.
        body = self.function_body("verify_environment")
        tools = re.search(r"for tool in ([^;]*);", body).group(1).split()
        self.assertIn("find", tools)


@unittest.skipUnless(shutil.which("bash"), "needs bash (FreeBSD does not ship it)")
@unittest.skipIf(
    sys.platform == "win32" and not os.environ.get("RELEASE_TOOL_SHELL_TESTS"),
    "needs bash; set RELEASE_TOOL_SHELL_TESTS=1 to run with Git Bash",
)
class GivenTheRhelPackageInstaller(unittest.TestCase):
    """install_packages_rhel from the real setup script, run with a stub `dnf`
    that only records what it is asked to install."""

    def packages_requested(self, curl_installed):
        function = GivenTheLinuxSetupScript.function_body("install_packages_rhel") + "\n}\n"
        harness = f"""
SKIP_NODE=1; SUDO=""; DISTRO_ID=rocky
has_cmd() {{ case "$1" in dnf) return 0 ;; curl) return {0 if curl_installed else 1} ;; *) return 1 ;; esac; }}
enable_rhel_build_repo() {{ :; }}
log_warn() {{ :; }}
die() {{ echo "$*" >&2; exit 1; }}
dnf() {{ echo "$*"; }}
{function}
install_packages_rhel
"""
        # The script goes in on stdin, as bytes, not as `bash -c "..."` or text:
        # on Windows the command-line quoting mangles the many double quotes in
        # a long script, and text mode would turn every \n into \r\n.
        # An absolute path: Windows looks a bare "bash" up in System32 before
        # PATH, which finds WSL's launcher rather than Git Bash.
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "no bash on PATH")
        result = subprocess.run([bash], input=harness.encode("utf-8"), capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        return result.stdout.decode("utf-8").split()

    def test_when_curl_is_already_installed_then_the_conflicting_curl_package_is_not_requested(self):
        # Container images ship curl-minimal, and `dnf install curl` fails with
        # "package curl-minimal conflicts with curl".
        self.assertNotIn("curl", self.packages_requested(curl_installed=True))

    def test_when_curl_is_missing_then_it_is_requested(self):
        self.assertIn("curl", self.packages_requested(curl_installed=False))

    def test_when_installing_then_the_build_toolchain_is_always_requested(self):
        requested = self.packages_requested(curl_installed=True)
        for package in ("gcc-c++", "cmake", "ninja-build", "python3-pip", "libpq-devel"):
            self.assertIn(package, requested)


@unittest.skipUnless(shutil.which("bash"), "needs bash (FreeBSD does not ship it)")
@unittest.skipIf(
    sys.platform == "win32" and not os.environ.get("RELEASE_TOOL_SHELL_TESTS"),
    "needs bash; set RELEASE_TOOL_SHELL_TESTS=1 to run with Git Bash",
)
class GivenTheSusePackageInstaller(unittest.TestCase):
    """install_packages_suse from the real setup script, run with a stub `zypper`
    whose first refreshes fail, as they do when a mirror times out."""

    def zypper_commands(self, failed_refreshes):
        functions = "".join(
            GivenTheLinuxSetupScript.function_body(name) + "\n}\n"
            for name in ("refresh_suse_repos", "install_packages_suse")
        )
        harness = f"""
set -euo pipefail
SKIP_NODE=1; SUDO=""; failures={failed_refreshes}
log_warn() {{ :; }}
sleep() {{ :; }}
zypper() {{
    echo "$2"
    if [ "$2" = refresh ] && [ "$failures" -gt 0 ]; then failures=$((failures - 1)); return 4; fi
}}
{functions}
install_packages_suse
"""
        # On stdin and as bytes, see GivenTheRhelPackageInstaller.
        bash = shutil.which("bash")
        self.assertIsNotNone(bash, "no bash on PATH")
        result = subprocess.run([bash], input=harness.encode("utf-8"), capture_output=True, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8", "replace"))
        return result.stdout.decode("utf-8").split()

    def test_when_the_repositories_refresh_then_it_is_done_once_before_installing(self):
        commands = self.zypper_commands(failed_refreshes=0)
        self.assertEqual(commands[:2], ["refresh", "install"])
        self.assertEqual(commands.count("refresh"), 1)

    def test_when_a_refresh_times_out_then_it_is_tried_again_before_installing(self):
        self.assertEqual(self.zypper_commands(failed_refreshes=2)[:4], ["refresh"] * 3 + ["install"])

    def test_when_a_repository_never_refreshes_then_the_install_is_still_tried(self):
        self.assertEqual(self.zypper_commands(failed_refreshes=99)[:5], ["refresh"] * 4 + ["install"])


class GivenTheWindowsInstallerScript(unittest.TestCase):
    """TheWatcher.iss builds one installer per component, chosen by the
    THEWATCHER_COMPONENT environment variable, so server and agent are always
    separate packages. Inno Setup is not available here, so these read the
    script the way its preprocessor would for each component."""

    TEXT = (REPO_ROOT / "packaging" / "windows" / "TheWatcher.iss").read_text(encoding="utf-8")

    @classmethod
    def variant(cls, component):
        """The script's lines for one component: the `#if Component == "x"` /
        `#else` / `#endif` blocks that apply, and everything outside them."""
        kept, in_block, active = [], False, True
        for line in cls.TEXT.splitlines():
            stripped = line.strip()
            match = re.match(r'#if\s+Component\s*==\s*"(\w+)"', stripped)
            if match:
                in_block, active = True, match.group(1) == component
            elif in_block and stripped.startswith("#else"):
                active = not active
            elif in_block and stripped.startswith("#endif"):
                in_block, active = False, True
            elif active:
                kept.append(line)
        return "\n".join(kept)

    @classmethod
    def packaging_sections(cls, component):
        """Everything before the [Code] section: what is installed, run and
        removed. Split on the header line, not the text: a comment in [Dirs]
        also says "[Code]"."""
        return re.split(r"^\[Code\]\s*$", cls.variant(component), flags=re.M)[0]

    # The directives the preprocessor (ISPP) knows and this script may use.
    DIRECTIVES = {"define", "undef", "if", "ifdef", "ifndef", "elif", "else", "endif", "error", "include", "pragma"}

    def test_when_a_line_starts_with_a_hash_then_it_is_a_preprocessor_directive(self):
        # ISPP reads every line whose first non-blank character is "#" as a
        # directive. A Pascal character literal such as #13#10 that starts a
        # continuation line is therefore "Unknown preprocessor directive" and
        # the installer does not compile. Keep such literals mid-line.
        for number, line in enumerate(self.TEXT.splitlines(), 1):
            stripped = line.strip()
            if not stripped.startswith("#"):
                continue
            word = re.match(r"#\s*(\w*)", stripped).group(1)
            with self.subTest(line=number, text=stripped[:50]):
                self.assertIn(word, self.DIRECTIVES)

    def test_when_no_component_is_chosen_then_the_script_refuses_to_compile(self):
        self.assertIn('GetEnv("THEWATCHER_COMPONENT")', self.TEXT)
        self.assertRegex(self.TEXT, r"#error[^\n]*THEWATCHER_COMPONENT")

    def test_when_the_server_installer_is_compiled_then_it_installs_the_server_and_the_dashboard_only(self):
        sections = self.packaging_sections("server")
        self.assertIn("TheWatcherServer.exe", sections)
        self.assertIn(r"dashboard\dist", sections)
        self.assertNotIn("TheWatcherAgent.exe", sections)

    def test_when_the_agent_installer_is_compiled_then_it_installs_the_agent_only(self):
        sections = self.packaging_sections("agent")
        self.assertIn("TheWatcherAgent.exe", sections)
        self.assertNotIn("TheWatcherServer.exe", sections)
        self.assertNotIn("dashboard", sections)

    def test_when_each_installer_is_removed_then_it_uninstalls_only_its_own_service(self):
        # Guards that the sections after [Dirs] are really being examined.
        for component, own, other in (("server", "TheWatcherServer", "TheWatcherAgent"), ("agent", "TheWatcherAgent", "TheWatcherServer")):
            sections = self.packaging_sections(component)
            with self.subTest(component=component):
                self.assertIn("[UninstallRun]", sections)
                self.assertIn(f'{own}.exe"; Parameters: "--uninstall-service"', sections)
                self.assertNotIn(f"{other}.exe", sections)

    def test_when_the_agent_installer_is_compiled_then_there_is_no_dashboard_shortcut(self):
        self.assertIn("[Icons]", self.packaging_sections("agent"))
        self.assertNotIn("DashboardExists", self.packaging_sections("agent"))
        self.assertIn("DashboardExists", self.packaging_sections("server"))

    def test_when_each_installer_is_compiled_then_the_runtime_goes_beside_its_own_executable(self):
        for component, other in (("server", "agent"), ("agent", "server")):
            sections = self.packaging_sections(component)
            with self.subTest(component=component):
                self.assertRegex(
                    sections,
                    r'Source:\s*"[^"]*release-stage\\crt\\\*\.dll";\s*DestDir:\s*"' + re.escape("{app}\\" + component) + '"',
                )
                self.assertNotIn("{app}\\" + other, sections)

    # The identity of the old installer that installed server and agent together.
    LEGACY_APP_ID = "B0EA81D4-B2A5-4F11-8D68-0D282E9BE3C3"

    def test_when_either_installer_is_installed_then_it_never_reuses_the_legacy_combined_identity(self):
        # Setup appends to the uninstall log of an install with the same AppId.
        # An installer that reused the old identity would inherit the combined
        # installer's agent steps and run them when only the server is removed.
        for component in ("server", "agent"):
            app_id = re.search(r"AppId=\{\{([0-9A-Fa-f-]{36})\}", self.variant(component)).group(1)
            with self.subTest(component=component):
                self.assertNotEqual(app_id.upper(), self.LEGACY_APP_ID)

    def test_when_the_legacy_combined_install_is_present_then_setup_refuses_to_run(self):
        self.assertIn("function InitializeSetup", self.TEXT)
        self.assertIn("RegKeyExists", self.TEXT)
        self.assertIn(f"'{{{self.LEGACY_APP_ID}}}'", self.TEXT)

    def test_when_both_installers_are_installed_then_each_has_its_own_identity(self):
        # Distinct AppIds and names let them install, upgrade and uninstall independently.
        ids, names = {}, {}
        for component in ("server", "agent"):
            variant = self.variant(component)
            ids[component] = re.search(r"AppId=\{\{([0-9A-Fa-f-]{36})\}", variant).group(1)
            names[component] = re.search(r"^AppName=(.+)$", variant, re.M).group(1).strip()
        self.assertNotEqual(ids["server"], ids["agent"])
        self.assertNotEqual(names["server"], names["agent"])

    def test_when_the_installers_are_built_then_the_file_name_carries_the_component(self):
        self.assertIn("OutputBaseFilename=TheWatcher-{#Component}-{#AppVersion}-windows", self.TEXT)

    def test_when_the_script_runs_then_it_manages_only_the_service_it_installs(self):
        server, agent = self.variant("server"), self.variant("agent")
        self.assertIn("InstallsServer = True;", server)
        self.assertIn("InstallsAgent = False;", server)
        self.assertIn("InstallsServer = False;", agent)
        self.assertIn("InstallsAgent = True;", agent)


@unittest.skipIf(
    sys.platform == "win32" and not os.environ.get("RELEASE_TOOL_SHELL_TESTS"),
    "needs a POSIX shell that resolves extensionless scripts; set RELEASE_TOOL_SHELL_TESTS=1 to run with Git Bash",
)
class GivenAnInstalledPackage(unittest.TestCase):
    """smoke-install.sh runs in a clean distro container after the packages are
    installed. Here INSTALL_CMD is a no-op and the binaries are fakes. Skipped
    on Windows unless RELEASE_TOOL_SHELL_TESTS=1 (Linux and FreeBSD always run it)."""

    SCRIPT = REPO_ROOT / "scripts" / "release" / "smoke-install.sh"

    def run_smoke(self, reported, expected="0.10.1"):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp) / "bin"
            bin_dir.mkdir()
            for name in ("TheWatcherServer", "TheWatcherAgent"):
                fake = bin_dir / name
                fake.write_text(f"#!/bin/sh\necho '{name} {reported}'\n", encoding="utf-8")
                fake.chmod(0o755)
            index = Path(tmp) / "index.html"
            index.write_text("<html>", encoding="utf-8")
            env = dict(
                os.environ,
                PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                INSTALL_CMD="true",
                EXPECTED_VERSION=expected,
                DASHBOARD_INDEX=str(index),
            )
            return subprocess.run(["sh", str(self.SCRIPT)], env=env, capture_output=True, text=True, check=False)

    def test_when_both_binaries_report_the_expected_version_then_the_smoke_test_passes(self):
        result = self.run_smoke("0.10.1")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_when_a_binary_reports_a_longer_version_with_the_same_prefix_then_it_fails(self):
        # 0.10.10 must not satisfy an expected 0.10.1.
        result = self.run_smoke("0.10.10")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("expected version 0.10.1", result.stderr)

    def test_when_a_binary_reports_a_different_version_then_it_fails(self):
        self.assertNotEqual(self.run_smoke("0.9.0").returncode, 0)

    def test_when_the_dashboard_bundle_is_missing_then_it_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp)
            for name in ("TheWatcherServer", "TheWatcherAgent"):
                fake = bin_dir / name
                fake.write_text(f"#!/bin/sh\necho '{name} 0.10.1'\n", encoding="utf-8")
                fake.chmod(0o755)
            env = dict(
                os.environ,
                PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                INSTALL_CMD="true",
                EXPECTED_VERSION="0.10.1",
                DASHBOARD_INDEX=str(bin_dir / "no-such-index.html"),
            )
            result = subprocess.run(["sh", str(self.SCRIPT)], env=env, capture_output=True, text=True, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("dashboard", result.stderr)


@needs_posix_shell
class GivenThePublishScript(unittest.TestCase):
    """publish-release.sh run end to end against a fake `gh` that logs every call."""

    @staticmethod
    def index_of(calls, needle):
        return next((i for i, call in enumerate(calls) if needle in call), None)

    def publish(self, lookup, main_sha="a" * 40):
        """Run the script; returns (completed process, the gh calls it made)."""
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            bin_dir, assets, log = tmp / "bin", tmp / "assets", tmp / "gh.log"
            bin_dir.mkdir()
            assets.mkdir()
            (assets / "thewatcher-agent-arch-x86_64.pkg.tar.zst").write_bytes(b"package")
            fake_gh = bin_dir / "gh"
            fake_gh.write_text(FAKE_GH, encoding="utf-8")
            fake_gh.chmod(0o755)
            # The script calls `python3`; make that the interpreter running these tests.
            python3 = bin_dir / "python3"
            python3.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
            python3.chmod(0o755)
            env = dict(
                os.environ,
                PATH=f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
                GH_TOKEN="token",
                GITHUB_REPOSITORY="o/r",
                GITHUB_SHA="a" * 40,
                RUN_URL="https://example.test/run/1",
                VERSION="0.10.1",
                ASSET_DIR=str(assets),
                GH_LOG=str(log),
                FAKE_MAIN_SHA=main_sha,
                FAKE_LOOKUP=lookup,
            )
            result = subprocess.run(
                ["sh", "scripts/release/publish-release.sh"],
                cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60, check=False,
            )
            calls = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        return result, calls

    def test_when_the_release_is_missing_then_the_tag_is_created_before_the_release(self):
        result, calls = self.publish("missing")
        self.assertEqual(result.returncode, 0, result.stderr)
        tag, create = self.index_of(calls, "git/refs"), self.index_of(calls, "release create")
        self.assertIsNotNone(tag)
        self.assertIsNotNone(create)
        self.assertLess(tag, create)
        self.assertIsNone(self.index_of(calls, "release upload"))

    def test_when_the_release_exists_then_assets_are_uploaded_before_the_tag_and_notes_change(self):
        # GitHub has no transactions. Moving the tag and rewriting the notes
        # only after the uploads means a failed upload never advertises a
        # build whose assets did not arrive.
        result, calls = self.publish("found")
        self.assertEqual(result.returncode, 0, result.stderr)
        upload = self.index_of(calls, "release upload")
        tag = self.index_of(calls, "git/refs")
        edit = self.index_of(calls, "release edit")
        for step in (upload, tag, edit):
            self.assertIsNotNone(step)
        self.assertLess(upload, tag)
        self.assertLess(upload, edit)
        self.assertIsNone(self.index_of(calls, "release create"))

    def test_when_the_release_lookup_fails_for_a_reason_other_than_not_found_then_nothing_is_changed(self):
        # `gh` exits 1 for every failure. A 5xx or a network error is not proof
        # that the release is absent; treating it as absent would move the tag
        # and then fail to create a release that already exists.
        result, calls = self.publish("error")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("503", result.stderr)
        for change in ("git/refs", "release create", "release upload", "release edit"):
            with self.subTest(change=change):
                self.assertIsNone(self.index_of(calls, change))

    def test_when_main_has_moved_on_then_nothing_is_published(self):
        result, calls = self.publish("found", main_sha="b" * 40)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 1, calls)  # only the look at main's head


class GivenTheReleaseScripts(unittest.TestCase):
    def test_when_freebsd_is_packaged_then_only_the_agent_package_is_made(self):
        script = (REPO_ROOT / "scripts" / "release" / "freebsd-package.sh").read_text(encoding="utf-8")
        self.assertIn("for component in agent", script)
        self.assertNotIn("server agent", script)
        self.assertIn("pkg create", script)

    def test_when_a_script_downloads_then_curl_enforces_https(self):
        scripts = sorted((REPO_ROOT / "scripts" / "release").glob("*.sh"))
        self.assertTrue(scripts)
        for script in scripts:
            # Join backslash continuations so a wrapped curl is one command.
            text = re.sub(r"\\\n\s*", " ", script.read_text(encoding="utf-8"))
            for line in text.splitlines():
                if line.lstrip().startswith("#") or not re.search(r"(^|\s)curl\s", line):
                    continue
                with self.subTest(script=script.name, command=line.strip()):
                    self.assertIn("--proto '=https'", line)
                    self.assertIn("--proto-redir '=https'", line)
                    # GitHub's CDN answers some failed downloads with a
                    # non-standard status (618, "jwt:expired"). Plain --retry
                    # only retries 408/429/5xx, so a download that is fine a
                    # second later would fail the build.
                    self.assertIn("--retry-all-errors", line)
                    # A fixed --retry-delay gives up after a few seconds; without it curl doubles the
                    # wait, so six retries ride out a minute-long GitHub error (a 500 from a release
                    # download failed a whole release job).
                    self.assertNotIn("--retry-delay", line)
                    self.assertRegex(line, r"--retry [6-9] ")


class GivenThePythonSources(unittest.TestCase):
    """Rocky 9 runs these scripts on Python 3.9: nothing may need a newer one."""

    def test_when_a_script_reads_or_writes_text_then_it_does_not_pass_newline(self):
        # Path.write_text and Path.read_text only accept newline= from Python 3.10.
        # A Windows host that writes text turns line feeds into CRLF, so write bytes.
        offenders = []
        for source in sorted((REPO_ROOT / "scripts").rglob("*.py")):
            tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
            for node in ast.walk(tree):
                if (
                    isinstance(node, ast.Call)
                    and isinstance(node.func, ast.Attribute)
                    and node.func.attr in ("write_text", "read_text")
                    and any(keyword.arg == "newline" for keyword in node.keywords)
                ):
                    offenders.append(f"{source.relative_to(REPO_ROOT)}:{node.lineno}")
        self.assertEqual([], offenders)

if __name__ == "__main__":
    # Each case is named as it starts and its result printed as it ends, so a
    # stall is named in the log even when meson ends the file (meson.build).
    unittest.main(verbosity=2)
