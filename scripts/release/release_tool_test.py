#!/usr/bin/env python3
"""Behaviour tests for release_tool.py, the rolling-release helper.

Run directly (python3 scripts/release/release_tool_test.py) or through
`meson test --suite release`. Each test is one GIVEN / WHEN / THEN case.
"""

import hashlib
import io
import json
import os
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
                    "usr/local/bin/TheWatcherServer": b"binary",
                    "usr/local/share/thewatcher/dashboard/index.html": b"<html>",
                },
            )
            manifest = json.loads(
                tool.render_freebsd_manifest(
                    component="server", version="0.10.1", release="7", stage_dir=tmp, abi="FreeBSD:14:amd64"
                )
            )
        self.assertEqual(
            manifest["files"],
            {
                "/usr/local/bin/TheWatcherServer": hashlib.sha256(b"binary").hexdigest(),
                "/usr/local/share/thewatcher/dashboard/index.html": hashlib.sha256(b"<html>").hexdigest(),
            },
        )
        self.assertEqual(manifest["flatsize"], len(b"binary") + len(b"<html>"))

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

    def test_when_a_third_party_action_is_used_then_it_is_pinned_to_a_full_commit_sha(self):
        # A moving tag lets the action's owner change what runs with our token.
        # GitHub's own actions/* are exempt, as in SonarCloud's rule S7637.
        for action, ref in re.findall(r"uses:\s+([\w.-]+/[\w./-]+)@(\S+)", self.text):
            if action.split("/")[0] in ("actions", "github"):
                continue
            with self.subTest(action=action):
                self.assertRegex(ref, r"^[0-9a-f]{40}$")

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
        result = subprocess.run(["bash"], input=harness.encode("utf-8"), capture_output=True, check=False)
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
                cwd=REPO_ROOT, env=env, capture_output=True, text=True, check=False,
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
    def test_when_freebsd_is_packaged_then_server_and_agent_are_separate_packages(self):
        script = (REPO_ROOT / "scripts" / "release" / "freebsd-package.sh").read_text(encoding="utf-8")
        self.assertIn("for component in server agent", script)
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


if __name__ == "__main__":
    unittest.main()
