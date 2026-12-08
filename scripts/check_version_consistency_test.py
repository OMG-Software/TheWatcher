#!/usr/bin/env python3
"""Behaviour tests for scripts/check_version_consistency.py.

Each test builds a small scratch tree that carries a version in every place the
checker reads, damages it in one way, and runs the checker on that tree. Each is
one GIVEN / WHEN / THEN case. Run directly
(python3 scripts/check_version_consistency_test.py) or through
`meson test version_consistency_checker`.
"""
import contextlib
import io
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import check_version_consistency as checker  # noqa: E402  (path set up above)

VERSION = "1.2.3"

CARGO_TOML = """\
[workspace]
members = ["thewatcher", "host", "agent", "server"]

[workspace.package]
# Must equal the project version in ../meson.build
version = "{version}"
edition = "2024"

[profile.release]
lto = "thin"
"""

# Third-party packages come first and carry versions of their own: only the four
# workspace packages may be compared with the project version.
CARGO_LOCK = """\
version = 4

[[package]]
name = "anyhow"
version = "1.0.105"

[[package]]
name = "thewatcher"
version = "{library}"
dependencies = [
 "anyhow",
]

[[package]]
name = "thewatcher-agent"
version = "{agent}"
dependencies = [
 "thewatcher",
]

[[package]]
name = "thewatcher-host"
version = "{host}"
dependencies = [
 "thewatcher",
]

[[package]]
name = "thewatcher-server"
version = "{server}"
dependencies = [
 "thewatcher",
 "thewatcher-host",
]

[[package]]
name = "thiserror"
version = "2.0.21"
"""


def lock(library=VERSION, agent=VERSION, host=VERSION, server=VERSION):
    """A Cargo.lock with the given version for each workspace package."""
    return CARGO_LOCK.format(library=library, agent=agent, host=host, server=server)


class Tree:
    """A scratch repository root with every versioned file at VERSION."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="thewatcher-versions-"))
        self.write("meson.build", f"project('thewatcher', 'cpp',\n  version: '{VERSION}',\n)\n")
        self.write("dashboard/package.json", json.dumps({"version": VERSION}))
        self.write(
            "dashboard/package-lock.json",
            json.dumps({"version": VERSION, "packages": {"": {"version": VERSION}}}),
        )
        self.write("packaging/windows/TheWatcher.iss", f'#define AppVersion "{VERSION}"\n')
        self.write("CHANGELOG.md", f"# Changelog\n\n## [Unreleased]\n\n## [{VERSION}] - 2026-01-01\n")
        self.write("rust/Cargo.toml", CARGO_TOML.format(version=VERSION))
        self.write("rust/Cargo.lock", lock())

    def write(self, rel, text):
        path = self.root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def read(self, rel):
        return (self.root / rel).read_text(encoding="utf-8")

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def run_checker(self):
        """Run the checker on this tree: (exit code, standard output, standard error)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = checker.main(self.root)
        return code, out.getvalue(), err.getvalue()


class GivenAVersionedTree(unittest.TestCase):
    def setUp(self):
        self.tree = Tree()
        self.addCleanup(self.tree.cleanup)

    def test_when_every_file_carries_the_project_version_then_the_check_passes(self):
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 0)
        self.assertIn(f"all versions match meson.build ({VERSION})", out)

    def test_when_the_rust_workspace_version_differs_then_the_check_fails_and_names_it(self):
        self.tree.write("rust/Cargo.toml", CARGO_TOML.format(version="1.2.4"))
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.toml", out)

    def test_when_the_rust_library_lock_entry_differs_then_the_check_fails_and_names_it(self):
        self.tree.write("rust/Cargo.lock", lock(library="1.2.4"))
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher)", out)
        self.assertIn("ok   rust/Cargo.lock (thewatcher-agent)", out)

    def test_when_the_rust_agent_lock_entry_differs_then_the_check_fails_and_names_it(self):
        self.tree.write("rust/Cargo.lock", lock(agent="1.2.4"))
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher-agent)", out)
        self.assertIn("ok   rust/Cargo.lock (thewatcher)", out)

    def test_when_the_rust_host_lock_entry_differs_then_the_check_fails_and_names_it(self):
        # GIVEN a lock file whose thewatcher-host entry is stale
        self.tree.write("rust/Cargo.lock", lock(host="1.2.4"))
        # WHEN the checker runs
        code, out, _ = self.tree.run_checker()
        # THEN it fails on that entry only
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher-host): 1.2.4", out)
        self.assertIn("ok   rust/Cargo.lock (thewatcher-server)", out)

    def test_when_the_rust_server_lock_entry_differs_then_the_check_fails_and_names_it(self):
        # GIVEN a lock file whose thewatcher-server entry is stale
        self.tree.write("rust/Cargo.lock", lock(server="1.2.4"))
        # WHEN the checker runs
        code, out, _ = self.tree.run_checker()
        # THEN it fails on that entry only
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher-server): 1.2.4", out)
        self.assertIn("ok   rust/Cargo.lock (thewatcher-host)", out)

    def test_when_the_lock_file_lacks_the_server_package_then_the_check_fails(self):
        # GIVEN a lock file in which the server package is not recorded under its name
        text = self.tree.read("rust/Cargo.lock").replace('name = "thewatcher-server"', 'name = "renamed"')
        self.tree.write("rust/Cargo.lock", text)
        # WHEN the checker runs
        code, out, _ = self.tree.run_checker()
        # THEN it fails instead of skipping the entry
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher-server): None", out)

    def test_when_the_lock_file_lacks_a_workspace_package_then_the_check_fails(self):
        text = self.tree.read("rust/Cargo.lock").replace('name = "thewatcher-agent"', 'name = "renamed"')
        self.tree.write("rust/Cargo.lock", text)
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher-agent): None", out)

    def test_when_another_table_follows_the_workspace_package_then_its_version_is_not_read(self):
        # A `version` key in a later table must not stand in for the missing one.
        text = self.tree.read("rust/Cargo.toml").replace(f'version = "{VERSION}"\n', "")
        self.tree.write("rust/Cargo.toml", text + '\n[other]\nversion = "1.2.3"\n')
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.toml: None", out)

    def test_when_the_rust_workspace_is_absent_then_the_check_fails_instead_of_crashing(self):
        (self.tree.root / "rust" / "Cargo.toml").unlink()
        (self.tree.root / "rust" / "Cargo.lock").unlink()
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL rust/Cargo.toml: None", out)
        self.assertIn("FAIL rust/Cargo.lock (thewatcher): None", out)

    def test_when_the_changelog_is_behind_then_the_check_fails_and_names_it(self):
        self.tree.write("CHANGELOG.md", "## [Unreleased]\n\n## [1.2.2] - 2026-01-01\n")
        code, out, _ = self.tree.run_checker()
        self.assertEqual(code, 1)
        self.assertIn("FAIL CHANGELOG.md (newest section): 1.2.2", out)

    def test_when_meson_build_has_no_version_then_the_check_reports_a_usage_error(self):
        self.tree.write("meson.build", "project('thewatcher', 'cpp')\n")
        code, _, err = self.tree.run_checker()
        self.assertEqual(code, 2)
        self.assertIn("could not find the project version", err)


class GivenACargoManifest(unittest.TestCase):
    def test_when_the_workspace_package_is_the_last_table_then_its_version_is_read(self):
        text = '[workspace]\nmembers = ["a"]\n\n[workspace.package]\nedition = "2024"\nversion = "1.2.3"\n'
        self.assertEqual(checker.workspace_package_version(text), "1.2.3")

    def test_when_only_a_later_table_has_a_version_then_none_is_read(self):
        text = '[workspace.package]\nedition = "2024"\n\n[profile.release]\nversion = "9.9.9"\n'
        self.assertIsNone(checker.workspace_package_version(text))

    def test_when_the_workspace_package_table_is_missing_then_none_is_read(self):
        self.assertIsNone(checker.workspace_package_version('[package]\nversion = "1.2.3"\n'))


class GivenTheRealRepository(unittest.TestCase):
    def test_when_the_checker_runs_on_this_repository_then_every_version_agrees(self):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = checker.main()
        self.assertEqual(code, 0, out.getvalue() + err.getvalue())


if __name__ == "__main__":
    unittest.main()
