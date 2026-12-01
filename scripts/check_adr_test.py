#!/usr/bin/env python3
"""Behaviour tests for scripts/check_adr.py, the ADR register checker.

Each test copies the real register (docs/adr) into a scratch directory, damages
it in one way, and runs the checker on the copy. Each is one GIVEN / WHEN / THEN
case: a register in a given state, the checker is run, and it either accepts it
or names the problem. Run directly (python3 scripts/check_adr_test.py) or through
`meson test adr_checker`.
"""
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
CHECKER = REPO_ROOT / "scripts" / "check_adr.py"


class Register:
    """A scratch copy of the real register that a test can damage."""

    def __init__(self):
        self.root = Path(tempfile.mkdtemp(prefix="thewatcher-adr-"))
        self.dir = self.root / "docs" / "adr"
        shutil.copytree(REPO_ROOT / "docs" / "adr", self.dir)

    def cleanup(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def record(self, number):
        return next(self.dir.glob(f"{number:04d}-*.md"))

    def edit(self, path, change):
        path = self.dir / path if isinstance(path, str) else path
        text = path.read_text(encoding="utf-8")
        path.write_text(change(text), encoding="utf-8", newline="\n")

    def run(self, timeout=30):
        result = subprocess.run(
            [sys.executable, str(CHECKER), str(self.root)], capture_output=True, text=True, timeout=timeout, check=False
        )
        return result.returncode, result.stderr


class RegisterCase(unittest.TestCase):
    def setUp(self):
        self.register = Register()
        self.addCleanup(self.register.cleanup)

    def assertRejected(self, expected, timeout=30):
        code, errors = self.register.run(timeout)
        self.assertEqual(code, 1, errors)
        self.assertIn(expected, errors)


class GivenTheRealRegister(RegisterCase):
    def test_when_it_is_checked_then_it_is_accepted(self):
        code, errors = self.register.run()
        self.assertEqual((code, errors), (0, ""))

    def test_when_a_record_is_superseded_by_an_existing_one_and_the_index_agrees_then_it_is_accepted(self):
        self.register.edit(self.register.record(3), lambda t: t.replace("Status: Accepted", "Status: Superseded by ADR-0006"))
        self.register.edit(
            "index.md",
            lambda t: re.sub(r"(\| \[0003\]\([^)]*\) \|[^|]*\| )Accepted( \|)", r"\1Superseded by ADR-0006\2", t),
        )
        code, errors = self.register.run()
        self.assertEqual((code, errors), (0, ""))


class GivenAnIncompleteRecord(RegisterCase):
    def test_when_a_record_has_no_date_then_it_is_rejected(self):
        self.register.edit(self.register.record(2), lambda t: re.sub(r"^Date:.*\n", "", t, flags=re.M))
        self.assertRejected("has no 'Date:' line")

    def test_when_a_record_has_an_impossible_date_then_it_is_rejected(self):
        self.register.edit(self.register.record(2), lambda t: t.replace("Date: 2026-12-01", "Date: 2026-13-45"))
        self.assertRejected("is not a YYYY-MM-DD date")

    def test_when_a_record_has_no_status_then_it_is_rejected(self):
        self.register.edit(self.register.record(2), lambda t: re.sub(r"^Status:.*\n", "", t, flags=re.M))
        self.assertRejected("has no 'Status:' line")

    def test_when_a_record_has_an_unknown_status_then_it_is_rejected(self):
        self.register.edit(self.register.record(2), lambda t: t.replace("Status: Accepted", "Status: Pending"))
        self.assertRejected("is not one of")

    def test_when_a_record_has_no_rejected_alternative_then_it_is_rejected(self):
        self.register.edit(
            self.register.record(5),
            lambda t: re.sub(r"(## Alternatives considered\n).*?(?=## Consequences)", r"\1\n", t, flags=re.S),
        )
        self.assertRejected("'## Alternatives considered' is empty")

    def test_when_a_record_lacks_a_section_then_it_is_rejected(self):
        self.register.edit(self.register.record(2), lambda t: t.replace("## Consequences", "## Notes"))
        self.assertRejected("has no '## Consequences' section")

    def test_when_a_record_is_superseded_by_one_that_does_not_exist_then_it_is_rejected(self):
        self.register.edit(self.register.record(3), lambda t: t.replace("Status: Accepted", "Status: Superseded by ADR-0042"))
        self.assertRejected("which does not exist")


class GivenAMisnumberedRegister(RegisterCase):
    def test_when_a_number_is_skipped_then_it_is_rejected(self):
        old = self.register.record(4)
        old.rename(old.with_name("0009-" + old.name.split("-", 1)[1]))
        self.assertRejected("expected 0000 to")

    def test_when_a_heading_carries_another_number_then_it_is_rejected(self):
        self.register.edit(self.register.record(1), lambda t: t.replace("# ADR-0001:", "# ADR-0007:"))
        self.assertRejected("heading says ADR-0007")

    def test_when_a_file_is_not_named_like_a_record_then_it_is_rejected(self):
        (self.register.dir / "Notes_About_Things.md").write_text("# notes\n", encoding="utf-8")
        self.assertRejected("is not named NNNN-kebab-case-title.md")

    def test_when_the_template_is_missing_then_it_is_rejected(self):
        (self.register.dir / "template.md").unlink()
        self.assertRejected("template.md: is missing")


class GivenTwoRecordsWithTheSameNumber(RegisterCase):
    def test_when_two_files_share_a_number_then_the_second_is_not_silently_dropped(self):
        """Without this check the later file replaces the earlier in the checker's table, the
        numbering still looks gapless, and an index that lists only one of them still passes."""
        original = self.register.record(3)
        twin = original.with_name("0003-a-second-decision.md")
        twin.write_text(original.read_text(encoding="utf-8").replace("closed by default", "something else"), encoding="utf-8")
        self.assertRejected("has the same number as docs/adr/0003-a-fresh-install-is-closed-by-default.md")

    def test_when_the_duplicate_comes_first_alphabetically_then_it_is_still_rejected(self):
        original = self.register.record(3)
        twin = original.with_name("0003-0-an-earlier-name.md")
        twin.write_text(original.read_text(encoding="utf-8"), encoding="utf-8")
        self.assertRejected("has the same number as")


class GivenAnIndexThatListsARecordTwice(RegisterCase):
    def test_when_a_stale_row_precedes_the_correct_one_then_it_is_rejected(self):
        stale = "| [0000](0000-record-architecture-decisions.md) | An old title | Accepted | 2026-12-01 |\n"
        self.register.edit("index.md", lambda t: t.replace("| [0000]", stale + "| [0000]", 1))
        self.assertRejected("lists ADR-0000 more than once")

    def test_when_the_same_row_is_repeated_then_it_is_rejected(self):
        row = next(line for line in (self.register.dir / "index.md").read_text(encoding="utf-8").splitlines() if "[0002]" in line)
        self.register.edit("index.md", lambda t: t.rstrip("\n") + "\n" + row + "\n")
        self.assertRejected("lists ADR-0002 more than once")


class GivenAnIndexThatDisagrees(RegisterCase):
    def test_when_a_record_is_not_listed_then_it_is_rejected(self):
        self.register.edit("index.md", lambda t: "\n".join(l for l in t.splitlines() if "[0003]" not in l) + "\n")
        self.assertRejected("does not list ADR-0003")

    def test_when_the_index_lists_a_record_that_does_not_exist_then_it_is_rejected(self):
        self.register.edit(
            "index.md",
            lambda t: t.rstrip("\n") + "\n| [0042](0042-ghost.md) | A ghost | Accepted | 2026-12-01 |\n",
        )
        self.assertRejected("lists ADR-0042, which has no record")

    def test_when_the_index_shows_another_status_then_it_is_rejected(self):
        self.register.edit(self.register.record(4), lambda t: t.replace("Status: Accepted", "Status: Deprecated"))
        self.assertRejected("ADR-0004 is 'Accepted' here but 'Deprecated' in its record")

    def test_when_the_index_shows_another_title_then_it_is_rejected(self):
        self.register.edit("index.md", lambda t: t.replace("A fresh install is closed by default", "Something else"))
        self.assertRejected("ADR-0003 is titled 'Something else' here")

    def test_when_the_index_shows_another_date_then_it_is_rejected(self):
        self.register.edit(
            "index.md",
            lambda t: re.sub(r"(\| \[0000\]\([^)]*\) \|[^|]*\|[^|]*\| )2026-12-01", r"\g<1>2025-01-01", t),
        )
        self.assertRejected("ADR-0000 is dated 2025-01-01 here")

    def test_when_the_index_links_the_wrong_file_then_it_is_rejected(self):
        self.register.edit("index.md", lambda t: t.replace("(0003-a-fresh-install-is-closed-by-default.md)", "(0003-other.md)"))
        self.assertRejected("ADR-0003 links to 0003-other.md")


class GivenAnIndexWithAVeryLongRow(RegisterCase):
    def test_when_a_row_has_thousands_of_cells_then_the_check_still_finishes_at_once_and_rejects_it(self):
        """A row with no valid ending must not make the checker's parsing grow faster than the
        row does (SonarCloud python:S8786: a regular expression with super-linear backtracking)."""
        row = "| [0000](0000-record-architecture-decisions.md) |" + " a |" * 12000 + " b\n"
        self.register.edit("index.md", lambda t: t + row)
        try:
            self.assertRejected("ADR-0000 has 12002 columns", timeout=10)
        except subprocess.TimeoutExpired:
            self.fail("the checker took more than 10 seconds on one long index row")


class GivenAnIndexRowOfTheWrongShape(RegisterCase):
    """A row that names a record but does not have its four columns used to be dropped before
    anything was checked, so a stale extra row beside the correct one passed."""

    STALE_EXTRA_COLUMN = "| [0000](0000-record-architecture-decisions.md) | Stale title | Accepted | 2026-12-01 | extra |\n"

    def test_when_a_second_row_for_a_record_has_an_extra_column_then_it_is_rejected(self):
        self.register.edit("index.md", lambda t: t + self.STALE_EXTRA_COLUMN)
        self.assertRejected("ADR-0000 has 5 columns, expected 4")

    def test_when_a_record_row_lacks_its_date_column_then_it_is_rejected_for_its_shape(self):
        self.register.edit(
            "index.md",
            lambda t: re.sub(r"^(\| \[0001\]\([^)]*\) \|[^|]*\|[^|]*)\|[^|]*\|$", r"\1|", t, flags=re.M),
        )
        self.assertRejected("ADR-0001 has 3 columns, expected 4")

    def test_when_a_row_has_no_record_link_then_it_is_ignored_whatever_its_columns(self):
        """The header, the separator and any prose table are not records."""
        self.register.edit("index.md", lambda t: t + "| a note | with | five | whole | columns |\n| --- | --- |\n")
        code, errors = self.register.run()
        self.assertEqual((code, errors), (0, ""))


if __name__ == "__main__":
    unittest.main()
