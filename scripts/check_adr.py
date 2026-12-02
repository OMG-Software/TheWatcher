#!/usr/bin/env python3
"""Check the architecture decision record (ADR) register in docs/adr.

The register is only useful if it is true, and an index that goes stale is the
usual way it stops being. This fails when:

  * records are not numbered 0000, 0001, ... without gaps, or a file name is not
    NNNN-kebab-case-title.md;
  * a record lacks its "# ADR-NNNN: Title" heading (the number must match the
    file name), a Status or a Date (both are mandatory), or one of the sections
    Context, Decision, Alternatives considered and Consequences;
  * the Alternatives considered section is empty: a choice with no rejected
    alternative is a fact, not a decision;
  * a status is not one of Proposed, Accepted, Rejected, Deprecated or
    "Superseded by ADR-NNNN" naming a record that exists;
  * docs/adr/index.md does not list every record, lists one that does not exist,
    shows a title, status or date that differs from the record's own, or has a row
    for a record that does not have its four columns;
  * docs/adr/template.md is missing or lacks the required sections.

Usage: check_adr.py [<repository root>]   (default: the parent of this script's directory)
Used as a `meson test`.
"""
import datetime
import pathlib
import re
import sys

REQUIRED_SECTIONS = ("Context", "Decision", "Alternatives considered", "Consequences")
STATUSES = ("Proposed", "Accepted", "Rejected", "Deprecated")
SUPERSEDED = re.compile(r"^Superseded by ADR-(\d{4})$")
FILE_NAME = re.compile(r"^(\d{4})-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")
HEADING = re.compile(r"^# ADR-(\d{4}): (.+)$", re.M)
INDEX_LINK = re.compile(r"^\[(\d{4})\]\(([^)\s]+)\)$")

problems = []


def index_rows(text):
    """(number, link target, title, status, date) of each index table row that links a record.

    Rows are split on '|' and only the first cell is matched against a pattern. A
    single pattern over the whole row needs several unbounded groups that can match
    the same text, and backtracks in more than linear time on a long row that does
    not fit (SonarCloud python:S8786).

    A row whose first cell links a record but that does not have four columns is
    reported, not skipped: skipped, a stale extra row beside the correct one would
    pass unchecked. Rows with no record link (the header, the separator) are not
    records and are ignored whatever their shape.
    """
    for line in text.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        link = INDEX_LINK.match(cells[0])
        if not link:
            continue
        if len(cells) != 4:
            problem("docs/adr/index.md", f"the row for ADR-{link.group(1)} has {len(cells)} columns, expected 4")
            continue
        yield link.group(1), link.group(2), cells[1], cells[2], cells[3]


def problem(where, message):
    problems.append(f"{where}: {message}")


def field(text, name):
    """The value of a "Name: value" line, or None."""
    match = re.search(rf"^{name}:[ \t]*(.+?)[ \t]*$", text, re.M)
    return match.group(1) if match else None


def section(text, name):
    """The body of a "## Name" section, or None when there is no such section."""
    match = re.search(rf"^## {re.escape(name)}[ \t]*\n(.*?)(?=^## |\Z)", text, re.M | re.S)
    return match.group(1).strip() if match else None


def check_sections(where, text):
    for name in REQUIRED_SECTIONS:
        body = section(text, name)
        if body is None:
            problem(where, f"has no '## {name}' section")
        elif not body:
            problem(where, f"'## {name}' is empty")


def valid_date(value):
    try:
        datetime.date.fromisoformat(value)
    except (TypeError, ValueError):
        return False
    return bool(re.fullmatch(r"\d{4}-\d{2}-\d{2}", value))


def main(argv):
    root = pathlib.Path(argv[1]) if len(argv) > 1 else pathlib.Path(__file__).resolve().parent.parent
    adr_dir = root / "docs" / "adr"
    if not adr_dir.is_dir():
        print(f"FAIL: {adr_dir} does not exist: the project has no ADR register", file=sys.stderr)
        return 1

    records = {}  # number -> (path, title, status, date)
    for path in sorted(adr_dir.glob("*.md")):
        if path.name in ("index.md", "template.md"):
            continue
        name = f"docs/adr/{path.name}"
        match = FILE_NAME.match(path.name)
        if not match:
            problem(name, "is not named NNNN-kebab-case-title.md")
            continue
        number = int(match.group(1))
        text = path.read_text(encoding="utf-8")

        heading = HEADING.search(text)
        if not heading:
            problem(name, "has no '# ADR-NNNN: Title' heading")
            title = None
        else:
            title = heading.group(2).strip()
            if int(heading.group(1)) != number:
                problem(name, f"heading says ADR-{heading.group(1)} but the file is {match.group(1)}")

        status, date = field(text, "Status"), field(text, "Date")
        if status is None:
            problem(name, "has no 'Status:' line (mandatory)")
        elif status not in STATUSES and not SUPERSEDED.match(status):
            problem(name, f"status '{status}' is not one of {', '.join(STATUSES)} or 'Superseded by ADR-NNNN'")
        if date is None:
            problem(name, "has no 'Date:' line (mandatory)")
        elif not valid_date(date):
            problem(name, f"date '{date}' is not a YYYY-MM-DD date")

        check_sections(name, text)
        if number in records:
            # Storing it would replace the first record in this table, the numbering
            # would still look gapless, and an index that lists only one of the two
            # would still match.
            problem(name, f"has the same number as docs/adr/{records[number][0].name}")
        else:
            records[number] = (path, title, status, date)

    numbers = sorted(records)
    if numbers and numbers != list(range(len(numbers))):
        problem("docs/adr", f"records are numbered {numbers}; expected 0000 to {len(numbers) - 1:04d} with no gaps")
    if not records:
        problem("docs/adr", "has no records")

    for number, (path, _, status, _) in records.items():
        successor = SUPERSEDED.match(status or "")
        if successor and int(successor.group(1)) not in records:
            problem(f"docs/adr/{path.name}", f"is superseded by ADR-{successor.group(1)}, which does not exist")
        if successor and int(successor.group(1)) == number:
            problem(f"docs/adr/{path.name}", "is superseded by itself")

    template = adr_dir / "template.md"
    if not template.is_file():
        problem("docs/adr/template.md", "is missing")
    else:
        text = template.read_text(encoding="utf-8")
        check_sections("docs/adr/template.md", text)
        for name in ("Status", "Date"):
            if field(text, name) is None:
                problem("docs/adr/template.md", f"has no '{name}:' line")

    index = adr_dir / "index.md"
    if not index.is_file():
        problem("docs/adr/index.md", "is missing")
    else:
        listed = {}
        for number, target, title, status, date in index_rows(index.read_text(encoding="utf-8")):
            if int(number) in listed:
                # A stale row left above the correct one would otherwise be discarded
                # here, and the index would still show two rows for one record.
                problem("docs/adr/index.md", f"lists ADR-{number} more than once")
                continue
            listed[int(number)] = (target, title, status, date)
        for number, (path, title, status, date) in records.items():
            row = listed.get(number)
            if row is None:
                problem("docs/adr/index.md", f"does not list ADR-{number:04d} ({path.name})")
                continue
            target, row_title, row_status, row_date = row
            if target != path.name:
                problem("docs/adr/index.md", f"ADR-{number:04d} links to {target}, not {path.name}")
            if title is not None and row_title != title:
                problem("docs/adr/index.md", f"ADR-{number:04d} is titled '{row_title}' here but '{title}' in its record")
            if status is not None and row_status != status:
                problem("docs/adr/index.md", f"ADR-{number:04d} is '{row_status}' here but '{status}' in its record")
            if date is not None and row_date != date:
                problem("docs/adr/index.md", f"ADR-{number:04d} is dated {row_date} here but {date} in its record")
        for number in sorted(set(listed) - set(records)):
            problem("docs/adr/index.md", f"lists ADR-{number:04d}, which has no record")

    if problems:
        for line in problems:
            print(f"FAIL: {line}", file=sys.stderr)
        print(f"\n{len(problems)} problem(s) in the ADR register", file=sys.stderr)
        return 1
    print(f"ADR register ok: {len(records)} records, index and template consistent")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
