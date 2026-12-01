# ADR-0001: Use Markdown architectural decision records

Status: Accepted
Date: 2026-12-01

## Context

[ADR-0000](0000-record-architecture-decisions.md) decides that decisions are
recorded. This decides how, so that the records are easy to write, easy to find
from the repository, and cannot silently disagree with their index.

## Decision

- Each record is one Markdown file in `docs/adr/`, named `NNNN-short-title.md`:
  a four-digit number in order of creation, then lowercase words joined by
  hyphens. Numbers start at `0000` and have no gaps.
- It starts with the heading `# ADR-NNNN: Title`, then a `Status:` line and a
  `Date:` line (both mandatory), then the sections **Context**, **Decision**,
  **Alternatives considered** and **Consequences**, as in [template.md](template.md).
- Status is one of Proposed, Accepted, Rejected, Deprecated, or
  `Superseded by ADR-NNNN`. Date is the day the decision was made, `YYYY-MM-DD`.
- A record is never renumbered or deleted. A decision that is replaced keeps its
  record, which is marked superseded and points at the record that replaces it.
- [index.md](index.md) has one row per record with its number, title, status and
  date, and is changed in the same commit as the record.
- `scripts/check_adr.py` checks all of this and runs as `meson test adr_register`.

## Alternatives considered

- **A wiki or the issue tracker.** Easy to write in, but away from the code: it is
  not reviewed in the same pull request as the change, not versioned with it, and
  not found by someone reading the repository. Nothing would link a change to its
  reason.
- **A single `DECISIONS.md` file.** Simpler to start, but it grows without bound,
  every change touches the same file (and conflicts), and a record cannot be linked
  to from code or another record without an anchor that moves when sections are
  edited.
- **A heavier template (for example one with fields for deciders, drivers and a
  scored option matrix).** Those fields help in a large organisation. Here they are
  extra work at the moment of the decision, which is when the record is least
  likely to be written. The four sections above carry what a later reader needs.
- **No automated check.** Cheapest, but an index kept by hand is the part of a
  register that goes stale first, and a stale index is worse than none because it
  is trusted.

## Consequences

- Records are reviewed with the change that makes the decision, and
  `git log -- docs/adr` is the history of the decisions.
- The format is plain enough to write by hand and to read in a terminal.
- Adding a record means two edits (the file and the index row), enforced by the
  check, so forgetting one fails the test run instead of going unnoticed.
- The rules live in the check as well as in this record. If they change, change
  both, and supersede this record if the change is more than a detail.
