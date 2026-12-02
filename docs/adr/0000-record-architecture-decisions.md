# ADR-0000: Record architecture decisions

Status: Accepted
Date: 2026-12-01

## Context

Some decisions in this project cannot be seen in the code that follows from them.
A server that listens on loopback only, an agent that is not restarted by its
supervisor, and an installer that is pinned to one compiler version all look like
oversights to someone who does not know that the alternative was tried or
considered and rejected. The usual outcome is that the choice is "fixed" later by
a person who had no way to know why it was made.

The records that exist do not carry that reason. `CHANGELOG.md` says what changed
in each version, not what was rejected or why. Commit messages and pull request
descriptions say it once, for the people reviewing it, and are hard to find from
the code afterwards. `docs/architecture.md` describes how the system works, not
why it is not built another way.

## Decision

A decision is recorded in `docs/adr/` when a future reader would otherwise be
likely to undo it by accident:

- a constraint the code depends on but does not state locally;
- a rejected alternative that looks better in isolation;
- a rule about how future code must be written.

A choice with no rejected alternative is a fact, not a decision, and does not get
a record. Neither does something an external specification dictates.

Each record is made when the decision is made, in the same commit as the change,
and says what was not checked as plainly as what was.

## Alternatives considered

- **Rely on commit messages and `CHANGELOG.md`.** Both already exist and are
  required. They are the right place for what changed, and they are poor at
  answering "why not the obvious alternative" from the code, because nothing
  links the code to them.
- **Explain the reasons in code comments.** Comments are the right place for a
  reason that applies to one line, and the project uses them for that. A decision
  that spans an installer, a service definition and a config default has no one
  place to carry its comment, and a comment next to one of them does not stop
  someone changing the other.
- **Add the rationale to `docs/architecture.md`.** That document describes the
  system as it is. Mixing the history of rejected options into it makes it longer
  and harder to keep correct, and its sections are rewritten as the system
  changes, which would lose the record.

## Consequences

- There is one place to look before changing a default or a rule that looks
  arbitrary: [the index](index.md).
- A change that overturns a recorded decision has to supersede its record, so the
  reversal is deliberate and the reasons for both choices stay readable.
- Writing a record costs a few minutes at the time of the decision. `scripts/check_adr.py`
  (`meson test adr_register`) fails when the register is inconsistent, so the
  index cannot quietly drift from the records.
- Decisions made before this register existed are not recorded. They are added
  when someone has to work out why one of them is the way it is, with the reason
  as far as it can be established.
