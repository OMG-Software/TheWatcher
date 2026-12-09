# ADR-0014: The default password opens no session

Status: Superseded by ADR-0016
Date: 2026-12-09

## Context

The first start of a new database creates the built-in `thewatcher` account with
the password `look_at_me`. The C++ server did the same, and the installation
guides print both, so anyone can look the password up. The guides asked the
administrator to change it, but nothing made them: until someone did, the
dashboard accepted the published login wherever it could be reached.
[ADR-0003](0003-a-fresh-install-is-closed-by-default.md) keeps the API on
loopback by default, which narrows who can reach it but does not change what
they can do once a reverse proxy publishes it.

Code scanning flags the hard-coded password. On 2026-12-09 the project owner
chose to make the change of that password part of the first sign-in.

## Decision

A sign-in with the default password opens no session, whichever account has
it. `POST /api/login` first checks the password as before (a wrong one, or a
disabled account, still gets `401`). When the password is right and is the
default one, the answer is `403` with `"password_change_required": true`, and no
cookie is set.

The same request with `new_password` added replaces the password and signs in.
In one transaction, the store sets the new hash, ends every older session of
the account and creates the new session. It does so only while the account is
enabled and still has the hash the sign-in verified. The request holds the
change lock, as every other password change does. `new_password` may not be
the default password. Any correct sign-in may carry `new_password`, so the
dashboard needs no separate step.

A new database still creates the account with the default password, and the
database schema is unchanged.

## Alternatives considered

- **Keep the default login and dismiss the code-scanning alert.** This is the C++
  behaviour, with nothing to change for scripts that sign in with the documented
  credentials. Rejected: it leaves a published login open on every install
  until someone remembers to change it.
- **A `must_change_password` column and a session limited to changing the
  password.** Attractive because the existing self-service route would do the
  change. Rejected for three reasons:
  - it changes the schema the C++ server shares, which a rollback relies on;
  - finding accounts that still have the default would need an Argon2 check
    at startup;
  - every route would have to refuse the limited session, and one that does
    not would bypass the change.
- **A random first password instead of a fixed one.** This removes the
  published login altogether. Rejected: every installer and guide would have to
  hand that password to the administrator, and the service has no interactive
  step at install time.
- **Checking only the built-in account.** Rejected: an administrator can give any
  account the published password. The check is on the password, not the
  account.

## Consequences

- A script or API client that signs in with the default credentials gets `403`
  until it sends `new_password` once.
- Upgrades are covered without a migration. An account that still has the
  default password must change it at its next sign-in. Sessions opened before
  the upgrade last until they expire (8 hours at most) or until the password is
  changed.
- Rolling back to the C++ server keeps working, because the schema is the same.
  A password that was never changed would sign in there again.
- The server still hashes the published password when it creates a new
  database, so the code-scanning alert for that value stays. It is dismissed
  with a reference to this record.
- Revisit this record if the server gains an interactive first-run setup, where
  a random or administrator-chosen first password could replace the default.
