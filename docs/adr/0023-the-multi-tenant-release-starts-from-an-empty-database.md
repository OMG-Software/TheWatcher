# ADR-0023: The multi-tenant release starts from an empty database

Status: Accepted
Date: 2026-12-10

## Context

When a newer server opens an existing database, it adds the tables and columns
that are missing and keeps the data already there. Three records change the
tables at the root of the schema:

- [ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md):
  every row gains a tenant.
- [ADR-0019](0019-permissions-come-from-three-built-in-groups-in-each-tenant.md):
  roles become groups.
- [ADR-0020](0020-users-sign-in-with-an-email-address.md): usernames become
  email addresses.

Carrying an existing database across would mean choosing a tenant for every row
and an address for every user.

On 2026-12-10 the project owner chose not to carry databases across. Every
install of the multi-tenant release starts with an empty database, and the
schema can be redesigned freely.

## Decision

The multi-tenant release creates its schema from scratch. It does not migrate
databases from earlier releases.

- **An older database is refused.** At startup, if the database has an earlier
  release's tables but no tenants table, the server stops. Its message says to
  point it at an empty database: a new SQLite path, or an empty PostgreSQL
  database or schema. The server never creates its tables alongside the old
  ones, and writes nothing to a database it refuses, not even its journal
  mode.
- **The database records its schema version.** The tables and the version are
  written together, under the key `schema_version` in `server_settings`. A
  database with a tenants table must hold this build's version, or the server
  refuses it in the same way. This also refuses a database made by an earlier
  build of the multi-tenant release, before its schema was final, and one made
  by a newer release. The owner chose on 2026-12-11 to refuse those earlier
  builds' databases rather than migrate them.
- **Agents are set up again.** An agent from an earlier install holds an
  approval and a stored server key for a database that no longer exists, so the
  server refuses its connections. It must be set up again with a tenant's token,
  and approved as a new agent. This release does not need to support agents
  from earlier releases. Under
  [ADR-0022](0022-tenants-share-the-servers-one-curve-key.md) the enrollment
  protocol does not change, but nothing promises it never will.
- **Upgrades after this release work as before.** From the release after this
  one, the server again adds what is missing to an existing database.
- **The published password.**
  [ADR-0016](0016-the-first-admin-password-is-generated-and-shown-at-install.md)
  restates the rule that signing in with `look_at_me` opens no session. No
  database this release opens can hold that password, and no route can set it.
  The rule therefore has nothing left to act on, and can be removed along with
  the old schema. The rest of ADR-0016 stands: `thewatcher` gets a generated
  password, kept in `initial-admin-password.txt` until it is changed. ADR-0016's
  statement that rolling back to the C++ server keeps working no longer holds.

## Alternatives considered

- **Migrate the data.** Every existing row would go to the global tenant, and
  roles would become groups. This keeps the history and the approved agents.
  Rejected by the owner, because everyone starts fresh. A migration would also
  need rules for things that have no answer, such as an email address for every
  username, or a level for a `group_viewer` whose group no longer exists.
- **Open an older database and add the new tables beside the old ones.** Nothing
  would need doing at upgrade. Rejected: the old tables would stay, unused but
  still holding users, password hashes and agent keys, and a later release
  could mistake them for its own.
- **Delete the old tables at startup.** This starts cleanly with nothing for the
  administrator to do. Rejected: an upgrade would destroy data without asking.

## Consequences

- Upgrading means a new database, and setting up every agent again. The release
  notes and installation guides must say this plainly.
- Metrics, alerts and history from before the upgrade stay in the old database,
  which this release does not read.
- Rolling back to an earlier release means going back to that release's own
  database, which the upgrade leaves untouched.
- Exactly how an earlier agent is set up again (which files to remove before
  running `--init-config` with the new token) was not checked when this record
  was written. The installation guides must spell it out.
