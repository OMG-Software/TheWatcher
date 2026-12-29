# Architecture decision records

A record is made when a decision would otherwise be likely to be undone by
accident; see [ADR-0000](0000-record-architecture-decisions.md) and
[ADR-0001](0001-use-markdown-architectural-decision-records.md) for what qualifies and
how a record is written, and [template.md](template.md) to start one. Add a row
here in the same commit as the record. Records are never renumbered or deleted: a
decision that is replaced is marked `Superseded by ADR-NNNN`.

`scripts/check_adr.py` (`meson test adr_register`) fails when this table and the
records disagree.

| ADR | Title | Status | Date |
| --- | --- | --- | --- |
| [0000](0000-record-architecture-decisions.md) | Record architecture decisions | Accepted | 2026-12-01 |
| [0001](0001-use-markdown-architectural-decision-records.md) | Use Markdown architectural decision records | Accepted | 2026-12-01 |
| [0002](0002-packages-and-installers-set-the-service-up-with-init-config.md) | Packages and installers set the service up, using `--init-config` | Accepted | 2026-12-01 |
| [0003](0003-a-fresh-install-is-closed-by-default.md) | A fresh install is closed by default | Accepted | 2026-12-01 |
| [0004](0004-the-agent-is-restarted-only-after-a-failure.md) | The agent is restarted only after a failure | Accepted | 2026-12-01 |
| [0005](0005-an-agent-without-a-server-address-is-installed-but-not-started.md) | An agent without a server address is installed but not started | Accepted | 2026-12-01 |
| [0006](0006-build-the-windows-installers-with-inno-setup-7.md) | Build the Windows installers with Inno Setup 7 | Accepted | 2026-12-01 |
| [0007](0007-a-freebsd-package-stops-its-service-only-when-it-is-removed.md) | A FreeBSD package stops its service only when it is removed | Accepted | 2026-12-01 |
| [0008](0008-linux-and-windows-packages-ship-the-rust-agent.md) | Linux and Windows packages ship the Rust agent | Accepted | 2026-12-08 |
| [0009](0009-the-rust-agent-builds-libzmq-with-libsodium.md) | The Rust agent builds libzmq with libsodium | Accepted | 2026-12-08 |
| [0010](0010-the-server-is-written-in-rust-for-linux-and-windows.md) | The server is written in Rust, for Linux and Windows only | Accepted | 2026-12-08 |
| [0011](0011-the-rust-server-reaches-postgresql-through-libpq.md) | The Rust server reaches PostgreSQL through libpq | Accepted | 2026-12-08 |
| [0012](0012-the-rust-server-uses-libsodium-for-passwords-hashes-and-tokens.md) | The Rust server uses libsodium for passwords, hashes and tokens | Accepted | 2026-12-08 |
| [0013](0013-the-rust-servers-rest-api-runs-on-hyper-with-cpp-httplibs-limits.md) | The Rust server's REST API runs on hyper with cpp-httplib's limits | Accepted | 2026-12-08 |
| [0014](0014-the-default-password-opens-no-session.md) | The default password opens no session | Superseded by ADR-0016 | 2026-12-09 |
| [0015](0015-webhooks-never-reach-restricted-addresses-by-name.md) | Webhooks never reach restricted addresses by name | Accepted | 2026-12-09 |
| [0016](0016-the-first-admin-password-is-generated-and-shown-at-install.md) | The first admin password is generated and shown at install | Accepted | 2026-12-09 |
| [0017](0017-the-agent-loads-libsystemd-at-runtime-to-read-the-journal.md) | The agent loads libsystemd at runtime to read the journal | Accepted | 2026-12-10 |
| [0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md) | The server is multi-tenant, with a global tenant over the others | Accepted | 2026-12-10 |
| [0019](0019-permissions-come-from-three-built-in-groups-in-each-tenant.md) | Permissions come from three built-in groups in each tenant | Accepted | 2026-12-10 |
| [0020](0020-users-sign-in-with-an-email-address.md) | Users sign in with an email address | Accepted | 2026-12-10 |
| [0021](0021-each-tenant-enrolls-agents-with-its-own-token.md) | Each tenant enrolls agents with its own token | Accepted | 2026-12-10 |
| [0022](0022-tenants-share-the-servers-one-curve-key.md) | Tenants share the server's one CURVE key | Accepted | 2026-12-10 |
| [0023](0023-the-multi-tenant-release-starts-from-an-empty-database.md) | The multi-tenant release starts from an empty database | Accepted | 2026-12-10 |
| [0024](0024-every-tenants-webhooks-stay-off-internal-addresses.md) | Every tenant's webhooks stay off internal addresses | Accepted | 2026-12-11 |
| [0025](0025-the-linux-packages-install-an-agent-config-to-fill-in.md) | The Linux packages install an agent config to fill in | Accepted | 2026-12-28 |
