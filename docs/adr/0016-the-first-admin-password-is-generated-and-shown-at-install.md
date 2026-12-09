# ADR-0016: The first admin password is generated and shown at install

Status: Accepted
Date: 2026-12-09

## Context

[ADR-0014](0014-the-default-password-opens-no-session.md) made the published
default password, `look_at_me`, open no session: a sign-in with it must also
set a new password. A new database still created the built-in `thewatcher`
account with that password. So until the first sign-in, whoever reached the
dashboard first could make that sign-in and choose the admin's password.
ADR-0014 rejected a random first password because every installer and guide
would have to hand it to the administrator. It asked for the question to be
revisited if installing gained a step that could do so.

On 2026-12-09 the project owner asked for the installers to generate the
password at the first install and show it clearly, where it is not lost in the
package manager's output. They also chose the following:

- The generated password must still be changed at the first sign-in. It was
  shown on a terminal and may be in a package manager's log or a screenshot.
- It is also kept, until it is changed, in a file that only administrators and
  the service can read. A silent install or a missed screen is then not a dead
  end.
- A server that creates its first admin without an installer generates one
  too, so no new database gets the published password. That covers a server
  run by hand, one in a container, and one whose database was deleted.

## Decision

A new database creates `thewatcher` with a random password, never with the
published one. Until the password is changed, it is kept in
`initial-admin-password.txt`, in the same directory as the config. That
directory is private, like the config, which holds the CURVE secret key.

- **Where it comes from.** `--init-config` writes a new password to the file
  when it creates a config whose database does not exist yet. It writes the
  password first and the config after it: a config is created only once, so a
  config written without its password would leave an install that never shows
  one. When the server
  creates the account, it uses the password in the file, and writes a new one
  there first if there is none. That write creates the file only if it is still
  absent, in one step, so servers whose configs share a directory agree on one
  password even when they start at once. The account is created in the bootstrap
  transaction. The store records its hash in `server_settings`, under
  `initial_admin_password_hash`.
- **Shown at install.** The Linux package script prints the password last, in
  a banner, when its `--init-config` wrote a new one. It does so even when a
  later step of the install failed. The Windows server installer shows it on a
  page of its own after installing. A silent install shows nothing; the file is
  there.
- **Changed at the first sign-in.** While the account still has the recorded
  hash, a sign-in with its password opens no session. The answer is `403` with
  `password_change_required`, and the same sign-in with `new_password` replaces
  it. Whether the account still has it is a comparison of two hash strings, so
  it costs nothing and holds whichever route changes the password: a new
  password gets a new salt, and so a new hash.
- **The published password.** This restates ADR-0014's rule, which stands. A
  sign-in with `look_at_me`, whichever account has it, opens no session in the
  same way: `403` with `password_change_required`, until the same sign-in
  carries `new_password`. It is the password of the built-in admin in a
  database created before this change.
- **A new password.** Wherever a password is chosen (`new_password` at sign-in,
  creating a user, and changing a password, one's own or as an admin another
  user's), it must have at least 15 characters, counted as characters rather
  than bytes, must not be `look_at_me`, and must not be the password it
  replaces. Otherwise the request is refused with `400` and nothing changes. 15
  is the minimum NIST SP 800-63B-4 sets for a password that is the only
  factor. A password set before this rule still signs in: the rule applies only
  when a password is chosen.
- **Deleted once changed.** The server deletes the file when a sign-in replaces
  the password. At every start it keeps the file only while the account still
  has the recorded hash and the file's password verifies against it. Otherwise
  it deletes the file, and forgets the recorded hash once the password has
  changed. At every start it also deletes the temporary files a write of the
  password leaves when it is stopped before renaming one into place (older
  than a minute, so a write still going on is not touched). Their password
  never reached an account, as the file is written before the account is
  made.

The published password keeps ADR-0014's rule, restated above, in databases
created before this change.

## Alternatives considered

- **Keep `look_at_me` for new databases (ADR-0014).** Installers then have
  nothing to pass on. Rejected: until the first sign-in, whoever reaches the
  dashboard first chooses the admin's password.
- **The server generates the password at its first start, and the installer
  waits for it.** Attractive because there is one place that makes passwords.
  Rejected: the install would depend on the service starting. It does not
  start in a container, a chroot or an image build, it may fail to start, and
  the installer would have to poll for the file.
- **Show the password once and keep no copy.** Attractive because nothing
  secret is left on disk. Rejected by the owner: after a silent install or a
  missed screen, the only way in would be to edit the database.
- **A `must_change_password` column.** Rejected for ADR-0014's reasons: it
  changes the schema the C++ server shares, and every route would have to
  honour it. A row in `server_settings` needs no schema change.
- **Recognise a generated password by its form, such as a prefix.** Attractive
  because it needs no stored state. Rejected: any account could choose such a
  password and would be asked to change it at every sign-in. The recorded hash
  names exactly one password.
- **Write the password into the config file.** Rejected: the config is edited
  by hand and copied about, into backups and support requests. The server would
  also have to rewrite the config to forget the password.

## Consequences

- The installer shows the password once, and the file keeps it until the first
  sign-in. A terminal's scrollback or a package manager's log may also hold a
  copy, which stops working at that sign-in. On Debian and Ubuntu, apt keeps
  the package scripts' output in `/var/log/apt/term.log`, which members of the
  `adm` group can read, so they can read the password there until then.
- `--init-config` writes no password when the database it configures already
  exists, so its accounts keep their passwords.
- A config can later be pointed at another database, such as a PostgreSQL
  database that several servers share. The password shown at install then does
  not work there, and the server deletes the file at its next start because the
  file does not match.
- With several servers on one PostgreSQL database, only the server that created
  the account has the file. A sign-in through another server deletes nothing,
  and the file goes at the next start of the server that has it.
- Rolling back to the C++ server keeps working, because the schema is the same.
  The C++ server ignores the recorded hash, so a password that was never
  changed signs in there without a change.
- Opening a store needs the source of this password: `make_store` takes it as an
  argument, so no code path can quietly create an account with a known
  password.
- This record supersedes ADR-0014. It restates ADR-0014's rule for the
  published password, which still stands, so ADR-0014 is needed only for its
  history; its statement that a new database creates the account with the
  default password no longer holds.
- The rules for a new password apply to the dashboard's forms and to any
  script that creates users or sets passwords through the API: a password of
  fewer than 15 characters that worked before is now refused when it is set.
