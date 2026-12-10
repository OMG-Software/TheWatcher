# ADR-0020: Users sign in with an email address

Status: Accepted
Date: 2026-12-10

## Context

Users signed in with a username of up to 64 bytes that was unique on the server.
On 2026-12-10 the project owner chose email addresses instead, so that accounts
can later be linked to other systems and to single sign-on (SSO). The owner also
made these choices:

- the built-in `thewatcher` account keeps its name;
- an address belongs to one account in one tenant;
- when SSO comes, it links accounts by the identity provider's own id for the
  person.

The server cannot send email: it has webhooks but no mail client. So it cannot
confirm that an address belongs to the person who typed it.

## Decision

Every account except `thewatcher` signs in with an email address. Each address
is unique across the server.

- **Capitals are ignored.** An address is stored as typed and compared in lower
  case, so `Bob@example.com` and `bob@example.com` are the same account.
  Nothing else in the address is rewritten: dots and `+` tags are kept as they
  are.
- **The sign-in limits use the lowercased address.** The failure limits counted
  per account use the lowercased address as their key. Typing an address with
  different capitals does not give an attacker a fresh set of attempts.
- **Length and format.** An address can be up to 254 bytes. It needs exactly
  one `@`, at least one character before it, and a domain after it. The audit
  log cuts each value at 128 bytes; that limit is raised so a full address
  fits.
- **`thewatcher`.** The built-in admin keeps its name. It is the only login that
  is not an email address. It is the account for when everything else fails, so
  it stays a local password account when SSO comes.
- **One tenant per address.** Someone who works in two customer tenants needs
  two addresses. Staff in the global tenant need only one, because they can see
  every tenant.
- **SSO links by the provider's id.** When SSO is added, an account is linked
  to the identity provider's stable id for the person (for OpenID Connect, the
  `sub` claim together with the issuer). It is never linked by matching the
  email address alone. Addresses here are unconfirmed: if SSO matched on them,
  anyone who could create an account with someone else's address could take
  over that person's sign-in.

## Alternatives considered

- **Usernames unique within each tenant, plus a tenant field at sign-in.** This
  is common in multi-tenant products. Rejected: the owner wants email
  addresses, and an address that is unique across the server needs no tenant
  field.
- **Keep usernames and add an email field.** This changes the sign-in less.
  Rejected: each person would have two names, and SSO matches people, not
  usernames.
- **Normalise addresses further, for example by dropping dots and `+` tags for
  some providers.** This would catch more duplicate accounts. Rejected: those
  rules belong to each mail provider and differ between them, so getting one
  wrong would merge two people into one account. In theory capitals before the
  `@` can matter as well, but no common provider uses them, and ignoring them
  stops near-identical duplicate accounts.
- **Let one account belong to several tenants.** This matches how SSO
  identities work. Rejected for now: groups would move from the user to a
  membership for each tenant, and nothing needs that yet. Revisit when SSO is
  added. The change would touch the users table and add a membership table.
- **Give `thewatcher` an address too, asked for at install or at first
  sign-in.** Every login would then be an address. Rejected: the installers
  would have to ask for the address, and the emergency account should not
  depend on the identity provider that SSO will bring.
- **Link SSO by email address.** This is the simplest approach, and many
  products use it. Rejected because of the takeover described above.

## Consequences

- This record was written before the code that follows it.
- Log files now contain email addresses, which are personal data, because the
  audit lines for sign-ins record them. How long logs are kept matters more than
  before.
- A new tenant's first admin password cannot be emailed. It is shown once to the
  global admin who creates the tenant
  ([ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)).
- This record builds nothing for SSO. It sets the one rule SSO must follow.
