# ADR-0024: Every tenant's webhooks stay off internal addresses

Status: Accepted
Date: 2026-12-11

## Context

Before 0.13.0, the alert webhook and the report webhook were server settings,
and only a global admin could change them.
[ADR-0015](0015-webhooks-never-reach-restricted-addresses-by-name.md) already
kept them off loopback, private, link-local and the other restricted
addresses: the URL's host is checked as written, and a host name is reached
only through the addresses it resolves to outside those ranges. ADR-0015 left
room for an allow-list setting for internal receivers, if anyone needed one.

[ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)
gives each tenant its own webhooks, and on 2026-12-11 the project owner chose
that a tenant's settings are changed by its own operators and admins, with
non-global tenants' webhooks kept off internal addresses. The webhook URLs
stay admin-only, as before, so a tenant's admins set them. A tenant admin is a
customer, not someone who runs the server. A webhook that reached the
server's own network would let a customer make requests into it: to the
cloud metadata address, to the database, or to an internal service, and learn
from the delivery result whether it answered.

## Decision

Every tenant's webhooks are held to ADR-0015's rule, with no exception for any
tenant other than the global one, now or later:

- A webhook URL is refused when it is saved (`PUT /api/settings`, 400) if it
  is not a plain `http://` URL, or its host is a restricted address as
  written. This is the same check ADR-0015 makes before sending.
- When the webhook is sent, every resolved address in a restricted range is
  dropped before connecting (ADR-0015), so a name whose DNS answer changes
  after the URL was saved still cannot reach an internal address.
- The global tenant's webhooks are held to the same rule today. If an
  allow-list for internal receivers is ever added, as ADR-0015 permits, it
  applies to the global tenant's webhooks only, and only a global admin sets
  it. A tenant other than the global one never sends a webhook to a
  restricted address.

## Alternatives considered

- **Let tenant admins choose an internal receiver.** This keeps a customer's
  on-premises relay working when the server runs inside the customer's
  network. Rejected: the server's network is not the customer's; with several
  customers on one server, one customer's "internal" address is the operator's
  infrastructure.
- **Check the URL only when it is sent.** This was the code before this
  change: saving accepted any text up to 2048 bytes. Rejected for the save:
  a customer who saves `http://10.0.0.5/hook` should be told at once why it
  will never be delivered, not find out from missing alerts. The send-time
  check stays, because a name can resolve differently later.
- **Only global admins change webhooks, as before.** This keeps the existing
  trust boundary. Rejected by the owner: tenants manage their own
  notifications, as they manage their own runbooks and silences.

## Consequences

- A tenant's webhook receiver needs a public address. The dashboard shows the
  400's message when a URL is refused.
- `PUT /api/settings` now refuses an `https://` URL, which the server could
  never send to: the client speaks plain `http://` only. Before, such a URL
  was saved and then skipped with a warning at every alert.
- Adding an allow-list later means checking the webhook's tenant where the
  notification is built (`alert_pipeline.rs`, `report_generator.rs`), not in
  the webhook client, which does not know the tenant.
