# ADR-0015: Webhooks never reach restricted addresses by name

Status: Accepted
Date: 2026-12-09

## Context

The alert and report webhooks are plain `http://` URLs that a global admin
sets. When a URL is saved and again before it is sent, the server refuses one
whose host is a restricted address written out: loopback, unspecified,
private, carrier-grade NAT, link-local (with the cloud metadata address
`169.254.169.254`), multicast, benchmark and documentation ranges, and the
IPv6 forms that embed or translate to one of them. It also refuses
`localhost` and numeric spellings the resolver would read as an IPv4 address
(issue #142).

That check looks only at how the host is written. A host name was resolved
when the webhook was sent, and the server connected to whatever address came
back. A name whose DNS record points at `127.0.0.1`, a private address or
`169.254.169.254` therefore reached the internal address the literal check
refuses. The C++ server behaved the same way, through cpp-httplib.

A PR #203 review flagged this as server-side request forgery. On 2026-12-09
the project owner chose to block such addresses.

## Decision

A webhook connects only to resolved addresses outside the restricted ranges.
After a host name is resolved, every restricted address in the answer is
dropped, and the remaining addresses are tried in order. When none remains, the
webhook is not sent: the delivery fails like one to a host that does not
resolve, and a warning names the host.

The check uses the addresses the server then connects to, not a second lookup,
so a name that resolves differently between a check and the connection cannot
slip past it. It uses the same ranges as the literal check, which remains in
place.

There is no setting that allows a restricted address.

## Alternatives considered

- **Keep the C++ behaviour.** Nothing changes for an install that sends
  webhooks to an internal relay by name. Rejected: any name resolving to an
  internal address, including one whose DNS record changes later, would turn
  the webhook into a request the server makes into its own network.
- **Check the name once, when the URL is saved.** Rejected: DNS answers
  change, so the address seen at save time says nothing about the one used at
  send time.
- **An allow-list setting for internal receivers.** This would keep internal
  relays working. Rejected for now: the literal check already refuses those
  addresses and nobody has asked for an exception. A future record can add one.

## Consequences

- An install whose webhook host name resolves only to private or other
  restricted addresses, such as an internal chat relay, stops receiving
  webhooks after the upgrade. The server logs a warning on each attempt, and the
  receiver needs a public address or a relay that has one.
- A host name with both restricted and public addresses is reached through its
  public ones only.
- Rolling back to the C++ server restores the old behaviour, because nothing is
  stored.
- Revisit this record if users need internal webhook receivers. An allow-list
  of hosts or ranges would then be the way to permit them.
