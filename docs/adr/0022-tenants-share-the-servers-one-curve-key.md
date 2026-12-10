# ADR-0022: Tenants share the server's one CURVE key

Status: Accepted
Date: 2026-12-10

## Context

Agents connect to the server's data port over ZeroMQ CURVE, which encrypts and
authenticates the connection:

- Each agent generates its own key pair the first time it runs. The server's
  key pair is in the server config.
- When an agent is approved, it stores the server's public key, and from then
  on refuses any other key.
- The server's ZAP handler accepts only the public keys of approved agents, and
  links each connection to its agent.

The project owner's first request on 2026-12-10 gave each tenant its own server
key pair. A ZeroMQ socket has exactly one CURVE secret key, and every agent
connects to one ROUTER socket on one port. A key per tenant therefore needs a
socket and a port per tenant.

In every design below, the server holds every tenant's secret key. Per-tenant
keys therefore cannot protect tenants from the server, or from whoever controls
it. What they can do is limit what one leaked key exposes, and let one tenant's
key be replaced on its own. After these trade-offs were laid out, the owner
chose on 2026-12-10 to keep one key for now.

## Decision

The server keeps one CURVE key pair, in its config, for all tenants. On the
data port, tenants are kept apart by the agent's own key. The ZAP handler links
each accepted key to its agent, and the agent's record names its tenant, so
every frame is credited to the tenant whose token the agent enrolled with. An
agent's key is accepted only while its tenant is not suspended.

## Alternatives considered

- **A socket, port and key per tenant.** This gives each tenant its own server
  key. A leaked tenant key exposes only that tenant's agents, and one tenant's
  key can be replaced on its own. Rejected for now because of the cost:
  - every tenant needs its own port and firewall rule, and the server has to
    open sockets while it runs, as tenants are created;
  - agents would have to learn their port when they enroll, which changes the
    protocol in both the Rust and the C++ agent;
  - tenant secret keys are created from the dashboard, so they would have to be
    stored in the database for both servers of a pair to have them, encrypted
    with a key kept in the server config.
- **One connection key, plus a tenant key that signs what the server sends.**
  Agents would store their tenant's public key when approved, and would obey
  only configuration and commands signed with it. The single port stays.
  Rejected for now: it changes the protocol in both agents, for a protection the
  server-side check above already gives, since the server holds every tenant's
  secret key either way.

## Consequences

- This record was written before the code that follows it. Linking each key to
  a tenant in the ZAP handler is new. The connection itself does not change.
- A leak of the server's secret key affects every tenant, just as it affects
  every agent today. Replacing that key means enrolling every agent of every
  tenant again.
- Revisit this record if a customer requires its own key, or if the server's
  key is ever held outside the server, for example in a hardware security
  module. The first alternative is the way to do it, and nothing in this design
  rules it out.
