# ADR-0019: Permissions come from three built-in groups in each tenant

Status: Accepted
Date: 2026-12-10

## Context

A user's role set what they could do, and their groups set which agents they
could see. There were six roles: `global_admin`, `global_operator`,
`global_viewer`, `group_admin`, `group_operator` and `group_viewer`. The older
names `admin`, `operator` and `viewer` meant the global ones.
[ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)
makes the tenant the limit of what a user sees, so groups are no longer needed
for that.

On 2026-12-10 the project owner made these choices:

- Each tenant has three groups: admin, operator and viewer.
- A Groups tab lets an admin pick a group and move the tenant's users into and
  out of it.
- A user whose groups are all removed is put in viewer.

## Decision

Each tenant has three groups, admin, operator and viewer, created along with the
tenant. They cannot be renamed or deleted, and no other groups can be created.
What a user can do in their tenant comes from their groups. There are no
roles.

- **Levels.** Inside their tenant, viewer, operator and admin have the rights
  that `global_viewer`, `global_operator` and `global_admin` had over the whole
  server in `docs/authorization.md`. For example, operators see webhook URLs
  masked, and only admins delete agents, manage users and manage the runbook
  library.
- **Every user sees every agent of their tenant.** Groups do not narrow which
  agents a user sees.
- **Several groups.** A user can be in more than one group. The highest group
  sets their level.
- **Never in no group.** Removing a user's last group puts them in viewer, in
  the same write. When viewer is a user's only group, the Groups tab does not
  offer to remove them from it, and the API refuses with `409`. To end a user's
  access, disable or delete the account. A new user is created with a starting
  group, viewer by default.
- **The last admin.** A tenant's admin group always keeps at least one enabled
  member. Removing, disabling or deleting that member is refused with `409`;
  the store already refuses the same for the last admin today.
  `thewatcher` cannot leave the global tenant's admin group.
- **Who manages users.** A tenant's admins manage its users and their groups.
  Global admins can do the same in any tenant they are viewing.
- **Views are private or tenant-wide.** A saved view used to be shared with
  one group. Groups are now levels, so a view is either private to its owner
  or public to the whole tenant. Its owner edits and deletes it, and any
  operator or admin of the tenant may edit or delete a public one. The owner
  keeps this at any level: a viewer cannot create a view, but one made while
  they were an operator stays theirs to change. Making a private view public
  shows it to the whole tenant, so that needs an operator or admin, as creating
  a view does. A view names only its tenant's agents.
- **The Groups tab.** It shows one group at a time. The left panel lists the
  tenant's users who are not in the group, the right panel lists its members,
  and clicking a user moves them to the other panel. Each click adds or removes
  one member instead of saving the whole list. That way, two admins editing the
  same group at once cannot undo each other's changes.

## Alternatives considered

- **Keep the six roles inside each tenant.** This is attractive because the
  roles exist and every route is already tested against them. Rejected for two
  reasons:
  - Group roles exist to limit a user to some of the agents, and the owner does
    not want that inside a tenant.
  - `global_` would mean two things: every group in the tenant, and every
    tenant on the server.
- **Exactly one group per user.** This is simpler to reason about. Rejected:
  in the Groups tab, adding a user to admin would silently take them out of
  viewer, and the two panels cannot show that happening.
- **Custom groups.** Rejected for now: a fourth group would have to mean
  something the three do not. The likely meaning is a subset of the tenant's
  agents, which is the narrowing the owner chose not to have. Revisit if that is
  ever wanted.
- **A user in no group cannot sign in.** This was proposed during the review as
  a way to switch an account off. Rejected by the owner, who chose to fall back
  to viewer instead; disabling the account does that job.
- **Save a group's whole member list at once.** One request would save the
  tab. Rejected: two admins editing the same group at once would overwrite each
  other.
- **Share a view with one of the three groups.** This would keep the view's
  group field. Rejected by the owner: sharing with "the operators" adds a
  choice that matters little once every user sees every agent of the tenant,
  so a view is private or public to the tenant.

## Consequences

- This record was written before the code that follows it.
- The following go away: the `role` column, the `agent_groups` table, the six
  roles and their older names, and every check of whether an agent is in one
  of the caller's groups. The authorization test's columns become the three
  groups, each tested in the same tenant and in another tenant.
- A user removed from admin or operator keeps read access. In the global tenant
  that means read access to every tenant
  ([ADR-0018](0018-the-server-is-multi-tenant-with-a-global-tenant-over-the-others.md)),
  so a global user who should lose all access must be disabled.
- `docs/authorization.md` will be rewritten in terms of groups when the code
  changes.
