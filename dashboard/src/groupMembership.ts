import type { GroupRecord, UserRecord } from './models';

// What the Groups tab shows for one group (ADR-0019): the tenant's users outside it, its members, and which members
// it does not offer to take out. The server makes every one of these checks again when the change is written; these
// only keep the tab from offering a move the server refuses with 409.

/** Users by login, as both panels list them. */
function byLogin(a: UserRecord, b: UserRecord): number {
  return a.login.localeCompare(b.login);
}

/** The group's members and the tenant's other users, each sorted by login. */
export function splitByGroup(users: readonly UserRecord[], groupId: number): { members: UserRecord[]; others: UserRecord[] } {
  const members: UserRecord[] = [];
  const others: UserRecord[] = [];
  for (const user of users) (user.group_ids.includes(groupId) ? members : others).push(user);
  return { members: members.sort(byLogin), others: others.sort(byLogin) };
}

/**
 * Why `user` cannot be taken out of `group`, or null when they can. Mirrors the store's refusals in
 * `remove_group_member`: viewer is the user's only group, the built-in admin leaving admin, and the tenant's last
 * enabled admin leaving admin. `users` is the whole tenant, to count the admin group's enabled members.
 */
export function removalBlock(group: GroupRecord, user: UserRecord, users: readonly UserRecord[]): string | null {
  if (!user.group_ids.includes(group.group_id)) return null;
  if (group.name === 'viewer' && user.group_ids.length === 1) {
    return 'Viewer is their only group. Add them to another group first, or disable the account to end their access.';
  }
  if (group.name !== 'admin') return null;
  if (user.built_in) return 'The built-in admin always stays in the admin group.';
  if (!user.disabled && enabledMembers(users, group.group_id) <= 1) {
    return 'The tenant’s last enabled admin stays in the admin group. Add another admin first.';
  }
  return null;
}

function enabledMembers(users: readonly UserRecord[], groupId: number): number {
  return users.filter((user) => !user.disabled && user.group_ids.includes(groupId)).length;
}

/** True when taking `user` out of `group` leaves them in no group, so the server puts them in viewer. */
export function fallsBackToViewer(group: GroupRecord, user: UserRecord): boolean {
  return group.name !== 'viewer' && user.group_ids.length === 1 && user.group_ids[0] === group.group_id;
}
