import { describe, expect, it } from 'vitest';
import { fallsBackToViewer, removalBlock, splitByGroup } from './groupMembership';
import type { GroupRecord, UserRecord } from './models';

const VIEWER: GroupRecord = { group_id: 1, name: 'viewer' };
const OPERATOR: GroupRecord = { group_id: 2, name: 'operator' };
const ADMIN: GroupRecord = { group_id: 3, name: 'admin' };

const user = (userId: number, login: string, groupIds: number[], extra: Partial<UserRecord> = {}): UserRecord => ({
  user_id: userId,
  login,
  level: groupIds.includes(3) ? 'admin' : groupIds.includes(2) ? 'operator' : 'viewer',
  group_ids: groupIds,
  built_in: false,
  disabled: false,
  ...extra,
});

describe('GIVEN the tenant users and one of its groups', () => {
  it('WHEN they are split THEN members and the others are each sorted by login', () => {
    const users = [user(1, 'zed@example.test', [2]), user(2, 'amy@example.test', [1]), user(3, 'bob@example.test', [1, 2]), user(4, 'cat@example.test', [3])];

    const { members, others } = splitByGroup(users, OPERATOR.group_id);

    expect(members.map((u) => u.login)).toEqual(['bob@example.test', 'zed@example.test']);
    expect(others.map((u) => u.login)).toEqual(['amy@example.test', 'cat@example.test']);
  });
});

describe('GIVEN the moves the store refuses', () => {
  const admins = [user(1, 'a@example.test', [3]), user(2, 'b@example.test', [3])];

  it('WHEN viewer is the user’s only group THEN they cannot leave viewer, but can once they have another group', () => {
    expect(removalBlock(VIEWER, user(5, 'v@example.test', [1]), [])).toMatch(/only group/);
    expect(removalBlock(VIEWER, user(5, 'v@example.test', [1, 2]), [])).toBeNull();
  });

  it('WHEN the built-in admin is in admin THEN they cannot leave it, though other admins are enabled', () => {
    const builtIn = user(9, 'thewatcher', [3], { built_in: true });
    expect(removalBlock(ADMIN, builtIn, [builtIn, ...admins])).toMatch(/built-in admin/);
  });

  it('WHEN the user is the tenant’s last enabled admin THEN they cannot leave admin', () => {
    const last = user(1, 'a@example.test', [3]);
    const disabled = user(2, 'b@example.test', [3], { disabled: true });
    expect(removalBlock(ADMIN, last, [last, disabled])).toMatch(/last enabled admin/);
  });

  it('WHEN another admin is enabled, or the user is disabled THEN they can leave admin', () => {
    expect(removalBlock(ADMIN, admins[0], admins)).toBeNull();
    const disabled = user(2, 'b@example.test', [3], { disabled: true });
    expect(removalBlock(ADMIN, disabled, [admins[0], disabled])).toBeNull();
  });

  it('WHEN the user is not in the group, or the group is operator THEN nothing blocks the move', () => {
    expect(removalBlock(VIEWER, user(5, 'o@example.test', [2]), [])).toBeNull();
    expect(removalBlock(OPERATOR, user(5, 'o@example.test', [2]), [])).toBeNull();
  });
});

describe('GIVEN a user taken out of a group', () => {
  it('WHEN it was their only group THEN they fall back to viewer, unless the group is viewer', () => {
    expect(fallsBackToViewer(OPERATOR, user(5, 'o@example.test', [2]))).toBe(true);
    expect(fallsBackToViewer(ADMIN, user(5, 'o@example.test', [3]))).toBe(true);
    expect(fallsBackToViewer(OPERATOR, user(5, 'o@example.test', [1, 2]))).toBe(false);
    expect(fallsBackToViewer(VIEWER, user(5, 'o@example.test', [1]))).toBe(false);
  });
});
