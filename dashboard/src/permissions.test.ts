import { describe, expect, it } from 'vitest';
import {
  canChangeLogMonitors,
  canDeleteAgents,
  canEditWebhooks,
  canManageAccount,
  canManageEnrollmentToken,
  canManageUsers,
  canOperate,
  canViewSettings,
  canWriteGenericRunbooks,
} from './permissions';
import type { UserLevel } from './models';

const ALL_LEVELS: UserLevel[] = ['viewer', 'operator', 'admin'];

const levelsWhere = (predicate: (level: UserLevel) => boolean) => ALL_LEVELS.filter(predicate);

describe('GIVEN the level helpers in permissions', () => {
  it('WHEN canOperate is asked THEN admins and operators qualify but viewers do not', () => {
    expect(levelsWhere(canOperate)).toEqual(['operator', 'admin']);
  });

  it('WHEN canManageUsers is asked THEN only admins qualify', () => {
    expect(levelsWhere(canManageUsers)).toEqual(['admin']);
  });

  it('WHEN canDeleteAgents, canChangeLogMonitors, canWriteGenericRunbooks or canManageEnrollmentToken is asked THEN only admins qualify', () => {
    expect(levelsWhere(canManageEnrollmentToken)).toEqual(['admin']);
    expect(levelsWhere(canDeleteAgents)).toEqual(['admin']);
    expect(levelsWhere(canChangeLogMonitors)).toEqual(['admin']);
    expect(levelsWhere(canWriteGenericRunbooks)).toEqual(['admin']);
  });
});

describe('GIVEN the account management rules', () => {
  const user = { built_in: false, user_id: 5 };
  const builtIn = { built_in: true, user_id: 1 };

  it('WHEN an admin manages users THEN everyone but the built-in user qualifies', () => {
    expect(canManageAccount('admin', user)).toBe(true);
    expect(canManageAccount('admin', builtIn)).toBe(false);
  });

  it('WHEN the session is not an admin THEN nothing qualifies', () => {
    expect(canManageAccount('operator', user)).toBe(false);
    expect(canManageAccount('viewer', user)).toBe(false);
  });
});

describe('GIVEN settings and webhooks, which belong to the global tenant', () => {
  it('WHEN a global session is asked THEN operators and admins may open Settings, viewers may not', () => {
    expect(ALL_LEVELS.filter((level) => canViewSettings({ global: true, level }))).toEqual(['operator', 'admin']);
  });

  it('WHEN a session of another tenant is asked THEN nobody may open Settings', () => {
    expect(ALL_LEVELS.filter((level) => canViewSettings({ global: false, level }))).toEqual([]);
  });

  it('WHEN canEditWebhooks is asked THEN only a global admin qualifies', () => {
    expect(ALL_LEVELS.filter((level) => canEditWebhooks({ global: true, level }))).toEqual(['admin']);
    expect(ALL_LEVELS.filter((level) => canEditWebhooks({ global: false, level }))).toEqual([]);
  });
});
