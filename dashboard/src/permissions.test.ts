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
  sessionInTenant,
} from './permissions';
import type { SessionInfo, UserLevel } from './models';

const ALL_LEVELS: UserLevel[] = ['viewer', 'operator', 'admin'];

const session = (level: UserLevel, global: boolean): SessionInfo => ({ session_id: 's', user_id: 5, login: 'someone@example.test', level, tenant_id: global ? 1 : 3, global });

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

describe('GIVEN settings and webhooks, which belong to each tenant', () => {
  const tenantSession = (level: UserLevel) => sessionInTenant(session(level, false), null);
  const globalInTenantB = (level: UserLevel) => sessionInTenant(session(level, true), 2);

  it('WHEN a user of a tenant that is not the global one is asked THEN its operators and admins may open Settings, viewers may not', () => {
    expect(ALL_LEVELS.filter((level) => canViewSettings(tenantSession(level)))).toEqual(['operator', 'admin']);
  });

  it('WHEN a global user is asked, in its own tenant or working in another THEN the same levels may open Settings', () => {
    expect(ALL_LEVELS.filter((level) => canViewSettings(session(level, true)))).toEqual(['operator', 'admin']);
    expect(ALL_LEVELS.filter((level) => canViewSettings(globalInTenantB(level)))).toEqual(['operator', 'admin']);
  });

  it('WHEN canEditWebhooks is asked THEN only an admin qualifies: of the tenant, or a global one in any tenant', () => {
    expect(ALL_LEVELS.filter((level) => canEditWebhooks(tenantSession(level)))).toEqual(['admin']);
    expect(ALL_LEVELS.filter((level) => canEditWebhooks(session(level, true)))).toEqual(['admin']);
    expect(ALL_LEVELS.filter((level) => canEditWebhooks(globalInTenantB(level)))).toEqual(['admin']);
  });
});
