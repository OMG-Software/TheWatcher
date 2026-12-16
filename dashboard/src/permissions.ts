import type { SessionInfo, UserLevel } from './models';

// Level helpers. The server enforces every permission; these only decide which
// controls the dashboard shows. The pages get the session as `sessionInTenant`
// gives it for the tenant they show.

/** Operators and admins may run actions; viewers may not. */
export function canOperate(level: UserLevel): boolean {
  return level === 'operator' || level === 'admin';
}

/** Only admins administer the tenant's user accounts. */
export function canManageUsers(level: UserLevel): boolean {
  return level === 'admin';
}

/** Only admins may delete an agent, which is also how an approved agent is revoked. */
export function canDeleteAgents(level: UserLevel): boolean {
  return level === 'admin';
}

/** Only admins see, copy and regenerate their tenant's enrollment token (ADR-0021). */
export function canManageEnrollmentToken(level: UserLevel): boolean {
  return level === 'admin';
}

/** Only admins may change an agent's log monitors. */
export function canChangeLogMonitors(level: UserLevel): boolean {
  return level === 'admin';
}

/** Only admins may write a runbook that is not tied to one agent. */
export function canWriteGenericRunbooks(level: UserLevel): boolean {
  return level === 'admin';
}

/**
 * Settings and reports belong to each tenant: its operators and admins open them, and so does a global user of
 * that level working in it. Viewers do not.
 */
export function canViewSettings(session: Pick<SessionInfo, 'level'>): boolean {
  return canOperate(session.level);
}

/**
 * Only an admin reads or changes the tenant's webhook URLs: a tenant admin, or a global admin working in the
 * tenant. An operator sees them masked.
 */
export function canEditWebhooks(session: Pick<SessionInfo, 'level'>): boolean {
  return session.level === 'admin';
}

/** A user of the global tenant may work in any tenant, so only they get the tenant picker. */
export function canSwitchTenant(session: Pick<SessionInfo, 'global'>): boolean {
  return session.global;
}

/** Control Panel administers the whole server: the global tenant's admins only. */
export function canUseControlPanel(session: Pick<SessionInfo, 'global' | 'level'>): boolean {
  return session.global && session.level === 'admin';
}

/**
 * The session as the pages see it while working in `tenantId` (null: the user's own tenant). A global user
 * keeps their level there, so they get that tenant's settings and reports as its own users of that level would,
 * but another tenant is never the global one, so `global` is cleared.
 */
export function sessionInTenant(session: SessionInfo, tenantId: number | null): SessionInfo {
  return tenantId === null || tenantId === session.tenant_id ? session : { ...session, tenant_id: tenantId, global: false };
}

/** The part of a user record the account rules look at. */
export interface ManagedUser {
  built_in: boolean;
  user_id: number;
}

/**
 * May the session disable, enable or delete this account? Admins may, for any
 * user of their tenant but the built-in one (the server refuses that).
 */
export function canManageAccount(level: UserLevel, target: ManagedUser): boolean {
  return canManageUsers(level) && !target.built_in;
}
