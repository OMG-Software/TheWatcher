import React from 'react';
import { LogOut, RefreshCw } from 'lucide-react';
import type { SessionInfo, TenantRecord } from '../models';
import { levelLabel } from '../uiLogic';
import { LoadFailed } from './LoadFailed';

/** The value of the picker's Control Panel entry. */
export const CONTROL_PANEL = 'control';

/** What every signed-in page shares: who is signed in, signing out, and the tenant picker (global users only). */
export interface Chrome {
  session: SessionInfo;
  signingOut: boolean;
  signOutError: string | null;
  onDismissSignOutError: () => void;
  onSignOut: () => void;
  /** The tenant picker, or null for a user who works in their own tenant only. */
  picker: React.ReactNode;
  /** Why the picker's tenant list has never loaded (null once it has, or when there is no picker). */
  tenantsError: string | null;
  /** Reads the picker's tenant list again. */
  onRefreshTenants: () => void;
}

/**
 * Chooses where a global user works: Control Panel (global admins only) first, then every tenant
 * (ADR-0018). The value is a tenant id, or `CONTROL_PANEL`.
 */
export function TenantPicker({
  controlPanel,
  onChoose,
  ownTenantId,
  tenants,
  value,
}: {
  controlPanel: boolean;
  onChoose: (value: string) => void;
  ownTenantId: number;
  tenants: TenantRecord[] | null;
  value: string;
}) {
  const listed = tenants ?? [];
  // Until the list loads (or when it failed) the current choice still needs an option to show.
  const known = value === CONTROL_PANEL || listed.some((tenant) => String(tenant.tenant_id) === value);
  return (
    <select aria-label="Tenant" className="tenant-picker" value={value} onChange={(event) => onChoose(event.target.value)}>
      {controlPanel ? <option value={CONTROL_PANEL}>Control Panel</option> : null}
      {listed.map((tenant) => (
        <option key={tenant.tenant_id} value={String(tenant.tenant_id)}>
          {tenant.suspended ? `${tenant.name} (suspended)` : tenant.name}
        </option>
      ))}
      {known ? null : <option value={value}>{value === String(ownTenantId) ? 'Your tenant' : `Tenant ${value}`}</option>}
    </select>
  );
}

/** The top bar of every signed-in page: the logo, the page's own navigation, then the picker, the sync time and the user. */
export function TopBar({ chrome, nav, onRefresh, refreshLabel, syncedAt }: { chrome: Chrome; nav?: React.ReactNode; onRefresh: () => void; refreshLabel: string; syncedAt: Date | null }) {
  return (
    <header className="topbar">
      <div className="logo">
        <span className="logo-dot" />
        THEWATCHER
      </div>
      {nav}
      <div className="topbar-meta">
        {chrome.picker}
        <span>
          <strong>{syncedAt ? syncedAt.toUTCString().replace('GMT', 'UTC') : 'Not synced'}</strong>
        </span>
        <span>
          {chrome.session.login} <strong>{levelLabel(chrome.session.level)}</strong>
        </span>
        <button className="icon-button" onClick={onRefresh} aria-label={refreshLabel}>
          <RefreshCw size={14} />
        </button>
        <button className="icon-button" disabled={chrome.signingOut} onClick={chrome.onSignOut} aria-label="Log out">
          <LogOut size={14} />
        </button>
      </div>
    </header>
  );
}

/** The picker's tenant list could not be loaded at all: say so, and offer to try again. A failed refresh of a list already on screen is not shown. */
export function TenantListError({ chrome }: { chrome: Chrome }) {
  if (!chrome.tenantsError) return null;
  return <LoadFailed what="tenants" message={chrome.tenantsError} onRetry={chrome.onRefreshTenants} />;
}

/** A failed sign-out leaves the session active: say so, and offer to try again. */
export function SignOutError({ chrome }: { chrome: Chrome }) {
  if (!chrome.signOutError) return null;
  return (
    <div className="banner error" role="alert">
      {chrome.signOutError}
      <button className="text-button banner-action" disabled={chrome.signingOut} onClick={chrome.onSignOut} type="button">Try again</button>
      <button className="text-button banner-action" onClick={chrome.onDismissSignOutError} type="button">Dismiss</button>
    </div>
  );
}
