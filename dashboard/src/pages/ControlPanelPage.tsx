import React from 'react';
import { ExternalLink, Pause, Pencil, Play, Plus, Save, Trash2 } from 'lucide-react';
import {
  createTenant,
  deleteTenant,
  errorMessage,
  fetchControlAgents,
  fetchControlUsers,
  fetchRetentionSettings,
  fetchTenants,
  renameTenant,
  resumeTenant,
  suspendTenant,
  updateRetentionSettings,
} from '../api';
import { ActionError, ActionErrorBanner } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { AgentIdentity } from '../components/AgentIdentity';
import { AppFooter } from '../components/AppFooter';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Field, NumberField } from '../components/Field';
import { LoadFailed } from '../components/LoadFailed';
import { Modal } from '../components/Modal';
import { SignOutError, TenantListError, TopBar, type Chrome } from '../components/TopBar';
import { usePolling } from '../hooks/usePolling';
import { ActionFailureContext, useRunAction, type RunAction } from '../hooks/useRunAction';
import type { ControlAgentRecord, ControlUserRecord, NewTenant, RetentionSettings, TenantRecord } from '../models';
import { levelLabel, type DashboardView } from '../uiLogic';

const POLL_INTERVAL_MS = 15000;

interface ControlPanelData {
  tenants: TenantRecord[];
  agents: ControlAgentRecord[];
  users: ControlUserRecord[];
  /** Lists that failed to load, with the reason; a failed list is empty here, not "none". */
  errors: Partial<Record<'agents' | 'users', string>>;
}

/** Tenants are needed for anything on the page, so their failure fails the load; the two long lists load on their own. */
async function loadControlPanel(signal: AbortSignal): Promise<ControlPanelData> {
  const [tenants, agents, users] = await Promise.allSettled([fetchTenants(signal), fetchControlAgents(signal), fetchControlUsers(signal)]);
  if (tenants.status === 'rejected') throw tenants.reason;
  const errors: ControlPanelData['errors'] = {};
  if (agents.status === 'rejected') errors.agents = errorMessage(agents.reason, 'Agents could not be loaded');
  if (users.status === 'rejected') errors.users = errorMessage(users.reason, 'Users could not be loaded');
  return {
    tenants: tenants.value,
    agents: agents.status === 'fulfilled' ? agents.value : [],
    users: users.status === 'fulfilled' ? users.value : [],
    errors,
  };
}

/** The retention periods with the ranges the server accepts, in days. */
const RETENTION_FIELDS: { key: keyof RetentionSettings; label: string; min: number; max: number; help: string }[] = [
  { key: 'metrics_retention_days', label: 'Metrics retention (days)', min: 1, max: 365, help: 'Metrics older than this are deleted by the hourly retention job.' },
  { key: 'status_history_retention_days', label: 'Status history retention (days)', min: 1, max: 3650, help: 'Status history older than this is deleted, except the newest row per indicator.' },
  { key: 'alerts_retention_days', label: 'Alerts retention (days)', min: 1, max: 3650, help: 'Acknowledged or archived alerts older than this are deleted; open alerts are kept. Also applies to expired silences and ended maintenance windows.' },
  { key: 'log_matches_retention_days', label: 'Log matches retention (days)', min: 1, max: 3650, help: 'Log matches older than this are deleted.' },
];

/**
 * How long the server keeps its data: one setting for every tenant. Only the periods the user changed are sent;
 * the others come from the latest server copy, so a change another admin made meanwhile is not overwritten.
 */
function RetentionSection({
  retention,
  runAction,
}: {
  retention: { data: RetentionSettings | null; error: string | null; refresh: () => Promise<string | null> };
  runAction: RunAction;
}) {
  const { data: saved, error, refresh } = retention;
  const [edits, setEdits] = React.useState<Partial<RetentionSettings>>({});
  // Locked from the save until the reload after it, so nothing typed meanwhile is dropped with the edits.
  const [busy, setBusy] = React.useState(false);
  const draft = saved ? { ...saved, ...edits } : null;
  const changed = Object.keys(edits).length > 0;

  return (
    <form
      className="form-section"
      onSubmit={(event) => {
        event.preventDefault();
        if (!changed) return;
        const sent = edits;
        setBusy(true);
        void runAction('retention:save', () => updateRetentionSettings(sent), { inline: true })
          .then(async (ok) => {
            if (!ok) return; // keep the edits so the user can fix and retry
            // Drop the edits only once the reload shows the saved values; if it failed, the edits are the saved values.
            if ((await refresh()) === null) setEdits({});
          })
          .finally(() => setBusy(false));
      }}
    >
      <h2>Retention</h2>
      {!draft && !error ? <div className="banner">Loading retention settings...</div> : null}
      {!draft && error ? <LoadFailed what="retention settings" message={error} onRetry={() => void refresh()} /> : null}
      {draft && error ? <LoadFailed what="retention settings" message={error} stale onRetry={() => void refresh()} /> : null}
      {draft ? (
        <>
          <div className="field-grid with-action">
            {RETENTION_FIELDS.map((field) => (
              <NumberField
                disabled={busy}
                help={`${field.help} Allowed: ${field.min} to ${field.max}.`}
                key={field.key}
                label={field.label}
                max={field.max}
                min={field.min}
                value={draft[field.key]}
                onChange={(next) => setEdits((current) => ({ ...current, [field.key]: next }))}
              />
            ))}
            <div className="form-action">
              <ActionButton busy={busy} disabled={!changed} icon={<Save size={14} />} label="Save Retention" onClick={() => undefined} type="submit" />
            </div>
          </div>
          <p className="field-hint">These apply to every tenant on the server.</p>
          <ActionError actionKey="retention:save" />
        </>
      ) : null}
    </form>
  );
}

function formatUtc(ms: number): string {
  return ms > 0 ? new Date(ms).toISOString().slice(0, 16).replace('T', ' ') + ' UTC' : '—';
}

function agentState(agent: ControlAgentRecord): string {
  if (agent.rejected) return 'Rejected';
  if (!agent.approved) return 'Pending';
  if (agent.maintenance) return 'Maintenance';
  return agent.connected ? 'Online' : 'Offline';
}

function userState(user: ControlUserRecord): string {
  if (user.disabled) return 'Disabled';
  return user.password_change_required ? 'Must change password' : 'Active';
}

/** "no agents", "1 agent", "3 agents". */
function counted(count: number, noun: string): string {
  if (count === 0) return `no ${noun}s`;
  return count === 1 ? `1 ${noun}` : `${count} ${noun}s`;
}

/** Why a tenant cannot be deleted yet, or null when it can. */
function deleteBlocker(tenant: TenantRecord): string | null {
  if (!tenant.suspended) return 'Suspend the tenant first';
  if (tenant.agent_count > 0) return 'Delete its agents first: open the tenant and delete them on its Agents page';
  return null;
}

/**
 * Control Panel (ADR-0018): the global admins' page for the whole server. It creates, renames, suspends,
 * resumes and deletes tenants, sets how long the server keeps its data, and lists every agent and user with its tenant. A record is changed by
 * opening it in its tenant (`onOpen`), where the usual pages act on it: there are no cross-tenant actions here.
 * A created tenant's answer goes to `onCreated`, which belongs to what outlives this page: the user may have left
 * it by the time the answer arrives, and the generated password cannot be read again.
 */
export function ControlPanelPage({
  chrome,
  onCreated,
  onOpen,
  onTenantsChanged,
}: {
  chrome: Chrome;
  onCreated: (name: string, adminLogin: string, answer: NewTenant) => void;
  onOpen: (tenantId: number, view: DashboardView) => void;
  onTenantsChanged: () => void;
}) {
  const { data, error, loading, loadedAt, refresh } = usePolling(loadControlPanel, { intervalMs: POLL_INTERVAL_MS });
  // Loaded on its own, and not polled: a form being edited must not move under the user.
  const retention = usePolling(fetchRetentionSettings);
  // A change here also changes the tenants the picker offers.
  const refreshAll = React.useCallback(async () => {
    const failed = await refresh();
    onTenantsChanged();
    return failed;
  }, [refresh, onTenantsChanged]);
  const { isBusy, runAction, clearFailure, context } = useRunAction(refreshAll);

  const [name, setName] = React.useState('');
  const [adminLogin, setAdminLogin] = React.useState('');
  const [renaming, setRenaming] = React.useState<{ tenant: TenantRecord; name: string } | null>(null);
  const [suspending, setSuspending] = React.useState<TenantRecord | null>(null);
  const [deleting, setDeleting] = React.useState<TenantRecord | null>(null);

  const tenants = data?.tenants ?? [];
  const renameKey = renaming ? `tenant:${renaming.tenant.tenant_id}:rename` : '';
  const renameBusy = renaming ? isBusy(renameKey) : false;
  const closeRename = () => {
    if (renameBusy) return;
    context.clear(renameKey);
    setRenaming(null);
  };

  return (
    <ActionFailureContext.Provider value={context}>
      <TopBar
        chrome={chrome}
        onRefresh={() => {
          void refreshAll();
          void retention.refresh();
        }}
        refreshLabel="Refresh Control Panel"
        syncedAt={loadedAt}
      />
      {error && loadedAt ? <LoadFailed what="Control Panel" message={error} stale onRetry={() => void refresh()} /> : null}
      <ActionErrorBanner onDismiss={() => clearFailure()} />
      <SignOutError chrome={chrome} />
      <TenantListError chrome={chrome} />

      {renaming ? (
        <Modal closeOnBackdrop={false} dismissible={!renameBusy} onClose={closeRename} title="Rename tenant">
          <form
            onSubmit={(event) => {
              event.preventDefault();
              const tenantId = renaming.tenant.tenant_id;
              const next = renaming.name.trim();
              if (!next) return;
              void runAction(renameKey, () => renameTenant(tenantId, next), { inline: true }).then((saved) => {
                if (saved) setRenaming(null);
              });
            }}
          >
            <Field label="Name">
              {(id) => <input id={id} data-autofocus disabled={renameBusy} maxLength={64} value={renaming.name} onChange={(event) => setRenaming({ ...renaming, name: event.target.value })} />}
            </Field>
            <ActionError actionKey={renameKey} />
            <div className="button-row modal-actions">
              <button className="text-button secondary" disabled={renameBusy} onClick={closeRename} type="button">Cancel</button>
              <button className="text-button" disabled={renameBusy || !renaming.name.trim()} type="submit">Save</button>
            </div>
          </form>
        </Modal>
      ) : null}
      {suspending ? (
        <ConfirmDialog
          busy={isBusy(`tenant:${suspending.tenant_id}:suspend`)}
          confirmLabel="Suspend tenant"
          danger
          errorKey={`tenant:${suspending.tenant_id}:suspend`}
          message={
            <>
              Suspend <strong>{suspending.name}</strong>? Its users are signed out and cannot sign in, and its agents are disconnected, until it is resumed; its data
              is kept. It has {counted(suspending.user_count, 'user')} and {counted(suspending.agent_count, 'agent')}.
            </>
          }
          onCancel={() => setSuspending(null)}
          onConfirm={() => runAction(`tenant:${suspending.tenant_id}:suspend`, () => suspendTenant(suspending.tenant_id), { inline: true })}
          title="Suspend tenant"
        />
      ) : null}
      {deleting ? (
        <ConfirmDialog
          busy={isBusy(`tenant:${deleting.tenant_id}:delete`)}
          confirmLabel="Delete tenant"
          danger
          errorKey={`tenant:${deleting.tenant_id}:delete`}
          message={
            <>
              Delete tenant <strong>{deleting.name}</strong>? Everything in it is deleted with it: {counted(deleting.user_count, 'user')} and its groups, views, silences,
              maintenance windows and runbooks. This cannot be undone.
            </>
          }
          onCancel={() => setDeleting(null)}
          onConfirm={() => runAction(`tenant:${deleting.tenant_id}:delete`, () => deleteTenant(deleting.tenant_id), { inline: true })}
          title="Delete tenant"
        />
      ) : null}

      {!loadedAt && error ? <LoadFailed what="Control Panel" message={error} onRetry={() => void refresh()} /> : null}
      {!loadedAt && !error && loading ? <div className="banner">Loading Control Panel...</div> : null}

      {loadedAt ? (
        <main className="table-wrap management-wrap">
          <div className="management-header"><h1>Control Panel</h1></div>

          <div className="management-grid">
            <form
              className="form-section"
              onSubmit={(event) => {
                event.preventDefault();
                const tenantName = name.trim();
                const login = adminLogin.trim();
                if (!tenantName || !login) return;
                void runAction(
                  'tenant:create',
                  async () => {
                    const answer = await createTenant(tenantName, login);
                    onCreated(tenantName, login, answer);
                  },
                  { inline: true },
                ).then((saved) => {
                  if (!saved) return;
                  setName('');
                  setAdminLogin('');
                });
              }}
            >
              <h2>New Tenant</h2>
              <div className="field-grid with-action">
                <Field label="Tenant name">{(id) => <input id={id} autoComplete="off" maxLength={64} value={name} onChange={(event) => setName(event.target.value)} />}</Field>
                <Field label="First admin email">{(id) => <input id={id} autoComplete="off" type="email" value={adminLogin} onChange={(event) => setAdminLogin(event.target.value)} />}</Field>
                <div className="form-action">
                  <ActionButton busy={isBusy('tenant:create')} icon={<Plus size={14} />} label="Create Tenant" onClick={() => undefined} type="submit" />
                </div>
              </div>
              <p className="field-hint">The first admin&apos;s password is generated and shown once; they change it at their first sign-in.</p>
              <ActionError actionKey="tenant:create" />
            </form>
            <RetentionSection retention={retention} runAction={runAction} />
          </div>

          <h2>Tenants</h2>
          <div className="table-container">
            <table aria-label="Tenants" className="management-table">
              <thead><tr><th className="fill">Tenant</th><th>State</th><th>Agents</th><th>Users</th><th>Created</th><th>Actions</th></tr></thead>
              <tbody>{tenants.map((tenant) => {
                const blocker = deleteBlocker(tenant);
                return (
                  <tr key={tenant.tenant_id} className={tenant.suspended ? 'row-archived' : ''}>
                    <td>{tenant.name}</td>
                    <td>{tenant.suspended ? 'Suspended' : 'Active'}</td>
                    <td>{tenant.agent_count}</td>
                    <td>{tenant.user_count}</td>
                    <td>{formatUtc(tenant.created_at)}</td>
                    <td>
                      <div className="button-row">
                        <ActionButton busy={false} icon={<ExternalLink size={14} />} label="Open" onClick={() => onOpen(tenant.tenant_id, 'monitoring')} />
                        <ActionButton busy={isBusy(`tenant:${tenant.tenant_id}:rename`)} icon={<Pencil size={14} />} label="Rename" onClick={() => setRenaming({ tenant, name: tenant.name })} />
                        {tenant.global ? null : tenant.suspended ? (
                          <ActionButton
                            busy={isBusy(`tenant:${tenant.tenant_id}:resume`)}
                            icon={<Play size={14} />}
                            label="Resume"
                            onClick={() => void runAction(`tenant:${tenant.tenant_id}:resume`, () => resumeTenant(tenant.tenant_id))}
                          />
                        ) : (
                          <ActionButton busy={isBusy(`tenant:${tenant.tenant_id}:suspend`)} icon={<Pause size={14} />} label="Suspend" onClick={() => setSuspending(tenant)} />
                        )}
                        {tenant.global ? null : (
                          <span className="action-with-reason" title={blocker ?? undefined}>
                            <ActionButton
                              busy={isBusy(`tenant:${tenant.tenant_id}:delete`)}
                              danger
                              disabled={blocker !== null}
                              icon={<Trash2 size={14} />}
                              label="Delete"
                              onClick={() => setDeleting(tenant)}
                            />
                          </span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}</tbody>
            </table>
          </div>

          <h2>Agents</h2>
          {data?.errors.agents ? <LoadFailed what="agents" message={data.errors.agents} onRetry={() => void refresh()} /> : null}
          <div className="table-container">
            <table aria-label="Agents" className="management-table">
              <thead><tr><th className="fill">Agent</th><th>Tenant</th><th>State</th><th>Last seen</th><th>Actions</th></tr></thead>
              <tbody>{(data?.agents ?? []).map((agent) => (
                <tr key={agent.agent_id}>
                  <td><AgentIdentity id={agent.agent_id} name={agent.hostname} /></td>
                  <td>{agent.tenant_name}</td>
                  <td>{agentState(agent)}</td>
                  <td>{formatUtc(agent.last_seen)}</td>
                  <td>
                    <ActionButton busy={false} icon={<ExternalLink size={14} />} label="Open" onClick={() => onOpen(agent.tenant_id, 'agents')} />
                  </td>
                </tr>
              ))}</tbody>
            </table>
          </div>

          <h2>Users</h2>
          {data?.errors.users ? <LoadFailed what="users" message={data.errors.users} onRetry={() => void refresh()} /> : null}
          <div className="table-container">
            <table aria-label="Users" className="management-table">
              <thead><tr><th className="fill">User</th><th>Tenant</th><th>Level</th><th>State</th><th>Actions</th></tr></thead>
              <tbody>{(data?.users ?? []).map((user) => (
                <tr key={user.user_id} className={user.disabled ? 'row-archived' : ''}>
                  <td>{user.login}</td>
                  <td>{user.tenant_name}</td>
                  <td>{levelLabel(user.level)}</td>
                  <td>{userState(user)}</td>
                  <td>
                    <ActionButton busy={false} icon={<ExternalLink size={14} />} label="Open" onClick={() => onOpen(user.tenant_id, 'users')} />
                  </td>
                </tr>
              ))}</tbody>
            </table>
          </div>
        </main>
      ) : null}
      <AppFooter />
    </ActionFailureContext.Provider>
  );
}
