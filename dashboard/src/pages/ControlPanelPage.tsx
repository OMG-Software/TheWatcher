import React from 'react';
import { ExternalLink, Pause, Pencil, Play, Plus, Trash2 } from 'lucide-react';
import { createTenant, deleteTenant, errorMessage, fetchControlAgents, fetchControlUsers, fetchTenants, renameTenant, resumeTenant, suspendTenant } from '../api';
import { ActionError, ActionErrorBanner } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { AgentIdentity } from '../components/AgentIdentity';
import { AppFooter } from '../components/AppFooter';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Field } from '../components/Field';
import { LoadFailed } from '../components/LoadFailed';
import { Modal } from '../components/Modal';
import { SignOutError, TopBar, type Chrome } from '../components/TopBar';
import { usePolling } from '../hooks/usePolling';
import { ActionFailureContext, useRunAction } from '../hooks/useRunAction';
import type { ControlAgentRecord, ControlUserRecord, TenantRecord } from '../models';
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
 * resumes and deletes tenants, and lists every agent and user with its tenant. A record is changed by
 * opening it in its tenant (`onOpen`), where the usual pages act on it: there are no cross-tenant actions here.
 */
export function ControlPanelPage({ chrome, onOpen, onTenantsChanged }: { chrome: Chrome; onOpen: (tenantId: number, view: DashboardView) => void; onTenantsChanged: () => void }) {
  const { data, error, loading, loadedAt, refresh } = usePolling(loadControlPanel, { intervalMs: POLL_INTERVAL_MS });
  // A change here also changes the tenants the picker offers.
  const refreshAll = React.useCallback(async () => {
    const failed = await refresh();
    onTenantsChanged();
    return failed;
  }, [refresh, onTenantsChanged]);
  const { isBusy, runAction, clearFailure, context } = useRunAction(refreshAll);

  const [name, setName] = React.useState('');
  const [adminLogin, setAdminLogin] = React.useState('');
  const [created, setCreated] = React.useState<{ name: string; login: string; password: string } | null>(null);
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
      <TopBar chrome={chrome} onRefresh={() => void refresh()} refreshLabel="Refresh Control Panel" syncedAt={loadedAt} />
      {error && loadedAt ? <LoadFailed what="Control Panel" message={error} stale onRetry={() => void refresh()} /> : null}
      <ActionErrorBanner onDismiss={() => clearFailure()} />
      <SignOutError chrome={chrome} />

      {created ? (
        <Modal closeOnBackdrop={false} onClose={() => setCreated(null)} title="Tenant created">
          <p>
            Tenant <strong>{created.name}</strong> was created. Its first admin signs in as <strong>{created.login}</strong> with this password:
          </p>
          <p>
            <code className="generated-password">{created.password}</code>
          </p>
          <p className="field-hint">It is shown only now and is not stored anywhere you can read it again. They must change it at their first sign-in.</p>
          <div className="button-row modal-actions">
            <button className="text-button" data-autofocus onClick={() => setCreated(null)} type="button">Done</button>
          </div>
        </Modal>
      ) : null}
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
                    setCreated({ name: tenantName, login, password: answer.admin_password });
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
