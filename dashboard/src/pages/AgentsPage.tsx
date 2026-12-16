import React from 'react';
import { Check, Pause, Play, RotateCw, Search, SlidersHorizontal, Trash2 } from 'lucide-react';
import { canManageAgent, maintenanceAction, maintenanceActionLabel } from '../agentActions';
import { deleteAgent, requestAgentStatus, restartAgentCollectors, resumeAgent, setAgentDescription, setMaintenance } from '../api';
import { ActionButton } from '../components/ActionButton';
import { AgentIdentity } from '../components/AgentIdentity';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { EnrollmentTokenPanel } from '../components/EnrollmentTokenPanel';
import { PendingEnrollments } from '../components/PendingEnrollments';
import { StatusDot } from '../components/StatusDot';
import { useNow } from '../hooks/useNow';
import type { RunAction } from '../hooks/useRunAction';
import type { DashboardAgent } from '../models';
import { hostStatusLabel } from '../status';

export function AgentsPage({
  agents,
  agentsLoad,
  canDelete,
  isBusy,
  onConfigure,
  operator,
  pending,
  pendingLoadFailed,
  showEnrollmentToken,
  showPending,
  runAction,
}: {
  agents: DashboardAgent[];
  /** Changes each time the agents load, and only then. */
  agentsLoad: unknown;
  canDelete: boolean;
  isBusy: (key: string) => boolean;
  onConfigure: (agentId: string) => void;
  operator: boolean;
  pending: DashboardAgent[];
  pendingLoadFailed: boolean;
  showEnrollmentToken: boolean;
  showPending: boolean;
  runAction: RunAction;
}) {
  const [descDrafts, setDescDrafts] = React.useState<Record<string, string>>({});
  // Agents whose description save is in flight.
  const [descSaving, setDescSaving] = React.useState<Record<string, boolean>>({});
  // Each agent's last successful save, until agent data known to be newer comes: until then that data may predate
  // the save (its refresh failed, or has not come yet). The data is newer once it shows the saved description, or
  // once the agents load again after the save settled (`load` is `agentsLoad` then), even with a description another
  // operator saved since.
  const [descAwaiting, setDescAwaiting] = React.useState<Record<string, { description: string; load: unknown }>>({});
  // The agents load on screen, for the save's callback.
  const agentsLoadRef = React.useRef(agentsLoad);
  React.useEffect(() => {
    agentsLoadRef.current = agentsLoad;
  });
  // A draft has nothing left to keep once fresh agent data shows it as the description, or comes after the save of
  // that very draft (it was not edited since): it is dropped, so the stored description, or a later change made
  // elsewhere, is not hidden behind it. Only data known to be fresh may drop it: none while the agent's save is in
  // flight or still awaited, since stale data can match a draft edited back to the old description, which the fresh
  // data would then replace.
  React.useEffect(() => {
    const confirmed = new Map<string, string>();
    for (const agent of agents) {
      const awaited = descAwaiting[agent.id];
      if (awaited && (awaited.description === agent.description || awaited.load !== agentsLoad)) {
        confirmed.set(agent.id, awaited.description);
      }
    }
    if (confirmed.size > 0) {
      setDescAwaiting((current) => {
        const next = { ...current };
        for (const id of confirmed.keys()) delete next[id];
        return next;
      });
    }
    const fresh = (agent: DashboardAgent) =>
      !descSaving[agent.id] && (descAwaiting[agent.id] === undefined || confirmed.has(agent.id));
    setDescDrafts((current) => {
      const settled = agents
        .filter(
          (agent) =>
            agent.id in current &&
            fresh(agent) &&
            (current[agent.id] === agent.description || current[agent.id] === confirmed.get(agent.id)),
        )
        .map((agent) => agent.id);
      if (settled.length === 0) return current;
      const next = { ...current };
      for (const id of settled) delete next[id];
      return next;
    });
  }, [agents, agentsLoad, descSaving, descAwaiting]);
  const saveDescription = (agentId: string, description: string) => {
    setDescSaving((current) => ({ ...current, [agentId]: true }));
    // Both updates in one callback, so they render together: never a moment with the save neither in flight nor
    // awaited.
    const settle = (saved: boolean) => {
      if (saved) setDescAwaiting((current) => ({ ...current, [agentId]: { description, load: agentsLoadRef.current } }));
      setDescSaving((current) => {
        const next = { ...current };
        delete next[agentId];
        return next;
      });
    };
    void runAction(`${agentId}:desc`, () => setAgentDescription(agentId, description)).then(settle, () => settle(false));
  };
  // Delete and entering maintenance ask first; the dialog names the agent.
  const [confirming, setConfirming] = React.useState<{ kind: 'delete' | 'maintenance'; agent: DashboardAgent } | null>(null);
  const now = useNow();
  const confirmKey = confirming ? `${confirming.agent.id}:${confirming.kind}` : '';

  return (
    <main className="table-wrap management-wrap">
      {confirming?.kind === 'delete' ? (
        <ConfirmDialog
          busy={isBusy(confirmKey)}
          confirmLabel="Delete agent"
          danger
          errorKey={confirmKey}
          message={<>Delete agent <strong>{confirming.agent.name}</strong>? Its metric history and alerts are removed and its key is revoked. This cannot be undone.</>}
          onCancel={() => setConfirming(null)}
          onConfirm={() => runAction(confirmKey, () => deleteAgent(confirming.agent.id), { inline: true })}
          title="Delete agent"
        />
      ) : null}
      {confirming?.kind === 'maintenance' ? (
        <ConfirmDialog
          busy={isBusy(confirmKey)}
          confirmLabel="Enter maintenance"
          errorKey={confirmKey}
          message={<>Put <strong>{confirming.agent.name}</strong> into maintenance? Its monitoring is paused and its active alerts are cleared until you resume it.</>}
          onCancel={() => setConfirming(null)}
          onConfirm={(reason) => runAction(confirmKey, () => setMaintenance(confirming.agent.id, reason, 0), { inline: true })}
          reasonLabel="Reason"
          title="Enter maintenance"
        />
      ) : null}
      {showEnrollmentToken ? <EnrollmentTokenPanel isBusy={isBusy} runAction={runAction} /> : null}
      {showPending ? <PendingEnrollments agents={pending} isBusy={isBusy} loadFailed={pendingLoadFailed} runAction={runAction} /> : null}
      <div className="management-header"><h1>Agent Management</h1></div>
      <div className="table-container">
        <table className="management-table">
          <thead>
            <tr>
              <th className="col-agent">Agent</th>
              <th className="fill">Description</th>
              <th>Platform</th>
              <th>State</th>
              <th>Last Seen</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {agents.map((agent) => {
              const descValue = descDrafts[agent.id] ?? agent.description;
              const manageable = operator && canManageAgent(agent);
              const maintenanceCommand = maintenanceAction(agent);
              return (
                <tr key={agent.id}>
                  <td><AgentIdentity id={agent.id} name={agent.name} secondary={`${agent.ipAddress || 'IP unknown'} / ${agent.id}`} /></td>
                  <td>
                    <div className="inline-field">
                      <input
                        aria-label={`Description of ${agent.name || agent.id}`}
                        disabled={!operator}
                        placeholder="Description…"
                        value={descValue}
                        onChange={(event) => setDescDrafts((current) => ({ ...current, [agent.id]: event.target.value }))}
                      />
                      <ActionButton
                        busy={isBusy(`${agent.id}:desc`)}
                        disabled={!operator || descValue === agent.description}
                        icon={<Check size={14} />}
                        label="Set"
                        onClick={() => saveDescription(agent.id, descValue)}
                      />
                    </div>
                  </td>
                  <td>{agent.platform}</td>
                  <td><StatusDot color={agent.status} label={hostStatusLabel(agent)} /></td>
                  <td className="uptime">{agent.lastSeen > 0 ? `${Math.max(0, Math.floor((now - agent.lastSeen) / 60000))}m` : 'never'}</td>
                  <td>
                    <div className="button-row command-buttons">
                      <ActionButton busy={isBusy(`${agent.id}:${maintenanceCommand}`)} disabled={!manageable} icon={agent.maintenance ? <Play size={14} /> : <Pause size={14} />} label={maintenanceActionLabel(agent)} onClick={() => (agent.maintenance ? void runAction(`${agent.id}:${maintenanceCommand}`, () => resumeAgent(agent.id)) : setConfirming({ kind: 'maintenance', agent }))} />
                      <ActionButton busy={isBusy(`${agent.id}:restart`)} disabled={!manageable} icon={<RotateCw size={14} />} label="Restart" onClick={() => runAction(`${agent.id}:restart`, () => restartAgentCollectors(agent.id))} />
                      <ActionButton busy={isBusy(`${agent.id}:status`)} disabled={!manageable} icon={<Search size={14} />} label="Status" onClick={() => runAction(`${agent.id}:status`, () => requestAgentStatus(agent.id))} />
                      <ActionButton
                        busy={isBusy(`${agent.id}:configure`)}
                        disabled={!manageable}
                        icon={<SlidersHorizontal size={14} />}
                        label="Configure"
                        onClick={() => onConfigure(agent.id)}
                      />
                      {canDelete ? <ActionButton busy={isBusy(`${agent.id}:delete`)} danger disabled={!manageable} icon={<Trash2 size={14} />} label="Delete" onClick={() => setConfirming({ kind: 'delete', agent })} /> : null}
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </main>
  );
}

