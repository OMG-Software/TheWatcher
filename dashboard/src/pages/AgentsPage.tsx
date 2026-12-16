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
                        onClick={() =>
                          // Once saved (and refreshed) the server's value is shown again, so a later change made
                          // elsewhere is not hidden behind this draft. A draft edited during the save is kept.
                          void runAction(`${agent.id}:desc`, () => setAgentDescription(agent.id, descValue)).then((saved) => {
                            if (!saved) return;
                            setDescDrafts((current) => {
                              if (current[agent.id] !== descValue) return current;
                              const next = { ...current };
                              delete next[agent.id];
                              return next;
                            });
                          })
                        }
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

