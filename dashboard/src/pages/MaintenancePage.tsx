import React from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { createMaintenanceWindow, deleteMaintenanceWindow } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { Field, NumberField } from '../components/Field';
import { AgentIdentity } from '../components/AgentIdentity';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { useNow } from '../hooks/useNow';
import type { RunAction } from '../hooks/useRunAction';
import type { DashboardAgent, MaintenanceWindowRecord } from '../models';

export function MaintenancePage({
  agents,
  isBusy,
  global,
  loadFailed = false,
  operator,
  runAction,
  windows,
}: {
  agents: DashboardAgent[];
  isBusy: (key: string) => boolean;
  global: boolean;
  loadFailed?: boolean;
  operator: boolean;
  runAction: RunAction;
  windows: MaintenanceWindowRecord[];
}) {
  const [agentChoice, setAgentId] = React.useState('*');
  // A group user cannot target "all agents", so fall back to their first agent.
  const agentId = !global && agentChoice === '*' && agents.length > 0 ? agents[0].id : agentChoice;
  const [reason, setReason] = React.useState('');
  const [startDate, setStartDate] = React.useState('');
  const [startTime, setStartTime] = React.useState('00:00');
  const [durationHours, setDurationHours] = React.useState(1);

  const [deleting, setDeleting] = React.useState<MaintenanceWindowRecord | null>(null);
  const now = useNow();
  const deleteKey = deleting ? `mw:delete:${deleting.window_id}` : '';

  const fmt = (ms: number) => new Date(ms).toLocaleString();

  return (
    <main className="table-wrap management-wrap">
      {deleting ? (
        <ConfirmDialog
          busy={isBusy(deleteKey)}
          confirmLabel="Delete window"
          danger
          errorKey={deleteKey}
          message={<>Delete the maintenance window for <strong>{deleting.agent_id === '*' ? 'all agents' : (agents.find((a) => a.id === deleting.agent_id)?.name ?? deleting.agent_id)}</strong> ({fmt(deleting.start_ms)} to {fmt(deleting.end_ms)})? Alerts are no longer suppressed for that time.</>}
          onCancel={() => setDeleting(null)}
          onConfirm={() => runAction(deleteKey, () => deleteMaintenanceWindow(deleting.window_id), { inline: true })}
          title="Delete maintenance window"
        />
      ) : null}
      <div className="management-header"><h1>Maintenance Windows</h1></div>
      {operator ? (
        <form
          className="form-section page-form"
          onSubmit={(event) => {
            event.preventDefault();
            if (!startDate) return;
            const startMs = new Date(`${startDate}T${startTime}`).getTime();
            const endMs = startMs + durationHours * 3600_000;
            if (Number.isNaN(startMs) || endMs <= startMs) return;
            void runAction('mw:create', () => createMaintenanceWindow(agentId, startMs, endMs, reason), { inline: true }).then((saved) => {
              // Keep what the user typed when the save failed.
              if (saved) setReason('');
            });
          }}
        >
          <h2>New Maintenance Window</h2>
          <div className="field-grid">
            <Field label="Agent">
              {(id) => (
                <select id={id} value={agentId} onChange={(event) => setAgentId(event.target.value)}>
                  {global ? <option value="*">All agents</option> : null}
                  {agents.map((a) => <option key={a.id} value={a.id}>{a.name || a.id}</option>)}
                </select>
              )}
            </Field>
            <Field label="Start date">{(id) => <input id={id} required type="date" value={startDate} onChange={(event) => setStartDate(event.target.value)} />}</Field>
            <Field label="Start time">{(id) => <input id={id} type="time" value={startTime} onChange={(event) => setStartTime(event.target.value)} />}</Field>
            <NumberField label="Duration (hours)" min={1} value={durationHours} onChange={(hours) => setDurationHours(Math.max(1, hours))} />
            <Field className="span-2 row-start" label="Reason">
              {(id) => <input id={id} placeholder="Disk replacement…" value={reason} onChange={(event) => setReason(event.target.value)} />}
            </Field>
            <div className="form-action">
              <ActionButton busy={isBusy('mw:create')} disabled={!operator} icon={<Plus size={14} />} label="Schedule" onClick={() => undefined} type="submit" />
            </div>
          </div>
          <ActionError actionKey="mw:create" />
        </form>
      ) : null}
      <div className="table-container">
        <table className="management-table">
          <thead>
            <tr>
              <th className="col-agent">Agent</th>
              <th>Start</th>
              <th>End</th>
              <th className="fill">Reason</th>
              <th>Created by</th>
              <th>Delete</th>
            </tr>
          </thead>
          <tbody>
            {windows.length === 0 && !loadFailed ? (
              <tr><td colSpan={6} className="uptime">No maintenance windows scheduled.</td></tr>
            ) : null}
            {windows.map((w) => {
              const agent = agents.find((a) => a.id === w.agent_id);
              const active = w.start_ms <= now && w.end_ms > now;
              return (
                <tr key={w.window_id} className={active ? 'maint-active' : ''}>
                  <td>{w.agent_id === '*' ? <em>All agents</em> : <AgentIdentity id={w.agent_id} name={agent?.name ?? w.agent_id} />}</td>
                  <td className="uptime">{fmt(w.start_ms)}</td>
                  <td className="uptime">{fmt(w.end_ms)}</td>
                  <td className="wrap">{w.reason}</td>
                  <td>{w.created_by}</td>
                  <td>
                    <ActionButton
                      busy={isBusy(`mw:delete:${w.window_id}`)}
                      danger
                      disabled={!operator}
                      icon={<Trash2 size={14} />}
                      label="Delete"
                      onClick={() => setDeleting(w)}
                    />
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

