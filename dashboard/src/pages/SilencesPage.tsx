import React from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { createSilence, deleteSilence, fetchIndicatorKinds } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { Field, NumberField } from '../components/Field';
import { LoadFailed } from '../components/LoadFailed';
import { usePolling } from '../hooks/usePolling';
import { useNow } from '../hooks/useNow';
import type { RunAction } from '../hooks/useRunAction';
import type { DashboardAgent, SilenceRecord } from '../models';

export function SilencesPage({
  agents,
  global,
  isBusy,
  loadFailed = false,
  operator,
  runAction,
  silences,
}: {
  agents: DashboardAgent[];
  global: boolean;
  isBusy: (key: string) => boolean;
  loadFailed?: boolean;
  operator: boolean;
  runAction: RunAction;
  silences: SilenceRecord[];
}) {
  const [agentChoice, setAgentId] = React.useState('*');
  // A group user cannot target "all agents", so fall back to their first agent.
  const agentId = !global && agentChoice === '*' && agents.length > 0 ? agents[0].id : agentChoice;
  const [indicator, setIndicator] = React.useState('*');
  const [qualifier, setQualifier] = React.useState('');
  // The indicator names come from the server, which is what raises the alerts.
  const kinds = usePolling(fetchIndicatorKinds);
  const kindList = kinds.data ?? [];
  const selectedKind = kindList.find((kind) => kind.name === indicator);
  const [reason, setReason] = React.useState('');
  const [hours, setHours] = React.useState(1);
  const now = useNow();

  return (
    <main className="table-wrap management-wrap">
      <div className="management-header"><h1>Silence Rules</h1></div>
      {operator ? (
        <form
          className="form-section page-form"
          onSubmit={(event) => {
            event.preventDefault();
            const untilMs = Date.now() + hours * 3_600_000;
            void runAction('silence:create', () => createSilence(agentId, qualifier.trim() && selectedKind?.qualifier ? `${indicator}:${qualifier.trim()}` : indicator, reason, untilMs), { inline: true }).then((saved) => {
              // Keep what the user typed when the save failed.
              if (saved) setReason('');
            });
          }}
        >
          <h2>New Silence Rule</h2>
          {/* Duration starts the second row, so the mount point box, when the indicator has one, does not move it. */}
          <div className="field-grid">
            <Field label="Agent">
              {(id) => (
                <select id={id} value={agentId} onChange={(e) => setAgentId(e.target.value)}>
                  {global ? <option value="*">All agents</option> : null}
                  {agents.map((a) => (
                    <option key={a.id} value={a.id}>{a.name || a.id}</option>
                  ))}
                </select>
              )}
            </Field>
            <Field label="Indicator">
              {(id) => (
                <select id={id} value={indicator} onChange={(e) => { setIndicator(e.target.value); setQualifier(''); }}>
                  <option value="*">All indicators</option>
                  {kindList.map((kind) => (
                    <option key={kind.name} value={kind.name}>{kind.name}</option>
                  ))}
                </select>
              )}
            </Field>
            {selectedKind?.qualifier ? (
              <Field label={`${selectedKind.qualifier.charAt(0).toUpperCase()}${selectedKind.qualifier.slice(1)} (optional, blank for all)`}>
                {(id) => <input id={id} value={qualifier} onChange={(e) => setQualifier(e.target.value)} />}
              </Field>
            ) : null}
            <NumberField className="row-start" label="Duration (hours)" max={168} min={1} value={hours} onChange={setHours} />
            <Field className="span-2" label="Reason">
              {(id) => <input id={id} placeholder="Planned maintenance…" value={reason} onChange={(e) => setReason(e.target.value)} />}
            </Field>
            <div className="form-action">
              <button className="text-button" disabled={isBusy('silence:create')} type="submit">
                <Plus size={14} /> Add Silence Rule
              </button>
            </div>
          </div>
          {kinds.error ? <LoadFailed what="indicator names" message={kinds.error} onRetry={() => void kinds.refresh()} stale={kinds.data !== null} /> : null}
          <ActionError actionKey="silence:create" />
        </form>
      ) : null}
      <div className="table-container">
        <table className="management-table">
          <thead>
            <tr>
              <th className="col-agent">Agent</th>
              <th>Indicator</th>
              <th className="fill">Reason</th>
              <th>Expires</th>
              <th>Created by</th>
              {operator ? <th>Delete</th> : null}
            </tr>
          </thead>
          <tbody>
            {silences.length === 0 && !loadFailed ? (
              <tr><td colSpan={operator ? 6 : 5} className="uptime">No active silence rules.</td></tr>
            ) : null}
            {silences.map((s) => {
              const agent = agents.find((a) => a.id === s.agent_id);
              const expired = s.until_ms <= now;
              return (
                <tr key={s.silence_id} className={expired ? 'row-muted' : ''}>
                  <td className="wrap">{s.agent_id === '*' ? 'All agents' : (agent?.name || s.agent_id)}</td>
                  <td className="wrap">{s.indicator === '*' ? 'All indicators' : s.indicator}</td>
                  <td className="wrap">{s.reason}</td>
                  <td>{new Date(s.until_ms).toLocaleString()}{expired ? ' (expired)' : ''}</td>
                  <td>{s.created_by}</td>
                  {operator ? (
                    <td>
                      <ActionButton
                        busy={isBusy(`silence:delete:${s.silence_id}`)}
                        danger
                        icon={<Trash2 size={14} />}
                        label="Delete"
                        onClick={() => runAction(`silence:delete:${s.silence_id}`, () => deleteSilence(s.silence_id))}
                      />
                    </td>
                  ) : null}
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </main>
  );
}

