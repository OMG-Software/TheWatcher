import React from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { createRunbook, deleteRunbook, fetchIndicatorKinds, fetchRunbooks } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { Field } from '../components/Field';
import { LoadFailed } from '../components/LoadFailed';
import { StatusDot } from '../components/StatusDot';
import { usePolling } from '../hooks/usePolling';
import type { RunAction } from '../hooks/useRunAction';
import type { DashboardAgent } from '../models';
import { safeRunbookUrl } from '../uiLogic';

/**
 * Runbook links. An alert on an agent gets the most specific link: the agent's
 * own runbook before a global one, and within each the exact indicator, then
 * its kind ("disk" for "disk:/"), then "*". Only admins add tenant-wide ones.
 */
export function RunbooksPage({
  agents = [],
  canWriteGeneric = true,
  isBusy = () => false,
  runAction,
}: {
  agents?: DashboardAgent[];
  canWriteGeneric?: boolean;
  isBusy?: (key: string) => boolean;
  runAction: RunAction;
}) {
  const [agentId, setAgentId] = React.useState('');
  const [indicator, setIndicator] = React.useState('*');
  const [status, setStatus] = React.useState<'yellow' | 'amber' | 'red'>('red');
  const [url, setUrl] = React.useState('');
  const [notes, setNotes] = React.useState('');

  const { data, error, loading, refresh } = usePolling(fetchRunbooks);
  const runbooks = data ?? [];
  const kinds = usePolling(fetchIndicatorKinds).data ?? [];
  // Only admins may write a runbook that is not tied to one agent, so an operator with no agent has nothing to write one for.
  const noAgentToChoose = !canWriteGeneric && agents.length === 0;
  const selectedAgent = agentId || (canWriteGeneric ? '' : (agents[0]?.id ?? ''));
  const agentName = (id: string) => (id === '' ? 'All agents' : (agents.find((a) => a.id === id)?.name || id));

  return (
    <main className="table-wrap management-wrap">
      <div className="management-header"><h1>Runbooks</h1></div>
      <form
        className="form-section page-form"
        onSubmit={(event) => {
          event.preventDefault();
          if (noAgentToChoose) return;
          void runAction('runbook:create', () => createRunbook(indicator, status, url, notes, selectedAgent).then(() => undefined), { inline: true }).then(async (saved) => {
            if (!saved) return; // keep the form as typed
            setUrl('');
            setNotes('');
            setIndicator('*');
            await refresh();
          });
        }}
      >
        <h2>New Runbook</h2>
        {/* The URL starts the second row, level with the notes and the button. */}
        <div className="field-grid">
          <Field
            help={noAgentToChoose ? 'Runbooks for one agent can be added once the tenant has an approved agent. A runbook for every agent needs an admin.' : undefined}
            label="Agent"
          >
            {(id) => (
              <select disabled={noAgentToChoose} id={id} value={selectedAgent} onChange={(e) => setAgentId(e.target.value)}>
                {canWriteGeneric ? <option value="">All agents</option> : null}
                {agents.map((a) => (
                  <option key={a.id} value={a.id}>{a.name || a.id}</option>
                ))}
              </select>
            )}
          </Field>
          <Field help="An indicator name such as disk:/data, a kind such as disk, or * for any indicator." label="Indicator">
            {(id) => (
              <>
                <input id={id} list="runbook-indicators" placeholder="cpu" value={indicator} onChange={(e) => setIndicator(e.target.value)} />
                <datalist id="runbook-indicators">
                  <option value="*" />
                  {kinds.map((kind) => <option key={kind.name} value={kind.name} />)}
                </datalist>
              </>
            )}
          </Field>
          <Field label="Status">
            {(id) => (
              <select id={id} value={status} onChange={(e) => setStatus(e.target.value as 'yellow' | 'amber' | 'red')}>
                <option value="yellow">Yellow</option>
                <option value="amber">Amber</option>
                <option value="red">Red</option>
              </select>
            )}
          </Field>
          <Field className="span-2 row-start" label="Runbook URL">
            {(id) => <input id={id} placeholder="https://wiki.example.com/runbook" type="url" value={url} onChange={(e) => setUrl(e.target.value)} />}
          </Field>
          <Field label="Notes">{(id) => <input id={id} placeholder="Optional notes" value={notes} onChange={(e) => setNotes(e.target.value)} />}</Field>
          <div className="form-action">
            <button className="text-button" type="submit" disabled={noAgentToChoose || !url || isBusy('runbook:create')}>
              <Plus size={14} /> Add Runbook
            </button>
          </div>
        </div>
        <ActionError actionKey="runbook:create" />
      </form>
      {error ? <LoadFailed what="runbooks" message={error} stale={data !== null} onRetry={() => void refresh()} /> : null}
      <div className="table-container">
        <table className="management-table">
          <thead><tr><th className="col-agent">Agent</th><th>Indicator</th><th>Status</th><th className="fill">URL</th><th>Notes</th><th>Created by</th><th>Actions</th></tr></thead>
          <tbody>
            {loading ? (
              <tr><td colSpan={7} className="uptime">Loading runbooks...</td></tr>
            ) : runbooks.length === 0 && !error ? (
              <tr><td colSpan={7} className="uptime">No runbooks configured.</td></tr>
            ) : runbooks.map((rb) => (
              <tr key={rb.runbook_id}>
                <td className="wrap">{agentName(rb.agent_id)}</td>
                <td className="wrap">{rb.indicator}</td>
                <td><StatusDot color={rb.status} label={rb.status} /></td>
                <td className="wrap">
                  {safeRunbookUrl(rb.url) ? <a href={safeRunbookUrl(rb.url) as string} target="_blank" rel="noopener noreferrer">{rb.url}</a> : rb.url}
                </td>
                <td className="wrap">{rb.notes}</td>
                <td className="uptime">{rb.created_by}</td>
                <td>
                  {/* The server lets only an admin delete a runbook for all agents, as it does for writing one. */}
                  {rb.agent_id !== '' || canWriteGeneric ? (
                    <ActionButton
                      busy={isBusy(`runbook:delete:${rb.runbook_id}`)}
                      danger
                      icon={<Trash2 size={14} />}
                      label="Delete"
                      onClick={() => void runAction(`runbook:delete:${rb.runbook_id}`, () => deleteRunbook(rb.runbook_id)).then((deleted) => deleted ? refresh() : undefined)}
                    />
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </main>
  );
}

