import React from 'react';
import { Check, Search, SlidersHorizontal, Trash2, X } from 'lucide-react';
import { createView, deleteView, updateView } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { CheckField, Field } from '../components/Field';
import { ActionFailureContext, type RunAction } from '../hooks/useRunAction';
import type { DashboardAgent, SessionInfo, ViewRecord } from '../models';

export function ViewsPage({
  agents,
  isBusy,
  loadFailed = false,
  operator,
  runAction,
  session,
  views,
  onOpenView,
}: {
  agents: DashboardAgent[];
  isBusy: (key: string) => boolean;
  loadFailed?: boolean;
  operator: boolean;
  runAction: RunAction;
  session: SessionInfo;
  views: ViewRecord[];
  onOpenView: (viewId: number) => void;
}) {
  const { clear } = React.useContext(ActionFailureContext);
  const [newName, setNewName] = React.useState('');
  const [newPublic, setNewPublic] = React.useState(false);
  const [newAgentIds, setNewAgentIds] = React.useState<string[]>([]);
  const [editId, setEditId] = React.useState<number | null>(null);
  const [editName, setEditName] = React.useState('');
  const [editPublic, setEditPublic] = React.useState(false);
  const [editAgentIds, setEditAgentIds] = React.useState<string[]>([]);
  const [deleting, setDeleting] = React.useState<ViewRecord | null>(null);

  const startEdit = (v: ViewRecord) => {
    if (editId !== null) clear(`view:save:${editId}`); // the editor being replaced takes its old failure with it
    setEditId(v.view_id);
    setEditName(v.name);
    setEditPublic(v.is_public);
    setEditAgentIds([...v.agent_ids]);
  };

  // Mirrors the server rule: the owner edits and deletes their view at any level (a viewer may own one
  // made while they were an operator); an operator or admin also edits and deletes a public view of the
  // tenant. Only an operator or admin may make a private view public. Ownership is the user id, as on
  // the server: a login can be reused by a later account.
  const canEdit = (v: ViewRecord) => v.owner_user_id === session.user_id || (operator && v.is_public);

  return (
    <main className="table-wrap management-wrap">
      {deleting ? (
        <ConfirmDialog
          busy={isBusy(`view:delete:${deleting.view_id}`)}
          confirmLabel="Delete view"
          danger
          errorKey={`view:delete:${deleting.view_id}`}
          message={<>Delete view <strong>{deleting.name}</strong>? Anyone using it loses it. The agents in it are not affected.</>}
          onCancel={() => setDeleting(null)}
          onConfirm={() => runAction(`view:delete:${deleting.view_id}`, () => deleteView(deleting.view_id), { inline: true })}
          title="Delete view"
        />
      ) : null}
      <div className="management-header"><h1>Views</h1></div>

      {operator ? (
        <form
          className="form-section page-form"
          onSubmit={(e) => {
            e.preventDefault();
            void runAction('view:create', () => createView(newName, newAgentIds, newPublic).then(() => {}), { inline: true }).then((saved) => {
              if (!saved) return;
              setNewName('');
              setNewPublic(false);
              setNewAgentIds([]);
            });
          }}
        >
          <h2>New View</h2>
          <ViewFields
            agentIds={newAgentIds}
            agents={agents}
            isPublic={newPublic}
            name={newName}
            nameRequired
            onAgentIds={setNewAgentIds}
            onName={setNewName}
            onPublic={setNewPublic}
          >
            <button className="text-button" type="submit" disabled={isBusy('view:create') || !newName}>
              {isBusy('view:create') ? '...' : 'Create View'}
            </button>
          </ViewFields>
          <ActionError actionKey="view:create" />
        </form>
      ) : null}

      <div className="table-container">
        <table className="management-table">
          <thead>
            <tr>
              <th className="fill">Name</th>
              <th>Owner</th>
              <th>Agents</th>
              <th>Visibility</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {views.map((v) =>
              editId === v.view_id ? (
                // The editor spans the row and lays out like the New View form above.
                <tr className="editing-row" key={v.view_id}>
                  <td className="wrap" colSpan={6}>
                    <ViewFields
                      agentIds={editAgentIds}
                      agents={agents}
                      isPublic={editPublic}
                      name={editName}
                      onAgentIds={setEditAgentIds}
                      onName={setEditName}
                      onPublic={setEditPublic}
                      publicLocked={!operator && !v.is_public}
                    >
                      <ActionButton busy={isBusy(`view:save:${v.view_id}`)} label="Save" icon={<Check size={14} />}
                        onClick={() => void runAction(`view:save:${v.view_id}`, () => updateView(v.view_id, editName, editAgentIds, editPublic).then(() => {}), { inline: true }).then((saved) => {
                          // Stay in the editor with the changes when the save failed.
                          if (saved) setEditId(null);
                        })} />
                      <ActionButton busy={false} disabled={isBusy(`view:save:${v.view_id}`)} label="Cancel" icon={<X size={14} />} onClick={() => { clear(`view:save:${v.view_id}`); setEditId(null); }} />
                    </ViewFields>
                    <ActionError actionKey={`view:save:${v.view_id}`} />
                  </td>
                </tr>
              ) : (
                <tr key={v.view_id}>
                  <td className="wrap"><strong>{v.name}</strong></td>
                  <td>{v.owner_login}</td>
                  <td>{v.agent_ids.length} agent{v.agent_ids.length !== 1 ? 's' : ''}</td>
                  <td>{v.is_public ? 'Public' : 'Private'}</td>
                  <td className="uptime">{new Date(v.created_at).toLocaleDateString()}</td>
                  <td>
                    <div className="button-row">
                      <ActionButton busy={false} label="Open" icon={<Search size={14} />} onClick={() => onOpenView(v.view_id)} />
                      {canEdit(v) ? <ActionButton busy={false} label="Edit" icon={<SlidersHorizontal size={14} />} onClick={() => startEdit(v)} /> : null}
                      {canEdit(v) ? (
                        <ActionButton busy={isBusy(`view:delete:${v.view_id}`)} danger label="Delete"
                          icon={<Trash2 size={14} />}
                          onClick={() => setDeleting(v)} />
                      ) : null}
                    </div>
                  </td>
                </tr>
              ),
            )}
            {views.length === 0 && !loadFailed ? (
              <tr><td colSpan={6} className="empty-row">{operator ? 'No views yet. Create one above.' : 'No views yet.'}</td></tr>
            ) : null}
          </tbody>
        </table>
      </div>
    </main>
  );
}

/** The fields of a view, shared by the New View form and the in-row editor so the two line up alike. */
function ViewFields({
  agentIds,
  agents,
  children,
  isPublic,
  name,
  nameRequired = false,
  onAgentIds,
  onName,
  onPublic,
  publicLocked = false,
}: {
  agentIds: string[];
  agents: DashboardAgent[];
  /** The form's buttons, level with the agent list. */
  children: React.ReactNode;
  isPublic: boolean;
  name: string;
  nameRequired?: boolean;
  onAgentIds: (ids: string[]) => void;
  onName: (name: string) => void;
  onPublic: (isPublic: boolean) => void;
  /** The caller may not make this view public: a viewer editing their private view. */
  publicLocked?: boolean;
}) {
  return (
    <div className="field-grid">
      <Field label="Name">{(id) => <input id={id} placeholder="View name" required={nameRequired} value={name} onChange={(e) => onName(e.target.value)} />}</Field>
      <CheckField
        caption="Visibility"
        checked={isPublic}
        disabled={publicLocked}
        help={publicLocked ? 'Only an operator or admin can make a view public.' : undefined}
        label="Public (whole tenant)"
        onChange={onPublic}
      />
      <Field className="span-2 row-start" label="Agents">
        {(id) => (
          <select id={id} multiple size={Math.max(2, Math.min(agents.length, 6))} value={agentIds} onChange={(e) => onAgentIds(Array.from(e.target.selectedOptions, (o) => o.value))}>
            {agents.map((a) => <option key={a.id} value={a.id}>{a.name}</option>)}
          </select>
        )}
      </Field>
      <div className="form-action">{children}</div>
    </div>
  );
}

