import React from 'react';
import { Check, Search, SlidersHorizontal, Trash2, X } from 'lucide-react';
import { createView, deleteView, updateView } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { CheckField, Field } from '../components/Field';
import { ActionFailureContext, type RunAction } from '../hooks/useRunAction';
import type { DashboardAgent, GroupRecord, SessionInfo, ViewRecord } from '../models';
import { isGlobal } from '../permissions';

export function ViewsPage({
  agents,
  isBusy,
  loadFailed = false,
  operator,
  runAction,
  session,
  views,
  onOpenView,
  groups,
}: {
  agents: DashboardAgent[];
  isBusy: (key: string) => boolean;
  loadFailed?: boolean;
  operator: boolean;
  runAction: RunAction;
  session: SessionInfo;
  views: ViewRecord[];
  onOpenView: (viewId: number) => void;
  groups: GroupRecord[];
}) {
  const { clear } = React.useContext(ActionFailureContext);
  const [newName, setNewName] = React.useState('');
  const [newPublic, setNewPublic] = React.useState(false);
  const [newGroupChoice, setNewGroupId] = React.useState<number>(groups[0]?.group_id ?? 0);
  const [newAgentIds, setNewAgentIds] = React.useState<string[]>([]);
  const [editId, setEditId] = React.useState<number | null>(null);
  const [editName, setEditName] = React.useState('');
  const [editPublic, setEditPublic] = React.useState(false);
  const [editGroupChoice, setEditGroupId] = React.useState(0);
  const [editAgentIds, setEditAgentIds] = React.useState<string[]>([]);
  const globalAccount = isGlobal(session.role);
  const [deleting, setDeleting] = React.useState<ViewRecord | null>(null);

  // A group user must pick one of their groups, so fall back to the first when the choice is gone.
  const fallbackGroup = (choice: number) => (!globalAccount && groups.length > 0 && !groups.some((group) => group.group_id === choice) ? groups[0].group_id : choice);
  const newGroupId = fallbackGroup(newGroupChoice);
  // An edited view keeps its own group: a group user may leave a legacy ungrouped view ungrouped, but the dialog
  // never moves a view out of its group.
  const editGroupId = editGroupChoice;

  const startEdit = (v: ViewRecord) => {
    if (editId !== null) clear(`view:save:${editId}`); // the editor being replaced takes its old failure with it
    setEditId(v.view_id);
    setEditName(v.name);
    setEditPublic(v.is_public);
    setEditGroupId(v.group_id);
    setEditAgentIds([...v.agent_ids]);
  };

  // Mirrors the server rule: global operators edit any view; group users edit
  // views they own and views of a group they belong to (the groups list is
  // already limited to their own groups).
  const canEdit = (v: ViewRecord) =>
    operator &&
    (isGlobal(session.role) || v.owner_username === session.username || (v.group_id > 0 && groups.some((group) => group.group_id === v.group_id)));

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
            void runAction('view:create', () => createView(newName, newAgentIds, newPublic, newGroupId).then(() => {}), { inline: true }).then((saved) => {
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
            groupId={newGroupId}
            groupOptions={
              <>
                {globalAccount ? <option value={0}>No group</option> : null}
                {groups.map((group) => <option key={group.group_id} value={group.group_id}>{group.name}</option>)}
              </>
            }
            isPublic={newPublic}
            name={newName}
            nameRequired
            onAgentIds={setNewAgentIds}
            onGroupId={setNewGroupId}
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
              <th>Group</th>
              <th>Created</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {views.map((v) =>
              editId === v.view_id ? (
                // The editor spans the row and lays out like the New View form above.
                <tr className="editing-row" key={v.view_id}>
                  <td className="wrap" colSpan={7}>
                    <ViewFields
                      agentIds={editAgentIds}
                      agents={agents}
                      groupId={editGroupId}
                      groupOptions={
                        <>
                          {/* A group user may keep a legacy ungrouped view ungrouped, but cannot move a view out of its group. */}
                          {globalAccount || editGroupId === 0 ? <option value={0}>{globalAccount ? 'No group' : 'Keep ungrouped'}</option> : null}
                          {groups.map((group) => <option key={group.group_id} value={group.group_id}>{group.name}</option>)}
                        </>
                      }
                      isPublic={editPublic}
                      name={editName}
                      onAgentIds={setEditAgentIds}
                      onGroupId={setEditGroupId}
                      onName={setEditName}
                      onPublic={setEditPublic}
                    >
                      <ActionButton busy={isBusy(`view:save:${v.view_id}`)} label="Save" icon={<Check size={14} />}
                        onClick={() => void runAction(`view:save:${v.view_id}`, () => updateView(v.view_id, editName, editAgentIds, editPublic, editGroupId).then(() => {}), { inline: true }).then((saved) => {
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
                  <td>{v.owner_username}</td>
                  <td>{v.agent_ids.length} agent{v.agent_ids.length !== 1 ? 's' : ''}</td>
                  <td>{v.is_public ? 'Public' : 'Private'}</td>
                  <td>{groups.find((group) => group.group_id === v.group_id)?.name ?? 'No group'}</td>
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
              <tr><td colSpan={7} className="empty-row">{operator ? 'No views yet. Create one above.' : 'No views yet.'}</td></tr>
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
  groupId,
  groupOptions,
  isPublic,
  name,
  nameRequired = false,
  onAgentIds,
  onGroupId,
  onName,
  onPublic,
}: {
  agentIds: string[];
  agents: DashboardAgent[];
  /** The form's buttons, level with the agent list. */
  children: React.ReactNode;
  groupId: number;
  groupOptions: React.ReactNode;
  isPublic: boolean;
  name: string;
  nameRequired?: boolean;
  onAgentIds: (ids: string[]) => void;
  onGroupId: (id: number) => void;
  onName: (name: string) => void;
  onPublic: (isPublic: boolean) => void;
}) {
  return (
    <div className="field-grid">
      <Field label="Name">{(id) => <input id={id} placeholder="View name" required={nameRequired} value={name} onChange={(e) => onName(e.target.value)} />}</Field>
      <Field label="Group">
        {(id) => (
          <select id={id} value={groupId} onChange={(e) => onGroupId(Number(e.target.value))}>
            {groupOptions}
          </select>
        )}
      </Field>
      <CheckField caption="Visibility" checked={isPublic} label="Public" onChange={onPublic} />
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

