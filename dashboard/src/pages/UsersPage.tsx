import React from 'react';
import { Pause, Pencil, Play, Plus, SlidersHorizontal, Trash2 } from 'lucide-react';
import { changeUserPassword, createGroup, createUser, deleteUser, disableUser, enableUser, updateUserAccess } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { Field } from '../components/Field';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Modal } from '../components/Modal';
import { ActionFailureContext, type RunAction } from '../hooks/useRunAction';
import type { GroupRecord, SessionInfo, UserRecord } from '../models';
import { canEditMembership, canManageAccount, canManageGroups, canManageUsers, isGlobal } from '../permissions';
import {
  canChangePassword,
  closedPasswordForm,
  needsCurrentPassword,
  openPasswordForm,
  settlePasswordChange,
  submitPasswordChange,
  type PasswordFormState,
} from '../passwordForm';
import { accountTypeLabel } from '../uiLogic';

const GROUP_ROLES: UserRecord['role'][] = ['group_admin', 'group_operator', 'group_viewer'];
const ALL_ROLES: UserRecord['role'][] = ['global_admin', 'global_operator', 'global_viewer', ...GROUP_ROLES];

export function UsersPage({
  isBusy,
  groups,
  runAction,
  session,
  users,
}: {
  isBusy: (key: string) => boolean;
  groups: GroupRecord[];
  runAction: RunAction;
  session: SessionInfo;
  users: UserRecord[];
}) {
  const [groupName, setGroupName] = React.useState('');
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [role, setRole] = React.useState<UserRecord['role']>('group_viewer');
  const [groupChoice, setGroupId] = React.useState<number>(groups[0]?.group_id ?? 0);
  const [pwForm, setPwForm] = React.useState<PasswordFormState>(closedPasswordForm);
  const [deletingUser, setDeletingUser] = React.useState<UserRecord | null>(null);
  const [editUserId, setEditUserId] = React.useState<number | null>(null);
  const [editRole, setEditRole] = React.useState<UserRecord['role']>('group_viewer');
  const [editGroupIds, setEditGroupIds] = React.useState<number[]>([]);
  const { clear } = React.useContext(ActionFailureContext);
  const pwKey = `user:${pwForm.userId}:pw`;
  const pwBusy = isBusy(pwKey);
  // The password dialog cannot be dismissed while saving; dismissing drops its old failure.
  const closePw = () => {
    if (pwBusy) return;
    clear(pwKey);
    setPwForm(closedPasswordForm);
  };

  const admin = canManageUsers(session.role);
  const globalAccount = isGlobal(session.role);
  // The groups the signed-in account administers: every group the server lists for it.
  const ownGroupIds = groups.map((group) => group.group_id);
  const editUser = users.find((user) => user.user_id === editUserId) ?? null;
  const editKey = `user:${editUserId}:edit`;
  const editBusy = isBusy(editKey);
  // The edit dialog cannot be dismissed while saving; dismissing drops its old failure.
  const closeEdit = () => {
    if (editBusy) return;
    clear(editKey);
    setEditUserId(null);
  };
  const openEdit = (user: UserRecord) => {
    setEditUserId(user.user_id);
    setEditRole(user.role);
    // Only the groups this account can see are editable; the rest stay as they are.
    setEditGroupIds(user.group_ids.filter((id) => globalAccount || ownGroupIds.includes(id)));
  };
  const currentUser = users.find((u) => u.username === session.username);
  // Changing your own password (any role) must prove the current one; an admin reset of someone else does not.
  const changingOwnPassword = needsCurrentPassword(pwForm, currentUser?.user_id);
  // A group user must pick one of their groups, so fall back to the first when the choice is gone.
  const groupId = !globalAccount && groups.length > 0 && !groups.some((group) => group.group_id === groupChoice) ? groups[0].group_id : groupChoice;

  return (
    <main className="table-wrap management-wrap">
      {pwForm.userId !== null ? (
        <Modal dismissible={!pwBusy} onClose={closePw} title="Change Password">
            {changingOwnPassword ? (
              <label>
                Current password
                <input
                  type="password"
                  autoComplete="current-password"
                  data-autofocus
                  disabled={pwBusy}
                  value={pwForm.current}
                  onChange={(e) => setPwForm({ ...pwForm, current: e.target.value })}
                />
              </label>
            ) : null}
            <label>
              New password
              <input
                type="password"
                autoComplete="new-password"
                data-autofocus={changingOwnPassword ? undefined : true}
                // Locked while saving: the answer replaces the form with the one that was sent.
                disabled={pwBusy}
                value={pwForm.value}
                onChange={(e) => setPwForm({ ...pwForm, value: e.target.value })}
              />
            </label>
            <p className="field-hint">At least 15 characters, and not the current password.</p>
            <ActionError actionKey={pwKey} />
            <div className="button-row modal-actions">
              <button className="text-button secondary" disabled={pwBusy} onClick={closePw}>Cancel</button>
              <button
                className="text-button"
                disabled={pwBusy || !pwForm.value || (changingOwnPassword && !pwForm.current)}
                onClick={() => {
                  const id = pwForm.userId;
                  if (id === null) return;
                  const sent = { ...pwForm, error: null, saving: true };
                  const current = changingOwnPassword ? sent.current : undefined;
                  // The dialog closes only once the server accepts the change. A refusal keeps it open with the new
                  // password, drops the wrong current one, and is shown inside it by <ActionError>. The answer is
                  // applied only if this opening is still the one shown.
                  void runAction(
                    pwKey,
                    async () => {
                      const result = await submitPasswordChange(sent, () => changeUserPassword(id, sent.value, current));
                      setPwForm((shown) => settlePasswordChange(shown, sent, result));
                      if (result.error !== null) throw new Error(result.error);
                    },
                    { inline: true },
                  );
                }}
              >
                Save
              </button>
            </div>
        </Modal>
      ) : null}
      {deletingUser ? (
        <ConfirmDialog
          busy={isBusy(`user:${deletingUser.user_id}:delete`)}
          confirmLabel="Delete user"
          danger
          errorKey={`user:${deletingUser.user_id}:delete`}
          message={<>Delete user <strong>{deletingUser.username}</strong>? Their sessions end and the account cannot be recovered.</>}
          onCancel={() => setDeletingUser(null)}
          onConfirm={() => runAction(`user:${deletingUser.user_id}:delete`, () => deleteUser(deletingUser.user_id), { inline: true })}
          title="Delete user"
        />
      ) : null}
      {editUser ? (() => {
        const roleEditable = canManageAccount(session.role, ownGroupIds, editUser);
        const visibleGroupIds = globalAccount ? groups.map((group) => group.group_id) : ownGroupIds;
        const initialGroupIds = editUser.group_ids.filter((id) => globalAccount || ownGroupIds.includes(id));
        const sameIds = (a: number[], b: number[]) => a.length === b.length && a.every((id) => b.includes(id));
        const roleChanged = roleEditable && editRole !== editUser.role;
        const groupsChanged = !sameIds(editGroupIds, initialGroupIds);
        return (
          <Modal dismissible={!editBusy} onClose={closeEdit} title={`Edit ${editUser.username}`}>
              <label>
                Account type
                <select value={editRole} disabled={!roleEditable} onChange={(e) => setEditRole(e.target.value as UserRecord['role'])}>
                  {(globalAccount ? ALL_ROLES : GROUP_ROLES).map((role) => (
                    <option key={role} value={role}>{accountTypeLabel(role)}</option>
                  ))}
                  {!(globalAccount ? ALL_ROLES : GROUP_ROLES).includes(editUser.role) ? <option value={editUser.role}>{accountTypeLabel(editUser.role)}</option> : null}
                </select>
              </label>
              <fieldset>
                <legend>Groups</legend>
                {visibleGroupIds.map((id) => (
                  <label key={id} className="checkbox-label">
                    <input
                      type="checkbox"
                      checked={editGroupIds.includes(id)}
                      onChange={(e) => setEditGroupIds(e.target.checked ? [...editGroupIds, id] : editGroupIds.filter((g) => g !== id))}
                    />
                    {groups.find((group) => group.group_id === id)?.name ?? id}
                  </label>
                ))}
              </fieldset>
              <ActionError actionKey={editKey} />
              <div className="button-row modal-actions">
                <button className="text-button secondary" disabled={editBusy} onClick={closeEdit}>Cancel</button>
                <button
                  className="text-button"
                  disabled={editBusy || (!roleChanged && !groupsChanged)}
                  onClick={() => {
                    const id = editUser.user_id;
                    // Send only what changed, so a group admin never re-sends a role it may not set.
                    const changes: { role?: UserRecord['role']; group_ids?: number[] } = {};
                    if (roleChanged) changes.role = editRole;
                    if (groupsChanged) changes.group_ids = editGroupIds;
                    void runAction(editKey, () => updateUserAccess(id, changes), { inline: true }).then((saved) => {
                      if (saved) setEditUserId(null);
                    });
                  }}
                >
                  Save
                </button>
              </div>
          </Modal>
        );
      })() : null}
      <div className="management-header"><h1>Users & Groups</h1></div>

      <div className="management-grid">
        {canManageGroups(session.role) ? <form
          className="form-section"
          onSubmit={(event) => {
            event.preventDefault();
            if (!groupName.trim()) return;
            void runAction('group:create', () => createGroup(groupName.trim()), { inline: true }).then((saved) => {
              if (saved) setGroupName('');
            });
          }}
        >
          <h2>New Group</h2>
          <div className="field-grid one-column with-action">
            <Field label="Group name">{(id) => <input id={id} value={groupName} onChange={(event) => setGroupName(event.target.value)} />}</Field>
            <div className="form-action">
              <ActionButton busy={isBusy('group:create')} icon={<Plus size={14} />} label="Add Group" onClick={() => undefined} type="submit" />
            </div>
          </div>
          <ActionError actionKey="group:create" />
        </form> : null}
        {admin ? <form
          className="form-section"
          onSubmit={(event) => {
            event.preventDefault();
            if (!username.trim() || !password) return;
            void runAction('user:create', () => createUser(username.trim(), password, role, groupId ? [groupId] : []), { inline: true }).then((saved) => {
              if (!saved) return;
              setUsername('');
              setPassword('');
            });
          }}
        >
          <h2>New User</h2>
          <div className="field-grid with-action">
            <Field label="Username">{(id) => <input id={id} autoComplete="off" value={username} onChange={(event) => setUsername(event.target.value)} />}</Field>
            <Field label="Password">{(id) => <input id={id} autoComplete="new-password" placeholder="15+ characters" type="password" value={password} onChange={(event) => setPassword(event.target.value)} />}</Field>
            <Field label="Account type">
              {(id) => (
                <select id={id} value={role} onChange={(event) => setRole(event.target.value as UserRecord['role'])}>
                  {globalAccount ? <option value="global_admin">{accountTypeLabel('global_admin')}</option> : null}
                  {globalAccount ? <option value="global_operator">{accountTypeLabel('global_operator')}</option> : null}
                  {globalAccount ? <option value="global_viewer">{accountTypeLabel('global_viewer')}</option> : null}
                  <option value="group_admin">{accountTypeLabel('group_admin')}</option>
                  <option value="group_operator">{accountTypeLabel('group_operator')}</option>
                  <option value="group_viewer">{accountTypeLabel('group_viewer')}</option>
                </select>
              )}
            </Field>
            <Field label="Group">
              {(id) => (
                <select id={id} value={groupId} onChange={(event) => setGroupId(Number(event.target.value))}>
                  {globalAccount ? <option value={0}>No group</option> : null}
                  {groups.map((group) => (
                    <option key={group.group_id} value={group.group_id}>{group.name}</option>
                  ))}
                </select>
              )}
            </Field>
            <div className="form-action">
              <ActionButton busy={isBusy('user:create')} icon={<Plus size={14} />} label="Add User" onClick={() => undefined} type="submit" />
            </div>
          </div>
          <ActionError actionKey="user:create" />
        </form> : null}
      </div>
      <div className="table-container">
        <table className="management-table">
          <thead><tr><th>User</th><th>Type</th><th className="fill">Groups</th><th>State</th><th>Actions</th></tr></thead>
          <tbody>{users.map((user) => {
            const canChangePw = canChangePassword(session.role, currentUser?.user_id, user.user_id);
            const canEdit = canEditMembership(session.role, ownGroupIds, user);
            const canManage = canManageAccount(session.role, ownGroupIds, user);

            return (
              <tr key={user.user_id} className={user.disabled ? 'row-archived' : ''}>
                <td>{user.username}</td>
                <td>{accountTypeLabel(user.role)}</td>
                <td className="wrap">{user.group_ids.map((id) => groups.find((group) => group.group_id === id)?.name ?? id).join(', ')}</td>
                <td>{user.disabled ? 'Disabled' : 'Active'}</td>
                <td>
                  <div className="button-row">
                    {canChangePw ? (
                      <ActionButton
                        busy={isBusy(`user:${user.user_id}:pw`)}
                        icon={<SlidersHorizontal size={14} />}
                        label="Password"
                        onClick={() => setPwForm(openPasswordForm(user.user_id))}
                      />
                    ) : null}
                    {canEdit ? (
                      <ActionButton
                        busy={editBusy && editUserId === user.user_id}
                        icon={<Pencil size={14} />}
                        label="Edit"
                        onClick={() => openEdit(user)}
                      />
                    ) : null}
                    {canManage ? (
                      user.disabled ? (

                        <ActionButton
                          busy={isBusy(`user:${user.user_id}:enable`)}
                          icon={<Play size={14} />}
                          label="Enable"
                          onClick={() => runAction(`user:${user.user_id}:enable`, () => enableUser(user.user_id))}
                        />
                      ) : (
                        <ActionButton
                          busy={isBusy(`user:${user.user_id}:disable`)}
                          icon={<Pause size={14} />}
                          label="Disable"
                          onClick={() => runAction(`user:${user.user_id}:disable`, () => disableUser(user.user_id))}
                        />
                      )
                    ) : null}
                    {canManage ? (
                      <ActionButton
                        busy={isBusy(`user:${user.user_id}:delete`)}
                        danger
                        icon={<Trash2 size={14} />}
                        label="Delete"
                        onClick={() => setDeletingUser(user)}
                      />
                    ) : null}
                  </div>
                </td>
              </tr>
            );
          })}</tbody>
        </table>
      </div>
    </main>
  );
}

