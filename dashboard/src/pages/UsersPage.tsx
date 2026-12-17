import React from 'react';
import { Pause, Play, Plus, SlidersHorizontal, Trash2 } from 'lucide-react';
import { changeUserPassword, createUser, deleteUser, disableUser, enableUser } from '../api';
import { ActionError } from '../components/ActionError';
import { ActionButton } from '../components/ActionButton';
import { Field } from '../components/Field';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Modal } from '../components/Modal';
import { ActionFailureContext, type RunAction } from '../hooks/useRunAction';
import type { GroupRecord, SessionInfo, UserLevel, UserRecord } from '../models';
import { canManageAccount, canManageUsers } from '../permissions';
import {
  canChangePassword,
  closedPasswordForm,
  needsCurrentPassword,
  openPasswordForm,
  settlePasswordChange,
  submitPasswordChange,
  type PasswordFormState,
} from '../passwordForm';
import { levelLabel } from '../uiLogic';

const LEVELS: UserLevel[] = ['viewer', 'operator', 'admin'];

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
  const [login, setLogin] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [startGroup, setStartGroup] = React.useState<UserLevel>('viewer');
  const [pwForm, setPwForm] = React.useState<PasswordFormState>(closedPasswordForm);
  const [deletingUser, setDeletingUser] = React.useState<UserRecord | null>(null);
  const { clear } = React.useContext(ActionFailureContext);
  const pwKey = `user:${pwForm.userId}:pw`;
  const pwBusy = isBusy(pwKey);
  // The password dialog cannot be dismissed while saving; dismissing drops its old failure.
  const closePw = () => {
    if (pwBusy) return;
    clear(pwKey);
    setPwForm(closedPasswordForm);
  };

  const admin = canManageUsers(session.level);
  const currentUser = users.find((u) => u.login === session.login);
  // Changing your own password (any level) must prove the current one; an admin reset of someone else does not.
  const changingOwnPassword = needsCurrentPassword(pwForm, currentUser?.user_id);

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
            {changingOwnPassword ? null : (
              <p className="field-hint">They must choose a new password of their own the next time they sign in.</p>
            )}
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
          message={<>Delete user <strong>{deletingUser.login}</strong>? Their sessions end and the account cannot be recovered.</>}
          onCancel={() => setDeletingUser(null)}
          onConfirm={() => runAction(`user:${deletingUser.user_id}:delete`, () => deleteUser(deletingUser.user_id), { inline: true })}
          title="Delete user"
        />
      ) : null}
      <div className="management-header"><h1>Users</h1></div>

      <div className="management-grid">
        {admin ? <form
          className="form-section"
          onSubmit={(event) => {
            event.preventDefault();
            if (!login.trim() || !password) return;
            void runAction('user:create', () => createUser(login.trim(), password, startGroup), { inline: true }).then((saved) => {
              if (!saved) return;
              setLogin('');
              setPassword('');
            });
          }}
        >
          <h2>New User</h2>
          <div className="field-grid with-action">
            <Field label="Email">{(id) => <input id={id} autoComplete="off" value={login} onChange={(event) => setLogin(event.target.value)} />}</Field>
            <Field label="Password">{(id) => <input id={id} autoComplete="new-password" placeholder="15+ characters" type="password" value={password} onChange={(event) => setPassword(event.target.value)} />}</Field>
            <Field label="Starting group">
              {(id) => (
                <select id={id} value={startGroup} onChange={(event) => setStartGroup(event.target.value as UserLevel)}>
                  {LEVELS.map((level) => <option key={level} value={level}>{levelLabel(level)}</option>)}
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
          <thead><tr><th>User</th><th>Level</th><th className="fill">Groups</th><th>State</th><th>Actions</th></tr></thead>
          <tbody>{users.map((user) => {
            const canChangePw = canChangePassword(session.level, currentUser?.user_id, user.user_id);
            const canManage = canManageAccount(session.level, user);

            return (
              <tr key={user.user_id} className={user.disabled ? 'row-archived' : ''}>
                <td>{user.login}</td>
                <td>{levelLabel(user.level)}</td>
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

