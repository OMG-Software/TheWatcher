import React from 'react';
import { ArrowLeft, ArrowRight } from 'lucide-react';
import { addGroupMember, removeGroupMember } from '../api';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { removalBlock, fallsBackToViewer, splitByGroup } from '../groupMembership';
import type { RunAction } from '../hooks/useRunAction';
import type { GroupRecord, SessionInfo, UserRecord } from '../models';
import { levelLabel } from '../uiLogic';

/** A group's name as the tab shows it: the level it gives. */
function groupLabel(group: GroupRecord): string {
  return group.name === 'viewer' || group.name === 'operator' || group.name === 'admin' ? levelLabel(group.name) : group.name;
}

/**
 * The Groups tab (ADR-0019), for the tenant's admins: one group at a time, the tenant's users outside it on the
 * left and its members on the right. A click moves one user, with one request, so two admins editing the same group
 * never undo each other's changes; the panels then show the tenant as the refresh after it reads it. A member the
 * server would refuse to take out (viewer as their only group, the built-in admin, the last enabled admin) is not
 * offered, and the reason is shown on their row and read with it. Taking yourself out of admin asks first, and `onOwnLevelChanged`
 * then reads the session again so the dashboard follows your new level.
 */
export function GroupsPage({
  groups,
  isBusy,
  onOwnLevelChanged,
  runAction,
  session,
  users,
}: {
  groups: GroupRecord[];
  isBusy: (key: string) => boolean;
  onOwnLevelChanged: () => void;
  runAction: RunAction;
  session: SessionInfo;
  users: UserRecord[];
}) {
  const [chosenId, setChosenId] = React.useState<number | null>(null);
  const [leavingAdmin, setLeavingAdmin] = React.useState<{ group: GroupRecord; user: UserRecord } | null>(null);
  // The first group (viewer) until another is picked, and again if the picked one is no longer listed.
  const group = groups.find((g) => g.group_id === chosenId) ?? groups[0] ?? null;

  if (!group) {
    return (
      <main className="table-wrap management-wrap">
        <div className="management-header"><h1>Groups</h1></div>
        <div className="banner">No groups to show.</div>
      </main>
    );
  }

  const { members, others } = splitByGroup(users, group.group_id);
  const label = groupLabel(group);
  const moveKey = (user: UserRecord) => `group:${group.group_id}:user:${user.user_id}`;
  const add = (user: UserRecord) => void runAction(moveKey(user), () => addGroupMember(group.group_id, user.user_id));
  const remove = (user: UserRecord) => {
    if (group.name === 'admin' && user.user_id === session.user_id) {
      setLeavingAdmin({ group, user });
      return;
    }
    void runAction(moveKey(user), () => removeGroupMember(group.group_id, user.user_id));
  };

  const row = (user: UserRecord, member: boolean) => {
    const block = member ? removalBlock(group, user, users) : null;
    const busy = isBusy(moveKey(user));
    const unavailable = busy || block !== null;
    const action = member ? `Remove ${user.login} from ${label}` : `Add ${user.login} to ${label}`;
    const note = block ?? (member && fallsBackToViewer(group, user) ? 'Their only group: removing them puts them in Viewer.' : null);
    const idBase = `group-${group.group_id}-user-${user.user_id}`;
    return (
      <li key={user.user_id}>
        {/* aria-disabled, not disabled: a row that cannot move stays in the tab order, so its reason is read. */}
        <button
          aria-busy={busy || undefined}
          aria-describedby={note ? `${idBase}-detail ${idBase}-note` : `${idBase}-detail`}
          aria-disabled={unavailable || undefined}
          aria-label={action}
          className={`group-member${user.disabled ? ' is-disabled' : ''}`}
          onClick={() => {
            if (unavailable) return;
            if (member) remove(user);
            else add(user);
          }}
          title={block ?? undefined}
          type="button"
        >
          {member ? <ArrowLeft aria-hidden size={14} /> : null}
          <span className="group-member-name">
            <span className="group-member-login">{user.login}{busy ? '…' : ''}</span>
            <span className="group-member-detail" id={`${idBase}-detail`}>
              {levelLabel(user.level)}
              {user.disabled ? ' · Disabled' : ''}
            </span>
          </span>
          {member ? null : <ArrowRight aria-hidden size={14} />}
        </button>
        {note ? (
          <p className="field-hint group-member-note" id={`${idBase}-note`}>
            {note}
          </p>
        ) : null}
      </li>
    );
  };

  const leaveKey = leavingAdmin ? `group:${leavingAdmin.group.group_id}:user:${leavingAdmin.user.user_id}` : '';
  return (
    <main className="table-wrap management-wrap">
      {leavingAdmin ? (
        <ConfirmDialog
          busy={isBusy(leaveKey)}
          confirmLabel="Leave Admin"
          danger
          errorKey={leaveKey}
          message={
            // In the global tenant, its admin group is what makes a global admin (ADR-0018).
            session.global ? (
              <>
                Take yourself out of <strong>Admin</strong>? You lose global admin at once: Control Panel, and admin rights in every tenant.
                Only another global admin can give them back.
              </>
            ) : (
              <>
                Take yourself out of <strong>Admin</strong>? You lose admin rights in this tenant at once. Only another admin of this tenant,
                or a global admin, can give them back.
              </>
            )
          }
          onCancel={() => setLeavingAdmin(null)}
          onConfirm={() => {
            const { group: leftGroup, user } = leavingAdmin;
            // The session is read again as soon as the server has made the change, not after the dashboard's refresh,
            // which may wait on a slow section. A refusal throws before it and stays on the dialog.
            return runAction(
              leaveKey,
              async () => {
                await removeGroupMember(leftGroup.group_id, user.user_id);
                onOwnLevelChanged();
              },
              { inline: true },
            );
          }}
          title="Leave the admin group"
        />
      ) : null}
      <div className="management-header">
        <h1>Groups</h1>
        <div aria-label="Group" className="nav-tabs group-picker" role="group">
          {groups.map((g) => (
            <button aria-pressed={g.group_id === group.group_id} className={g.group_id === group.group_id ? 'active' : ''} key={g.group_id} onClick={() => setChosenId(g.group_id)} type="button">
              {groupLabel(g)}
            </button>
          ))}
        </div>
      </div>
      <p className="field-hint groups-hint">
        Click a user to move them into or out of {label}. Each click changes that one user. A user's level is the highest of their groups.
      </p>
      <div className="group-panels">
        <section aria-labelledby="group-others" className="form-section">
          <h2 id="group-others">Not in {label} ({others.length})</h2>
          {others.length > 0 ? <ul className="group-list">{others.map((user) => row(user, false))}</ul> : <p className="empty-config">Every user is in {label}.</p>}
        </section>
        <section aria-labelledby="group-members" className="form-section">
          <h2 id="group-members">In {label} ({members.length})</h2>
          {members.length > 0 ? <ul className="group-list">{members.map((user) => row(user, true))}</ul> : <p className="empty-config">No one is in {label}.</p>}
        </section>
      </div>
    </main>
  );
}
