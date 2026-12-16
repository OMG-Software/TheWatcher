import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setActingTenant } from './api';
import type { GroupRecord, UserLevel, UserRecord } from './models';
import { FakeApi, fail, ok, type FakeReply } from './testing/fakeApi';

// The Groups tab (plan T20.4, ADR-0019): an admin picks one group, and each click moves one user into or out of it
// with one request. The fake server keeps the tenant's memberships, so the panels show what the refresh reads.

const GROUPS: GroupRecord[] = [
  { group_id: 1, name: 'viewer' },
  { group_id: 2, name: 'operator' },
  { group_id: 3, name: 'admin' },
];
const RANK: Record<number, UserLevel> = { 1: 'viewer', 2: 'operator', 3: 'admin' };

const levelOf = (groupIds: number[]): UserLevel => RANK[Math.max(...groupIds)];

/** A tenant the fake server keeps: its users' groups, changed by the membership routes. */
class Tenant {
  readonly users: UserRecord[];

  constructor(users: Array<Pick<UserRecord, 'user_id' | 'login' | 'group_ids'> & Partial<UserRecord>>) {
    this.users = users.map((user) => ({ built_in: false, disabled: false, ...user, level: levelOf(user.group_ids) }));
  }

  user(userId: number): UserRecord {
    const found = this.users.find((user) => user.user_id === userId);
    if (!found) throw new Error(`no user ${userId}`);
    return found;
  }

  private set(userId: number, groupIds: number[]) {
    const user = this.user(userId);
    user.group_ids = [...groupIds].sort();
    user.level = levelOf(user.group_ids);
  }

  /** Every membership route for these groups and users, answering as the server does (a last group falls back to viewer). */
  install(api: FakeApi, refuse: (groupId: number, userId: number) => FakeReply | null = () => null) {
    api.on('GET /api/groups', ok(GROUPS)).on('GET /api/users', () => ok(this.users.map((user) => ({ ...user }))));
    for (const group of GROUPS) {
      api.on(`POST /api/groups/${group.group_id}/members`, (call) => {
        const userId = (call.body as { user_id: number }).user_id;
        const current = this.user(userId).group_ids;
        if (!current.includes(group.group_id)) this.set(userId, [...current, group.group_id]);
        return ok();
      });
      for (const user of this.users) {
        api.on(`DELETE /api/groups/${group.group_id}/members/${user.user_id}`, () => {
          const refusal = refuse(group.group_id, user.user_id);
          if (refusal) return refusal;
          const left = this.user(user.user_id).group_ids.filter((id) => id !== group.group_id);
          this.set(user.user_id, left.length > 0 ? left : [1]);
          return ok();
        });
      }
    }
    return api;
  }
}

/** The signed-in user (2, tester) is an admin; bob only views; carol operates; thewatcher is the built-in admin. */
function standardTenant() {
  return new Tenant([
    { user_id: 1, login: 'thewatcher', group_ids: [3], built_in: true },
    { user_id: 2, login: 'tester', group_ids: [3] },
    { user_id: 5, login: 'bob@example.test', group_ids: [1] },
    { user_id: 6, login: 'carol@example.test', group_ids: [2] },
  ]);
}

async function openGroups(api: FakeApi) {
  api.install();
  render(<App />);
  const nav = await screen.findByRole('navigation', { name: 'Dashboard views' });
  fireEvent.click(within(nav).getByRole('button', { name: 'Groups' }));
  await screen.findByRole('heading', { name: 'Groups' });
}

const panel = (name: RegExp) => within(screen.getByRole('region', { name }));
const pickGroup = (label: string) => fireEvent.click(within(screen.getByRole('group', { name: 'Group' })).getByRole('button', { name: label }));
const callsTo = (api: FakeApi, method: string, prefix: string) => api.calls.filter((call) => call.method === method && call.path.startsWith(prefix));

afterEach(() => {
  setActingTenant(null);
  vi.unstubAllGlobals();
});

describe('GIVEN the Groups tab', () => {
  it.each<UserLevel>(['operator', 'viewer'])('WHEN a tenant %s signs in THEN there is no Groups tab', async (level) => {
    new FakeApi(level).install();
    render(<App />);
    const nav = await screen.findByRole('navigation', { name: 'Dashboard views' });
    expect(within(nav).getByRole('button', { name: 'Users' })).toBeInTheDocument();
    expect(within(nav).queryByRole('button', { name: 'Groups' })).toBeNull();
  });

  it('WHEN an admin opens it THEN Viewer is shown first, with its members on the right and everyone else on the left', async () => {
    await openGroups(standardTenant().install(new FakeApi('admin')));

    expect(within(screen.getByRole('group', { name: 'Group' })).getByRole('button', { name: 'Viewer' })).toHaveAttribute('aria-pressed', 'true');
    expect(await panel(/^In Viewer/).findByRole('button', { name: 'Remove bob@example.test from Viewer' })).toBeInTheDocument();
    expect(panel(/^Not in Viewer/).getAllByRole('button').map((button) => button.getAttribute('aria-label'))).toEqual([
      'Add carol@example.test to Viewer',
      'Add tester to Viewer',
      'Add thewatcher to Viewer',
    ]);
  });

  it('WHEN a user on the left is clicked THEN one POST adds them and they move to the right', async () => {
    const tenant = standardTenant();
    const api = tenant.install(new FakeApi('admin'));
    await openGroups(api);
    pickGroup('Operator');

    fireEvent.click(await panel(/^Not in Operator/).findByRole('button', { name: 'Add bob@example.test to Operator' }));

    expect(await panel(/^In Operator/).findByRole('button', { name: 'Remove bob@example.test from Operator' })).toBeInTheDocument();
    expect(callsTo(api, 'POST', '/api/groups/')).toEqual([{ method: 'POST', path: '/api/groups/2/members', body: { user_id: 5 }, tenant: null }]);
    expect(tenant.user(5).group_ids).toEqual([1, 2]);
  });

  it('WHEN a member whose only group it is is clicked THEN they are told they fall back to Viewer, and one DELETE moves them left', async () => {
    const tenant = standardTenant();
    const api = tenant.install(new FakeApi('admin'));
    await openGroups(api);
    pickGroup('Operator');

    const members = panel(/^In Operator/);
    expect(await members.findByText('Their only group: removing them puts them in Viewer.')).toBeInTheDocument();
    fireEvent.click(members.getByRole('button', { name: 'Remove carol@example.test from Operator' }));

    expect(await panel(/^Not in Operator/).findByRole('button', { name: 'Add carol@example.test to Operator' })).toBeInTheDocument();
    expect(callsTo(api, 'DELETE', '/api/groups/').map((call) => call.path)).toEqual(['/api/groups/2/members/6']);
    expect(tenant.user(6).group_ids).toEqual([1]);
  });

  it('WHEN viewer is a user’s only group THEN the tab does not offer to remove them from it, and says why', async () => {
    const api = standardTenant().install(new FakeApi('admin'));
    await openGroups(api);

    const bob = await panel(/^In Viewer/).findByRole('button', { name: 'Remove bob@example.test from Viewer' });
    // Still focusable, so a keyboard or screen reader user reaches the row and hears why.
    expect(bob).not.toBeDisabled();
    expect(bob).toHaveAttribute('aria-disabled', 'true');
    expect(bob).toHaveAccessibleDescription(/^Viewer Viewer is their only group/);
    bob.focus();
    expect(bob).toHaveFocus();
    fireEvent.click(bob);
    expect(callsTo(api, 'DELETE', '/api/groups/')).toEqual([]);
  });

  it('WHEN Admin is shown THEN the built-in admin is not offered, but the other admins are', async () => {
    const tenant = new Tenant([
      { user_id: 1, login: 'thewatcher', group_ids: [3], built_in: true },
      { user_id: 2, login: 'tester', group_ids: [3] },
      { user_id: 7, login: 'dave@example.test', group_ids: [3], disabled: true },
    ]);
    await openGroups(tenant.install(new FakeApi('admin')));
    pickGroup('Admin');

    const members = panel(/^In Admin/);
    const builtIn = await members.findByRole('button', { name: 'Remove thewatcher from Admin' });
    expect(builtIn).toHaveAttribute('aria-disabled', 'true');
    expect(builtIn).toHaveAccessibleDescription('Admin The built-in admin always stays in the admin group.');
    expect(members.getByRole('button', { name: 'Remove tester from Admin' })).not.toHaveAttribute('aria-disabled');
    const dave = members.getByRole('button', { name: 'Remove dave@example.test from Admin' });
    expect(dave).not.toHaveAttribute('aria-disabled');
    // Each row's level, and whether the account is disabled, is read with its name.
    expect(dave).toHaveAccessibleDescription('Admin · Disabled Their only group: removing them puts them in Viewer.');
  });

  it('WHEN the tenant has one enabled admin THEN they are not offered for removal from Admin, while a disabled admin is', async () => {
    const tenant = new Tenant([
      { user_id: 2, login: 'tester', group_ids: [3] },
      { user_id: 7, login: 'dave@example.test', group_ids: [3], disabled: true },
    ]);
    await openGroups(tenant.install(new FakeApi('admin', false)));
    pickGroup('Admin');

    const members = panel(/^In Admin/);
    const lastAdmin = await members.findByRole('button', { name: 'Remove tester from Admin' });
    expect(lastAdmin).toHaveAttribute('aria-disabled', 'true');
    expect(lastAdmin).toHaveAccessibleDescription(/last enabled admin/);
    fireEvent.click(lastAdmin);
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(members.getByRole('button', { name: 'Remove dave@example.test from Admin' })).not.toHaveAttribute('aria-disabled');
  });

  it('WHEN the server refuses a move THEN its reason is shown and nothing moves', async () => {
    const tenant = standardTenant();
    const api = tenant.install(new FakeApi('admin'), (groupId) => (groupId === 2 ? fail(409, 'cannot remove the tenant’s last admin') : null));
    await openGroups(api);
    pickGroup('Operator');

    fireEvent.click(await panel(/^In Operator/).findByRole('button', { name: 'Remove carol@example.test from Operator' }));

    expect(await screen.findByText(/cannot remove the tenant’s last admin/)).toBeInTheDocument();
    expect(panel(/^In Operator/).getByRole('button', { name: 'Remove carol@example.test from Operator' })).not.toHaveAttribute('aria-disabled');
    expect(tenant.user(6).group_ids).toEqual([2]);
  });
});

describe('GIVEN an admin taking themself out of Admin', () => {
  /** tester (2) is in operator and admin; `global` puts the tenant at id 1 as the global one. */
  function selfTenant(global = false) {
    const tenant = new Tenant([
      { user_id: 2, login: 'tester', group_ids: [2, 3] },
      { user_id: 3, login: 'erin@example.test', group_ids: [3] },
    ]);
    const api = tenant.install(new FakeApi('admin', global));
    const sessionReply = () => ok({ session_id: 'f0'.repeat(16), user_id: 2, login: 'tester', level: tenant.user(2).level, tenant_id: 1, global });
    api.on('GET /api/session', sessionReply);
    return { tenant, api, sessionReply };
  }

  /** A reply held back until the test lets it go. */
  function held<T>() {
    let release: (value: T) => void = () => undefined;
    const promise = new Promise<T>((resolve) => {
      release = resolve;
    });
    return { promise, release };
  }

  async function leaveAdmin() {
    pickGroup('Admin');
    fireEvent.click(await panel(/^In Admin/).findByRole('button', { name: 'Remove tester from Admin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Leave the admin group' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Leave Admin' }));
  }

  it('WHEN they cancel THEN nothing is sent', async () => {
    const { api } = selfTenant();
    await openGroups(api);
    pickGroup('Admin');

    fireEvent.click(await panel(/^In Admin/).findByRole('button', { name: 'Remove tester from Admin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Leave the admin group' });
    expect(dialog).toHaveTextContent('You lose admin rights in this tenant at once. Only another admin of this tenant, or a global admin, can give them back.');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(callsTo(api, 'DELETE', '/api/groups/')).toEqual([]);
  });

  it('WHEN they confirm THEN they are removed, the session is read again, and the admin-only tabs go', async () => {
    const { tenant, api } = selfTenant();
    await openGroups(api);
    pickGroup('Admin');
    const sessionReads = api.count('GET /api/session');

    fireEvent.click(await panel(/^In Admin/).findByRole('button', { name: 'Remove tester from Admin' }));
    const dialog = await screen.findByRole('dialog', { name: 'Leave the admin group' });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Leave Admin' }));

    const nav = screen.getByRole('navigation', { name: 'Dashboard views' });
    await waitFor(() => expect(within(nav).queryByRole('button', { name: 'Groups' })).toBeNull());
    expect(tenant.user(2).group_ids).toEqual([2]);
    expect(api.count('GET /api/session')).toBe(sessionReads + 1);
    expect(within(nav).getByRole('button', { name: 'Monitoring' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).getByRole('button', { name: 'Settings' })).toBeInTheDocument();
  });

  it('WHEN a global admin in the global tenant starts to leave Admin THEN they are told they lose global admin', async () => {
    const { api } = selfTenant(true);
    await openGroups(api);
    pickGroup('Admin');

    fireEvent.click(await panel(/^In Admin/).findByRole('button', { name: 'Remove tester from Admin' }));

    const dialog = await screen.findByRole('dialog', { name: 'Leave the admin group' });
    expect(dialog).toHaveTextContent('You lose global admin at once: Control Panel, and admin rights in every tenant. Only another global admin can give them back.');
    expect(dialog).not.toHaveTextContent('in this tenant');
  });

  it('WHEN the dashboard refresh after the change hangs THEN the session is still read again and the admin-only tabs go', async () => {
    const { tenant, api } = selfTenant();
    // Once tester has left admin, one section of the refresh never answers.
    api.on('GET /api/views', () => (tenant.user(2).level === 'admin' ? ok([]) : new Promise<never>(() => undefined)));
    await openGroups(api);

    await leaveAdmin();

    const nav = screen.getByRole('navigation', { name: 'Dashboard views' });
    await waitFor(() => expect(within(nav).queryByRole('button', { name: 'Groups' })).toBeNull());
    expect(tenant.user(2).group_ids).toEqual([2]);
  });

  it('WHEN a global admin picks Control Panel before their session is read again THEN their own tenant replaces it once it is', async () => {
    const { tenant, api, sessionReply } = selfTenant(true);
    api.on('GET /api/tenants', ok([{ tenant_id: 1, name: 'Global', global: true, suspended: false, created_at: 1, agent_count: 0, user_count: 2 }]));
    const answer = held<ReturnType<typeof sessionReply>>();
    api.on('GET /api/session', () => (tenant.user(2).level === 'admin' ? sessionReply() : answer.promise));
    await openGroups(api);

    await leaveAdmin();
    await waitFor(() => expect(tenant.user(2).group_ids).toEqual([2]));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.change(screen.getByRole('combobox', { name: 'Tenant' }), { target: { value: 'control' } });
    expect(await screen.findByRole('button', { name: 'Refresh Control Panel' })).toBeInTheDocument();

    answer.release(sessionReply());

    const nav = await screen.findByRole('navigation', { name: 'Dashboard views' });
    expect(screen.queryByRole('button', { name: 'Refresh Control Panel' })).toBeNull();
    expect(within(nav).getByRole('button', { name: 'Monitoring' })).toHaveAttribute('aria-current', 'page');
    expect(within(nav).queryByRole('button', { name: 'Groups' })).toBeNull();
  });

  it('WHEN reading their session again fails THEN the old admin tabs go, the reason is shown, and Retry brings back the workspace at the new level', async () => {
    const { tenant, api, sessionReply } = selfTenant();
    // Once tester has left admin, the session cannot be read until the test says so.
    let recovered = false;
    api.on('GET /api/session', () => (tenant.user(2).level === 'admin' || recovered ? sessionReply() : fail(500, 'database is locked')));
    await openGroups(api);

    await leaveAdmin();

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not check who is signed in: database is locked.');
    expect(screen.queryByRole('navigation', { name: 'Dashboard views' })).toBeNull();

    recovered = true;
    fireEvent.click(within(alert).getByRole('button', { name: 'Retry' }));

    const nav = await screen.findByRole('navigation', { name: 'Dashboard views' });
    expect(within(nav).queryByRole('button', { name: 'Groups' })).toBeNull();
    expect(within(nav).getByRole('button', { name: 'Monitoring' })).toHaveAttribute('aria-current', 'page');
  });

  it('WHEN reading their session again finds another user signed in THEN the workspace starts over for that user', async () => {
    const { tenant, api, sessionReply } = selfTenant();
    // Once tester has left admin, the cookie is erin's: another tab signed in without this one hearing of it.
    const erin = () => ok({ session_id: 'e1'.repeat(16), user_id: 3, login: 'erin@example.test', level: 'admin', tenant_id: 1, global: false });
    api.on('GET /api/session', () => (tenant.user(2).level === 'admin' ? sessionReply() : erin()));
    await openGroups(api);
    const sessionReads = api.count('GET /api/session');

    await leaveAdmin();

    await waitFor(() => expect(screen.getByRole('banner')).toHaveTextContent('erin@example.test'));
    expect(screen.getByRole('banner')).not.toHaveTextContent('tester');
    expect(api.count('GET /api/session')).toBe(sessionReads + 2);
  });
});

describe('GIVEN a global admin working in another tenant', () => {
  it('WHEN they move a user THEN the request names that tenant', async () => {
    const tenant = standardTenant();
    const api = tenant
      .install(new FakeApi('admin', true))
      .on('GET /api/tenants', ok([
        { tenant_id: 1, name: 'Global', global: true, suspended: false, created_at: 1, agent_count: 0, user_count: 1 },
        { tenant_id: 2, name: 'Acme', global: false, suspended: false, created_at: 1, agent_count: 0, user_count: 3 },
      ]));
    api.install();
    render(<App />);
    const picker = (await screen.findByRole('combobox', { name: 'Tenant' })) as HTMLSelectElement;
    await within(picker).findByRole('option', { name: /Acme/ });
    fireEvent.change(picker, { target: { value: '2' } });
    const nav = await screen.findByRole('navigation', { name: 'Dashboard views' });
    fireEvent.click(within(nav).getByRole('button', { name: 'Groups' }));
    pickGroup('Operator');

    fireEvent.click(await panel(/^Not in Operator/).findByRole('button', { name: 'Add bob@example.test to Operator' }));

    await waitFor(() => expect(callsTo(api, 'POST', '/api/groups/')).toHaveLength(1));
    expect(callsTo(api, 'POST', '/api/groups/')[0].tenant).toBe('2');
  });
});
