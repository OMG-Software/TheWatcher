import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setActingTenant } from './api';
import type { UserLevel } from './models';
import { FakeApi, agentRecord, deferred, fail, ok, type FakeCall, type FakeReply } from './testing/fakeApi';

const tenant = (tenantId: number, name: string, extra: Partial<{ global: boolean; suspended: boolean; agent_count: number; user_count: number }> = {}) => ({
  tenant_id: tenantId,
  name,
  global: false,
  suspended: false,
  created_at: 1_700_000_000_000,
  agent_count: 0,
  user_count: 1,
  ...extra,
});

const TENANTS = [
  tenant(1, 'Global', { global: true, agent_count: 1, user_count: 3 }),
  tenant(2, 'Acme', { agent_count: 1, user_count: 2 }),
  tenant(3, 'Old', { suspended: true }),
];

const controlAgent = (agentId: string, hostname: string, tenantId: number, tenantName: string) => ({
  agent_id: agentId,
  hostname,
  platform: 'linux',
  ip_address: '',
  approved: true,
  rejected: false,
  connected: true,
  maintenance: false,
  last_seen: Date.now(),
  tenant_id: tenantId,
  tenant_name: tenantName,
});

const controlUser = (userId: number, login: string, tenantId: number, tenantName: string) => ({
  user_id: userId,
  login,
  level: 'admin',
  built_in: false,
  disabled: false,
  password_change_required: false,
  tenant_id: tenantId,
  tenant_name: tenantName,
});

/** Each tenant has an agent of its own, so the screen shows which tenant a list came from. */
const agentsByTenant = (call: FakeCall): FakeReply =>
  call.tenant === '2' ? ok([agentRecord('acme-1', 'acme-web')]) : ok([agentRecord('agent-1', 'global-web')]);

function apiFor(level: UserLevel = 'admin', global = true) {
  return new FakeApi(level, global)
    .on('GET /api/tenants', ok(global ? TENANTS : [tenant(2, 'Acme')]))
    .on('GET /api/agents', agentsByTenant)
    .on('GET /api/control/agents', ok([controlAgent('agent-1', 'global-web', 1, 'Global'), controlAgent('acme-1', 'acme-web', 2, 'Acme')]))
    .on('GET /api/control/users', ok([controlUser(1, 'thewatcher', 1, 'Global'), controlUser(7, 'boss@acme.test', 2, 'Acme')]));
}

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

const picker = () => screen.getByRole('combobox', { name: 'Tenant' }) as HTMLSelectElement;
const optionLabels = () => within(picker()).getAllByRole('option').map((option) => option.textContent);
const choose = (value: string) => fireEvent.change(picker(), { target: { value } });
const navButton = (label: string) => within(screen.getByRole('navigation', { name: 'Dashboard views' })).queryByRole('button', { name: new RegExp(`^${label}`) });
const callsTo = (api: FakeApi, route: string) => api.calls.filter((call) => `${call.method} ${call.path}` === route);
const rowOf = (table: string, text: string) => {
  const row = within(screen.getByRole('table', { name: table })).getByText(text).closest('tr');
  if (!row) throw new Error(`no row for ${text}`);
  return within(row);
};

async function openControlPanel(api: FakeApi) {
  await openDashboard(api);
  await waitFor(() => expect(optionLabels()).toContain('Acme'));
  choose('control');
  await screen.findByRole('table', { name: 'Tenants' });
}

afterEach(() => {
  setActingTenant(null);
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('GIVEN the tenant picker', () => {
  it('WHEN a global admin opens the dashboard THEN Control Panel comes first, then every tenant, with its own chosen and no tenant named', async () => {
    const api = apiFor();
    await openDashboard(api);

    await waitFor(() => expect(optionLabels()).toEqual(['Control Panel', 'Global', 'Acme', 'Old (suspended)']));
    expect(picker().value).toBe('1');
    expect(await screen.findByText('global-web')).toBeInTheDocument();
    expect(api.calls.every((call) => call.tenant === null)).toBe(true);
  });

  it('WHEN a global operator opens the dashboard THEN it may switch tenants but has no Control Panel', async () => {
    await openDashboard(apiFor('operator'));

    await waitFor(() => expect(optionLabels()).toEqual(['Global', 'Acme', 'Old (suspended)']));
  });

  it('WHEN a user of another tenant opens the dashboard THEN there is no picker and the tenants are not asked for', async () => {
    const api = apiFor('admin', false);
    await openDashboard(api);

    expect(screen.queryByRole('combobox', { name: 'Tenant' })).toBeNull();
    expect(api.count('GET /api/tenants')).toBe(0);
  });
});

describe('GIVEN a global admin switching tenant', () => {
  it('WHEN another tenant is chosen THEN every request names it, only its records show, the page says where changes apply and its Settings are offered', async () => {
    const api = apiFor();
    await openDashboard(api);
    await screen.findByText('global-web');
    expect(navButton('Settings')).not.toBeNull();
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    const before = api.calls.length;

    choose('2');

    expect(await screen.findByText('acme-web')).toBeInTheDocument();
    expect(screen.queryByText('global-web')).toBeNull();
    expect(picker().value).toBe('2');
    expect(screen.getByRole('status', { name: 'Working tenant' })).toHaveTextContent('Acme');
    expect(navButton('Settings')).not.toBeNull();
    const after = api.calls.slice(before).filter((call) => !call.path.startsWith('/api/tenants'));
    expect(after.length).toBeGreaterThan(0);
    expect(after.every((call) => call.tenant === '2')).toBe(true);
  });

  it('WHEN it returns to its own tenant THEN requests name no tenant again and Settings is still there', async () => {
    const api = apiFor();
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    choose('2');
    await screen.findByText('acme-web');
    const before = api.calls.length;

    choose('1');

    expect(await screen.findByText('global-web')).toBeInTheDocument();
    expect(screen.queryByRole('status', { name: 'Working tenant' })).toBeNull();
    expect(navButton('Settings')).not.toBeNull();
    expect(api.calls.slice(before).every((call) => call.tenant === null)).toBe(true);
  });

  it('WHEN an answer from the tenant left behind arrives after the switch THEN it is not shown', async () => {
    const slow = deferred<FakeReply>();
    const api = apiFor().on('GET /api/agents', (call) => (call.tenant === null ? slow.promise : agentsByTenant(call)));
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));

    choose('2');
    await screen.findByText('acme-web');
    slow.resolve(ok([agentRecord('stale-1', 'stale-host')]));

    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(screen.queryByText('stale-host')).toBeNull();
    expect(screen.getByText('acme-web')).toBeInTheDocument();
  });

  it('WHEN a view filter is open and the tenant changes THEN the filter is dropped with it', async () => {
    window.location.hash = '#view-5';
    const api = apiFor();
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));

    choose('2');

    await screen.findByText('acme-web');
    expect(window.location.hash).toBe('');
  });
});

describe('GIVEN Control Panel', () => {
  it('WHEN a global admin opens it THEN the tenants, every agent and every user are listed with their tenants, in its own tenant', async () => {
    const api = apiFor();
    await openControlPanel(api);

    expect(screen.queryByRole('navigation', { name: 'Dashboard views' })).toBeNull();
    expect(rowOf('Tenants', 'Acme').getByText('2')).toBeInTheDocument();
    expect(rowOf('Tenants', 'Old').getByText('Suspended')).toBeInTheDocument();
    expect(await screen.findByRole('table', { name: 'Agents' })).toBeInTheDocument();
    expect(rowOf('Agents', 'acme-web').getByText('Acme')).toBeInTheDocument();
    expect(rowOf('Users', 'boss@acme.test').getByText('Acme')).toBeInTheDocument();
    expect(callsTo(api, 'GET /api/control/agents').every((call) => call.tenant === null)).toBe(true);
  });

  it('WHEN a tenant is created THEN its first admin\'s generated password is shown once and the tenants are read again', async () => {
    const api = apiFor().on('POST /api/tenants', { status: 201, body: { tenant_id: 4, admin_user_id: 9, admin_password: 'abcd-efgh-jkmn-pqrs-tuvw-xyz2' } });
    await openControlPanel(api);
    const reads = api.count('GET /api/tenants');

    fireEvent.change(screen.getByLabelText('Tenant name'), { target: { value: ' Beta ' } });
    fireEvent.change(screen.getByLabelText('First admin email'), { target: { value: 'boss@beta.test' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Tenant' }));

    const dialog = await screen.findByRole('dialog', { name: 'Tenant created' });
    expect(within(dialog).getByText('abcd-efgh-jkmn-pqrs-tuvw-xyz2')).toBeInTheDocument();
    expect(within(dialog).getByText('boss@beta.test')).toBeInTheDocument();
    expect(callsTo(api, 'POST /api/tenants')[0].body).toEqual({ name: 'Beta', admin_login: 'boss@beta.test' });
    await waitFor(() => expect(api.count('GET /api/tenants')).toBeGreaterThan(reads));

    fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByText('abcd-efgh-jkmn-pqrs-tuvw-xyz2')).toBeNull());
  });

  it('WHEN creating a tenant is refused THEN the server\'s reason is shown', async () => {
    const api = apiFor().on('POST /api/tenants', fail(409, 'a tenant with this name already exists'));
    await openControlPanel(api);

    fireEvent.change(screen.getByLabelText('Tenant name'), { target: { value: 'Acme' } });
    fireEvent.change(screen.getByLabelText('First admin email'), { target: { value: 'boss@acme2.test' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create Tenant' }));

    expect(await screen.findByText('a tenant with this name already exists')).toBeInTheDocument();
    expect(screen.queryByRole('dialog', { name: 'Tenant created' })).toBeNull();
  });

  it('WHEN a tenant is renamed THEN the new name is sent', async () => {
    const api = apiFor();
    await openControlPanel(api);

    fireEvent.click(rowOf('Tenants', 'Acme').getByRole('button', { name: 'Rename' }));
    const dialog = await screen.findByRole('dialog', { name: 'Rename tenant' });
    fireEvent.change(within(dialog).getByLabelText('Name'), { target: { value: 'Acme Ltd' } });
    fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(callsTo(api, 'PUT /api/tenants/2')[0]?.body).toEqual({ name: 'Acme Ltd' }));
  });

  it('WHEN a tenant is suspended THEN it asks first, and a suspended one is resumed at once', async () => {
    const api = apiFor();
    await openControlPanel(api);

    fireEvent.click(rowOf('Tenants', 'Acme').getByRole('button', { name: 'Suspend' }));
    const dialog = await screen.findByRole('dialog', { name: 'Suspend tenant' });
    expect(dialog).toHaveTextContent('It has 2 users and 1 agent.');
    expect(api.count('POST /api/tenants/2/suspend')).toBe(0);
    fireEvent.click(within(dialog).getByRole('button', { name: 'Suspend tenant' }));
    await waitFor(() => expect(api.count('POST /api/tenants/2/suspend')).toBe(1));

    fireEvent.click(rowOf('Tenants', 'Old').getByRole('button', { name: 'Resume' }));
    await waitFor(() => expect(api.count('POST /api/tenants/3/resume')).toBe(1));
  });

  it('WHEN tenants are listed THEN only a suspended one with no agents can be deleted, after a confirmation, and the global one is neither suspended nor deleted', async () => {
    const api = apiFor();
    await openControlPanel(api);

    expect(rowOf('Tenants', 'Global').queryByRole('button', { name: 'Suspend' })).toBeNull();
    expect(rowOf('Tenants', 'Global').queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(rowOf('Tenants', 'Acme').getByRole('button', { name: 'Delete' })).toBeDisabled();
    fireEvent.click(rowOf('Tenants', 'Old').getByRole('button', { name: 'Delete' }));
    const dialog = await screen.findByRole('dialog', { name: 'Delete tenant' });
    expect(dialog).toHaveTextContent('Everything in it is deleted with it: 1 user and its groups');
    fireEvent.click(within(dialog).getByRole('button', { name: 'Delete tenant' }));

    await waitFor(() => expect(api.count('DELETE /api/tenants/3')).toBe(1));
  });

  it('WHEN an agent is opened THEN the dashboard opens in its tenant on the Agents page', async () => {
    const api = apiFor();
    await openControlPanel(api);
    await screen.findByRole('table', { name: 'Agents' });

    fireEvent.click(rowOf('Agents', 'acme-web').getByRole('button', { name: 'Open' }));

    await screen.findByRole('navigation', { name: 'Dashboard views' });
    expect(navButton('Agents')).toHaveAttribute('aria-current', 'page');
    expect(picker().value).toBe('2');
    await waitFor(() => expect(callsTo(api, 'GET /api/agents').at(-1)?.tenant).toBe('2'));
  });

  it('WHEN a user is opened THEN the dashboard opens in its tenant on the Users page', async () => {
    const api = apiFor();
    await openControlPanel(api);
    await screen.findByRole('table', { name: 'Users' });

    fireEvent.click(rowOf('Users', 'boss@acme.test').getByRole('button', { name: 'Open' }));

    await screen.findByRole('navigation', { name: 'Dashboard views' });
    expect(navButton('Users')).toHaveAttribute('aria-current', 'page');
    expect(picker().value).toBe('2');
  });
});
