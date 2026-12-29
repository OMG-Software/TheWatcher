import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { UserLevel } from './models';
import { FakeApi, agentRecord, fail, ok } from './testing/fakeApi';
import { metricHistory } from './testing/metricHistory';

const view = (viewId: number, name: string, owner = 'someone-else', isPublic = false) => ({
  view_id: viewId,
  name,
  // The fake session is user 2, login 'tester'.
  owner_user_id: owner === 'tester' ? 2 : 9,
  owner_login: owner,
  is_public: isPublic,
  agent_ids: [],
  created_at: 1,
});

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

// The Views tab gains a count once views load ("Views (3)"), so match by prefix.
const goTo = (label: string) => fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: new RegExp(`^${label}`) }));

const apiFor = (level: UserLevel, global = true) => new FakeApi(level, global);

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('GIVEN a pending enrollment', () => {
  const pendingApi = (id = 'new-host') => apiFor('operator').on('GET /api/pending-enrollments', ok([{ ...agentRecord(id, id), approved: false }]));

  it('WHEN approving THEN there is no group to choose and the request carries no body', async () => {
    const api = pendingApi();
    await openDashboard(api);
    goTo('Agents');

    expect(await screen.findByRole('button', { name: 'Approve' })).toBeInTheDocument();
    expect(screen.queryByLabelText('Group for new-host')).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Approve' }));

    await waitFor(() => expect(api.count('POST /api/agents/new-host/approve')).toBe(1));
    expect(api.calls.find((call) => call.path === '/api/agents/new-host/approve')?.body).toBeUndefined();
  });

  it('WHEN the agent id is an inherited object key THEN it is approved by that id', async () => {
    const api = pendingApi('constructor');
    await openDashboard(api);
    goTo('Agents');

    fireEvent.click(await screen.findByRole('button', { name: 'Approve' }));

    await waitFor(() => expect(api.count('POST /api/agents/constructor/approve')).toBe(1));
  });

  it('WHEN the session is a viewer THEN pending enrollments are not shown', async () => {
    await openDashboard(apiFor('viewer').on('GET /api/pending-enrollments', ok([{ ...agentRecord('new-host', 'new-host'), approved: false }])));
    goTo('Agents');

    await screen.findByRole('button', { name: 'Configure' });

    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull();
  });
});

describe('GIVEN the agent Configure dialog', () => {
  const configApi = (level: UserLevel) => apiFor(level).on('GET /api/agents', ok([{ ...agentRecord('agent-1', 'web-01'), config_revision: 'rev-1' }]));

  const openConfigure = async (api: FakeApi) => {
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));
    await screen.findByRole('heading', { name: 'Collection' });
  };

  it('WHEN the modal opens THEN there is no group section', async () => {
    await openConfigure(configApi('admin'));

    expect(screen.queryByRole('group', { name: 'Groups' })).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Access' })).toBeNull();
  });

  it('WHEN saved unchanged THEN the opened revision is sent back and no group_ids are', async () => {
    const api = configApi('admin');
    await openConfigure(api);

    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/collector_config')).toBe(1));
    const body = api.calls.find((call) => call.path === '/api/agents/agent-1/collector_config')?.body as Record<string, unknown>;
    expect(body.config_revision).toBe('rev-1');
    expect(body).not.toHaveProperty('group_ids');
  });

  it('WHEN someone else saved first and the server answers 409 THEN the modal stays open with the message', async () => {
    const api = configApi('admin').on('POST /api/agents/agent-1/collector_config', fail(409, 'changed by someone else'));
    await openConfigure(api);

    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByText(/changed by someone else/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Collection' })).toBeInTheDocument();
  });
});

describe('GIVEN views in the tenant', () => {
  it('WHEN an operator opens the views page THEN they can edit their own views and public ones, not another user\'s private one', async () => {
    const api = apiFor('operator', false).on('GET /api/views', ok([view(1, 'shared-view', 'someone-else', true), view(2, 'private-view'), view(3, 'mine', 'tester')]));
    await openDashboard(api);
    goTo('Views');

    const row = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;

    expect(within(await row('shared-view')).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
    expect(within(await row('mine')).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
    expect(within(await row('private-view')).queryByRole('button', { name: 'Edit' })).toBeNull();
  });

  it('WHEN a private view belongs to an earlier account with the same login THEN it cannot be edited, as the server judges by user id', async () => {
    const api = apiFor('operator', false).on('GET /api/views', ok([{ ...view(4, 'old-account-view', 'TESTER'), owner_user_id: 7 }]));
    await openDashboard(api);
    goTo('Views');

    const row = (await screen.findByText('old-account-view')).closest('tr') as HTMLElement;
    expect(within(row).queryByRole('button', { name: 'Edit' })).toBeNull();
  });

  it('WHEN a viewer opens the views page THEN they can edit and delete their own views, public or not, and no one else\'s', async () => {
    const api = apiFor('viewer', false).on('GET /api/views', ok([view(1, 'shared-view', 'someone-else', true), view(2, 'mine', 'tester'), view(3, 'mine-public', 'tester', true)]));
    await openDashboard(api);
    goTo('Views');

    const row = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;

    for (const name of ['mine', 'mine-public']) {
      expect(within(await row(name)).getByRole('button', { name: 'Edit' })).toBeInTheDocument();
      expect(within(await row(name)).getByRole('button', { name: 'Delete' })).toBeInTheDocument();
    }
    expect(within(await row('shared-view')).queryByRole('button', { name: 'Edit' })).toBeNull();
    expect(within(await row('shared-view')).queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it('WHEN a viewer edits their private view THEN Public cannot be ticked and the view is saved private', async () => {
    const api = apiFor('viewer', false).on('GET /api/views', ok([view(7, 'mine', 'tester')])).on('PUT /api/views/7', ok(view(7, 'renamed', 'tester')));
    await openDashboard(api);
    goTo('Views');

    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    expect(screen.getByRole('checkbox', { name: 'Public (whole tenant)' })).toBeDisabled();
    expect(screen.getByRole('button', { name: 'About Visibility' })).toHaveAccessibleDescription('Only an operator or admin can make a view public.');
    fireEvent.change(screen.getByDisplayValue('mine'), { target: { value: 'renamed' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('PUT /api/views/7')).toBe(1));
    expect(api.calls.find((call) => call.method === 'PUT')?.body).toEqual({ name: 'renamed', agent_ids: [], is_public: false });
  });

  it('WHEN a viewer edits their public view THEN they can make it private', async () => {
    const api = apiFor('viewer', false).on('GET /api/views', ok([view(8, 'mine-public', 'tester', true)])).on('PUT /api/views/8', ok(view(8, 'mine-public', 'tester')));
    await openDashboard(api);
    goTo('Views');

    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    const checkbox = screen.getByRole('checkbox', { name: 'Public (whole tenant)' });
    expect(checkbox).toBeEnabled();
    fireEvent.click(checkbox);
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('PUT /api/views/8')).toBe(1));
    expect(api.calls.find((call) => call.method === 'PUT')?.body).toEqual({ name: 'mine-public', agent_ids: [], is_public: false });
  });

  it('WHEN the views list is shown THEN it names the owner by login and has no Group column', async () => {
    await openDashboard(apiFor('operator').on('GET /api/views', ok([view(1, 'prod-view', 'ann@example.com')])));
    goTo('Views');

    expect(await screen.findByText('ann@example.com')).toBeInTheDocument();
    expect(screen.queryByRole('columnheader', { name: 'Group' })).toBeNull();
  });

  it('WHEN an operator creates a view THEN there is no group field and none is sent', async () => {
    const api = apiFor('operator').on('GET /api/views', ok([])).on('POST /api/views', ok(view(5, 'new')));
    await openDashboard(api);
    goTo('Views');

    expect(screen.queryByLabelText('Group')).toBeNull();
    fireEvent.change(await screen.findByPlaceholderText('View name'), { target: { value: 'new' } });
    fireEvent.click(screen.getByRole('button', { name: 'Create View' }));

    await waitFor(() => expect(api.count('POST /api/views')).toBe(1));
    expect(api.calls.find((call) => call.method === 'POST' && call.path === '/api/views')?.body).toEqual({ name: 'new', agent_ids: [], is_public: false });
  });

  it('WHEN an owner renames their view THEN the update carries no group', async () => {
    const api = apiFor('operator').on('GET /api/views', ok([view(7, 'mine', 'tester')])).on('PUT /api/views/7', ok(view(7, 'renamed', 'tester')));
    await openDashboard(api);
    goTo('Views');

    fireEvent.click(await screen.findByRole('button', { name: 'Edit' }));
    fireEvent.change(screen.getByDisplayValue('mine'), { target: { value: 'renamed' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('PUT /api/views/7')).toBe(1));
    expect(api.calls.find((call) => call.method === 'PUT')?.body).toEqual({ name: 'renamed', agent_ids: [], is_public: false });
  });
});

describe('GIVEN a bookmark to a view that does not exist', () => {
  it('WHEN the page loads THEN the filter is cleared and a notice explains why', async () => {
    window.location.hash = '#view-99';
    const api = apiFor('viewer').on('GET /api/views', ok([view(1, 'prod-view')]));
    await openDashboard(api);

    expect(await screen.findByText(/View 99 was not found/)).toBeInTheDocument();
    expect(screen.queryByText(/Filtered to view/)).toBeNull();
    expect(await screen.findByText('web-01')).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));

    expect(screen.queryByText(/View 99 was not found/)).toBeNull();
    expect(window.location.hash).toBe('');
  });
});

describe('GIVEN an approved agent', () => {
  const agentsApi = (level: UserLevel) => apiFor(level).on('GET /api/agents', ok([agentRecord('agent-1', 'web-01')]));

  it.each(['operator'] as const)('WHEN an %s opens the agents page THEN there is no Delete button', async (role) => {
    await openDashboard(agentsApi(role));
    goTo('Agents');

    await screen.findByRole('button', { name: 'Configure' });

    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it.each(['admin'] as const)('WHEN an %s opens the agents page THEN Delete is offered', async (role) => {
    await openDashboard(agentsApi(role));
    goTo('Agents');

    expect(await screen.findByRole('button', { name: 'Delete' })).toBeInTheDocument();
  });
});

describe('GIVEN webhook URLs on the settings page', () => {
  const settings = (masked: boolean) => ({
    webhook_url: masked ? 'https://hooks.slack.com/…' : 'https://hooks.slack.com/services/secret',
    offline_after_seconds: 120,
    escalation_timeout_seconds: 3600,
    reports_enabled: false,
    reports_schedule: 'daily',
    reports_hour: 8,
    reports_day_of_week: 1,
    reports_webhook_url: '',
    webhooks_masked: masked,
  });

  it('WHEN a global operator saves THEN the webhook fields are read-only, explained, and not sent', async () => {
    const api = apiFor('operator').on('GET /api/settings', ok(settings(true)));
    await openDashboard(api);
    goTo('Settings');

    const webhook = await screen.findByLabelText('Webhook URL');
    expect(webhook).toHaveValue('https://hooks.slack.com/…');
    expect(webhook).toHaveAttribute('readonly');
    expect(screen.getByText(/only be changed by an admin/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Offline after (seconds)'), { target: { value: '150' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.count('PUT /api/settings')).toBe(1));
    const body = api.calls.find((call) => call.method === 'PUT')?.body as Record<string, unknown>;
    expect(body).toEqual({ offline_after_seconds: 150 });
  });

  it('WHEN a global admin saves THEN the real URL is editable and sent', async () => {
    const api = apiFor('admin').on('GET /api/settings', ok(settings(false)));
    await openDashboard(api);
    goTo('Settings');

    const webhook = await screen.findByLabelText('Webhook URL');
    expect(webhook).not.toHaveAttribute('readonly');
    expect(webhook).toHaveValue('https://hooks.slack.com/services/secret');

    fireEvent.change(webhook, { target: { value: 'https://hooks.slack.com/services/new' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.count('PUT /api/settings')).toBe(1));
    expect(api.calls.find((call) => call.method === 'PUT')?.body).toEqual({ webhook_url: 'https://hooks.slack.com/services/new' });
  });
});

describe('GIVEN a bookmarked view while the views list cannot load', () => {
  it('WHEN Monitoring opens THEN it offers Retry instead of waiting forever, and the bookmark stays', async () => {
    window.location.hash = '#view-5';
    const api = apiFor('viewer').on('GET /api/views', fail(500, 'views are down'));
    await openDashboard(api);

    expect(await screen.findByText(/views are down/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Retry' })).toBeInTheDocument();
    expect(screen.queryByText(/Loading…/)).toBeNull();
    expect(window.location.hash).toBe('#view-5');
  });
});

describe('GIVEN a host page opened from a saved view', () => {
  it('WHEN the user goes back to all hosts THEN the view still filters the list', async () => {
    window.location.hash = '#view-5';
    const api = apiFor('viewer')
      .on('GET /api/agents', ok([agentRecord('agent-1', 'web-01'), agentRecord('agent-2', 'db-01')]))
      .on('GET /api/views', ok([{ view_id: 5, name: 'Web', owner_id: 2, is_public: false, agent_ids: ['agent-1'], created_at: 1 }]))
      .on('GET /api/metrics/agent-1/series', ok(metricHistory([])));
    await openDashboard(api);
    fireEvent.click((await screen.findByRole('link', { name: 'web-01' })).closest('tr') as HTMLElement);
    expect(await screen.findByRole('heading', { level: 1, name: 'web-01' })).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));

    expect(await screen.findByRole('link', { name: 'web-01' })).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'db-01' })).toBeNull();
    expect(window.location.hash).toBe('#view-5');
  });
});

