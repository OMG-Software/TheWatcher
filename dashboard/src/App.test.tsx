import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { UserLevel } from './models';
import { FakeApi, fail, ok } from './testing/fakeApi';

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

const goTo = (label: string) => fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: label }));

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('GIVEN a signed-in user, level gating', () => {
  const tabs = (level: UserLevel, global = true) => async () => {
    await openDashboard(new FakeApi(level, global));
    return within(screen.getByRole('navigation'))
      .getAllByRole('button')
      .map((button) => button.textContent);
  };

  it('WHEN the level is viewer THEN operator-only and settings tabs are hidden', async () => {
    const labels = await tabs('viewer')();

    expect(labels).not.toContain('Silences');
    expect(labels).not.toContain('Maintenance');
    expect(labels).not.toContain('Settings');
  });

  it('WHEN an operator signs in to another tenant THEN silences, maintenance and that tenant\'s settings show', async () => {
    const labels = await tabs('operator', false)();

    expect(labels).toContain('Silences');
    expect(labels).toContain('Maintenance');
    expect(labels).toContain('Settings');
  });

  it('WHEN a viewer signs in to another tenant THEN settings stays hidden', async () => {
    expect(await tabs('viewer', false)()).not.toContain('Settings');
  });

  it('WHEN a global viewer signs in THEN settings stays hidden', async () => {
    expect(await tabs('viewer', true)()).not.toContain('Settings');
  });

  it('WHEN the session is an operator of the global tenant THEN settings is available', async () => {
    expect(await tabs('operator')()).toContain('Settings');
  });

  it('WHEN a viewer opens the agent list THEN the command buttons are disabled', async () => {
    await openDashboard(new FakeApi('viewer'));
    goTo('Agents');

    const restart = await screen.findByRole('button', { name: 'Restart' });

    expect(restart).toBeDisabled();
  });
});

describe('GIVEN an action that the server rejects', () => {
  it('WHEN the action fails THEN the page shows the server message', async () => {
    const api = new FakeApi('admin').on('POST /api/agents/agent-1/restart_collectors', fail(500, 'agent is not connected'));
    await openDashboard(api);
    goTo('Agents');

    fireEvent.click(await screen.findByRole('button', { name: 'Restart' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('agent is not connected');
  });

  it('WHEN the next action succeeds THEN the earlier error is cleared', async () => {
    const api = new FakeApi('admin').on('POST /api/agents/agent-1/restart_collectors', fail(500, 'agent is not connected'));
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Restart' }));
    await screen.findByRole('alert');

    api.on('POST /api/agents/agent-1/restart_collectors', ok());
    fireEvent.click(screen.getByRole('button', { name: 'Restart' }));

    await waitFor(() => expect(screen.queryByRole('alert')).toBeNull());
  });
});

describe('GIVEN data that fails to load', () => {
  it('WHEN the agent list cannot be loaded THEN an error is shown, not "no agents"', async () => {
    const api = new FakeApi('admin').on('GET /api/agents', fail(500, 'store unavailable'));
    await openDashboard(api);

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load dashboard data: store unavailable');
    expect(screen.queryByText(/No approved agents/)).toBeNull();
  });

  it('WHEN the alerts list cannot be loaded THEN the monitoring page says so instead of showing a clear board', async () => {
    const api = new FakeApi('admin').on('GET /api/alerts/unacknowledged', fail(500, 'database is locked'));
    await openDashboard(api);

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load alerts: database is locked');
  });

  it('WHEN silences cannot be loaded THEN the silences page does not claim there are none', async () => {
    const api = new FakeApi('admin').on('GET /api/silences', fail(500, 'database is locked'));
    await openDashboard(api);
    goTo('Silences');

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load silence rules');
    expect(screen.queryByText('No active silence rules.')).toBeNull();
  });
});

describe('GIVEN an expired session', () => {
  it('WHEN a poll returns 401 THEN the login screen shows with an expiry notice and polling stops', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const api = new FakeApi('admin');
    api.install();
    render(<App />);
    await screen.findByRole('navigation', { name: 'Dashboard views' });

    api.on('GET /api/agents', fail(401, 'authentication required'));
    fireEvent.click(screen.getByRole('button', { name: 'Refresh dashboard' }));

    expect(await screen.findByText(/session expired/i)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    const callsAtExpiry = api.calls.length;
    await vi.advanceTimersByTimeAsync(30_000);

    expect(api.calls.length).toBe(callsAtExpiry);
  });

  it('WHEN the user logs out on purpose THEN no expiry notice is shown', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);

    fireEvent.click(screen.getByRole('button', { name: 'Log out' }));

    expect(await screen.findByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByText(/session expired/i)).toBeNull();
  });
});

describe('GIVEN the settings page', () => {
  it('WHEN settings fail to load THEN the form is not shown and defaults can never be saved', async () => {
    const api = new FakeApi('admin').on('GET /api/settings', fail(500, 'config unreadable'));
    await openDashboard(api);
    goTo('Settings');

    expect(await screen.findByRole('alert')).toHaveTextContent('Could not load settings: config unreadable');
    expect(screen.queryByRole('button', { name: 'Save Settings' })).toBeNull();
    expect(api.calls.some((call) => call.method === 'PUT')).toBe(false);
  });

  it('WHEN settings load THEN the real values fill the form and an edit is saved', async () => {
    const settings = { webhook_url: 'https://hooks.example.com/x', offline_after_seconds: 45, escalation_timeout_seconds: 600, reports_enabled: false, reports_schedule: 'daily', reports_hour: 8, reports_day_of_week: 1, reports_webhook_url: '' };
    const api = new FakeApi('admin').on('GET /api/settings', ok(settings)).on('PUT /api/settings', ok());
    await openDashboard(api);
    goTo('Settings');

    fireEvent.change(await screen.findByLabelText('Offline after (seconds)'), { target: { value: '90' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    // Only the field that changed: the others are never sent back over what the server holds.
    await waitFor(() => expect(api.calls.find((call) => call.method === 'PUT')?.body).toEqual({ offline_after_seconds: 90 }));
  });

  it('WHEN a save fails THEN the edited values stay in the form with the server message', async () => {
    const settings = { webhook_url: '', offline_after_seconds: 45, escalation_timeout_seconds: 600, reports_enabled: false, reports_schedule: 'daily', reports_hour: 8, reports_day_of_week: 1, reports_webhook_url: '' };
    const api = new FakeApi('admin').on('GET /api/settings', ok(settings)).on('PUT /api/settings', fail(400, 'offline_after_seconds out of range'));
    await openDashboard(api);
    goTo('Settings');

    fireEvent.change(await screen.findByLabelText('Offline after (seconds)'), { target: { value: '50' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('offline_after_seconds out of range');
    expect(screen.getByLabelText('Offline after (seconds)')).toHaveValue(50);
  });
});

describe('GIVEN a form whose save fails', () => {
  it('WHEN adding a silence fails THEN the typed reason stays and the error is shown by the form', async () => {
    const api = new FakeApi('admin').on('POST /api/silences', fail(400, 'until_ms must be in the future'));
    await openDashboard(api);
    goTo('Silences');

    fireEvent.change(await screen.findByLabelText('Reason'), { target: { value: 'planned upgrade' } });
    fireEvent.click(screen.getByRole('button', { name: /Add Silence Rule/ }));

    expect(await screen.findByRole('alert')).toHaveTextContent('until_ms must be in the future');
    expect(screen.getByLabelText('Reason')).toHaveValue('planned upgrade');
  });

  it('WHEN adding a silence succeeds THEN the reason is cleared', async () => {
    const api = new FakeApi('admin').on('POST /api/silences', ok({ silence_id: 1 }));
    await openDashboard(api);
    goTo('Silences');

    fireEvent.change(await screen.findByLabelText('Reason'), { target: { value: 'planned upgrade' } });
    fireEvent.click(screen.getByRole('button', { name: /Add Silence Rule/ }));

    await waitFor(() => expect(screen.getByLabelText('Reason')).toHaveValue(''));
  });

  it('WHEN changing a password fails THEN the dialog stays open with the typed password', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/users', ok([{ user_id: 2, login: 'bob@example.com', level: 'viewer', group_ids: [], disabled: false, built_in: false }]))
      .on('PUT /api/users/2/password', fail(400, 'password must be at least 15 characters'));
    await openDashboard(api);
    goTo('Users');

    fireEvent.click(await screen.findAllByRole('button', { name: 'Password' }).then((buttons) => buttons[0]));
    fireEvent.change(screen.getByLabelText('New password'), { target: { value: 'abc' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('password must be at least 15 characters');
    expect(screen.getByLabelText('New password')).toHaveValue('abc');
  });

  it('WHEN the password dialog opens THEN it says what a new password needs', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/users', ok([{ user_id: 2, login: 'bob@example.com', level: 'viewer', group_ids: [], disabled: false, built_in: false }]));
    await openDashboard(api);
    goTo('Users');

    fireEvent.click(await screen.findAllByRole('button', { name: 'Password' }).then((buttons) => buttons[0]));

    expect(screen.getByText('At least 15 characters, and not the current password.')).toBeInTheDocument();
    // An admin's reset of someone else's password is replaced at their next sign-in.
    expect(screen.getByText('They must choose a new password of their own the next time they sign in.')).toBeInTheDocument();
  });

  it('WHEN the users page loads THEN each user shows the login, the level and the names of their groups', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/groups', ok([{ group_id: 1, name: 'viewer' }, { group_id: 2, name: 'operator' }, { group_id: 3, name: 'admin' }]))
      .on('GET /api/users', ok([{ user_id: 2, login: 'bob@example.com', level: 'operator', group_ids: [1, 2], disabled: false, built_in: false }]));
    await openDashboard(api);
    goTo('Users');

    const row = (await screen.findByText('bob@example.com')).closest('tr') as HTMLElement;

    expect(within(row).getByText('Operator')).toBeInTheDocument();
    expect(within(row).getByText('viewer, operator')).toBeInTheDocument();
    expect(within(row).queryByRole('button', { name: 'Edit' })).toBeNull();
  });

  it('WHEN an admin views users THEN Disable and Delete are offered for everyone but the built-in user', async () => {
    const user = (id: number, login: string, built_in: boolean) => ({ user_id: id, login, level: 'viewer', group_ids: [], disabled: false, built_in });
    const api = new FakeApi('admin').on('GET /api/users', ok([user(1, 'thewatcher', true), user(2, 'bob@example.com', false)]));
    await openDashboard(api);
    goTo('Users');

    const rowFor = async (name: string) => (await screen.findByText(name)).closest('tr') as HTMLElement;
    const bob = within(await rowFor('bob@example.com'));
    expect(bob.getByRole('button', { name: 'Disable' })).toBeInTheDocument();
    expect(bob.getByRole('button', { name: 'Delete' })).toBeInTheDocument();
    expect(bob.getByRole('button', { name: 'Password' })).toBeInTheDocument();

    const builtIn = within(await rowFor('thewatcher'));
    expect(builtIn.queryByRole('button', { name: 'Disable' })).toBeNull();
    expect(builtIn.queryByRole('button', { name: 'Delete' })).toBeNull();
  });

  it('WHEN an operator views users THEN there are no account controls and no New User form', async () => {
    const api = new FakeApi('operator').on('GET /api/users', ok([{ user_id: 2, login: 'bob@example.com', level: 'viewer', group_ids: [], disabled: false, built_in: false }]));
    await openDashboard(api);
    goTo('Users');

    const row = (await screen.findByText('bob@example.com')).closest('tr') as HTMLElement;

    expect(within(row).queryByRole('button', { name: 'Disable' })).toBeNull();
    expect(within(row).queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(within(row).queryByRole('button', { name: 'Password' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Add User' })).toBeNull();
  });

  it('WHEN acknowledging an alert fails THEN the dialog stays open with the typed note', async () => {
    const alert = { alert_id: 9, agent_id: 'agent-1', indicator: 'cpu', old_status: 'green', new_status: 'red', message: 'cpu high', created_at: 1000, acknowledged_by: '', acknowledged_at: 0, deleted_at: 0, note: '', escalated_at: 0 };
    const api = new FakeApi('admin')
      .on('GET /api/alerts', ok([alert]))
      .on('GET /api/alerts/unacknowledged', ok([alert]))
      .on('POST /api/alerts/9/ack', fail(409, 'alert already archived'));
    await openDashboard(api);
    goTo('Alerts');

    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge' }));
    fireEvent.change(screen.getByPlaceholderText(/Describe what you found/), { target: { value: 'restarted the service' } });
    fireEvent.click(within(screen.getByRole('heading', { name: 'Acknowledge alert' }).closest('.modal-panel') as HTMLElement).getByRole('button', { name: 'Acknowledge' }));

    expect(await screen.findByRole('alert')).toHaveTextContent('alert already archived');
    expect(screen.getByPlaceholderText(/Describe what you found/)).toHaveValue('restarted the service');
  });
});

describe('GIVEN the alerts page with archived alerts shown', () => {
  it('WHEN the dashboard polls THEN archived alerts load once, not on every poll', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Alerts');
    fireEvent.click(await screen.findByLabelText('Show archived'));
    await waitFor(() => expect(api.count('GET /api/alerts?include_archived=1')).toBe(1));

    await vi.advanceTimersByTimeAsync(5000);

    // The dashboard poll ran again, but it did not trigger an archived re-fetch of its own:
    // only the archived view's own 5 s poll adds a request.
    expect(api.count('GET /api/agents')).toBeGreaterThanOrEqual(2);
    expect(api.count('GET /api/alerts?include_archived=1')).toBe(2);
  });
});
