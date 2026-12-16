import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { ConfirmDialog } from './components/ConfirmDialog';
import { InfoTip } from './components/InfoTip';
import { Modal } from './components/Modal';
import { FakeApi, agentRecord, deferred, fail, ok, tenantSettings, type FakeReply } from './testing/fakeApi';

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

const goTo = (label: string) => fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: label }));
const dialog = () => screen.getByRole('dialog');

function alertRow(id: number, agent: string, extra: Record<string, unknown> = {}) {
  return { alert_id: id, agent_id: agent, indicator: 'cpu', old_status: 'green', new_status: 'red', message: `alert ${id}`, created_at: 1000 + id, acknowledged_by: '', acknowledged_at: 0, deleted_at: 0, note: '', escalated_at: 0, ...extra };
}

beforeEach(() => {
  window.location.hash = '';
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('GIVEN destructive actions (issue #109)', () => {
  it('WHEN Delete is clicked on the Agents page THEN a dialog names the agent and nothing is sent until it is confirmed', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');

    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));

    expect(within(dialog()).getByText('web-01')).toBeInTheDocument();
    expect(api.count('DELETE /api/agents/agent-1')).toBe(0);

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Delete agent' }));
    await waitFor(() => expect(api.count('DELETE /api/agents/agent-1')).toBe(1));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  });

  it('WHEN the delete dialog is cancelled THEN no request is sent', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Cancel' }));

    expect(screen.queryByRole('dialog')).toBeNull();
    expect(api.count('DELETE /api/agents/agent-1')).toBe(0);
  });

  it('WHEN Maintenance is clicked THEN the operator can enter a reason, and it is what is sent', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(within(await screen.findByRole('main')).getByRole('button', { name: 'Maintenance' }));

    fireEvent.change(within(dialog()).getByLabelText(/Reason/), { target: { value: 'kernel patch' } });
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Enter maintenance' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/maintenance')).toBe(1));
    expect(api.calls.find((call) => call.path.endsWith('/maintenance'))?.body).toEqual({ reason: 'kernel patch', until_ms: 0 });
  });

  it('WHEN Maintenance is confirmed without a reason THEN an empty reason is sent, not a made-up one', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(within(await screen.findByRole('main')).getByRole('button', { name: 'Maintenance' }));

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Enter maintenance' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/maintenance')).toBe(1));
    expect(api.calls.find((call) => call.path.endsWith('/maintenance'))?.body).toEqual({ reason: '', until_ms: 0 });
  });

  it('WHEN bulk Archive is clicked THEN the dialog states the count and only a confirm archives', async () => {
    const api = new FakeApi('admin').on('GET /api/alerts', ok([alertRow(1, 'agent-1'), alertRow(2, 'agent-1')]));
    await openDashboard(api);
    goTo('Alerts');
    fireEvent.click(await screen.findByRole('button', { name: 'Select all alerts' }));

    fireEvent.click(screen.getByRole('button', { name: 'Archive (2)' }));
    expect(within(dialog()).getByText(/Archive 2 selected alerts/)).toBeInTheDocument();
    expect(api.count('POST /api/alerts/bulk-archive')).toBe(0);

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Archive 2 alerts' }));
    await waitFor(() => expect(api.count('POST /api/alerts/bulk-archive')).toBe(1));
  });

  it('WHEN the confirmed action fails THEN the dialog stays open and shows the error', async () => {
    const onConfirm = vi.fn(async () => false);
    render(<ConfirmDialog busy={false} confirmLabel="Do it" errorKey="k" message="Sure?" onCancel={() => undefined} onConfirm={onConfirm} title="Confirm" />);

    fireEvent.click(screen.getByRole('button', { name: 'Do it' }));

    await waitFor(() => expect(onConfirm).toHaveBeenCalled());
    expect(screen.getByRole('dialog')).toBeInTheDocument();
  });
});

describe('GIVEN the Alerts page selection (issue #110)', () => {
  it('WHEN a filter hides selected alerts THEN the bulk button counts and archives only the visible ones', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/agents', ok([agentRecord('agent-1', 'web-01'), agentRecord('agent-2', 'db-01')]))
      .on('GET /api/alerts', ok([alertRow(1, 'agent-1'), alertRow(2, 'agent-1'), alertRow(3, 'agent-2')]));
    await openDashboard(api);
    goTo('Alerts');
    fireEvent.click(await screen.findByRole('button', { name: 'Select all alerts' }));
    expect(screen.getByRole('button', { name: 'Archive (3)' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter by agent'), { target: { value: 'agent-2' } });

    expect(screen.getByRole('button', { name: 'Archive (1)' })).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Archive (1)' }));
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Archive 1 alert' }));
    await waitFor(() => expect(api.count('POST /api/alerts/bulk-archive')).toBe(1));
    expect(api.calls.find((call) => call.path === '/api/alerts/bulk-archive')?.body).toEqual({ alert_ids: [3] });
  });

  it('WHEN acknowledged and open alerts are bulk acknowledged THEN only the open ones are sent, keeping the earlier acknowledgement', async () => {
    const api = new FakeApi('admin').on(
      'GET /api/alerts',
      ok([alertRow(1, 'agent-1'), alertRow(2, 'agent-1', { acknowledged_by: 'alice', acknowledged_at: 5000, note: 'disk swapped' })]),
    );
    await openDashboard(api);
    goTo('Alerts');
    fireEvent.click(await screen.findByRole('button', { name: 'Select all alerts' }));

    fireEvent.click(screen.getByRole('button', { name: 'Acknowledge (2)' }));
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Acknowledge' }));

    await waitFor(() => expect(api.count('POST /api/alerts/bulk-ack')).toBe(1));
    expect(api.calls.find((call) => call.path === '/api/alerts/bulk-ack')?.body).toEqual({ alert_ids: [1], note: '' });
  });

  it('WHEN an agent has only archived alerts THEN it is in the agent filter once archived alerts are shown', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/agents', ok([agentRecord('agent-1', 'web-01'), agentRecord('agent-2', 'db-01')]))
      .on('GET /api/alerts', ok([alertRow(1, 'agent-1')]))
      .on('GET /api/alerts?include_archived=1', ok([alertRow(1, 'agent-1'), alertRow(2, 'agent-2', { deleted_at: 5 })]));
    await openDashboard(api);
    goTo('Alerts');
    await screen.findByText('alert 1');
    expect(within(screen.getByLabelText('Filter by agent')).queryByRole('option', { name: 'db-01' })).toBeNull();

    fireEvent.click(screen.getByLabelText('Show archived'));

    await waitFor(() => expect(within(screen.getByLabelText('Filter by agent')).getByRole('option', { name: 'db-01' })).toBeInTheDocument());
  });

  it('WHEN the list is longer than one page THEN every page is read and nothing is called truncated', async () => {
    const firstPage = Array.from({ length: 1000 }, (_, i) => alertRow(i + 1, 'agent-1'));
    const lastPage = [alertRow(1001, 'agent-1')];
    let requests = 0;
    const api = new FakeApi('admin').on('GET /api/alerts', () => ok(requests++ === 0 ? firstPage : lastPage));
    await openDashboard(api);
    goTo('Alerts');

    await waitFor(() => expect(requests).toBe(2));
    expect(screen.queryByText(/Showing the newest/)).toBeNull();
  });
});

describe('GIVEN an active view that is gone (issue #165)', () => {
  it('WHEN the bookmarked view does not exist THEN the filter and hash are dropped and agents show', async () => {
    window.location.hash = 'view-99';
    await openDashboard(new FakeApi('admin').on('GET /api/views', ok([])));

    expect(await screen.findByText('web-01')).toBeInTheDocument();
    expect(screen.queryByText(/Filtered to view/)).toBeNull();
    // The view is dropped while rendering, but the hash only in the effect that
    // follows, which can run after the agents are already on screen.
    await waitFor(() => expect(window.location.hash).not.toBe('#view-99'));
  });

  it('WHEN the view exists THEN only its agents show, with its name', async () => {
    window.location.hash = 'view-1';
    const views = [{ view_id: 1, name: 'Edge', owner_user_id: 1, owner_login: 'tester', is_public: false, agent_ids: ['agent-2'], created_at: 1 }];
    const api = new FakeApi('admin')
      .on('GET /api/agents', ok([agentRecord('agent-1', 'web-01'), agentRecord('agent-2', 'db-01')]))
      .on('GET /api/views', ok(views));
    await openDashboard(api);

    expect(await screen.findByText('db-01')).toBeInTheDocument();
    expect(screen.queryByText('web-01')).toBeNull();
    expect(screen.getByText('Edge')).toBeInTheDocument();
  });
});

describe('GIVEN the server status engine (issue #114)', () => {
  const withStatus = (connected: boolean, indicator_status: Record<string, string>) => ({ ...agentRecord('agent-1', 'web-01'), connected, indicator_status });

  it('WHEN the server reports cpu red THEN the row shows Critical', async () => {
    await openDashboard(new FakeApi('admin').on('GET /api/agents', ok([withStatus(true, { cpu: 'red', memory: 'green' })])));

    expect(await screen.findByText('Critical')).toBeInTheDocument();
  });

  it('WHEN a host is offline THEN the row says Offline and the summary agrees', async () => {
    await openDashboard(new FakeApi('admin').on('GET /api/agents', ok([withStatus(false, { cpu: 'green', memory: 'green' })])));

    await waitFor(() => expect(screen.getAllByText('Offline')).toHaveLength(2)); // summary card and row
  });
});

describe('GIVEN accessibility of rows and dialogs (issue #115)', () => {
  it('WHEN a row is expanded with the keyboard-reachable toggle THEN aria-expanded flips', async () => {
    await openDashboard(new FakeApi('admin'));
    const toggle = await screen.findByRole('button', { name: 'Expand web-01' });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(toggle);

    expect(screen.getByRole('button', { name: 'Collapse web-01' })).toHaveAttribute('aria-expanded', 'true');
  });

  it('WHEN a tab is active THEN it has aria-current', async () => {
    await openDashboard(new FakeApi('admin'));

    expect(within(screen.getByRole('navigation')).getByRole('button', { name: 'Monitoring' })).toHaveAttribute('aria-current', 'page');
  });

  it('WHEN a busy action button is rendered THEN it keeps its name', () => {
    render(<ConfirmDialog busy confirmLabel="Delete agent" errorKey="k" message="m" onCancel={() => undefined} onConfirm={async () => true} title="t" />);

    expect(screen.getByRole('dialog')).toHaveAttribute('open');
    expect(screen.getByRole('button', { name: 'Delete agent' })).toBeDisabled();
  });
});

// The Modal component's own behaviour (open, focus, Escape, backdrop) is tested in components/Modal.test.tsx.

describe('GIVEN retention, which moved to Control Panel', () => {
  it('WHEN the Settings page opens THEN it has no retention field', async () => {
    await openDashboard(new FakeApi('admin'));
    goTo('Settings');

    await screen.findByLabelText('Offline after (seconds)');
    expect(screen.queryByText('Data Retention')).toBeNull();
    expect(screen.queryByLabelText(/retention/i)).toBeNull();
  });

  it('WHEN an older server still reports retention keys THEN a save does not send them back', async () => {
    const api = new FakeApi('admin');
    api.on('GET /api/settings', ok({ ...tenantSettings(), metrics_retention_days: 7, alerts_retention_days: 90 }));
    await openDashboard(api);
    goTo('Settings');

    fireEvent.change(await screen.findByLabelText('Offline after (seconds)'), { target: { value: '90' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    // The fake server refuses a retention key with 400, as the real one does: the save went through.
    await waitFor(() => expect(api.settings.get(1)?.offline_after_seconds).toBe(90));
    const sent = api.calls.find((call) => call.method === 'PUT')?.body as Record<string, unknown>;
    expect(sent.offline_after_seconds).toBe(90);
    expect(Object.keys(sent).filter((key) => key.includes('retention'))).toEqual([]);
  });
});

describe('GIVEN the threshold tables in the Configure dialog (settings alignment)', () => {
  const disk = { mount_point: '/data', device: '/dev/sdb1', enabled: true, thresholds: { warning_percent: 80, degraded_percent: 90, critical_percent: 95 }, anomaly: { multiplier: 0, baseline_window_hours: 24 } };

  it('WHEN a cell is edited THEN it is named by its row and column and the save changes only that item', async () => {
    const api = new FakeApi('admin').on('GET /api/agents', ok([{ ...agentRecord('agent-1', 'web-01'), collector_config: { disks: [disk], processes: [{ name: 'nginx', expected_count: 2, enabled: true }] } }]));
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));

    fireEvent.change(within(dialog()).getByLabelText('/data Critical %'), { target: { value: '97' } });
    fireEvent.change(within(dialog()).getByLabelText('CPU Anomaly multiplier'), { target: { value: '2.5' } });
    fireEvent.change(within(dialog()).getByLabelText('Expected count'), { target: { value: '4' } });
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/collector_config')).toBe(1));
    const sent = api.calls.find((call) => call.path === '/api/agents/agent-1/collector_config')?.body as { collector_config: { cpu_anomaly: { multiplier: number }; memory_anomaly: { multiplier: number }; disks: (typeof disk)[]; processes: { expected_count: number }[] } };
    expect(sent.collector_config.disks[0].thresholds).toEqual({ warning_percent: 80, degraded_percent: 90, critical_percent: 97 });
    expect(sent.collector_config.cpu_anomaly.multiplier).toBe(2.5);
    expect(sent.collector_config.memory_anomaly.multiplier).toBe(0);
    expect(sent.collector_config.processes[0].expected_count).toBe(4);
  });
});

describe('GIVEN the Log Watches table in the Configure dialog', () => {
  it('WHEN a watch is switched to the journal and named THEN it is saved with its unit in target and no path', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Log Watch' }));
    fireEvent.change(within(dialog()).getByLabelText('Log source'), { target: { value: 'journal' } });
    fireEvent.change(within(dialog()).getByLabelText('Journal unit'), { target: { value: 'nginx.service' } });
    fireEvent.change(within(dialog()).getByLabelText('Log match pattern'), { target: { value: 'failed' } });
    fireEvent.change(within(dialog()).getByLabelText('Log indicator name'), { target: { value: 'nginx' } });
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/collector_config')).toBe(1));
    const sent = api.calls.find((call) => call.path === '/api/agents/agent-1/collector_config')?.body as { collector_config: { logs: Record<string, unknown>[] } };
    expect(sent.collector_config.logs).toEqual([
      { path: '', pattern: 'failed', indicator_name: 'nginx', severity: 'red', enabled: true, source: 'journal', target: 'nginx.service' },
    ]);
  });

  it('WHEN an agent has a file watch saved before sources existed THEN it shows as a file watch with its path', async () => {
    const legacy = { path: '/var/log/syslog', pattern: 'error', indicator_name: 'syslog', severity: 'red', enabled: true };
    const api = new FakeApi('admin').on('GET /api/agents', ok([{ ...agentRecord('agent-1', 'web-01'), collector_config: { logs: [legacy] } }]));
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));

    expect(within(dialog()).getByLabelText('Log source')).toHaveValue('file');
    expect(within(dialog()).getByLabelText('Log file path')).toHaveValue('/var/log/syslog');
  });

  it('WHEN an operator opens it THEN the watches are read-only, say why, and a save sends them unchanged', async () => {
    // GIVEN an operator and an agent with one file watch (log monitors are an admin's: ADR-0019)
    const watch = { path: '/var/log/syslog', pattern: 'error', indicator_name: 'syslog', severity: 'red', enabled: true, source: 'file', target: '' };
    const api = new FakeApi('operator').on('GET /api/agents', ok([{ ...agentRecord('agent-1', 'web-01'), collector_config: { logs: [watch] } }]));
    await openDashboard(api);
    goTo('Agents');
    // WHEN the Configure dialog is opened
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));

    // THEN no watch can be added, changed or removed, and the dialog says only an admin can
    expect(within(dialog()).getByRole('button', { name: 'Log Watch' })).toBeDisabled();
    expect(within(dialog()).getByLabelText('Log source')).toBeDisabled();
    expect(within(dialog()).getByLabelText('Log file path')).toBeDisabled();
    expect(within(dialog()).getByLabelText('Log match pattern')).toBeDisabled();
    expect(within(dialog()).getByRole('button', { name: 'Remove' })).toBeDisabled();
    expect(within(dialog()).getByText('Only an admin can change log watches.')).toBeInTheDocument();

    // AND the rest of the configuration still saves, with the watch as it was
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(api.count('POST /api/agents/agent-1/collector_config')).toBe(1));
    const sent = api.calls.find((call) => call.path === '/api/agents/agent-1/collector_config')?.body as { collector_config: { logs: Record<string, unknown>[] } };
    expect(sent.collector_config.logs).toEqual([watch]);
  });

  it('WHEN an admin opens it THEN the watches can be changed and no note is shown', async () => {
    // GIVEN an admin
    await openDashboard(new FakeApi('admin'));
    goTo('Agents');
    // WHEN the Configure dialog is opened
    fireEvent.click(await screen.findByRole('button', { name: 'Configure' }));
    // THEN a watch can be added and there is no read-only note
    expect(within(dialog()).getByRole('button', { name: 'Log Watch' })).toBeEnabled();
    expect(within(dialog()).queryByText('Only an admin can change log watches.')).not.toBeInTheDocument();
  });
});

describe('GIVEN the forms above the lists (page alignment)', () => {
  it('WHEN a maintenance window is filled in by its captions THEN it is scheduled with those values', async () => {
    const api = new FakeApi('admin').on('POST /api/maintenance-windows', ok({ window_id: 1 }));
    await openDashboard(api);
    goTo('Maintenance');

    fireEvent.change(await screen.findByLabelText('Agent'), { target: { value: 'agent-1' } });
    fireEvent.change(screen.getByLabelText('Start date'), { target: { value: '2030-01-02' } });
    fireEvent.change(screen.getByLabelText('Start time'), { target: { value: '03:00' } });
    fireEvent.change(screen.getByLabelText('Duration (hours)'), { target: { value: '2' } });
    fireEvent.change(screen.getByLabelText('Reason'), { target: { value: 'Disk swap' } });
    fireEvent.click(screen.getByRole('button', { name: 'Schedule' }));

    await waitFor(() => expect(api.count('POST /api/maintenance-windows')).toBe(1));
    const body = api.calls.find((call) => call.method === 'POST' && call.path === '/api/maintenance-windows')?.body as { agent_id: string; start_ms: number; end_ms: number; reason: string };
    expect(body).toMatchObject({ agent_id: 'agent-1', reason: 'Disk swap', start_ms: new Date('2030-01-02T03:00').getTime() });
    expect(body.end_ms - body.start_ms).toBe(2 * 3_600_000);
  });

  it('WHEN a user is filled in by its captions THEN it is created with the email, password and starting group', async () => {
    const api = new FakeApi('admin').on('POST /api/users', ok({ user_id: 9 }));
    await openDashboard(api);
    goTo('Users');

    fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'carol@example.com' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'a-long-enough-password' } });
    fireEvent.change(screen.getByLabelText('Starting group'), { target: { value: 'operator' } });
    fireEvent.click(screen.getByRole('button', { name: 'Add User' }));

    await waitFor(() => expect(api.count('POST /api/users')).toBe(1));
    expect(api.calls.find((call) => call.method === 'POST' && call.path === '/api/users')?.body).toEqual({ login: 'carol@example.com', password: 'a-long-enough-password', group: 'operator' });
  });

  it('WHEN the new user form is first shown THEN the starting group is viewer and the group list offers the three levels', async () => {
    await openDashboard(new FakeApi('admin'));
    goTo('Users');

    const group = await screen.findByLabelText('Starting group');

    expect(group).toHaveValue('viewer');
    expect(within(group).getAllByRole('option').map((option) => option.getAttribute('value'))).toEqual(['viewer', 'operator', 'admin']);
  });

  it('WHEN an agent description is set THEN its box is named for the agent and the description is sent', async () => {
    const api = new FakeApi('admin').on('POST /api/agents/agent-1/description', ok({ ok: true }));
    await openDashboard(api);
    goTo('Agents');

    fireEvent.change(await screen.findByLabelText(/^Description of /), { target: { value: 'Front end' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/description')).toBe(1));
    expect(api.calls.find((call) => call.method === 'POST' && call.path === '/api/agents/agent-1/description')?.body).toEqual({ description: 'Front end' });
  });

  it('WHEN a description is saved but the agents fail to reload THEN the box keeps showing what was saved', async () => {
    let agentsFail = false;
    const api = new FakeApi('admin')
      .on('POST /api/agents/agent-1/description', () => {
        agentsFail = true;
        return ok({ ok: true });
      })
      .on('GET /api/agents', () => (agentsFail ? fail(500, 'database unavailable') : ok([agentRecord('agent-1', 'web-01')])));
    await openDashboard(api);
    goTo('Agents');
    const box = await screen.findByLabelText(/^Description of /);

    fireEvent.change(box, { target: { value: 'Front end' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/description')).toBe(1));
    await waitFor(() => expect(api.count('GET /api/agents')).toBeGreaterThanOrEqual(2));
    expect(screen.getByLabelText(/^Description of /)).toHaveValue('Front end');
  });

  it('WHEN the box is edited back to the old description while the save is in flight THEN that edit is kept', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const save = deferred<FakeReply>();
    let saved = false;
    const api = new FakeApi('admin')
      .on('POST /api/agents/agent-1/description', () => save.promise)
      .on('GET /api/agents', () => ok([{ ...agentRecord('agent-1', 'web-01'), description: saved ? 'Front end' : '' }]));
    await openDashboard(api);
    goTo('Agents');
    fireEvent.change(await screen.findByLabelText(/^Description of /), { target: { value: 'Front end' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set' }));
    await waitFor(() => expect(api.count('POST /api/agents/agent-1/description')).toBe(1));

    // The user changes their mind while the save is in flight, and a poll brings the old description meanwhile.
    fireEvent.change(screen.getByLabelText(/^Description of /), { target: { value: '' } });
    const polledBefore = api.count('GET /api/agents');
    await vi.advanceTimersByTimeAsync(5500);
    await waitFor(() => expect(api.count('GET /api/agents')).toBeGreaterThan(polledBefore));
    saved = true;
    save.resolve(ok({ ok: true }));

    // Once the save's refresh shows the saved description, the box still holds the later edit, ready to Set.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Set' })).toBeEnabled());
    expect(screen.getByLabelText(/^Description of /)).toHaveValue('');
  });

  it('WHEN the box is edited back to the old description while saving and the reload fails THEN that edit survives the next poll', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const save = deferred<FakeReply>();
    let reloads: 'old' | 'fail' | 'saved' = 'old';
    const api = new FakeApi('admin')
      .on('POST /api/agents/agent-1/description', () => save.promise)
      .on('GET /api/agents', () =>
        reloads === 'fail'
          ? fail(500, 'database unavailable')
          : ok([{ ...agentRecord('agent-1', 'web-01'), description: reloads === 'saved' ? 'Front end' : '' }]),
      );
    await openDashboard(api);
    goTo('Agents');
    fireEvent.change(await screen.findByLabelText(/^Description of /), { target: { value: 'Front end' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set' }));
    await waitFor(() => expect(api.count('POST /api/agents/agent-1/description')).toBe(1));

    // The user changes their mind while saving; the save succeeds but its reload fails, leaving the old data.
    fireEvent.change(screen.getByLabelText(/^Description of /), { target: { value: '' } });
    reloads = 'fail';
    const before = api.count('GET /api/agents');
    save.resolve(ok({ ok: true }));
    await waitFor(() => expect(api.count('GET /api/agents')).toBeGreaterThan(before));

    // A later poll brings the saved description.
    reloads = 'saved';
    const polled = api.count('GET /api/agents');
    await vi.advanceTimersByTimeAsync(5500);
    await waitFor(() => expect(api.count('GET /api/agents')).toBeGreaterThan(polled));

    // The later edit is still in the box, ready to Set.
    await waitFor(() => expect(screen.getByRole('button', { name: 'Set' })).toBeEnabled());
    expect(screen.getByLabelText(/^Description of /)).toHaveValue('');
  });

  it('WHEN another operator saves a description right after this one THEN the box shows theirs once the agents load again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    let stored = '';
    const api = new FakeApi('admin')
      .on('POST /api/agents/agent-1/description', () => {
        // Another operator's save lands before this save's reload reads the description.
        stored = 'Back end';
        return ok({ ok: true });
      })
      .on('GET /api/agents', () => ok([{ ...agentRecord('agent-1', 'web-01'), description: stored }]));
    await openDashboard(api);
    goTo('Agents');
    fireEvent.change(await screen.findByLabelText(/^Description of /), { target: { value: 'Front end' } });
    fireEvent.click(screen.getByRole('button', { name: 'Set' }));
    await waitFor(() => expect(api.count('POST /api/agents/agent-1/description')).toBe(1));

    // A poll after the save brings the other operator's description.
    const polled = api.count('GET /api/agents');
    await vi.advanceTimersByTimeAsync(5500);
    await waitFor(() => expect(api.count('GET /api/agents')).toBeGreaterThan(polled));

    // The unchanged draft no longer hides it.
    await waitFor(() => expect(screen.getByLabelText(/^Description of /)).toHaveValue('Back end'));
  });
});

describe('GIVEN an expanded row (issue #111)', () => {
  it('WHEN the poll interval passes THEN its history is fetched again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = new FakeApi('admin');
    await openDashboard(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Expand web-01' }));
    await waitFor(() => expect(api.count('GET /api/metrics/agent-1?limit=20')).toBe(1));

    await vi.advanceTimersByTimeAsync(5500);

    expect(api.count('GET /api/metrics/agent-1?limit=20')).toBeGreaterThanOrEqual(2);
  });
});

describe('GIVEN the maintenance reason (review)', () => {
  it('WHEN the reason has surrounding spaces THEN it is sent exactly as typed', async () => {
    const api = new FakeApi('admin');
    await openDashboard(api);
    goTo('Agents');
    fireEvent.click(within(await screen.findByRole('main')).getByRole('button', { name: 'Maintenance' }));

    fireEvent.change(within(dialog()).getByLabelText(/Reason/), { target: { value: '  patch window  ' } });
    fireEvent.click(within(dialog()).getByRole('button', { name: 'Enter maintenance' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/maintenance')).toBe(1));
    expect(api.calls.find((call) => call.path.endsWith('/maintenance'))?.body).toEqual({ reason: '  patch window  ', until_ms: 0 });
  });
});

describe('GIVEN many expanded rows (review: bounded polling)', () => {
  const four = () =>
    new FakeApi('admin').on('GET /api/agents', ok(['a', 'b', 'c', 'd'].map((id) => agentRecord(`agent-${id}`, `host-${id}`))));

  it('WHEN four rows are expanded THEN only the three most recent keep polling, and the oldest can be refreshed by hand', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = four();
    await openDashboard(api);
    for (const id of ['a', 'b', 'c', 'd']) fireEvent.click(await screen.findByRole('button', { name: `Expand host-${id}` }));
    await waitFor(() => expect(api.count('GET /api/metrics/agent-d?limit=20')).toBeGreaterThanOrEqual(1));
    const before = (id: string) => api.count(`GET /api/metrics/agent-${id}?limit=20`);
    const start = { a: before('a'), d: before('d') };

    await vi.advanceTimersByTimeAsync(5500);

    expect(before('a')).toBe(start.a); // the oldest expanded row stopped polling
    expect(before('d')).toBeGreaterThan(start.d);

    fireEvent.click(screen.getAllByRole('button', { name: 'Refresh' })[0]);
    await waitFor(() => expect(before('a')).toBe(start.a + 1));
  });

  it('WHEN the tab is hidden THEN detail polling pauses', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const api = new FakeApi('admin');
    await openDashboard(api);
    fireEvent.click(await screen.findByRole('button', { name: 'Expand web-01' }));
    await waitFor(() => expect(api.count('GET /api/metrics/agent-1?limit=20')).toBe(1));
    Object.defineProperty(document, 'hidden', { configurable: true, get: () => true });
    try {
      await vi.advanceTimersByTimeAsync(11_000);
      expect(api.count('GET /api/metrics/agent-1?limit=20')).toBe(1);
    } finally {
      Object.defineProperty(document, 'hidden', { configurable: true, get: () => false });
    }
  });
});

describe('GIVEN time-based rows (review: useNow)', () => {
  it('WHEN a maintenance window ends THEN it stops showing as active within one poll interval', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const now = Date.now();
    const windows = [{ window_id: 1, agent_id: '*', start_ms: now - 60_000, end_ms: now + 2000, reason: 'patch', created_by: 'tester', created_at: 1 }];
    await openDashboard(new FakeApi('admin').on('GET /api/maintenance-windows', ok(windows)));
    goTo('Maintenance');
    const row = (await screen.findByText('patch')).closest('tr') as HTMLElement;
    expect(row).toHaveClass('maint-active');

    await vi.advanceTimersByTimeAsync(5500);

    expect(row).not.toHaveClass('maint-active');
  });
});

describe('GIVEN an info tip inside a dialog (review)', () => {
  it('WHEN Escape is pressed with the tip open THEN the tip closes first and the dialog stays; a second Escape closes the dialog', () => {
    function Harness() {
      const [open, setOpen] = React.useState(true);
      return open ? (
        <Modal onClose={() => setOpen(false)} title="With help">
          <InfoTip label="Thing" text="Explains the thing." />
        </Modal>
      ) : null;
    }
    render(<Harness />);
    const tip = screen.getByRole('button', { name: 'About Thing' });
    fireEvent.click(tip);
    expect(tip).toHaveAttribute('aria-expanded', 'true');

    fireEvent.keyDown(tip, { key: 'Escape' });
    expect(tip).toHaveAttribute('aria-expanded', 'false');
    expect(screen.getByRole('dialog')).toBeInTheDocument();

    fireEvent.keyDown(tip, { key: 'Escape' });
    expect(screen.queryByRole('dialog')).toBeNull();
  });
});

describe('GIVEN a dialog that focuses its own field (review: focus return)', () => {
  it('WHEN a ConfirmDialog with a reason field closes THEN focus returns to the opener, not the removed input', () => {
    function Harness() {
      const [open, setOpen] = React.useState(false);
      return (
        <>
          <button onClick={() => setOpen(true)}>opener</button>
          {open ? <ConfirmDialog busy={false} confirmLabel="Go" errorKey="k" message="m" onCancel={() => setOpen(false)} onConfirm={async () => true} reasonLabel="Reason" title="t" /> : null}
        </>
      );
    }
    render(<Harness />);
    const opener = screen.getByText('opener');
    opener.focus();
    fireEvent.click(opener);
    expect(dialog().contains(document.activeElement)).toBe(true);
    expect(document.activeElement).toBe(within(dialog()).getByLabelText(/Reason/));

    fireEvent.click(within(dialog()).getByRole('button', { name: 'Cancel' }));

    expect(document.activeElement).toBe(opener);
  });
});

describe('GIVEN the component status dots (review: Sonar S6845)', () => {
  it('WHEN a dot is rendered THEN it is a real button named with its status', async () => {
    await openDashboard(new FakeApi('admin'));

    expect(await screen.findByRole('button', { name: /^CPU: / })).toBeInTheDocument();
  });
});

describe('GIVEN review fixes on the Monitoring and Alerts pages (PR 190)', () => {
  it('WHEN a component status dot is clicked THEN the row does not expand or collapse', async () => {
    await openDashboard(new FakeApi('admin'));
    const dot = await screen.findByRole('button', { name: /^CPU: / });

    fireEvent.click(dot);
    expect(screen.getByRole('button', { name: 'Expand web-01' })).toHaveAttribute('aria-expanded', 'false');

    fireEvent.click(screen.getByRole('button', { name: 'Expand web-01' }));
    fireEvent.click(screen.getByRole('button', { name: /^CPU: / }));
    expect(screen.getByRole('button', { name: 'Collapse web-01' })).toHaveAttribute('aria-expanded', 'true');
  });

  it('WHEN a filter hides selected alerts and is then cleared THEN the hidden alerts are no longer selected', async () => {
    const api = new FakeApi('admin')
      .on('GET /api/agents', ok([agentRecord('agent-1', 'web-01'), agentRecord('agent-2', 'db-01')]))
      .on('GET /api/alerts', ok([alertRow(1, 'agent-1'), alertRow(3, 'agent-2')]));
    await openDashboard(api);
    goTo('Alerts');
    fireEvent.click(await screen.findByRole('button', { name: 'Select all alerts' }));
    expect(screen.getByRole('button', { name: 'Archive (2)' })).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Filter by agent'), { target: { value: 'agent-2' } });
    fireEvent.change(screen.getByLabelText('Filter by agent'), { target: { value: '' } });

    expect(screen.getByRole('button', { name: 'Archive (1)' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Select alert for web-01/ })).toHaveAttribute('aria-pressed', 'false');
  });

  it('WHEN a row is collapsed THEN its in-flight history and log requests are aborted', async () => {
    const hold = deferred<FakeReply>();
    const api = new FakeApi('admin')
      .on('GET /api/metrics/agent-1?limit=20', () => hold.promise)
      .on('GET /api/agents/agent-1/log-matches?limit=20', () => hold.promise);
    const fetchMock = api.install();
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: 'Expand web-01' }));
    await waitFor(() => expect(api.count('GET /api/metrics/agent-1?limit=20')).toBe(1));
    await waitFor(() => expect(api.count('GET /api/agents/agent-1/log-matches?limit=20')).toBe(1));
    const signalOf = (path: string) =>
      (fetchMock.mock.calls.find(([url]) => url === path)?.[1] as RequestInit | undefined)?.signal;
    expect(signalOf('/api/metrics/agent-1?limit=20')?.aborted).toBe(false);

    fireEvent.click(screen.getByRole('button', { name: 'Collapse web-01' }));

    expect(signalOf('/api/metrics/agent-1?limit=20')?.aborted).toBe(true);
    expect(signalOf('/api/agents/agent-1/log-matches?limit=20')?.aborted).toBe(true);
    hold.resolve(ok([]));
  });
});
