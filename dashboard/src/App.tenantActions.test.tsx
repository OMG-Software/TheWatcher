import { act, fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setActingTenant } from './api';
import { FakeApi, deferred, fail, ok, type FakeReply } from './testing/fakeApi';

const tenant = (tenantId: number, name: string, global = false) => ({
  tenant_id: tenantId,
  name,
  global,
  suspended: false,
  created_at: 1_700_000_000_000,
  agent_count: 0,
  user_count: 1,
});

const GLOBAL = tenant(1, 'Global', true);
const ACME = tenant(2, 'Acme');
const alertRecord = { alert_id: 9, agent_id: 'agent-1', indicator: 'cpu', old_status: 'green', new_status: 'red', message: 'cpu high', created_at: 1000, acknowledged_by: '', acknowledged_at: 0, deleted_at: 0, note: '', escalated_at: 0 };

const picker = () => screen.getByRole('combobox', { name: 'Tenant' }) as HTMLSelectElement;
const optionLabels = () => within(picker()).getAllByRole('option').map((option) => option.textContent);
const choose = (value: string) => fireEvent.change(picker(), { target: { value } });
const goTo = (label: string) => fireEvent.click(within(screen.getByRole('navigation', { name: 'Dashboard views' })).getByRole('button', { name: label }));

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

afterEach(() => {
  setActingTenant(null);
  vi.unstubAllGlobals();
  vi.useRealTimers();
});

describe('GIVEN a multi-request action started in one tenant', () => {
  it('WHEN the user switches tenant while Acknowledge & Archive is waiting on its first request THEN the archive still goes to the tenant it started in', async () => {
    const ack = deferred<FakeReply>();
    const api = new FakeApi('admin')
      .on('GET /api/tenants', ok([GLOBAL, ACME]))
      .on('GET /api/alerts', ok([alertRecord]))
      .on('GET /api/alerts/unacknowledged', ok([alertRecord]))
      .on('POST /api/alerts/9/ack', () => ack.promise);
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    goTo('Alerts');
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge & Archive' }));
    await waitFor(() => expect(api.count('POST /api/alerts/9/ack')).toBe(1));

    choose('2');
    await screen.findByRole('status', { name: 'Working tenant' });
    ack.resolve(ok());

    await waitFor(() => expect(api.count('DELETE /api/alerts/9')).toBe(1));
    const sent = api.calls.filter((call) => call.path === '/api/alerts/9');
    expect(sent.map((call) => call.tenant)).toEqual([null]);
    expect(api.calls.find((call) => call.path === '/api/alerts/9/ack')?.tenant).toBeNull();
  });
});

describe('GIVEN the tenant list in the picker', () => {
  it('WHEN the first load fails THEN the failure is shown with a Retry that loads the list', async () => {
    let healthy = false;
    const api = new FakeApi('operator').on('GET /api/tenants', () => (healthy ? ok([GLOBAL, ACME]) : fail(500, 'database busy')));
    await openDashboard(api);

    const failure = await screen.findByText(/Could not load tenants: database busy/);
    expect(optionLabels()).toEqual(['Your tenant']);
    healthy = true;
    fireEvent.click(within(failure.closest('[role="alert"]') as HTMLElement).getByRole('button', { name: 'Retry' }));

    await waitFor(() => expect(optionLabels()).toEqual(['Global', 'Acme']));
    expect(screen.queryByText(/Could not load tenants/)).toBeNull();
  });

  it('WHEN Refresh dashboard is pressed THEN the tenant list is read again too', async () => {
    const api = new FakeApi('operator').on('GET /api/tenants', ok([GLOBAL]));
    await openDashboard(api);
    await waitFor(() => expect(api.count('GET /api/tenants')).toBe(1));
    api.on('GET /api/tenants', ok([GLOBAL, ACME]));

    fireEvent.click(screen.getByRole('button', { name: 'Refresh dashboard' }));

    await waitFor(() => expect(optionLabels()).toEqual(['Global', 'Acme']));
  });

  it('WHEN time passes THEN a tenant created elsewhere appears, and a failed refresh keeps the last good list', async () => {
    vi.useFakeTimers({ toFake: ['setInterval', 'clearInterval'] });
    const api = new FakeApi('operator').on('GET /api/tenants', ok([GLOBAL]));
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toEqual(['Global']));

    api.on('GET /api/tenants', ok([GLOBAL, ACME]));
    await act(() => vi.advanceTimersByTimeAsync(15_000));
    await waitFor(() => expect(optionLabels()).toEqual(['Global', 'Acme']));

    api.on('GET /api/tenants', fail(500, 'database busy'));
    await act(() => vi.advanceTimersByTimeAsync(15_000));

    expect(optionLabels()).toEqual(['Global', 'Acme']);
  });
});
