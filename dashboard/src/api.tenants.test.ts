import { afterEach, describe, expect, it, vi } from 'vitest';
import {
  acknowledgeAlert,
  approveAgent,
  archiveAlert,
  bulkAcknowledgeAlerts,
  bulkArchiveAlerts,
  captureActingTenant,
  createTenant,
  deleteTenant,
  fetchAgents,
  fetchControlAgents,
  fetchControlUsers,
  fetchRetentionSettings,
  fetchSession,
  fetchTenants,
  logout,
  markSessionChanged,
  onSessionChangedElsewhere,
  renameTenant,
  SessionChangedError,
  resumeTenant,
  setActingTenant,
  setSessionId,
  suspendTenant,
  updateRetentionSettings,
  updateSettings,
} from './api';

const SESSION = 'ab'.repeat(16);

function stubFetch(body: unknown = { ok: true }) {
  const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => body });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

afterEach(() => {
  setActingTenant(null);
  setSessionId(null);
  vi.unstubAllGlobals();
});

describe('GIVEN the tenant a tab works in', () => {
  it('WHEN no tenant is chosen THEN requests carry no tenant header', async () => {
    const fetchMock = stubFetch([]);

    await fetchAgents();
    await approveAgent('agent-1');

    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/agents', { credentials: 'include' });
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/agents/agent-1/approve', { credentials: 'include', method: 'POST' });
  });

  it('WHEN another tenant is chosen THEN every request names it, beside its own headers', async () => {
    const fetchMock = stubFetch([]);
    setActingTenant(7);

    await fetchAgents();
    await approveAgent('agent-1');
    await updateSettings({ offline_after_seconds: 60 });

    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/agents', { credentials: 'include', headers: { 'X-TheWatcher-Tenant': '7' } });
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/agents/agent-1/approve', {
      credentials: 'include',
      headers: { 'X-TheWatcher-Tenant': '7' },
      method: 'POST',
    });
    expect(fetchMock).toHaveBeenNthCalledWith(3, '/api/settings', {
      body: JSON.stringify({ offline_after_seconds: 60 }),
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-TheWatcher-Tenant': '7' },
      method: 'PUT',
    });
  });

  it('WHEN the session changes THEN the choice is dropped and requests act in the new user\'s own tenant', async () => {
    const fetchMock = stubFetch([]);
    setActingTenant(7);

    markSessionChanged();
    await fetchAgents();

    expect(fetchMock).toHaveBeenCalledWith('/api/agents', { credentials: 'include' });
  });

  it('WHEN the session, the tenants or Control Panel are read or changed THEN the user\'s own tenant is used whatever was chosen', async () => {
    const fetchMock = stubFetch({ tenant_id: 4, admin_user_id: 9, admin_password: 'abcd-efgh' });
    setActingTenant(7);

    await fetchSession();
    await fetchTenants();
    await fetchControlAgents();
    await fetchControlUsers();
    await fetchRetentionSettings();
    await updateRetentionSettings({ alerts_retention_days: 120 });
    await createTenant('Beta', 'boss@beta.test');
    await renameTenant(4, 'Beta Ltd');
    await suspendTenant(4);
    await resumeTenant(4);
    await deleteTenant(4);

    for (const [, init] of fetchMock.mock.calls) {
      expect((init as RequestInit).headers ?? {}).not.toHaveProperty('X-TheWatcher-Tenant');
    }
  });
});

describe('GIVEN the server-wide retention settings', () => {
  it('WHEN they are read and changed THEN Control Panel\'s settings route is used, with only the changed periods sent', async () => {
    const periods = { metrics_retention_days: 7, status_history_retention_days: 90, alerts_retention_days: 90, log_matches_retention_days: 30 };
    const fetchMock = stubFetch(periods);
    setActingTenant(7);

    expect(await fetchRetentionSettings()).toEqual(periods);
    await updateRetentionSettings({ metrics_retention_days: 14 });

    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/control/settings', { credentials: 'include' });
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/control/settings', {
      body: JSON.stringify({ metrics_retention_days: 14 }),
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      method: 'PUT',
    });
  });
});

describe('GIVEN the tenant routes', () => {
  it('WHEN a tenant is created THEN its name and first admin are sent and the generated password comes back', async () => {
    const fetchMock = stubFetch({ tenant_id: 4, admin_user_id: 9, admin_password: 'abcd-efgh' });

    const created = await createTenant('Beta', 'boss@beta.test');

    expect(created).toEqual({ tenant_id: 4, admin_user_id: 9, admin_password: 'abcd-efgh' });
    expect(fetchMock).toHaveBeenCalledWith('/api/tenants', {
      body: JSON.stringify({ name: 'Beta', admin_login: 'boss@beta.test' }),
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
    });
  });

  it('WHEN a tenant is renamed, suspended, resumed and deleted THEN each goes to its route', async () => {
    const fetchMock = stubFetch();

    await renameTenant(4, 'Beta Ltd');
    await suspendTenant(4);
    await resumeTenant(4);
    await deleteTenant(4);

    expect(fetchMock).toHaveBeenNthCalledWith(1, '/api/tenants/4', {
      body: JSON.stringify({ name: 'Beta Ltd' }),
      credentials: 'include',
      headers: { 'Content-Type': 'application/json' },
      method: 'PUT',
    });
    expect(fetchMock).toHaveBeenNthCalledWith(2, '/api/tenants/4/suspend', { credentials: 'include', method: 'POST' });
    expect(fetchMock).toHaveBeenNthCalledWith(3, '/api/tenants/4/resume', { credentials: 'include', method: 'POST' });
    expect(fetchMock).toHaveBeenNthCalledWith(4, '/api/tenants/4', { credentials: 'include', method: 'DELETE' });
  });
});

describe('GIVEN an action that sends several requests', () => {
  it('WHEN the tab switches tenant between its batches THEN every batch still goes to the tenant it started in', async () => {
    const fetchMock = stubFetch();
    fetchMock.mockImplementationOnce(async () => {
      setActingTenant(9); // the user picks another tenant while the first batch is on its way
      return { ok: true, json: async () => ({ ok: true }) };
    });
    setActingTenant(7);
    const ids = Array.from({ length: 1500 }, (_, i) => i + 1);

    await bulkAcknowledgeAlerts(ids, 'note');

    expect(fetchMock).toHaveBeenCalledTimes(2);
    for (const [, init] of fetchMock.mock.calls) expect((init as RequestInit).headers).toMatchObject({ 'X-TheWatcher-Tenant': '7' });
  });

  it('WHEN a tenant is captured at the start of an action THEN each of its requests names that tenant, after the tab has moved on', async () => {
    const fetchMock = stubFetch();
    setActingTenant(7);
    const tenant = captureActingTenant();
    setActingTenant(null);

    await acknowledgeAlert(5, '', tenant);
    await archiveAlert(5, tenant);
    await bulkArchiveAlerts([5], tenant);
    await archiveAlert(6);

    const named = fetchMock.mock.calls.map(([, init]) => ((init as RequestInit).headers as Record<string, string> | undefined)?.['X-TheWatcher-Tenant'] ?? null);
    expect(named).toEqual(['7', '7', '7', null]);
  });

  it('WHEN the session changes between its steps THEN the later steps are not sent, so they cannot act as whoever signed in since', async () => {
    const fetchMock = stubFetch();
    setActingTenant(7);
    const tenant = captureActingTenant();
    await acknowledgeAlert(5, '', tenant);

    markSessionChanged(); // signed out, and someone else signed in, before the archive went out

    await expect(archiveAlert(5, tenant)).rejects.toBeInstanceOf(SessionChangedError);
    await expect(bulkArchiveAlerts([5, 6], tenant)).rejects.toBeInstanceOf(SessionChangedError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('WHEN the tab switches tenant between its steps THEN the session is the same and they are still sent', async () => {
    const fetchMock = stubFetch();
    setActingTenant(7);
    const tenant = captureActingTenant();

    setActingTenant(9);
    await archiveAlert(5, tenant);

    expect(fetchMock).toHaveBeenCalledTimes(1);
    expect((fetchMock.mock.calls[0][1] as RequestInit).headers).toMatchObject({ 'X-TheWatcher-Tenant': '7' });
  });
});

describe('GIVEN dashboard tabs that share the session cookie', () => {
  it('WHEN another tab changes the session between the steps of an action THEN the later steps are not sent, and this tab is told', async () => {
    const fetchMock = stubFetch();
    setActingTenant(7);
    const tenant = captureActingTenant();
    await acknowledgeAlert(5, '', tenant);
    const told = new Promise<void>((resolve) => {
      const stop = onSessionChangedElsewhere(() => {
        stop();
        resolve();
      });
    });

    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed'); // signed out there, and someone else signed in
    await told;
    otherTab.close();

    await expect(archiveAlert(5, tenant)).rejects.toBeInstanceOf(SessionChangedError);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('WHEN this tab changes the session THEN the other tabs are told', async () => {
    const otherTab = new BroadcastChannel('thewatcher-session');
    const heard = new Promise<unknown>((resolve) => {
      otherTab.addEventListener('message', (event) => resolve((event as MessageEvent).data));
    });

    markSessionChanged();

    await expect(heard).resolves.toBe('changed');
    otherTab.close();
  });
});

describe('GIVEN an action captured while a user is signed in', () => {
  it('WHEN its steps and other requests are sent THEN each names the session it was made under, and the session reads, sign-in and sign-out name no one', async () => {
    const fetchMock = stubFetch();
    setSessionId(SESSION);
    const tenant = captureActingTenant();

    await acknowledgeAlert(5, '', tenant);
    await archiveAlert(5, tenant);
    await approveAgent('agent-1');
    await suspendTenant(3);
    await fetchSession();
    await logout();

    const named = fetchMock.mock.calls.map(([, init]) => ((init as RequestInit).headers as Record<string, string> | undefined)?.['X-TheWatcher-Session'] ?? null);
    expect(named).toEqual([SESSION, SESSION, SESSION, SESSION, null, null]);
  });

  it('WHEN the server finds the cookie holds another session now (412), even the same user\'s THEN the step fails as a changed session, before this tab has heard of it', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 412, statusText: 'Precondition Failed', json: async () => ({ error: 'the session changed since this request was made' }) }));
    setSessionId(SESSION);
    const tenant = captureActingTenant();

    await expect(archiveAlert(5, tenant)).rejects.toBeInstanceOf(SessionChangedError);
  });

  it('WHEN the tab switches tenant and learns of a new session meanwhile THEN a captured step still names the session and tenant it was captured under, and the server refuses it with 412 when that session is gone', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({ ok: true, json: async () => ({ ok: true }) })
      .mockResolvedValueOnce({ ok: false, status: 412, statusText: 'Precondition Failed', json: async () => ({ error: 'the session changed since this request was made' }) });
    vi.stubGlobal('fetch', fetchMock);
    setSessionId(SESSION);
    setActingTenant(7);
    const tenant = captureActingTenant();
    await acknowledgeAlert(5, '', tenant);

    // the same user signed in again from another tab: a new session, and this tab has moved to another tenant
    setActingTenant(8);
    setSessionId('cd'.repeat(16));
    await expect(archiveAlert(5, tenant)).rejects.toBeInstanceOf(SessionChangedError);

    const sent = fetchMock.mock.calls.map(([, init]) => (init as RequestInit).headers as Record<string, string>);
    expect(sent.map((headers) => headers['X-TheWatcher-Session'])).toEqual([SESSION, SESSION]);
    expect(sent.map((headers) => headers['X-TheWatcher-Tenant'])).toEqual(['7', '7']);
  });

  it('WHEN a single request is refused with 412 THEN the tab reads the session again, drops its tenant and refuses what it captured', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 412, statusText: 'Precondition Failed', json: async () => ({ error: 'the session changed since this request was made' }) }));
    setSessionId(SESSION);
    setActingTenant(7);
    const captured = captureActingTenant();
    const rechecks = vi.fn();
    const unsubscribe = onSessionChangedElsewhere(rechecks);

    await expect(approveAgent('agent-1')).rejects.toBeInstanceOf(SessionChangedError);

    expect(rechecks).toHaveBeenCalledTimes(1);
    expect(captureActingTenant().tenantId).toBeNull();
    await expect(archiveAlert(5, captured)).rejects.toBeInstanceOf(SessionChangedError);
    expect(rechecks).toHaveBeenCalledTimes(1);
    unsubscribe();
  });
});
