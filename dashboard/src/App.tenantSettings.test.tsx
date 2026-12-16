import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setActingTenant } from './api';
import type { UserLevel } from './models';
import { FakeApi, fail, ok, tenantSettings } from './testing/fakeApi';

// Settings belong to each tenant (plan T20.3): its operators and admins open them, only an admin sees and changes the
// webhook URLs, and how long data is kept is one server-wide setting in Control Panel.

const tenant = (tenantId: number, name: string, global = false) => ({
  tenant_id: tenantId,
  name,
  global,
  suspended: false,
  created_at: 1_700_000_000_000,
  agent_count: 0,
  user_count: 1,
});

const SECRET = 'https://hooks.example.com/services/T0/secret';
const REPORT_SECRET = 'https://reports.example.com/hook?token=abc';

function apiFor(level: UserLevel, global: boolean) {
  const api = new FakeApi(level, global).on('GET /api/tenants', ok(global ? [tenant(1, 'Global', true), tenant(2, 'Acme')] : [tenant(1, 'Acme')]));
  api.settings.set(1, tenantSettings({ webhook_url: SECRET, reports_webhook_url: REPORT_SECRET, offline_after_seconds: 60 }));
  return api;
}

async function openDashboard(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
}

const navButton = (label: string) => within(screen.getByRole('navigation', { name: 'Dashboard views' })).queryByRole('button', { name: new RegExp(`^${label}`) });
const goTo = (label: string) => {
  const button = navButton(label);
  if (!button) throw new Error(`no ${label} tab`);
  fireEvent.click(button);
};
const picker = () => screen.getByRole('combobox', { name: 'Tenant' }) as HTMLSelectElement;
const optionLabels = () => within(picker()).getAllByRole('option').map((option) => option.textContent);
const choose = (value: string) => fireEvent.change(picker(), { target: { value } });
const callsTo = (api: FakeApi, route: string) => api.calls.filter((call) => `${call.method} ${call.path}` === route);
const retentionSection = () => within(screen.getByRole('heading', { name: 'Retention' }).closest('form') as HTMLElement);

afterEach(() => {
  setActingTenant(null);
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('GIVEN a user of a tenant that is not the global one', () => {
  it('WHEN a tenant admin opens Settings THEN the real webhook URLs are editable and a changed one is saved in its tenant', async () => {
    const api = apiFor('admin', false);
    await openDashboard(api);
    goTo('Settings');

    const webhook = await screen.findByLabelText('Webhook URL');
    expect(webhook).toHaveValue(SECRET);
    expect(webhook).not.toHaveAttribute('readonly');
    expect(screen.getByText('These settings apply to your tenant only.')).toBeInTheDocument();
    expect(screen.queryByText(/masked/)).toBeNull();

    fireEvent.change(webhook, { target: { value: 'https://hooks.example.com/services/T0/new' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.settings.get(1)?.webhook_url).toBe('https://hooks.example.com/services/T0/new'));
    expect(api.settings.get(1)?.reports_webhook_url).toBe(REPORT_SECRET);
    expect(callsTo(api, 'PUT /api/settings').every((call) => call.tenant === null)).toBe(true);
  });

  it('WHEN a tenant operator opens Settings THEN the webhook URLs are masked and read-only, and a save leaves them alone', async () => {
    const api = apiFor('operator', false);
    await openDashboard(api);
    goTo('Settings');

    const webhook = await screen.findByLabelText('Webhook URL');
    expect(webhook).toHaveValue('https://hooks.example.com/…');
    expect(webhook).toHaveAttribute('readonly');
    expect(screen.getByLabelText('Report webhook URL')).toHaveValue('https://reports.example.com/…');
    expect(screen.getByText(/only be changed by an admin/)).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Offline after (seconds)'), { target: { value: '90' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    // The fake server refuses a webhook URL from an operator with 403: the save went through without one.
    await waitFor(() => expect(api.settings.get(1)?.offline_after_seconds).toBe(90));
    expect(api.settings.get(1)?.webhook_url).toBe(SECRET);
    const sent = callsTo(api, 'PUT /api/settings')[0].body as Record<string, unknown>;
    expect(sent).not.toHaveProperty('webhook_url');
    expect(sent).not.toHaveProperty('reports_webhook_url');
  });

  it('WHEN a tenant admin only turns reports on THEN the save sends that field alone, so the offline timeout stays unsaved', async () => {
    // An unsaved offline_after_seconds follows the server's OFFLINE_AFTER_SECONDS, while GET shows 60: sending
    // the shown value back would pin the tenant to 60 seconds without anyone choosing it.
    const api = apiFor('admin', false);
    await openDashboard(api);
    goTo('Settings');

    fireEvent.click(await screen.findByLabelText('Enable digest reports'));
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.settings.get(1)?.reports_enabled).toBe(true));
    expect(callsTo(api, 'PUT /api/settings').map((call) => call.body)).toEqual([{ reports_enabled: true }]);
  });

  it('WHEN another user changed a setting after the page loaded THEN saving a different field does not undo it', async () => {
    const api = apiFor('admin', false);
    await openDashboard(api);
    goTo('Settings');
    const hour = await screen.findByLabelText('Hour (UTC, 0–23)');

    // Another admin saves a new escalation timeout while this page still shows the old one.
    api.settings.set(1, { ...(api.settings.get(1) ?? tenantSettings()), escalation_timeout_seconds: 900 });
    fireEvent.change(hour, { target: { value: '6' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.settings.get(1)?.reports_hour).toBe(6));
    expect(api.settings.get(1)?.escalation_timeout_seconds).toBe(900);
  });

  it('WHEN nothing was changed THEN Save Settings sends nothing', async () => {
    const api = apiFor('admin', false);
    await openDashboard(api);
    goTo('Settings');

    fireEvent.click(await screen.findByRole('button', { name: 'Save Settings' }));

    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(api.count('PUT /api/settings')).toBe(0);
  });

  it('WHEN a tenant operator sends the report THEN it is sent for its tenant', async () => {
    const api = apiFor('operator', false);
    await openDashboard(api);
    goTo('Settings');

    fireEvent.click(await screen.findByRole('button', { name: 'Send Report Now' }));

    await waitFor(() => expect(api.count('POST /api/reports/send')).toBe(1));
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('WHEN a tenant viewer signs in THEN there is no Settings tab', async () => {
    const api = apiFor('viewer', false);
    await openDashboard(api);

    await screen.findByText('web-01');
    expect(navButton('Settings')).toBeNull();
    expect(api.count('GET /api/settings')).toBe(0);
  });
});

describe('GIVEN a global admin working in another tenant', () => {
  it('WHEN it opens Settings in tenant B THEN it sees and saves tenant B\'s settings, with the tenant named, and its own stay as they were', async () => {
    const api = apiFor('admin', true);
    api.settings.set(2, tenantSettings({ webhook_url: 'https://acme.example.com/hook', offline_after_seconds: 300 }));
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    choose('2');
    await waitFor(() => expect(picker().value).toBe('2'));
    goTo('Settings');

    const offline = await screen.findByLabelText('Offline after (seconds)');
    expect(offline).toHaveValue(300);
    expect(screen.getByLabelText('Webhook URL')).toHaveValue('https://acme.example.com/hook');
    expect(screen.getByLabelText('Webhook URL')).not.toHaveAttribute('readonly');
    expect(screen.getByText(/These settings apply to tenant/)).toHaveTextContent('These settings apply to tenant Acme only.');

    fireEvent.change(offline, { target: { value: '120' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save Settings' }));

    await waitFor(() => expect(api.settings.get(2)?.offline_after_seconds).toBe(120));
    expect(api.settings.get(1)?.offline_after_seconds).toBe(60);
    expect(callsTo(api, 'GET /api/settings').every((call) => call.tenant === '2')).toBe(true);
    expect(callsTo(api, 'PUT /api/settings').map((call) => call.tenant)).toEqual(['2']);
  });

  it('WHEN a global operator opens Settings in tenant B THEN tenant B\'s webhook URLs are masked', async () => {
    const api = apiFor('operator', true);
    api.settings.set(2, tenantSettings({ webhook_url: 'https://acme.example.com/hook' }));
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    choose('2');
    await waitFor(() => expect(picker().value).toBe('2'));
    goTo('Settings');

    const webhook = await screen.findByLabelText('Webhook URL');
    expect(webhook).toHaveValue('https://acme.example.com/…');
    expect(webhook).toHaveAttribute('readonly');
  });
});

describe('GIVEN the Retention section of Control Panel', () => {
  async function openControlPanel(api: FakeApi) {
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Control Panel'));
    choose('control');
    await screen.findByRole('table', { name: 'Tenants' });
  }

  it('WHEN a global admin opens it THEN the server-wide periods load, with their ranges, in no tenant', async () => {
    const api = apiFor('admin', true);
    api.retention = { metrics_retention_days: 14, status_history_retention_days: 180, alerts_retention_days: 365, log_matches_retention_days: 60 };
    await openControlPanel(api);

    const section = retentionSection();
    expect(await section.findByLabelText('Metrics retention (days)')).toHaveValue(14);
    expect(section.getByLabelText('Metrics retention (days)')).toHaveAttribute('max', '365');
    expect(section.getByLabelText('Status history retention (days)')).toHaveValue(180);
    expect(section.getByLabelText('Status history retention (days)')).toHaveAttribute('max', '3650');
    expect(section.getByLabelText('Alerts retention (days)')).toHaveValue(365);
    expect(section.getByLabelText('Log matches retention (days)')).toHaveValue(60);
    expect(section.getByRole('button', { name: 'Save Retention' })).toBeDisabled();
    expect(callsTo(api, 'GET /api/control/settings').every((call) => call.tenant === null)).toBe(true);
  });

  it('WHEN a period is changed and saved, after the tab worked in another tenant THEN only that period is sent, in no tenant', async () => {
    const api = apiFor('admin', true);
    await openDashboard(api);
    await waitFor(() => expect(optionLabels()).toContain('Acme'));
    choose('2');
    await waitFor(() => expect(picker().value).toBe('2'));
    choose('control');
    await screen.findByRole('table', { name: 'Tenants' });

    fireEvent.change(await retentionSection().findByLabelText('Alerts retention (days)'), { target: { value: '120' } });
    fireEvent.click(retentionSection().getByRole('button', { name: 'Save Retention' }));

    await waitFor(() => expect(api.retention.alerts_retention_days).toBe(120));
    const puts = callsTo(api, 'PUT /api/control/settings');
    expect(puts.map((call) => call.body)).toEqual([{ alerts_retention_days: 120 }]);
    expect(puts.every((call) => call.tenant === null)).toBe(true);
    await waitFor(() => expect(retentionSection().getByRole('button', { name: 'Save Retention' })).toBeDisabled());
    expect(retentionSection().getByLabelText('Alerts retention (days)')).toHaveValue(120);
  });

  it('WHEN a period is out of its range THEN the form holds it back, and nothing is sent', async () => {
    const api = apiFor('admin', true);
    await openControlPanel(api);

    fireEvent.change(await retentionSection().findByLabelText('Metrics retention (days)'), { target: { value: '400' } });
    fireEvent.click(retentionSection().getByRole('button', { name: 'Save Retention' }));

    await new Promise((resolve) => setTimeout(resolve, 50));
    expect(api.count('PUT /api/control/settings')).toBe(0);
    expect(retentionSection().getByLabelText('Metrics retention (days)')).toHaveValue(400);
  });

  it('WHEN the server refuses a change THEN its reason is shown in the section and the edit stays', async () => {
    const api = apiFor('admin', true).on('PUT /api/control/settings', fail(400, 'alerts_retention_days must be between 1 and 3650'));
    await openControlPanel(api);

    fireEvent.change(await retentionSection().findByLabelText('Alerts retention (days)'), { target: { value: '120' } });
    fireEvent.click(retentionSection().getByRole('button', { name: 'Save Retention' }));

    expect(await retentionSection().findByRole('alert')).toHaveTextContent('alerts_retention_days must be between 1 and 3650');
    expect(retentionSection().getByLabelText('Alerts retention (days)')).toHaveValue(120);
    expect(retentionSection().getByRole('button', { name: 'Save Retention' })).toBeEnabled();
  });

  it('WHEN the periods cannot be loaded THEN the section says so and Retry loads them, while the rest of the page works', async () => {
    let reads = 0;
    const api = apiFor('admin', true).on('GET /api/control/settings', () => {
      reads += 1;
      return reads === 1 ? fail(500, 'settings store down') : ok({ metrics_retention_days: 7, status_history_retention_days: 90, alerts_retention_days: 90, log_matches_retention_days: 30 });
    });
    await openControlPanel(api);

    expect(await retentionSection().findByText(/Could not load retention settings: settings store down/)).toBeInTheDocument();
    expect(retentionSection().queryByLabelText('Metrics retention (days)')).toBeNull();
    expect(screen.getByRole('table', { name: 'Tenants' })).toBeInTheDocument();

    fireEvent.click(retentionSection().getByRole('button', { name: 'Retry' }));

    expect(await retentionSection().findByLabelText('Metrics retention (days)')).toHaveValue(7);
  });
});
