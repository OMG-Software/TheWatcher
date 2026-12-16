import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import type { UserLevel } from './models';
import { FakeApi, fail, ok, type FakeCall, type FakeReply } from './testing/fakeApi';

// The Agents page's Enrollment token panel (ADR-0021): a tenant's admins see its token masked, show it, copy it
// and regenerate it after a confirmation. The server enforces who may; the dashboard only offers it to admins.

const OLD = 'a'.repeat(48);
const NEW = 'b'.repeat(48);
const ROUTE = '/api/enrollment-token';

async function openAgents(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
  fireEvent.click(within(screen.getByRole('navigation')).getByRole('button', { name: /^Agents/ }));
  // The agents page is drawn only once the dashboard data has loaded; its agent's row shows the agents reply has
  // been read. Only then is the panel there or not, and its token asked for or not.
  await screen.findByRole('heading', { name: 'Agent Management' });
  await screen.findByLabelText(/^Description of /);
}

const apiFor = (level: UserLevel, global = true) =>
  new FakeApi(level, global).on(`GET ${ROUTE}`, ok({ token: OLD, created_at: 1_700_000_000_000 })).on(`POST ${ROUTE}`, ok({ token: NEW, created_at: 1_800_000_000_000 }));

const panel = () => within(screen.getByRole('region', { name: 'Enrollment token' }));
const tokenText = () => panel().getByLabelText('Enrollment token value').textContent;

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('GIVEN an admin on the Agents page', () => {
  it('WHEN it opens THEN the token is masked above Pending Enrollments, and Show reveals it', async () => {
    await openAgents(apiFor('admin'));

    await screen.findByRole('region', { name: 'Enrollment token' });
    await waitFor(() => expect(panel().getByRole('button', { name: 'Show' })).toBeEnabled());
    expect(tokenText()).not.toContain(OLD);
    // The panel comes before the pending list.
    const headings = screen.getAllByRole('heading', { level: 1 }).map((heading) => heading.textContent);
    expect(headings.indexOf('Enrollment token')).toBeLessThan(headings.indexOf('Pending Enrollments'));

    fireEvent.click(panel().getByRole('button', { name: 'Show' }));
    expect(tokenText()).toBe(OLD);
    fireEvent.click(panel().getByRole('button', { name: 'Hide' }));
    expect(tokenText()).not.toContain(OLD);
  });

  it('WHEN Copy is pressed THEN the whole token goes to the clipboard, masked or not', async () => {
    const writeText = vi.fn(async () => undefined);
    vi.stubGlobal('navigator', { ...navigator, clipboard: { writeText } });
    await openAgents(apiFor('admin'));
    await waitFor(() => expect(panel().getByRole('button', { name: 'Copy' })).toBeEnabled());

    fireEvent.click(panel().getByRole('button', { name: 'Copy' }));

    await waitFor(() => expect(writeText).toHaveBeenCalledWith(OLD));
    expect(await panel().findByText('Copied')).toBeInTheDocument();
  });

  it('WHEN Regenerate is confirmed THEN the new token replaces the old one', async () => {
    const api = apiFor('admin');
    await openAgents(api);
    await waitFor(() => expect(panel().getByRole('button', { name: 'Regenerate' })).toBeEnabled());

    fireEvent.click(panel().getByRole('button', { name: 'Regenerate' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Regenerate enrollment token' }));
    expect(dialog.getByText(/Agents already approved keep working/)).toBeInTheDocument();
    expect(api.count(`POST ${ROUTE}`)).toBe(0);
    fireEvent.click(dialog.getByRole('button', { name: 'Regenerate' }));

    await waitFor(() => expect(api.count(`POST ${ROUTE}`)).toBe(1));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    fireEvent.click(panel().getByRole('button', { name: 'Show' }));
    expect(tokenText()).toBe(NEW);
  });

  it('WHEN Regenerate is cancelled THEN nothing is sent', async () => {
    const api = apiFor('admin');
    await openAgents(api);
    await waitFor(() => expect(panel().getByRole('button', { name: 'Regenerate' })).toBeEnabled());

    fireEvent.click(panel().getByRole('button', { name: 'Regenerate' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Regenerate enrollment token' }));
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));

    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(api.count(`POST ${ROUTE}`)).toBe(0);
  });

  it('WHEN the regenerate fails THEN the dialog stays open with the error and the old token stays', async () => {
    const api = apiFor('admin').on(`POST ${ROUTE}`, fail(500, 'database is locked'));
    await openAgents(api);
    await waitFor(() => expect(panel().getByRole('button', { name: 'Regenerate' })).toBeEnabled());

    fireEvent.click(panel().getByRole('button', { name: 'Regenerate' }));
    const dialog = within(await screen.findByRole('dialog', { name: 'Regenerate enrollment token' }));
    fireEvent.click(dialog.getByRole('button', { name: 'Regenerate' }));

    expect(await dialog.findByText(/database is locked/)).toBeInTheDocument();
    fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
    fireEvent.click(panel().getByRole('button', { name: 'Show' }));
    expect(tokenText()).toBe(OLD);
  });

  it('WHEN the token cannot be loaded THEN the panel says so and offers a retry', async () => {
    let fails = true;
    const reply = (): FakeReply => (fails ? fail(500, 'store unavailable') : ok({ token: OLD, created_at: 1 }));
    const api = apiFor('admin').on(`GET ${ROUTE}`, reply);
    await openAgents(api);

    expect(await panel().findByText(/Could not load the enrollment token: store unavailable/)).toBeInTheDocument();
    fails = false;
    fireEvent.click(panel().getByRole('button', { name: /Retry/ }));

    await waitFor(() => expect(panel().getByRole('button', { name: 'Show' })).toBeEnabled());
  });
});

describe('GIVEN a global admin working in another tenant', () => {
  it('WHEN it opens the Agents page THEN the token is read with that tenant named', async () => {
    const api = apiFor('admin')
      .on('GET /api/tenants', ok([
        { tenant_id: 1, name: 'Global', global: true, suspended: false, created_at: 1, agent_count: 1, user_count: 1 },
        { tenant_id: 2, name: 'Acme', global: false, suspended: false, created_at: 1, agent_count: 0, user_count: 1 },
      ]))
      .on(`GET ${ROUTE}`, (call: FakeCall) => ok({ token: call.tenant === '2' ? NEW : OLD, created_at: 1 }));
    api.install();
    render(<App />);
    const picker = (await screen.findByRole('combobox', { name: 'Tenant' })) as HTMLSelectElement;
    await waitFor(() => expect(within(picker).getAllByRole('option').length).toBeGreaterThan(1));
    fireEvent.change(picker, { target: { value: '2' } });
    fireEvent.click(within(await screen.findByRole('navigation', { name: 'Dashboard views' })).getByRole('button', { name: /^Agents/ }));

    await waitFor(() => expect(panel().getByRole('button', { name: 'Show' })).toBeEnabled());
    fireEvent.click(panel().getByRole('button', { name: 'Show' }));
    expect(tokenText()).toBe(NEW);
    expect(api.calls.filter((call) => call.path === ROUTE).every((call) => call.tenant === '2')).toBe(true);
  });
});

describe('GIVEN an operator or a viewer on the Agents page', () => {
  it.each<UserLevel>(['operator', 'viewer'])('WHEN a %s opens it THEN there is no token panel and no token is asked for', async (level) => {
    const api = apiFor(level);
    await openAgents(api);

    expect(screen.queryByRole('region', { name: 'Enrollment token' })).toBeNull();
    expect(api.count(`GET ${ROUTE}`)).toBe(0);
  });
});
