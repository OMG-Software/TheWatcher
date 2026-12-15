import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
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

const PASSWORD = 'abcd-efgh-jkmn-pqrs-tuvw-xyz2';
const created = { status: 201, body: { tenant_id: 4, admin_user_id: 9, admin_password: PASSWORD } };

const picker = () => screen.getByRole('combobox', { name: 'Tenant' }) as HTMLSelectElement;
const choose = (value: string) => fireEvent.change(picker(), { target: { value } });

async function openControlPanel(api: FakeApi) {
  api.install();
  render(<App />);
  await screen.findByRole('navigation', { name: 'Dashboard views' });
  await waitFor(() => expect(within(picker()).getAllByRole('option').map((o) => o.textContent)).toContain('Acme'));
  choose('control');
  await screen.findByRole('table', { name: 'Tenants' });
}

function startCreate(name = 'Beta', login = 'boss@beta.test') {
  fireEvent.change(screen.getByLabelText('Tenant name'), { target: { value: name } });
  fireEvent.change(screen.getByLabelText('First admin email'), { target: { value: login } });
  fireEvent.click(screen.getByRole('button', { name: 'Create Tenant' }));
}

/** Signs in from the login page as user `userId`, answered by the fake server. */
async function signInAs(api: FakeApi, userId: number) {
  const session = { session_id: 'c3'.repeat(16), user_id: userId, login: 'tester', level: 'admin', tenant_id: 1, global: true };
  api.on('POST /api/login', ok(session)).on('GET /api/session', ok(session));
  fireEvent.change(await screen.findByLabelText('Email'), { target: { value: 'tester' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'a-long-enough-password' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
}

const baseApi = () => new FakeApi('admin').on('GET /api/tenants', ok([tenant(1, 'Global', true), tenant(2, 'Acme')]));

function stubClipboard(writeText: (text: string) => Promise<void>) {
  Object.defineProperty(navigator, 'clipboard', { configurable: true, value: { writeText } });
}

afterEach(() => {
  setActingTenant(null);
  vi.unstubAllGlobals();
  Reflect.deleteProperty(navigator, 'clipboard');
});

describe('GIVEN a tenant that is slow to create', () => {
  it('WHEN the user opens another tenant before it finishes THEN the generated password still shows as soon as it does', async () => {
    const slow = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', () => slow.promise);
    await openControlPanel(api);
    startCreate();
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));

    choose('2');
    await screen.findByRole('status', { name: 'Working tenant' });
    slow.resolve(created);

    const dialog = await screen.findByRole('dialog', { name: 'Tenant created' });
    expect(within(dialog).getByText(PASSWORD)).toBeInTheDocument();
    expect(within(dialog).getByText('boss@beta.test')).toBeInTheDocument();
    fireEvent.click(within(dialog).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByText(PASSWORD)).toBeNull());
  });

  it('WHEN another tab signs in as the same user before it finishes THEN the password shows once the session is checked', async () => {
    const slow = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', () => slow.promise);
    await openControlPanel(api);
    startCreate();
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));

    const checked = deferred<FakeReply>();
    api.on('GET /api/session', () => checked.promise);
    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed');
    otherTab.close();
    await screen.findByText(/Checking who is signed in/);
    slow.resolve(created);
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));
    checked.resolve(ok({ session_id: 'f1'.repeat(16), user_id: 2, login: 'tester', level: 'admin', tenant_id: 1, global: true }));

    const dialog = await screen.findByRole('dialog', { name: 'Tenant created' });
    expect(within(dialog).getByText(PASSWORD)).toBeInTheDocument();
  });

  it('WHEN another tab signs in as someone else before it finishes THEN that user never sees the password', async () => {
    const slow = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', () => slow.promise);
    await openControlPanel(api);
    startCreate();
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));

    api.on('GET /api/session', ok({ session_id: 'e7'.repeat(16), user_id: 7, login: 'someone-else', level: 'admin', tenant_id: 1, global: true }));
    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed');
    otherTab.close();
    await screen.findByText('someone-else');
    slow.resolve(created);
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));
    await new Promise((resolve) => setTimeout(resolve, 50));

    expect(screen.queryByText(PASSWORD)).toBeNull();
    expect(screen.queryByRole('dialog', { name: 'Tenant created' })).toBeNull();
  });

  it('WHEN a check of the session fails meanwhile and the user gives up for the login page THEN signing in again as them shows the password', async () => {
    const slow = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', () => slow.promise);
    await openControlPanel(api);
    startCreate();
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));

    api.on('GET /api/session', fail(500, 'session store down'));
    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed');
    otherTab.close();
    await screen.findByText(/Could not check who is signed in/);
    slow.resolve(created);
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    await signInAs(api, 2);

    const dialog = await screen.findByRole('dialog', { name: 'Tenant created' });
    expect(within(dialog).getByText(PASSWORD)).toBeInTheDocument();
  });

  it('WHEN the password is on screen and the user signs out THEN it is gone when they sign in again', async () => {
    const api = baseApi().on('POST /api/tenants', created).on('POST /api/logout', ok());
    await openControlPanel(api);
    startCreate();
    await screen.findByRole('dialog', { name: 'Tenant created' });

    fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    await screen.findByLabelText('Password');
    await signInAs(api, 2);
    await screen.findByRole('navigation', { name: 'Dashboard views' });

    expect(screen.queryByText(PASSWORD)).toBeNull();
  });

  it('WHEN the user signs out while another tab\'s change is being checked THEN the password is gone when they sign in again', async () => {
    const signingOut = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', created).on('POST /api/logout', () => signingOut.promise);
    await openControlPanel(api);
    startCreate();
    await screen.findByRole('dialog', { name: 'Tenant created' });

    // the user signs out; before the server answers, another tab's change makes this tab read the session, which
    // still finds them
    fireEvent.click(screen.getByRole('button', { name: 'Log out' }));
    await waitFor(() => expect(api.count('POST /api/logout')).toBe(1));
    const otherTab = new BroadcastChannel('thewatcher-session');
    otherTab.postMessage('changed');
    otherTab.close();
    await waitFor(() => expect(api.count('GET /api/session')).toBe(2));
    await screen.findByRole('navigation', { name: 'Dashboard views' });

    // the sign-out then ends the session
    api.on('GET /api/session', fail(401, 'authentication required'));
    signingOut.resolve(ok());
    await screen.findByLabelText('Password');
    await signInAs(api, 2);
    await screen.findByRole('navigation', { name: 'Dashboard views' });

    expect(screen.queryByText(PASSWORD)).toBeNull();
  });

  it('WHEN the user leaves Control Panel for their own tenant before it finishes THEN the password shows there', async () => {
    const slow = deferred<FakeReply>();
    const api = baseApi().on('POST /api/tenants', () => slow.promise);
    await openControlPanel(api);
    startCreate();
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));

    choose('1');
    await screen.findByRole('navigation', { name: 'Dashboard views' });
    slow.resolve(created);

    expect(await screen.findByText(PASSWORD)).toBeInTheDocument();
  });

  it('WHEN a second tenant is created from Control Panel opened again and finishes first THEN each password gets its own dialog, in turn', async () => {
    const first = deferred<FakeReply>();
    const second = deferred<FakeReply>();
    const replies = [first, second];
    const api = baseApi().on('POST /api/tenants', () => {
      const next = replies.shift();
      if (!next) throw new Error('only two tenants are created');
      return next.promise;
    });
    await openControlPanel(api);
    startCreate('Beta', 'boss@beta.test');
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(1));
    choose('2');
    await screen.findByRole('status', { name: 'Working tenant' });
    choose('control');
    await screen.findByRole('table', { name: 'Tenants' });
    startCreate('Gamma', 'boss@gamma.test');
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(2));

    second.resolve({ status: 201, body: { tenant_id: 5, admin_user_id: 10, admin_password: 'gamma-password' } });
    const shownFirst = await screen.findByRole('dialog', { name: 'Tenant created' });
    expect(within(shownFirst).getByText('gamma-password')).toBeInTheDocument();
    first.resolve(created);
    await waitFor(() => expect(api.count('POST /api/tenants')).toBe(2));
    expect(within(screen.getByRole('dialog', { name: 'Tenant created' })).getByText('gamma-password')).toBeInTheDocument();

    fireEvent.click(within(screen.getByRole('dialog', { name: 'Tenant created' })).getByRole('button', { name: 'Done' }));
    const shownNext = await screen.findByRole('dialog', { name: 'Tenant created' });
    await waitFor(() => expect(within(shownNext).getByText(PASSWORD)).toBeInTheDocument());
    expect(within(shownNext).getByText('boss@beta.test')).toBeInTheDocument();

    fireEvent.click(within(shownNext).getByRole('button', { name: 'Done' }));
    await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Tenant created' })).toBeNull());
  });
});

describe('GIVEN the one-time password dialog', () => {
  const openDialog = async () => {
    const api = baseApi().on('POST /api/tenants', created);
    await openControlPanel(api);
    startCreate();
    return screen.findByRole('dialog', { name: 'Tenant created' });
  };

  it('WHEN Copy is pressed THEN the password is written to the clipboard and Copied is said', async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    stubClipboard(writeText);
    const dialog = await openDialog();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Copy' }));

    await waitFor(() => expect(writeText).toHaveBeenCalledWith(PASSWORD));
    expect(await within(dialog).findByRole('status')).toHaveTextContent('Copied');
    expect(within(dialog).getByText(PASSWORD)).toBeInTheDocument();
  });

  it('WHEN the clipboard refuses THEN it says so and tells the user to copy it by hand, the password staying on screen', async () => {
    stubClipboard(vi.fn().mockRejectedValue(new Error('denied')));
    const dialog = await openDialog();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Copy' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Could not copy.*select the password/i);
    expect(within(dialog).getByText(PASSWORD)).toBeInTheDocument();
  });

  it('WHEN the browser has no clipboard THEN it says so the same way', async () => {
    const dialog = await openDialog();

    fireEvent.click(within(dialog).getByRole('button', { name: 'Copy' }));

    expect(await within(dialog).findByRole('alert')).toHaveTextContent(/Could not copy/i);
  });
});
