import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';
import { setActingTenant } from './api';
import { FakeApi, deferred, ok, type FakeReply } from './testing/fakeApi';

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

function startCreate() {
  fireEvent.change(screen.getByLabelText('Tenant name'), { target: { value: 'Beta' } });
  fireEvent.change(screen.getByLabelText('First admin email'), { target: { value: 'boss@beta.test' } });
  fireEvent.click(screen.getByRole('button', { name: 'Create Tenant' }));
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
