import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { FakeApi, ok, type FakeReply } from '../testing/fakeApi';
import { LoginPage } from './LoginPage';

const changeRequired: FakeReply = {
  status: 403,
  body: { error: 'the default password must be changed: sign in again with new_password', password_change_required: true },
};
const signedIn = ok({ login: 'thewatcher', level: 'admin', tenant_id: 1, global: true });

/** Answers the first sign-in with "change required", and later ones with `later`. */
function defaultPasswordServer(later: FakeReply = signedIn) {
  let calls = 0;
  const api = new FakeApi().on('POST /api/login', () => (calls++ === 0 ? changeRequired : later));
  api.install();
  return api;
}

function signInWithDefault() {
  fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'thewatcher' } });
  fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'look_at_me' } });
  fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
}

function chooseNewPassword(password: string, confirmation: string) {
  fireEvent.change(screen.getByLabelText('New password'), { target: { value: password } });
  fireEvent.change(screen.getByLabelText('Confirm new password'), { target: { value: confirmation } });
  fireEvent.click(screen.getByRole('button', { name: 'Set password and sign in' }));
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('GIVEN the sign-in form', () => {
  it('WHEN it is shown THEN the login field is a plain text box labelled Email, so the built-in account can still sign in by its name', () => {
    new FakeApi().install();
    render(<LoginPage onLogin={vi.fn()} />);

    const field = screen.getByLabelText('Email');

    expect(field).toHaveAttribute('autocomplete', 'username');
    expect(field).not.toHaveAttribute('type', 'email');
  });
});

describe('GIVEN a new server whose admin still has the password generated at installation', () => {
  it('WHEN it signs in THEN the form asks for a new password without calling it the default one', async () => {
    new FakeApi()
      .on('POST /api/login', () => ({
        status: 403,
        body: { error: 'the initial password must be changed: sign in again with new_password', password_change_required: true },
      }))
      .install();
    const onLogin = vi.fn();
    render(<LoginPage onLogin={onLogin} />);

    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'thewatcher' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'k7mx-q2pa-9fhr-bt3e-wn6c-ydz4' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/only for the first sign-in/i);
    expect(screen.getByRole('status')).not.toHaveTextContent(/default/i);
    expect(onLogin).not.toHaveBeenCalled();
  });

  it('WHEN a new password is asked for THEN the form says it needs at least 15 characters', async () => {
    new FakeApi()
      .on('POST /api/login', () => ({
        status: 403,
        body: { error: 'the initial password must be changed: sign in again with new_password', password_change_required: true },
      }))
      .install();
    render(<LoginPage onLogin={vi.fn()} />);

    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'thewatcher' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'k7mx-q2pa-9fhr-bt3e-wn6c-ydz4' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));

    await screen.findByLabelText('New password');
    expect(screen.getByRole('status')).toHaveTextContent(/at least 15 characters/i);
  });
});

describe('GIVEN an account that still has the default password', () => {
  it('WHEN it signs in THEN the form asks for a new password and nobody is signed in', async () => {
    defaultPasswordServer();
    const onLogin = vi.fn();
    render(<LoginPage onLogin={onLogin} />);

    signInWithDefault();

    expect(await screen.findByLabelText('New password')).toBeInTheDocument();
    expect(screen.getByLabelText('Confirm new password')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent(/only for the first sign-in/i);
    expect(screen.queryByRole('alert')).toBeNull();
    expect(onLogin).not.toHaveBeenCalled();
  });

  it('WHEN a new password is entered twice THEN the sign-in is sent again with it and the user is signed in', async () => {
    const api = defaultPasswordServer();
    const onLogin = vi.fn();
    render(<LoginPage onLogin={onLogin} />);
    signInWithDefault();
    await screen.findByLabelText('New password');

    chooseNewPassword('a-better-password', 'a-better-password');

    await waitFor(() => expect(onLogin).toHaveBeenCalledWith({ login: 'thewatcher', level: 'admin', tenant_id: 1, global: true }));
    expect(api.calls.filter((call) => call.path === '/api/login').map((call) => call.body)).toEqual([
      { login: 'thewatcher', password: 'look_at_me' },
      { login: 'thewatcher', password: 'look_at_me', new_password: 'a-better-password' },
    ]);
  });

  it('WHEN the two new passwords differ THEN nothing is sent and the form says so', async () => {
    const api = defaultPasswordServer();
    const onLogin = vi.fn();
    render(<LoginPage onLogin={onLogin} />);
    signInWithDefault();
    await screen.findByLabelText('New password');

    chooseNewPassword('a-better-password', 'a-different-one');

    expect(await screen.findByRole('alert')).toHaveTextContent('The new passwords do not match');
    expect(api.count('POST /api/login')).toBe(1);
    expect(onLogin).not.toHaveBeenCalled();
  });

  it('WHEN the server refuses the new password THEN its message is shown and the new-password form stays', async () => {
    defaultPasswordServer({ status: 400, body: { error: 'new_password must not be the default password' } });
    render(<LoginPage onLogin={vi.fn()} />);
    signInWithDefault();
    await screen.findByLabelText('New password');

    chooseNewPassword('look_at_me', 'look_at_me');

    expect(await screen.findByRole('alert')).toHaveTextContent('new_password must not be the default password');
    expect(screen.getByLabelText('New password')).toBeInTheDocument();
  });

  it('WHEN the change is cancelled THEN the ordinary sign-in form comes back', async () => {
    defaultPasswordServer();
    render(<LoginPage onLogin={vi.fn()} />);
    signInWithDefault();
    await screen.findByLabelText('New password');

    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));

    expect(screen.queryByLabelText('New password')).toBeNull();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByLabelText('Password')).toHaveValue('');
  });
});
