import React from 'react';
import { ApiError, errorMessage, login } from '../api';
import type { SessionInfo } from '../models';
import { isInsecureOrigin } from '../uiLogic';

/**
 * `notice` explains why the user is back here, for example an expired session.
 *
 * A password meant only for the first sign-in opens no session: the one generated at installation
 * (ADR-0016), or the published default one an older release's database may still have (ADR-0014).
 * When the server asks for a new one, the form keeps the username and password it was given and asks
 * for the new password twice, then signs in again with it (`login(username, password, newPassword)`).
 */
export function LoginPage({ notice = null, onLogin }: { notice?: string | null; onLogin: (session: SessionInfo) => void }) {
  const [username, setUsername] = React.useState('');
  const [password, setPassword] = React.useState('');
  const [changingPassword, setChangingPassword] = React.useState(false);
  const [newPassword, setNewPassword] = React.useState('');
  const [confirmation, setConfirmation] = React.useState('');
  const [error, setError] = React.useState<string | null>(null);

  const signIn = () => {
    setError(null);
    void login(username, password)
      .then(onLogin)
      .catch((err: unknown) => {
        if (err instanceof ApiError && err.passwordChangeRequired) {
          setChangingPassword(true);
          return;
        }
        setError(errorMessage(err, 'Login failed'));
      });
  };

  const signInWithNewPassword = () => {
    if (newPassword !== confirmation) {
      setError('The new passwords do not match');
      return;
    }
    setError(null);
    void login(username, password, newPassword)
      .then(onLogin)
      .catch((err: unknown) => setError(errorMessage(err, 'Login failed')));
  };

  const cancelChange = () => {
    setChangingPassword(false);
    setPassword('');
    setNewPassword('');
    setConfirmation('');
    setError(null);
  };

  return (
    <main className="login-wrap">
      <form
        className="login-panel"
        onSubmit={(event) => {
          event.preventDefault();
          if (changingPassword) signInWithNewPassword();
          else signIn();
        }}
      >
        <div className="logo login-logo">
          <span className="logo-dot" />
          THEWATCHER
        </div>
        {isInsecureOrigin(window.location) ? (
          <div className="banner error" role="alert">
            This page is served over plain HTTP. The session cookie is Secure, so the browser will drop it and you will
            be signed out straight away. Open the dashboard over HTTPS (or from localhost).
          </div>
        ) : null}
        {notice && !changingPassword ? <div className="banner" role="status">{notice}</div> : null}
        {changingPassword ? (
          <div className="banner" role="status">
            This account still has a password meant only for the first sign-in. Choose a new password of at least 15 characters to sign in.
          </div>
        ) : null}
        {error ? <div className="banner error" role="alert">Login failed: {error}</div> : null}
        <label>
          Username
          <input
            autoComplete="username"
            readOnly={changingPassword}
            value={username}
            onChange={(event) => setUsername(event.target.value)}
          />
        </label>
        {changingPassword ? (
          <>
            <label>
              New password
              <input
                autoComplete="new-password"
                required
                type="password"
                value={newPassword}
                onChange={(event) => setNewPassword(event.target.value)}
              />
            </label>
            <label>
              Confirm new password
              <input
                autoComplete="new-password"
                required
                type="password"
                value={confirmation}
                onChange={(event) => setConfirmation(event.target.value)}
              />
            </label>
            <button className="text-button" type="submit">Set password and sign in</button>
            <button className="text-button" type="button" onClick={cancelChange}>Cancel</button>
          </>
        ) : (
          <>
            <label>
              Password
              <input autoComplete="current-password" type="password" value={password} onChange={(event) => setPassword(event.target.value)} />
            </label>
            <button className="text-button" type="submit">Sign in</button>
          </>
        )}
      </form>
    </main>
  );
}
