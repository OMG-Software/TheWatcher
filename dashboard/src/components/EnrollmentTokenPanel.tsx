import React from 'react';
import { Copy, Eye, EyeOff, RefreshCw } from 'lucide-react';
import { fetchEnrollmentToken, regenerateEnrollmentToken } from '../api';
import { usePolling } from '../hooks/usePolling';
import type { RunAction } from '../hooks/useRunAction';
import type { EnrollmentToken } from '../models';
import { ActionButton } from './ActionButton';
import { ConfirmDialog } from './ConfirmDialog';
import { LoadFailed } from './LoadFailed';

const REGENERATE_KEY = 'enrollment-token:regenerate';
/** Shown instead of the token; the same length whatever the token, so it says nothing about it. */
const MASK = '••••••••••••••••••••••••';

/**
 * The enrollment token of the tenant on screen (ADR-0021), for its admins: masked until shown, copied whole, and
 * regenerated after a confirmation. A new agent enrolls into the tenant with it; agents already approved keep
 * working when it changes. The dashboard is mounted afresh for each tenant, so this always shows the tenant the
 * requests name.
 */
export function EnrollmentTokenPanel({ isBusy, runAction }: { isBusy: (key: string) => boolean; runAction: RunAction }) {
  const { data, error, refresh } = usePolling(fetchEnrollmentToken);
  // The token a regenerate answered, shown at once rather than after the next load.
  const [replaced, setReplaced] = React.useState<EnrollmentToken | null>(null);
  const [shown, setShown] = React.useState(false);
  const [confirming, setConfirming] = React.useState(false);
  const [copyStatus, setCopyStatus] = React.useState('');
  const token = replaced ?? data;

  const copy = async () => {
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token.token);
      setCopyStatus('Copied');
    } catch {
      setCopyStatus('Could not copy: show the token and copy it by hand');
    }
  };

  return (
    <section aria-labelledby="enrollment-token-title" className="embedded-management">
      {confirming ? (
        <ConfirmDialog
          busy={isBusy(REGENERATE_KEY)}
          confirmLabel="Regenerate"
          danger
          errorKey={REGENERATE_KEY}
          message={
            <>
              Replace this tenant's enrollment token? New agents must then enroll with the new one: installers and
              scripts that hold the old token stop working. Agents already approved keep working.
            </>
          }
          onCancel={() => setConfirming(false)}
          onConfirm={() =>
            runAction(
              REGENERATE_KEY,
              async () => {
                setReplaced(await regenerateEnrollmentToken());
                setCopyStatus('');
              },
              { inline: true },
            )
          }
          title="Regenerate enrollment token"
        />
      ) : null}
      <div className="management-header"><h1 id="enrollment-token-title">Enrollment token</h1></div>
      <p className="uptime">
        A new agent enrolls into this tenant with this token: give it as <code>--enrollment-token</code> with the
        agent's <code>--init-config</code>, or set <code>ENROLLMENT_TOKEN</code> in the agent's config.
      </p>
      {error && !token ? <LoadFailed message={error} onRetry={() => void refresh()} what="the enrollment token" /> : null}
      <div className="enrollment-token-row">
        <code aria-label="Enrollment token value" className="enrollment-token">{token ? (shown ? token.token : MASK) : '—'}</code>
        <div className="button-row">
          <ActionButton busy={false} disabled={!token} icon={shown ? <EyeOff size={14} /> : <Eye size={14} />} label={shown ? 'Hide' : 'Show'} onClick={() => setShown((current) => !current)} />
          <ActionButton busy={false} disabled={!token} icon={<Copy size={14} />} label="Copy" onClick={() => void copy()} />
          <ActionButton busy={isBusy(REGENERATE_KEY)} danger disabled={!token} icon={<RefreshCw size={14} />} label="Regenerate" onClick={() => setConfirming(true)} />
        </div>
        <span className="uptime" role="status">{copyStatus}</span>
      </div>
      {token ? <span className="uptime">Created {new Date(token.created_at).toLocaleString()}</span> : null}
    </section>
  );
}
