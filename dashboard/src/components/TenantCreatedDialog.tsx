import React from 'react';
import { Check, Copy } from 'lucide-react';
import type { NewTenant } from '../models';
import { Modal } from './Modal';

/** A tenant just created, with the generated password of its first admin: all there is to show once. */
export interface CreatedTenant {
  name: string;
  login: string;
  password: string;
}

/** What the Copy button last did: nothing yet, copied the password, or could not. */
type CopyState = 'idle' | 'copied' | 'failed';

/** Builds the dialog's content from the server's answer. */
export function createdTenant(name: string, login: string, answer: NewTenant): CreatedTenant {
  return { name, login, password: answer.admin_password };
}

/**
 * Shows a new tenant's first admin password, once. It is owned by the part of the page that stays mounted
 * while the user moves between tenants and Control Panel, so the password is never lost to a navigation.
 * The password stays selectable and can be copied; if the browser refuses the copy, the dialog says so.
 */
export function TenantCreatedDialog({ created, onClose }: { created: CreatedTenant; onClose: () => void }) {
  const [copy, setCopy] = React.useState<CopyState>('idle');
  const copyPassword = async () => {
    try {
      await navigator.clipboard.writeText(created.password);
      setCopy('copied');
    } catch {
      // No clipboard (an insecure page, say) or the browser said no: the password is still there to select.
      setCopy('failed');
    }
  };
  return (
    <Modal closeOnBackdrop={false} onClose={onClose} title="Tenant created">
      <p>
        Tenant <strong>{created.name}</strong> was created. Its first admin signs in as <strong>{created.login}</strong> with this password:
      </p>
      <p>
        <code className="generated-password">{created.password}</code>
      </p>
      <p className="field-hint">It is shown only now and is not stored anywhere you can read it again. They must change it at their first sign-in.</p>
      {copy === 'copied' ? <p className="field-hint" role="status">Copied</p> : null}
      {copy === 'failed' ? <div className="banner error" role="alert">Could not copy. Select the password and copy it by hand.</div> : null}
      <div className="button-row modal-actions">
        <button className="text-button secondary" onClick={() => void copyPassword()} type="button">
          {copy === 'copied' ? <Check size={14} /> : <Copy size={14} />} Copy
        </button>
        <button className="text-button" data-autofocus onClick={onClose} type="button">Done</button>
      </div>
    </Modal>
  );
}
