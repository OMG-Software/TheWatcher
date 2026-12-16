import React from 'react';
import { fetchSettings, sendReport, updateSettings } from '../api';
import { ActionError } from '../components/ActionError';
import { Field, NumberField } from '../components/Field';
import { LoadFailed } from '../components/LoadFailed';
import { usePolling } from '../hooks/usePolling';
import type { RunAction } from '../hooks/useRunAction';
import type { TenantSettings } from '../models';

/**
 * What a save sends: only the fields the user changed, and the two webhook URLs only for someone who may change them.
 * A field left alone is never sent back, so a save cannot pin a value the tenant never chose (an unsaved
 * `offline_after_seconds` follows the server config, whatever GET shows) or undo a change another user made since
 * this page loaded.
 */
function toSave(edits: Partial<TenantSettings>, withWebhooks: boolean): Partial<TenantSettings> {
  const sent = { ...edits };
  delete sent.webhooks_masked;
  if (!withWebhooks) {
    delete sent.webhook_url;
    delete sent.reports_webhook_url;
  }
  return sent;
}

/**
 * The settings of the tenant shown: alerting and scheduled reports. `tenantName` names that tenant when the user
 * works in one other than their own. How long data is kept is one setting for the whole server, in Control Panel.
 */
export function SettingsPage({
  canEditWebhooks,
  runAction,
  tenantName,
}: {
  canEditWebhooks: boolean;
  runAction: RunAction;
  tenantName: string | null;
}) {
  // Settings come from the server only. If they cannot be loaded there is no form at
  // all: showing built-in defaults would let "Save" overwrite the real settings.
  const { data: saved, error, refresh } = usePolling(fetchSettings);
  // Only the fields the user changed. Everything else comes from the latest server copy, so a reload
  // (or a change another admin made) is never overridden by values the user did not touch.
  const [edits, setEdits] = React.useState<Partial<TenantSettings>>({});
  const [saving, setSaving] = React.useState(false); // the form is locked while a save runs, so nothing typed meanwhile is lost
  const draft = saved ? { ...saved, ...edits } : null;
  // Only an admin gets real webhook URLs. Everyone else sees them masked, read-only, and never sends them back.
  const webhooksEditable = canEditWebhooks && !saved?.webhooks_masked;
  const setField = <K extends keyof TenantSettings>(key: K, value: TenantSettings[K]) => setEdits((current) => ({ ...current, [key]: value }));

  return (
    <main className="table-wrap management-wrap">
      <div className="management-header"><h1>Settings</h1></div>
      <p className="form-note">
        {tenantName ? (
          <>These settings apply to tenant <strong>{tenantName}</strong> only.</>
        ) : (
          'These settings apply to your tenant only.'
        )}
      </p>
      {!draft && !error ? <div className="banner">Loading settings...</div> : null}
      {!draft && error ? <LoadFailed what="settings" message={error} onRetry={() => void refresh()} /> : null}
      {draft && error ? <LoadFailed what="settings" message={error} stale onRetry={() => void refresh()} /> : null}
      {draft ? (
        <form
          className="settings-form"
          onSubmit={(event) => {
            event.preventDefault();
            const sent = toSave(edits, webhooksEditable);
            if (Object.keys(sent).length === 0) return; // nothing changed: nothing to save
            setSaving(true);
            void runAction('settings:save', () => updateSettings(sent), { inline: true })
              .then(async (ok) => {
                if (!ok) return; // keep the edits so the user can fix and retry
                // Drop the edits only once the reload shows the saved values; if the reload failed,
                // the edits are the saved values and must stay visible.
                if ((await refresh()) === null) setEdits({});
              })
              .finally(() => setSaving(false));
          }}
        >
          {/* Every section uses the same four columns, and both webhook URLs take the first two,
              so fields line up down the page as well as across it. */}
          <fieldset className="settings-fieldset" disabled={saving}>
            <section className="form-section">
              <h2>Alerting</h2>
              <div className="field-grid">
                <Field className="span-2" label="Webhook URL">
                  {(id) => (
                    <input
                      id={id}
                      placeholder="https://hooks.example.com/…"
                      readOnly={!webhooksEditable}
                      type={webhooksEditable ? 'url' : 'text'}
                      value={draft.webhook_url}
                      onChange={(e) => setField('webhook_url', e.target.value)}
                    />
                  )}
                </Field>
                <NumberField label="Offline after (seconds)" min={10} value={draft.offline_after_seconds} onChange={(value) => setField('offline_after_seconds', value)} />
                <NumberField label="Escalation timeout (seconds)" min={60} value={draft.escalation_timeout_seconds} onChange={(value) => setField('escalation_timeout_seconds', value)} />
              </div>
            </section>

            <section className="form-section">
              <h2>Scheduled Reports</h2>
              <label className="check-control">
                <input
                  type="checkbox"
                  checked={draft.reports_enabled}
                  onChange={(e) => setField('reports_enabled', e.target.checked)}
                />
                <span>Enable digest reports</span>
              </label>
              <div className="field-grid">
                <Field label="Schedule">
                  {(id) => (
                    <select
                      id={id}
                      value={draft.reports_schedule}
                      onChange={(e) => setField('reports_schedule', e.target.value as 'daily' | 'weekly')}
                    >
                      <option value="daily">Daily</option>
                      <option value="weekly">Weekly</option>
                    </select>
                  )}
                </Field>
                <NumberField label="Hour (UTC, 0–23)" max={23} min={0} value={draft.reports_hour} onChange={(value) => setField('reports_hour', value)} />
                {draft.reports_schedule === 'weekly' ? (
                  <Field label="Day of week">
                    {(id) => (
                      <select
                        id={id}
                        value={draft.reports_day_of_week}
                        onChange={(e) => setField('reports_day_of_week', Number(e.target.value))}
                      >
                        <option value={0}>Sunday</option>
                        <option value={1}>Monday</option>
                        <option value={2}>Tuesday</option>
                        <option value={3}>Wednesday</option>
                        <option value={4}>Thursday</option>
                        <option value={5}>Friday</option>
                        <option value={6}>Saturday</option>
                      </select>
                    )}
                  </Field>
                ) : null}
                {/* On a row of its own, so it stays put when Day of week comes and goes. */}
                <Field className="span-2 row-start" label="Report webhook URL">
                  {(id) => (
                    <input
                      id={id}
                      placeholder="https://hooks.example.com/…"
                      readOnly={!webhooksEditable}
                      type={webhooksEditable ? 'url' : 'text'}
                      value={draft.reports_webhook_url}
                      onChange={(e) => setField('reports_webhook_url', e.target.value)}
                    />
                  )}
                </Field>
              </div>
            </section>

            {!webhooksEditable ? <p className="form-note">Webhook URLs are masked and can only be changed by an admin.</p> : null}
            <ActionError actionKey="settings:save" />
            <ActionError actionKey="reports:send" />
            <div className="button-row">
              <button className="text-button" type="submit">Save Settings</button>
              <button
                className="text-button"
                type="button"
                onClick={() => void runAction('reports:send', () => sendReport().then(() => undefined), { inline: true })}
              >
                Send Report Now
              </button>
            </div>
          </fieldset>
        </form>
      ) : null}
    </main>
  );
}

