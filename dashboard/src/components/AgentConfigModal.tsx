import React from 'react';
import { Plus, Trash2 } from 'lucide-react';
import { setAgentCollectorConfig } from '../api';
import { buildCollectorDraft, collectorDraftForSave } from '../collectorDraft';
import { LOG_SOURCES, logLocation, logSourceOf, logSourceOption, withLogLocation, withLogSource } from '../logSources';
import { ActionError } from './ActionError';
import { ActionButton } from './ActionButton';
import { AgentIdentity } from './AgentIdentity';
import { ColumnHeading, MBPS_COLUMNS, MetricRow, MetricTable, PERCENT_COLUMNS } from './ConfigTable';
import { CheckField, NumberField } from './Field';
import { Modal } from './Modal';
import { ActionFailureContext, type RunAction } from '../hooks/useRunAction';
import type { AgentCollectorConfigUpdate, CollectorConfig, DashboardAgent, DiskMonitorConfig, LogMonitorConfig, LogSource, LoginMonitorConfig, NetworkInterfaceConfig, ProcessWatchConfig } from '../models';
import { DEFAULT_ANOMALY_CONFIG, DEFAULT_LOGIN_MONITOR, DEFAULT_PERCENT_THRESHOLDS } from '../status';

export function AgentConfigModal({
  agent: agentProp,
  busy,
  canEditLogs,
  onClose,
  operator,
  runAction,
}: {
  agent: DashboardAgent;
  busy: boolean;
  /** Log watches read files, journals and Event Log channels on the host, so only an admin changes them (ADR-0019). */
  canEditLogs: boolean;
  onClose: () => void;
  operator: boolean;
  runAction: RunAction;
}) {
  const logsLocked = !canEditLogs;
  // Snapshot the agent once. The parent polls every 5s and rebuilds `agents` with new object
  // references, which would otherwise re-render the form on every poll and fight the
  // controlled inputs. The parent gives this modal `key={agent.id}`, so opening a different
  // agent's modal mounts a fresh snapshot.
  const [agent] = React.useState(agentProp);
  const [draft, setDraft] = React.useState<AgentCollectorConfigUpdate>(() => buildCollectorDraft(agent));

  const updateConfig = (update: (config: CollectorConfig) => CollectorConfig) => {
    setDraft((current) => ({ ...current, collector_config: update(current.collector_config) }));
  };
  const updatePercent = (collector: 'cpu' | 'memory', field: keyof typeof DEFAULT_PERCENT_THRESHOLDS, value: number) => {
    updateConfig((config) => ({
      ...config,
      [collector]: { ...config[collector], [field]: value },
    }));
  };
  const updateReading = (
    field: 'cpu_readings' | 'memory_readings' | 'disk_readings' | 'network_readings' | 'process_readings',
    value: number,
  ) => {
    updateConfig((config) => ({ ...config, [field]: value }));
  };
  const updateDisk = (index: number, update: (disk: DiskMonitorConfig) => DiskMonitorConfig) => {
    updateConfig((config) => ({
      ...config,
      disks: config.disks.map((disk, currentIndex) => (currentIndex === index ? update(disk) : disk)),
    }));
  };
  const updateNetwork = (index: number, update: (network: NetworkInterfaceConfig) => NetworkInterfaceConfig) => {
    updateConfig((config) => ({
      ...config,
      networks: config.networks.map((network, currentIndex) => (currentIndex === index ? update(network) : network)),
    }));
  };
  const updateProcess = (index: number, update: (process: ProcessWatchConfig) => ProcessWatchConfig) => {
    updateConfig((config) => ({
      ...config,
      processes: config.processes.map((process, currentIndex) => (currentIndex === index ? update(process) : process)),
    }));
  };
  const updateLog = (index: number, update: (log: LogMonitorConfig) => LogMonitorConfig) => {
    updateConfig((config) => ({
      ...config,
      logs: (config.logs ?? []).map((log, currentIndex) => (currentIndex === index ? update(log) : log)),
    }));
  };

  const logins = draft.collector_config.logins ?? DEFAULT_LOGIN_MONITOR;
  const updateLogins = (change: Partial<LoginMonitorConfig>) => {
    updateConfig((config) => ({ ...config, logins: { ...(config.logins ?? DEFAULT_LOGIN_MONITOR), ...change } }));
  };

  // Closing is blocked while saving (the failure would have nowhere to show) and drops the old failure.
  const { clear } = React.useContext(ActionFailureContext);
  const dismiss = () => {
    if (busy) return;
    clear(`${agent.id}:collector_config`);
    onClose();
  };

  return (
    // A stray click on the backdrop must not throw away unsaved edits, so only Escape and the buttons close it.
    <Modal
      className="config-modal"
      closeLabel="Close configuration"
      closeOnBackdrop={false}
      dismissible={!busy}
      onClose={dismiss}
      title={`Configure ${agent.name}`}
      titleContent={<AgentIdentity id={agent.id} name={agent.name} />}
    >
      <form
        className="config-form"
        onSubmit={(event) => {
          event.preventDefault();
          void runAction(`${agent.id}:collector_config`, () => setAgentCollectorConfig(agent.id, collectorDraftForSave(agent, draft)), { inline: true }).then((saved) => {
            if (saved) onClose();
          });
        }}
      >
        <div className="config-grid">
          <section>
            <h2>Collection</h2>
            <div className="field-grid two-columns">
              <NumberField help="How often collectors such as disk, CPU, memory, network, process, and logs run." label="Collection interval (seconds)" min={1} value={draft.collection_interval} onChange={(value) => setDraft((current) => ({ ...current, collection_interval: value }))} />
              <NumberField help="How often the agent sends an online heartbeat independent of collector sampling." label="Heartbeat (seconds)" min={1} max={60} value={draft.heartbeat_interval} onChange={(value) => setDraft((current) => ({ ...current, heartbeat_interval: value }))} />
              <NumberField help="Maximum number of top processes to include in each metric snapshot." label="Process sample limit" min={1} value={draft.process_limit} onChange={(value) => setDraft((current) => ({ ...current, process_limit: value }))} />
              <NumberField help="Raises stale-data status when a metric value does not change for this many seconds. Zero turns it off." label="Stale metric after (seconds)" min={0} value={draft.collector_config.stale_after_seconds ?? 0} onChange={(value) => updateConfig((config) => ({ ...config, stale_after_seconds: value }))} />
              <NumberField help="Consecutive CPU samples required before status changes." label="CPU readings" min={1} value={draft.collector_config.cpu_readings} onChange={(value) => updateReading('cpu_readings', value)} />
              <NumberField help="Consecutive memory samples required before status changes." label="Memory readings" min={1} value={draft.collector_config.memory_readings} onChange={(value) => updateReading('memory_readings', value)} />
              <NumberField help="Consecutive disk samples required before status changes." label="Disk readings" min={1} value={draft.collector_config.disk_readings} onChange={(value) => updateReading('disk_readings', value)} />
              <NumberField help="Consecutive network samples required before status changes." label="Network readings" min={1} value={draft.collector_config.network_readings} onChange={(value) => updateReading('network_readings', value)} />
              <NumberField help="Consecutive process-watch samples required before status changes." label="Process readings" min={1} value={draft.collector_config.process_readings} onChange={(value) => updateReading('process_readings', value)} />
            </div>
          </section>

          <section className="wide-section">
            <h2>Runbook</h2>
            <textarea
              aria-label="Runbook (Markdown)"
              className="runbook-editor"
              disabled={!operator}
              rows={10}
              title="Markdown instructions for this host. Include alarm-specific steps and links to external pages as needed."
              value={draft.runbook_markdown ?? ''}
              onChange={(event) => setDraft((current) => ({ ...current, runbook_markdown: event.target.value }))}
            />
          </section>

          {/* The CPU, disk and network tables share their columns, so their numbers line up down the dialog. */}
          <section className="wide-section">
            <h2>CPU & Memory</h2>
            <MetricTable columns={PERCENT_COLUMNS} nameHeading="Metric">
              <MetricRow
                anomaly={draft.collector_config.cpu_anomaly ?? DEFAULT_ANOMALY_CONFIG}
                columns={PERCENT_COLUMNS}
                label="CPU"
                name="CPU"
                thresholds={draft.collector_config.cpu}
                onAnomaly={(field, value) => updateConfig((config) => ({ ...config, cpu_anomaly: { ...(config.cpu_anomaly ?? DEFAULT_ANOMALY_CONFIG), [field]: value } }))}
                onThreshold={(field, value) => updatePercent('cpu', field, value)}
              />
              <MetricRow
                anomaly={draft.collector_config.memory_anomaly ?? DEFAULT_ANOMALY_CONFIG}
                columns={PERCENT_COLUMNS}
                label="Memory"
                name="Memory"
                thresholds={draft.collector_config.memory}
                onAnomaly={(field, value) => updateConfig((config) => ({ ...config, memory_anomaly: { ...(config.memory_anomaly ?? DEFAULT_ANOMALY_CONFIG), [field]: value } }))}
                onThreshold={(field, value) => updatePercent('memory', field, value)}
              />
            </MetricTable>
          </section>

          <section className="wide-section">
            <h2>Fixed Disks</h2>
            {draft.collector_config.disks.length > 0 ? (
              <MetricTable columns={PERCENT_COLUMNS} nameHeading="Mount point" nameHelp="Untick a disk to stop monitoring it without removing its saved thresholds.">
                {draft.collector_config.disks.map((disk, index) => (
                  <MetricRow
                    anomaly={disk.anomaly ?? DEFAULT_ANOMALY_CONFIG}
                    columns={PERCENT_COLUMNS}
                    key={disk.mount_point}
                    label={disk.mount_point}
                    name={
                      <label className="check-control">
                        <input type="checkbox" checked={disk.enabled} onChange={(event) => updateDisk(index, (current) => ({ ...current, enabled: event.target.checked }))} />
                        {/* A long mount point is cut short to fit the column; hovering shows it whole. */}
                        <span title={disk.device ? `${disk.mount_point} (${disk.device})` : disk.mount_point}>{disk.device ? `${disk.mount_point} (${disk.device})` : disk.mount_point}</span>
                      </label>
                    }
                    off={!disk.enabled}
                    thresholds={disk.thresholds}
                    onAnomaly={(field, value) => updateDisk(index, (current) => ({ ...current, anomaly: { ...(current.anomaly ?? DEFAULT_ANOMALY_CONFIG), [field]: value } }))}
                    onThreshold={(field, value) => updateDisk(index, (current) => ({ ...current, thresholds: { ...current.thresholds, [field]: value } }))}
                  />
                ))}
              </MetricTable>
            ) : (
              <div className="empty-config">No fixed disks reported yet.</div>
            )}
          </section>

          <section className="wide-section">
            <h2>Network Interfaces</h2>
            {draft.collector_config.networks.length > 0 ? (
              <MetricTable columns={MBPS_COLUMNS} nameHeading="Interface" nameHelp="Untick an interface to stop monitoring it without removing its saved thresholds.">
                {draft.collector_config.networks.map((network, index) => (
                  <MetricRow
                    anomaly={network.anomaly ?? DEFAULT_ANOMALY_CONFIG}
                    columns={MBPS_COLUMNS}
                    key={network.interface_name}
                    label={network.interface_name}
                    name={
                      <label className="check-control">
                        <input type="checkbox" checked={network.enabled} onChange={(event) => updateNetwork(index, (current) => ({ ...current, enabled: event.target.checked }))} />
                        <span title={network.interface_name}>{network.interface_name}</span>
                      </label>
                    }
                    off={!network.enabled}
                    thresholds={network.thresholds}
                    onAnomaly={(field, value) => updateNetwork(index, (current) => ({ ...current, anomaly: { ...(current.anomaly ?? DEFAULT_ANOMALY_CONFIG), [field]: value } }))}
                    onThreshold={(field, value) => updateNetwork(index, (current) => ({ ...current, thresholds: { ...current.thresholds, [field]: value } }))}
                  />
                ))}
              </MetricTable>
            ) : (
              <div className="empty-config">No network interfaces reported yet.</div>
            )}
          </section>

          <section className="wide-section">
            <div className="section-title-row">
              <h2>Process Watches</h2>
              <ActionButton
                busy={false}
                icon={<Plus size={14} />}
                label="Process"
                onClick={() =>
                  updateConfig((config) => ({
                    ...config,
                    processes: [...config.processes, { name: '', expected_count: 1, enabled: true }],
                  }))
                }
              />
            </div>
            {draft.collector_config.processes.length > 0 ? (
              <div className="config-table process-columns">
                <div className="config-table-head">
                  <ColumnHeading help="Untick to turn this watch off without deleting it." label="Enabled" />
                  <ColumnHeading help="Exact executable or process name expected to be running on this agent." label="Process name" />
                  <ColumnHeading help="Expected number of matching processes. Alerts are raised when fewer are running." label="Expected count" />
                  <span />
                </div>
                {draft.collector_config.processes.map((process, index) => (
                  // NOTE: do not include `process.name` in the key — the name
                  // is being edited via the input below, so changing it would
                  // change the key, forcing React to unmount/remount the row
                  // and dropping the input's focus on every keystroke.
                  <div className="config-table-row" key={`process:${index}`}>
                    <span className="config-table-check">
                      <input aria-label="Enabled" type="checkbox" checked={process.enabled} onChange={(event) => updateProcess(index, (current) => ({ ...current, enabled: event.target.checked }))} />
                    </span>
                    <input aria-label="Process name" value={process.name} placeholder="exact executable name" onChange={(event) => updateProcess(index, (current) => ({ ...current, name: event.target.value }))} />
                    <input aria-label="Expected count" min={1} step={1} type="number" value={process.expected_count} onChange={(event) => updateProcess(index, (current) => ({ ...current, expected_count: Number(event.target.value) }))} />
                    <ActionButton busy={false} danger icon={<Trash2 size={14} />} label="Remove" onClick={() => updateConfig((config) => ({ ...config, processes: config.processes.filter((_, currentIndex) => currentIndex !== index) }))} />
                  </div>
                ))}
              </div>
            ) : (
              <div className="empty-config">No process watches configured.</div>
            )}
          </section>

          <section className="wide-section">
            <h2>Logged-in Users</h2>
            <div className="field-grid login-fields">
              <CheckField caption="Monitor" checked={logins.enabled} help="Shows a light for people logged in to this host, and raises an alert that names them." label="Watch logins" onChange={(enabled) => updateLogins({ enabled })} />
              <NumberField help="Users logged in at once that raise warning status. Zero turns this status off." label="Warn at (users)" max={10000} min={0} value={logins.warning_users} onChange={(value) => updateLogins({ warning_users: value })} />
              <NumberField help="Users logged in at once that raise degraded status. Zero turns this status off." label="Degrade at (users)" max={10000} min={0} value={logins.degraded_users} onChange={(value) => updateLogins({ degraded_users: value })} />
              <NumberField help="Users logged in at once that raise critical status. Zero turns this status off." label="Critical at (users)" max={10000} min={0} value={logins.critical_users} onChange={(value) => updateLogins({ critical_users: value })} />
              <NumberField help="Consecutive samples a login must last before it counts." label="Login readings" max={1000} min={1} value={logins.readings} onChange={(value) => updateLogins({ readings: value })} />
            </div>
          </section>

          <section className="wide-section">
            <div className="section-title-row">
              <h2>Log Watches</h2>
              <ActionButton
                busy={false}
                disabled={logsLocked}
                icon={<Plus size={14} />}
                label="Log Watch"
                onClick={() =>
                  updateConfig((config) => ({
                    ...config,
                    logs: [...(config.logs ?? []), { path: '', pattern: '', indicator_name: '', severity: 'red', enabled: true, source: 'file', target: '' }],
                  }))
                }
              />
            </div>
            {logsLocked ? <p className="state-note">Only an admin can change log watches.</p> : null}
            {(draft.collector_config.logs ?? []).length > 0 ? (
              <div className="config-table log-columns">
                <div className="config-table-head">
                  <ColumnHeading help="Untick to turn this watch off without deleting it." label="Enabled" />
                  <ColumnHeading help="Where the agent reads entries from: a log file, the systemd journal on Linux, or a Windows Event Log channel." label="Source" />
                  <ColumnHeading
                    help="File: the absolute path of the log file. Journal: the systemd unit, such as nginx.service. Event Log: the channel as Event Viewer names it, such as System. The agent reads only what its own allowlist names."
                    label="Log"
                  />
                  <ColumnHeading help="Regular expression pattern that identifies matching log lines." label="Match pattern" />
                  <ColumnHeading help="Dashboard indicator name to use when this log pattern matches." label="Indicator name" />
                  <ColumnHeading help="Alert severity raised when this log pattern matches." label="Severity" />
                  <span />
                </div>
                {(draft.collector_config.logs ?? []).map((log, index) => (
                  <div className="config-table-row" key={`log:${index}`}>
                    <span className="config-table-check">
                      <input aria-label="Enabled" type="checkbox" checked={log.enabled} disabled={logsLocked} onChange={(event) => updateLog(index, (current) => ({ ...current, enabled: event.target.checked }))} />
                    </span>
                    <select aria-label="Log source" value={logSourceOf(log)} disabled={logsLocked} onChange={(event) => updateLog(index, (current) => withLogSource(current, event.target.value as LogSource))}>
                      {LOG_SOURCES.map((option) => (
                        <option key={option.value} value={option.value}>{option.label}</option>
                      ))}
                    </select>
                    <input
                      aria-label={logSourceOption(log).locationLabel}
                      value={logLocation(log)}
                      disabled={logsLocked}
                      placeholder={logSourceOption(log).placeholder}
                      onChange={(event) => updateLog(index, (current) => withLogLocation(current, event.target.value))}
                    />
                    <input aria-label="Log match pattern" value={log.pattern} disabled={logsLocked} placeholder="regex pattern" onChange={(event) => updateLog(index, (current) => ({ ...current, pattern: event.target.value }))} />
                    <input aria-label="Log indicator name" value={log.indicator_name} disabled={logsLocked} placeholder="indicator name" onChange={(event) => updateLog(index, (current) => ({ ...current, indicator_name: event.target.value }))} />
                    <select aria-label="Log severity" value={log.severity} disabled={logsLocked} onChange={(event) => updateLog(index, (current) => ({ ...current, severity: event.target.value as LogMonitorConfig['severity'] }))}>
                      <option value="yellow">Warning</option>
                      <option value="amber">Degraded</option>
                      <option value="red">Critical</option>
                    </select>
                    <ActionButton busy={false} danger disabled={logsLocked} icon={<Trash2 size={14} />} label="Remove" onClick={() => updateConfig((config) => ({ ...config, logs: (config.logs ?? []).filter((_, currentIndex) => currentIndex !== index) }))} />
                  </div>
                ))}
              </div>
            ) : (
              <div className="empty-config">No log watches configured.</div>
            )}
          </section>
        </div>

        <ActionError actionKey={`${agent.id}:collector_config`} />
        <div className="modal-actions">
          <button className="text-button" type="button" disabled={busy} onClick={dismiss}>Cancel</button>
          <button className="text-button" type="submit" disabled={!operator || busy}>{busy ? 'Saving…' : 'Save'}</button>
        </div>
      </form>
    </Modal>
  );
}

