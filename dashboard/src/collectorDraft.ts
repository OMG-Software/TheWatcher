import type { AgentCollectorConfigUpdate, DashboardAgent, DiskMonitorConfig, NetworkInterfaceConfig } from './models';
import {
  DEFAULT_ANOMALY_CONFIG,
  DEFAULT_LOGIN_MONITOR,
  DEFAULT_NETWORK_THRESHOLDS,
  DEFAULT_PERCENT_THRESHOLDS,
  collectorConfigWithDefaults,
  isDefaultMonitoredNetwork,
} from './status';

/**
 * Reported disks and interfaces that are not configured are offered as rows, enabled exactly when the server already
 * checks them, so saving an unrelated change leaves monitoring as it was. With no entries of a kind the server checks
 * every disk and every real, connected interface; once entries exist it checks only those.
 */
export function buildCollectorDraft(agent: DashboardAgent): AgentCollectorConfigUpdate {
  const config = collectorConfigWithDefaults(agent.collectorConfig);
  const diskByMount = new Map(config.disks.map((disk) => [disk.mount_point, disk]));
  const metricDisks =
    agent.metrics?.disks
      .filter((disk) => !diskByMount.has(disk.mount_point))
      .map<DiskMonitorConfig>((disk) => ({
        mount_point: disk.mount_point,
        device: disk.device,
        enabled: config.disks.length === 0,
        thresholds: { ...DEFAULT_PERCENT_THRESHOLDS },
        anomaly: { ...DEFAULT_ANOMALY_CONFIG },
      })) ?? [];
  const networkByName = new Map(config.networks.map((network) => [network.interface_name, network]));
  const metricNetworks =
    agent.metrics?.networks
      .filter((network) => network.interface_name !== 'lo' && !networkByName.has(network.interface_name))
      .map<NetworkInterfaceConfig>((network) => ({
        interface_name: network.interface_name,
        enabled: config.networks.length === 0 && isDefaultMonitoredNetwork(network),
        thresholds: { ...DEFAULT_NETWORK_THRESHOLDS },
        anomaly: { ...DEFAULT_ANOMALY_CONFIG },
      })) ?? [];

  return {
    collection_interval: agent.collectionInterval,
    heartbeat_interval: agent.heartbeatInterval,
    process_limit: agent.processLimit,
    config_revision: agent.configRevision,
    runbook_markdown: agent.runbookMarkdown,
    collector_config: {
      ...config,
      cpu: { ...config.cpu },
      memory: { ...config.memory },
      disks: [
        ...config.disks.map((disk) => ({
          ...disk,
          thresholds: { ...disk.thresholds },
          anomaly: { ...DEFAULT_ANOMALY_CONFIG, ...(disk.anomaly ?? {}) },
        })),
        ...metricDisks,
      ],
      networks: [
        ...config.networks.map((network) => ({
          ...network,
          thresholds: { ...network.thresholds },
          anomaly: { ...DEFAULT_ANOMALY_CONFIG, ...(network.anomaly ?? {}) },
        })),
        ...metricNetworks,
      ],
      processes: config.processes.map((process) => ({ ...process })),
      logs: (config.logs ?? []).map((log) => ({ ...log })),
      logins: { ...DEFAULT_LOGIN_MONITOR, ...(config.logins ?? {}) },
    },
  };
}


/**
 * The draft as it is sent. A kind with no saved entries is chosen by the server on every sample (every disk, and every
 * real interface that is up), so while its rows are as {@link buildCollectorDraft} offered them they go back empty:
 * saving an unrelated change must not freeze today's choice, such as an interface that happens to be down now.
 * Once a row of that kind is edited, all of its rows are sent and become the saved entries.
 */
export function collectorDraftForSave(agent: DashboardAgent, draft: AgentCollectorConfigUpdate): AgentCollectorConfigUpdate {
  const stored = collectorConfigWithDefaults(agent.collectorConfig);
  const offered = buildCollectorDraft(agent).collector_config;
  const untouched = <T,>(saved: T[], rows: T[], offeredRows: T[]) =>
    saved.length === 0 && JSON.stringify(rows) === JSON.stringify(offeredRows);
  const config = draft.collector_config;
  return {
    ...draft,
    collector_config: {
      ...config,
      disks: untouched(stored.disks, config.disks, offered.disks) ? [] : config.disks,
      networks: untouched(stored.networks, config.networks, offered.networks) ? [] : config.networks,
    },
  };
}
