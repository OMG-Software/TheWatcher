import type {
  AgentRecord,
  AlertRecord,
  AgentThresholds,
  AnomalyConfig,
  ComponentHealth,
  CollectorConfig,
  DashboardAgent,
  HealthColor,
  LoginMetrics,
  LoginMonitorConfig,
  MetricsSnapshot,
  NetworkMetrics,
  NetworkThresholds,
  PercentThresholds,
  SystemMetrics,
} from './models';
import { colorLabel } from './uiLogic';

export type SummaryKey = 'green' | 'yellow' | 'amber' | 'red' | 'blue' | 'offline';
export interface DisplayAlert extends AlertRecord {
  agentName: string;
  agentId: string;
}

const COLOR_RANK: Record<HealthColor, number> = {
  green: 0,
  grey: 1,
  yellow: 2,
  amber: 3,
  red: 4,
  blue: 5,
};

export const DEFAULT_THRESHOLDS: AgentThresholds = {
  cpu: { warning_pct_of_avg: 125, degraded_pct_of_avg: 150, critical_pct_of_avg: 200 },
  memory: { warning_pct_of_avg: 125, degraded_pct_of_avg: 150, critical_pct_of_avg: 200 },
  disk: { warning_pct_of_avg: 125, degraded_pct_of_avg: 150, critical_pct_of_avg: 200 },
  network: { warning_pct_of_avg: 125, degraded_pct_of_avg: 150, critical_pct_of_avg: 200 },
};

export const DEFAULT_ANOMALY_CONFIG: AnomalyConfig = {
  multiplier: 0,
  baseline_window_hours: 24,
};

export const DEFAULT_PERCENT_THRESHOLDS: PercentThresholds = {
  warning_percent: 80,
  degraded_percent: 90,
  critical_percent: 95,
};

export const DEFAULT_NETWORK_THRESHOLDS: NetworkThresholds = {
  warning_mbps: 100,
  degraded_mbps: 200,
  critical_mbps: 300,
};

/** Green while no one is logged in, red from the first user on. */
export const DEFAULT_LOGIN_MONITOR: LoginMonitorConfig = {
  enabled: true,
  warning_users: 0,
  degraded_users: 0,
  critical_users: 1,
  readings: 1,
};

export const DEFAULT_COLLECTOR_CONFIG: CollectorConfig = {
  cpu: DEFAULT_PERCENT_THRESHOLDS,
  memory: DEFAULT_PERCENT_THRESHOLDS,
  cpu_readings: 1,
  memory_readings: 1,
  disk_readings: 1,
  network_readings: 1,
  process_readings: 3,
  disks: [],
  networks: [],
  processes: [],
  cpu_anomaly: DEFAULT_ANOMALY_CONFIG,
  memory_anomaly: DEFAULT_ANOMALY_CONFIG,
  stale_after_seconds: 0,
  logs: [],
  logins: DEFAULT_LOGIN_MONITOR,
};

export function collectorConfigWithDefaults(config?: CollectorConfig): CollectorConfig {
  return {
    ...DEFAULT_COLLECTOR_CONFIG,
    ...(config ?? {}),
    cpu: { ...DEFAULT_PERCENT_THRESHOLDS, ...(config?.cpu ?? {}) },
    memory: { ...DEFAULT_PERCENT_THRESHOLDS, ...(config?.memory ?? {}) },
    disks: config?.disks ?? [],
    networks: config?.networks ?? [],
    processes: config?.processes ?? [],
    cpu_anomaly: { ...DEFAULT_ANOMALY_CONFIG, ...(config?.cpu_anomaly ?? {}) },
    memory_anomaly: { ...DEFAULT_ANOMALY_CONFIG, ...(config?.memory_anomaly ?? {}) },
    stale_after_seconds: config?.stale_after_seconds ?? 0,
    logs: config?.logs ?? [],
    logins: { ...DEFAULT_LOGIN_MONITOR, ...(config?.logins ?? {}) },
  };
}

/**
 * The worst of several statuses. Grey means "no status" (not monitored, or not evaluated
 * yet), so it never outranks a real status: grey wins only when nothing else is left.
 * An empty list is green.
 */
export function worstColor(colors: HealthColor[]): HealthColor {
  if (colors.length === 0) return 'green';
  const known = colors.filter((color) => color !== 'grey');
  if (known.length === 0) return 'grey';
  return known.reduce((worst, color) => (COLOR_RANK[color] > COLOR_RANK[worst] ? color : worst), 'green');
}

/**
 * One status per host, from the component statuses the server reported.
 * - Maintenance is blue; an offline host is grey ("Offline" in the UI), whatever its last metrics said.
 * - Components with no status (nothing monitored, or not evaluated yet) are ignored, so they
 *   cannot hold a healthy host in Warning. A host with no status at all is grey.
 */
export function hostStatus(agent: Pick<DashboardAgent, 'maintenance' | 'connected' | 'components'>): HealthColor {
  if (agent.maintenance) return 'blue';
  if (!agent.connected) return 'grey';
  // Heartbeat only says the host is connected, which is already known here; it must not make a
  // host with no evaluated indicator look healthy.
  return worstColor(agent.components.filter((component) => component.key !== 'heartbeat').map((component) => component.color));
}

/** The label for a host row: "Offline" for a disconnected host, otherwise the status name. */
export function hostStatusLabel(agent: Pick<DashboardAgent, 'maintenance' | 'connected' | 'status'>): string {
  if (!agent.maintenance && !agent.connected) return 'Offline';
  return colorLabel(agent.status);
}

export function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let size = bytes;
  let unit = 0;
  while (size >= 1024 && unit < units.length - 1) {
    size /= 1024;
    unit += 1;
  }
  return `${size.toFixed(size >= 10 || unit === 0 ? 0 : 1)} ${units[unit]}`;
}

export function formatDuration(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds <= 0) return 'unknown';
  const days = Math.floor(seconds / 86400);
  const hours = Math.floor((seconds % 86400) / 3600);
  const minutes = Math.floor((seconds % 3600) / 60);
  if (days > 0) return `${days}d ${hours}h ${minutes}m`;
  if (hours > 0) return `${hours}h ${minutes}m`;
  return `${minutes}m`;
}

// Process uptime under this many seconds is treated as an alarm condition
// (the agent has likely just restarted).
export const UPTIME_ALARM_SECONDS = 3600;

export function isUptimeAlarm(uptimeSeconds: number): boolean {
  return Number.isFinite(uptimeSeconds) && uptimeSeconds > 0 && uptimeSeconds < UPTIME_ALARM_SECONDS;
}

function maxPercent(values: number[]): number {
  const finite = values.filter(Number.isFinite);
  return finite.length === 0 ? Number.NaN : Math.max(...finite);
}

function diskLabel(mountPoint: string, device: string): string {
  return device ? `${mountPoint} (${device})` : mountPoint;
}

// The agent reports errors and drops as the change since its previous sample,
// so this is a per-interval count: a few stray drops are normal, a burst is not.
export const NETWORK_ERROR_DELTA_THRESHOLD = 10;

const PSEUDO_INTERFACE_PREFIXES = ['lo', 'pflog', 'pfsync', 'enc', 'ipfw'];
const PSEUDO_INTERFACE_FRAGMENTS = ['loopback', 'pseudo-interface', 'isatap', 'teredo', '6to4'];

// Mirrors the server's default network evaluation: with no explicit network
// config only real, connected interfaces are monitored, so loopback, BSD/Windows
// pseudo devices and down interfaces are skipped.
function isPseudoInterfaceName(interfaceName: string): boolean {
  const name = interfaceName.toLowerCase();
  if (PSEUDO_INTERFACE_PREFIXES.some((prefix) => name.startsWith(prefix) && /^\d*$/.test(name.slice(prefix.length)))) return true;
  return PSEUDO_INTERFACE_FRAGMENTS.some((fragment) => name.includes(fragment));
}

/**
 * The server rates an interface on traffic and link state only; the agent reports errors and drops per interval,
 * so a burst of them turns the interface red here even when the server has not flagged it.
 */
function hasPacketErrorBurst(network: NetworkMetrics): boolean {
  return network.errors_in + network.errors_out + network.drops_in + network.drops_out >= NETWORK_ERROR_DELTA_THRESHOLD;
}

/** The interfaces the server checks when the agent has no network configuration (`should_monitor_default_network`). */
export function isDefaultMonitoredNetwork(network: NetworkMetrics): boolean {
  return network.is_up && network.is_loopback !== true && !isPseudoInterfaceName(network.interface_name);
}

function networkMbps(network: NetworkMetrics): number {
  return ((network.bytes_recv_per_sec + network.bytes_sent_per_sec) * 8) / 1_000_000;
}

/** The accounts logged in, each once, sorted: one person with several terminals is one user. */
export function loggedInUsers(logins: LoginMetrics): string[] {
  return [...new Set(logins.sessions.map((session) => session.username))].sort((a, b) => a.localeCompare(b));
}

/** Users one status detail names before it says how many more there are. */
const MAX_USERS_NAMED = 5;

/** "alice (pts/0 from 10.0.0.5), bob (tty2)". */
function whoIsLoggedIn(logins: LoginMetrics): string {
  const users = loggedInUsers(logins);
  const named = users.slice(0, MAX_USERS_NAMED).map((user) => {
    const places = logins.sessions
      .filter((session) => session.username === user)
      .map((session) => [session.terminal, session.remote_host && `from ${session.remote_host}`].filter(Boolean).join(' '))
      .filter(Boolean);
    return places.length === 0 ? user : `${user} (${places.join(', ')})`;
  });
  const more = users.length - named.length;
  return named.join(', ') + (more > 0 ? ` and ${more} more` : '');
}

function loginsComponent(agent: AgentRecord, config: LoginMonitorConfig, logins?: LoginMetrics): ComponentHealth {
  const component = { key: 'logins', label: 'Logins' } as const;
  if (!config.enabled) return { ...component, color: 'grey', value: 'off', detail: 'Logins are not monitored' };
  if (!logins?.available) return { ...component, color: 'grey', value: 'unknown', detail: 'The agent does not report who is logged in' };
  const count = loggedInUsers(logins).length;
  const color = serverStatus(agent, 'logins');
  const detail = count === 0 ? 'No one is logged in' : whoIsLoggedIn(logins);
  return {
    ...component,
    color,
    value: count === 0 ? 'none' : count === 1 ? '1 user' : `${count} users`,
    detail: color === 'grey' ? `${detail} (${NOT_EVALUATED.toLowerCase()})` : detail,
  };
}

function maintenanceComponents(): ComponentHealth[] {
  return ['cpu', 'memory', 'disk', 'network', 'processes', 'logins', 'heartbeat'].map((key) => ({
    key: key as ComponentHealth['key'],
    label:
      key === 'processes'
          ? 'Proc'
          : key === 'heartbeat'
            ? 'Heartbeat'
            : key[0].toUpperCase() + key.slice(1),
    color: 'blue' as HealthColor,
    value: 'maintenance',
    detail: 'Maintenance mode',
  }));
}

function heartbeatComponent(agent: AgentRecord): ComponentHealth {
  if (agent.maintenance) {
    return {
      key: 'heartbeat',
      label: 'Heartbeat',
      color: 'blue',
      value: 'maintenance',
      detail: 'Maintenance mode',
    };
  }
  return {
    key: 'heartbeat',
    label: 'Heartbeat',
    color: agent.connected ? 'green' : 'grey',
    value: agent.connected ? 'online' : 'offline',
    detail: agent.last_seen > 0 ? `Last seen ${new Date(agent.last_seen).toLocaleString()}` : 'No heartbeat seen',
  };
}

function noDataComponents(agent: AgentRecord): ComponentHealth[] {
  return [
    { key: 'cpu', label: 'CPU', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    { key: 'memory', label: 'Memory', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    { key: 'disk', label: 'Disk', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    { key: 'network', label: 'Network', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    { key: 'processes', label: 'Proc', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    { key: 'logins', label: 'Logins', color: 'grey', value: 'no data', detail: 'Awaiting metrics' },
    heartbeatComponent(agent),
  ];
}

const SERVER_STATUSES: readonly HealthColor[] = ['green', 'grey', 'yellow', 'amber', 'red', 'blue'];

/**
 * What the status engine last decided for one indicator. The server only raises an alert after
 * the configured number of consecutive readings, so this is the status to show, not the latest
 * sample classified here. Grey when the server has not reported the indicator yet.
 */
function serverStatus(agent: Pick<AgentRecord, 'indicator_status'>, indicator: string): HealthColor {
  const status = agent.indicator_status?.[indicator] as HealthColor | undefined;
  return status && SERVER_STATUSES.includes(status) ? status : 'grey';
}

/** The status of one indicator on a host's own page: as its row shows it, blue in maintenance and grey while offline. */
export function indicatorColor(agent: Pick<DashboardAgent, 'maintenance' | 'connected' | 'indicatorStatus'>, indicator: string): HealthColor {
  if (agent.maintenance) return 'blue';
  if (!agent.connected) return 'grey';
  return serverStatus({ indicator_status: agent.indicatorStatus }, indicator);
}

const NOT_EVALUATED = 'Awaiting server evaluation';

function metricComponents(agent: AgentRecord, metrics?: SystemMetrics): ComponentHealth[] {
  if (agent.maintenance) return maintenanceComponents();
  if (!metrics) return noDataComponents(agent);

  const config = collectorConfigWithDefaults(agent.collector_config);
  // Which disks, interfaces and processes the server evaluates follows the agent's collector
  // config; only the statuses come from the server.
  const diskConfigByMount = new Map(config.disks.map((disk) => [disk.mount_point, disk]));
  const monitoredDisks =
    config.disks.length === 0
      ? metrics.disks
      : metrics.disks.filter((disk) => diskConfigByMount.get(disk.mount_point)?.enabled);
  const diskUsage = maxPercent(monitoredDisks.map((disk) => disk.usage_percent));
  const hottestDisk = monitoredDisks.reduce(
    (current, disk) => (disk.usage_percent > (current?.usage_percent ?? Number.NEGATIVE_INFINITY) ? disk : current),
    undefined as (typeof monitoredDisks)[number] | undefined,
  );
  const networkConfigByName = new Map(config.networks.map((network) => [network.interface_name, network]));
  const monitoredNetworks =
    config.networks.length === 0
      ? metrics.networks.filter(isDefaultMonitoredNetwork)
      : metrics.networks.filter((network) => networkConfigByName.get(network.interface_name)?.enabled);
  const networkErrors = monitoredNetworks.reduce(
    (sum, net) => sum + net.errors_in + net.errors_out + net.drops_in + net.drops_out,
    0,
  );
  const networkTraffic = monitoredNetworks.reduce((sum, net) => sum + networkMbps(net), 0);
  const topCpu = maxPercent(metrics.top_processes.map((process) => process.cpu_percent));
  const enabledWatches = config.processes.filter((process) => process.enabled && process.name.trim().length > 0);
  const missingProcesses = enabledWatches.filter((watch) => {
    const count = metrics.top_processes.filter((process) => process.name === watch.name).length;
    return count < watch.expected_count;
  });
  const diskColor = monitoredDisks.length === 0 ? 'grey' : worstColor(monitoredDisks.map((disk) => serverStatus(agent, `disk:${disk.mount_point}`)));
  const networkColor = monitoredNetworks.length === 0 ? 'grey' : worstColor(monitoredNetworks.map((net) => worstColor([serverStatus(agent, `network:${net.interface_name}`), hasPacketErrorBurst(net) ? 'red' : 'green'])));
  // Without watches the server evaluates no process indicator, so there is nothing to show.
  const processColor = enabledWatches.length === 0 ? 'grey' : worstColor(enabledWatches.map((watch) => serverStatus(agent, `process:${watch.name}`)));
  const cpuColor = serverStatus(agent, 'cpu');
  const memoryColor = serverStatus(agent, 'memory');
  const pendingDetail = (color: HealthColor, detail: string) => (color === 'grey' ? `${detail} (${NOT_EVALUATED.toLowerCase()})` : detail);

  return [
    {
      key: 'cpu',
      label: 'CPU',
      color: cpuColor,
      value: `${metrics.cpu.usage_percent.toFixed(0)}%`,
      detail: pendingDetail(cpuColor, `${metrics.cpu.num_logical_cores} logical cores`),
      percent: metrics.cpu.usage_percent,
    },
    {
      key: 'memory',
      label: 'Memory',
      color: memoryColor,
      value: `${metrics.memory.usage_percent.toFixed(0)}%`,
      detail: pendingDetail(memoryColor, `${formatBytes(metrics.memory.used_bytes)} / ${formatBytes(metrics.memory.total_bytes)}`),
      percent: metrics.memory.usage_percent,
    },
    {
      key: 'disk',
      label: 'Disk',
      color: diskColor,
      value: monitoredDisks.length === 0 ? 'none' : `${diskUsage.toFixed(0)}%`,
      detail: hottestDisk ? pendingDetail(diskColor, diskLabel(hottestDisk.mount_point, hottestDisk.device)) : 'No monitored fixed disks',
      percent: Number.isFinite(diskUsage) ? diskUsage : undefined,
    },
    {
      key: 'network',
      label: 'Network',
      color: networkColor,
      value: monitoredNetworks.length === 0 ? 'none' : `${networkTraffic.toFixed(0)} Mb/s`,
      detail:
        monitoredNetworks.length === 0
          ? 'No monitored interfaces'
          : pendingDetail(
              networkColor,
              networkErrors > 0 ? `${networkErrors} errors/drops in the last interval` : `${monitoredNetworks.length} interface(s)`,
            ),
    },
    {
      key: 'processes',
      label: 'Proc',
      color: processColor,
      value:
        enabledWatches.length === 0
          ? metrics.top_processes.length === 0
            ? 'none'
            : `${topCpu.toFixed(0)}% top`
          : `${enabledWatches.length - missingProcesses.length}/${enabledWatches.length}`,
      detail:
        missingProcesses.length > 0
          ? `Missing ${missingProcesses.map((process) => process.name).join(', ')}`
          : enabledWatches.length > 0
            ? pendingDetail(processColor, `${enabledWatches.length} watched process(es)`)
            : 'No watched processes',
      percent: metrics.top_processes.length === 0 ? undefined : topCpu,
    },
    loginsComponent(agent, config.logins ?? DEFAULT_LOGIN_MONITOR, metrics.logins),
    heartbeatComponent(agent),
  ];
}

function isLoopbackNetwork(network: NetworkMetrics): boolean {
  const ip = network.ip_address?.trim();
  return (
    network.is_loopback === true ||
    isPseudoInterfaceName(network.interface_name) ||
    ip === '::1' ||
    (ip?.startsWith('127.') ?? false)
  );
}

// The address shown for an agent: the first interface that has one and is not
// loopback or a pseudo device (lo, lo0, pflog0, ...). Down interfaces count,
// since their last address is still the best identifier.
export function primaryIpAddress(metrics?: SystemMetrics): string {
  const candidates = metrics?.networks.filter((network) => network.ip_address?.trim() && !isLoopbackNetwork(network)) ?? [];
  return candidates[0]?.ip_address ?? '';
}

export function toDashboardAgents(
  agents: AgentRecord[],
  snapshots: MetricsSnapshot[],
  alerts: AlertRecord[] = [],
): DashboardAgent[] {
  const latest = new Map(snapshots.map((snapshot) => [snapshot.agent_id, snapshot]));
  const unacked = new Set(alerts.filter((alert) => alert.acknowledged_at === 0).map((alert) => alert.agent_id));

  return agents
    .map((agent) => {
      const snapshot = latest.get(agent.agent_id);
      const metrics = snapshot?.metrics;
      const components = metricComponents(agent, metrics);
      const row: DashboardAgent = {
        id: agent.agent_id,
        name: metrics?.hostname || agent.hostname || agent.agent_id,
        platform: metrics?.platform || agent.platform || 'unknown',
        approved: agent.approved,
        rejected: agent.rejected,
        connected: agent.connected,
        maintenance: agent.maintenance,
        maintenanceReason: agent.maintenance_reason ?? '',
        maintenanceUntil: agent.maintenance_until ?? 0,
        collectionInterval: agent.collection_interval,
        heartbeatInterval: agent.heartbeat_interval ?? 5,
        processLimit: agent.process_limit,
        thresholds: agent.thresholds ?? DEFAULT_THRESHOLDS,
        collectorConfig: collectorConfigWithDefaults(agent.collector_config),
        lastSeen: agent.last_seen,
        uptimeSeconds: metrics?.uptime_seconds ?? 0,
        uptime: metrics ? formatDuration(metrics.uptime_seconds) : 'unknown',
        group: agent.maintenance ? 'Maintenance Agents' : 'Approved Agents',
        configRevision: agent.config_revision ?? '',
        status: 'green',
        alertColor: unacked.has(agent.agent_id) ? 'red' : 'green',
        components,
        metrics,
        indicatorStatus: agent.indicator_status,
        // An interface address the agent reported wins; otherwise the address the server saw.
        ipAddress: primaryIpAddress(metrics) || agent.ip_address || '',
        description: agent.description ?? '',
        runbookMarkdown: agent.runbook_markdown ?? '',
      };
      row.status = hostStatus(row);
      return row;
    })
    .sort((a, b) => a.group.localeCompare(b.group) || a.name.localeCompare(b.name));
}

export function agentStatus(agent: DashboardAgent): HealthColor {
  return agent.status;
}

export function summaryCounts(agents: DashboardAgent[]): Record<SummaryKey, number> {
  const counts: Record<SummaryKey, number> = { green: 0, yellow: 0, amber: 0, red: 0, blue: 0, offline: 0 };
  agents.forEach((agent) => {
    if (!agent.connected && !agent.maintenance) {
      counts.offline += 1;
      return;
    }
    const status = agentStatus(agent);
    // A host with nothing evaluated yet is not known healthy, so it counts as Warning.
    if (status === 'grey') counts.yellow += 1;
    else counts[status as SummaryKey] += 1;
  });
  return counts;
}

export function toDisplayAlerts(alerts: AlertRecord[], agents: DashboardAgent[]): DisplayAlert[] {
  const byId = new Map(agents.map((agent) => [agent.id, agent]));
  return alerts.map((alert) => {
    const agent = byId.get(alert.agent_id);
    return {
      ...alert,
      agentName: agent?.name ?? alert.agent_id,
      agentId: alert.agent_id,
    };
  });
}
