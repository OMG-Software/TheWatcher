export type HealthColor = 'green' | 'yellow' | 'amber' | 'red' | 'grey' | 'blue';

export type ComponentKey = 'cpu' | 'memory' | 'disk' | 'network' | 'processes' | 'logins' | 'heartbeat';
/** A user's level in their tenant: the highest of the groups they belong to. */
export type UserLevel = 'viewer' | 'operator' | 'admin';

export interface AgentRecord {
  agent_id: string;
  hostname: string;
  platform: string;
  curve_public_key_z85: string;
  /** Address the server saw the agent connect from (the NAT or proxy address when one sits between). */
  ip_address?: string;
  approved: boolean;
  rejected: boolean;
  connected: boolean;
  maintenance: boolean;
  maintenance_reason: string;
  maintenance_until: number;
  collection_interval: number;
  heartbeat_interval: number;
  process_limit: number;
  first_seen: number;
  last_seen: number;
  description: string;
  runbook_markdown: string;
  /** Version of the Configure-modal fields; sent back on save so a stale save is refused with 409. */
  config_revision?: string;
  thresholds?: AgentThresholds;
  collector_config?: CollectorConfig;
  /** The status engine's latest status per indicator (`cpu`, `memory`, `disk:<mount>`, `network:<iface>`, `process:<name>`, `logins`). Absent on servers that predate it. */
  indicator_status?: Record<string, string>;
}

/** The settings of the tenant a request acts in (`/api/settings`): alerting and scheduled reports. */
export interface TenantSettings {
  webhook_url: string;
  offline_after_seconds: number;
  escalation_timeout_seconds: number;
  reports_enabled: boolean;
  reports_schedule: 'daily' | 'weekly';
  reports_hour: number;
  reports_day_of_week: number;
  reports_webhook_url: string;
  /** True when the server masked the webhook URLs because the caller is not an admin (of the tenant, or a global admin working in it). */
  webhooks_masked?: boolean;
}

/** How long the server keeps each kind of data, in days (`/api/control/settings`): one setting for the whole server. */
export interface RetentionSettings {
  metrics_retention_days: number;
  status_history_retention_days: number;
  alerts_retention_days: number;
  log_matches_retention_days: number;
}

export interface IndicatorThresholds {
  warning_pct_of_avg: number;
  degraded_pct_of_avg: number;
  critical_pct_of_avg: number;
}

export interface AgentThresholds {
  cpu: IndicatorThresholds;
  memory: IndicatorThresholds;
  disk: IndicatorThresholds;
  network: IndicatorThresholds;
}

export interface PercentThresholds {
  warning_percent: number;
  degraded_percent: number;
  critical_percent: number;
}

export interface NetworkThresholds {
  warning_mbps: number;
  degraded_mbps: number;
  critical_mbps: number;
}

export interface AnomalyConfig {
  multiplier: number;
  baseline_window_hours: number;
}

export interface DiskMonitorConfig {
  mount_point: string;
  device: string;
  enabled: boolean;
  thresholds: PercentThresholds;
  anomaly?: AnomalyConfig;
}

export interface NetworkInterfaceConfig {
  interface_name: string;
  enabled: boolean;
  thresholds: NetworkThresholds;
  anomaly?: AnomalyConfig;
}

export interface ProcessWatchConfig {
  name: string;
  expected_count: number;
  enabled: boolean;
}

/** Where a log watch reads from: a file, the systemd journal (Linux) or a Windows Event Log channel. */
export type LogSource = 'file' | 'journal' | 'eventlog';

export interface LogMonitorConfig {
  /** The file a file watch tails; empty for a journal or Event Log watch. */
  path: string;
  pattern: string;
  indicator_name: string;
  severity: 'yellow' | 'amber' | 'red';
  enabled: boolean;
  /** Absent from configs saved before journal and Event Log watches existed, which are file watches. */
  source?: LogSource;
  /** The journal unit or Event Log channel; empty for a file watch. */
  target?: string;
}

/** Users logged in at which each status starts; 0 turns that status off. */
export interface LoginMonitorConfig {
  enabled: boolean;
  warning_users: number;
  degraded_users: number;
  critical_users: number;
  readings: number;
}

export interface LogMatchRecord {
  match_id: number;
  agent_id: string;
  indicator_name: string;
  path: string;
  matched_line: string;
  severity: string;
  created_at: number;
}

export interface CollectorConfig {
  cpu: PercentThresholds;
  memory: PercentThresholds;
  cpu_readings: number;
  memory_readings: number;
  disk_readings: number;
  network_readings: number;
  process_readings: number;
  disks: DiskMonitorConfig[];
  networks: NetworkInterfaceConfig[];
  processes: ProcessWatchConfig[];
  cpu_anomaly?: AnomalyConfig;
  memory_anomaly?: AnomalyConfig;
  stale_after_seconds?: number;
  logs?: LogMonitorConfig[];
  /** Absent on servers that predate the login monitor. */
  logins?: LoginMonitorConfig;
}

export interface AgentCollectorConfigUpdate {
  collection_interval: number;
  heartbeat_interval: number;
  process_limit: number;
  collector_config: CollectorConfig;
  runbook_markdown?: string;
  /** The agent's config_revision when the modal opened. */
  config_revision?: string;
}

/** One of a tenant's three fixed groups (viewer, operator, admin). */
export interface GroupRecord {
  group_id: number;
  name: string;
}

export interface UserRecord {
  user_id: number;
  login: string;
  level: UserLevel;
  group_ids: number[];
  built_in: boolean;
  disabled: boolean;
}

export interface SessionInfo {
  /** The session's public id: what every request made under it names (`SESSION_HEADER`). It changes with every sign-in, even of the same user. */
  session_id: string;
  /** The signed-in user's id. */
  user_id: number;
  login: string;
  level: UserLevel;
  /** The user's own tenant. */
  tenant_id: number;
  /**
   * True while the dashboard works in the global tenant: the server's answer says whether the user's own
   * tenant is the global one, and `sessionInTenant` clears it while a global user works in another tenant.
   */
  global: boolean;
}

/** The enrollment token of the tenant a session acts in (`/api/enrollment-token`, ADR-0021). */
export interface EnrollmentToken {
  token: string;
  /** When it was made, in milliseconds since the epoch. */
  created_at: number;
}

/** A tenant, as `GET /api/tenants` lists it. */
export interface TenantRecord {
  tenant_id: number;
  name: string;
  global: boolean;
  suspended: boolean;
  created_at: number;
  agent_count: number;
  user_count: number;
}

/** What creating a tenant answers: its first admin's generated password is shown this once. */
export interface NewTenant {
  tenant_id: number;
  admin_user_id: number;
  admin_password: string;
}

/** An agent in Control Panel's server-wide list. */
export interface ControlAgentRecord {
  agent_id: string;
  hostname: string;
  platform: string;
  ip_address: string;
  approved: boolean;
  rejected: boolean;
  connected: boolean;
  maintenance: boolean;
  last_seen: number;
  tenant_id: number;
  tenant_name: string;
}

/** A user in Control Panel's server-wide list. */
export interface ControlUserRecord {
  user_id: number;
  login: string;
  level: UserLevel;
  built_in: boolean;
  disabled: boolean;
  password_change_required: boolean;
  tenant_id: number;
  tenant_name: string;
}

export interface AlertRecord {
  alert_id: number;
  agent_id: string;
  indicator: string;
  old_status: HealthColor;
  new_status: HealthColor;
  message: string;
  created_at: number;
  acknowledged_by: string;
  acknowledged_at: number;
  deleted_at: number;
  note: string;
  escalated_at: number;
  runbook_url?: string;
  runbook_markdown?: string;
}

/** An indicator kind the server raises alerts on (GET /api/indicators). */
export interface IndicatorKind {
  name: string;
  label: string;
  /** What follows the colon in a per-item indicator ("mount point"); empty when the kind has none. */
  qualifier: string;
}

export interface RunbookRecord {
  runbook_id: number;
  agent_id: string;
  indicator: string;
  status: 'yellow' | 'amber' | 'red';
  url: string;
  markdown: string;
  notes: string;
  created_by: string;
  created_at: number;
}

export interface MaintenanceWindowRecord {
  window_id: number;
  agent_id: string; // '*' for all agents
  start_ms: number;
  end_ms: number;
  reason: string;
  created_by: string;
  created_at: number;
}

export interface SilenceRecord {
  silence_id: number;
  agent_id: string;  // '*' for all agents
  indicator: string; // '*' for all indicators
  reason: string;
  until_ms: number;
  created_by: string;
  created_at: number;
}

export interface StatusHistoryRow {
  id: number;
  agent_id: string;
  indicator: string;
  old_status: string;
  new_status: string;
  message: string;
  created_at: number;
}

export interface ViewRecord {
  view_id: number;
  name: string;
  owner_user_id: number;
  owner_login: string;
  is_public: boolean;
  agent_ids: string[];
  created_at: number;
}

export interface CpuMetrics {
  usage_percent: number;
  num_logical_cores: number;
  load_avg_1m: number;
}

export interface MemoryMetrics {
  total_bytes: number;
  used_bytes: number;
  usage_percent: number;
}

export interface DiskMetrics {
  device: string;
  mount_point: string;
  filesystem: string;
  total_bytes: number;
  used_bytes: number;
  usage_percent: number;
}

export interface TemperatureMetrics {
  sensor_name: string;
  sensor_label: string;
  temperature_celsius: number;
}

export interface ProcessInfo {
  pid: number;
  name: string;
  status: string;
  cpu_percent: number;
  memory_rss_bytes: number;
  num_threads: number;
}

export interface NetworkMetrics {
  interface_name: string;
  bytes_sent_per_sec: number;
  bytes_recv_per_sec: number;
  errors_in: number;
  errors_out: number;
  drops_in: number;
  drops_out: number;
  ip_address: string;
  mac_address: string;
  is_up: boolean;
  /** Absent when the agent or server predates the loopback flag. */
  is_loopback?: boolean;
}

export interface LoginSession {
  /** `DOMAIN\\user` on Windows. */
  username: string;
  terminal: string;
  /** Empty for a local login. */
  remote_host: string;
  login_time_ms: number;
}

export interface LoginMetrics {
  /** False when the agent cannot tell who is logged in; no sessions then does not mean no one. */
  available: boolean;
  sessions: LoginSession[];
}

export interface SystemMetrics {
  cpu: CpuMetrics;
  memory: MemoryMetrics;
  disks: DiskMetrics[];
  temperatures: TemperatureMetrics[];
  top_processes: ProcessInfo[];
  networks: NetworkMetrics[];
  os_name: string;
  os_version: string;
  hostname: string;
  platform: string;
  uptime_seconds: number;
  /** Absent on servers that predate the login monitor. */
  logins?: LoginMetrics;
}

/** What a history series measures (`GET /api/metrics/:id/series`). */
export type SeriesMeasure =
  | 'cpu'
  | 'load_1m'
  | 'load_5m'
  | 'load_15m'
  | 'memory'
  | 'swap'
  | 'disk'
  | 'disk_read'
  | 'disk_write'
  | 'network'
  | 'network_in'
  | 'network_out'
  | 'network_errors'
  | 'network_drops'
  | 'process'
  | 'logins';

export type SeriesUnit = 'percent' | 'load' | 'bytes_per_second' | 'mbps' | 'count';

export interface MetricSeries {
  measure: SeriesMeasure;
  /** The mount point, interface or process; empty for the host's own. */
  item: string;
  unit: SeriesUnit;
  /** One value per entry of `MetricHistory.times`; null where there was no reading. */
  avg: (number | null)[];
  min: (number | null)[];
  max: (number | null)[];
  summary: { avg: number; min: number; max: number; p95: number; last: number };
}

/** Everything monitored on one host over a window, reduced to a few hundred points per series. */
export interface MetricHistory {
  agent_id: string;
  since: number;
  until: number;
  /** The width of one point. */
  bucket_ms: number;
  /** One reading is used per this many milliseconds: more than the collection interval when the window is long. */
  sample_ms: number;
  /** Seconds between the agent's readings. */
  collection_interval: number;
  samples: number;
  first_sample: number | null;
  last_sample: number | null;
  times: number[];
  series: MetricSeries[];
}

export interface MetricsSnapshot {
  agent_id: string;
  timestamp_ms: number;
  metrics: SystemMetrics;
}

export interface ComponentHealth {
  key: ComponentKey;
  label: string;
  color: HealthColor;
  value: string;
  detail: string;
  percent?: number;
}

export interface DashboardAgent {
  id: string;
  name: string;
  platform: string;
  approved: boolean;
  rejected: boolean;
  connected: boolean;
  maintenance: boolean;
  maintenanceReason: string;
  maintenanceUntil: number;
  collectionInterval: number;
  heartbeatInterval: number;
  processLimit: number;
  thresholds: AgentThresholds;
  collectorConfig: CollectorConfig;
  lastSeen: number;
  uptimeSeconds: number;
  uptime: string;
  group: string;
  configRevision?: string;
  status: HealthColor;
  alertColor: HealthColor;
  components: ComponentHealth[];
  metrics?: SystemMetrics;
  /** The server's status per indicator, as `AgentRecord.indicator_status`. */
  indicatorStatus?: Record<string, string>;
  ipAddress: string;
  description: string;
  runbookMarkdown: string;
}
