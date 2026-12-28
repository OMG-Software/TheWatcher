import type {
  AgentCollectorConfigUpdate,
  AgentRecord,
  AlertRecord,
  ControlAgentRecord,
  ControlUserRecord,
  EnrollmentToken,
  GroupRecord,
  LogMatchRecord,
  MaintenanceWindowRecord,
  MetricHistory,
  MetricsSnapshot,
  NewTenant,
  RetentionSettings,
  RunbookRecord,
  SessionInfo,
  IndicatorKind,
  SilenceRecord,
  StatusHistoryRow,
  TenantRecord,
  TenantSettings,
  UserLevel,
  UserRecord,
  ViewRecord,
} from './models';

const API_BASE = import.meta.env.VITE_API_BASE_URL ?? '';

/**
 * A failed API call. Keeps the HTTP status and the server's own `{"error": "..."}` message.
 * `passwordChangeRequired` is set when a sign-in used a password meant only for the first sign-in
 * (the one generated at installation, or an older release's published default), which opens no
 * session: the sign-in must be sent again with a new password (see `login`).
 */
export class ApiError extends Error {
  readonly status: number;
  readonly passwordChangeRequired: boolean;

  constructor(status: number, message: string, passwordChangeRequired = false) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.passwordChangeRequired = passwordChangeRequired;
  }
}

/**
 * A step of an action that started under another session (the user signed out, or the session ended, and
 * someone signed in since, in this tab or another). It is not sent once this tab knows; one that goes out before
 * it does names the session it was made under, and the server refuses it (412) when the session cookie now holds
 * another one. Either way it cannot act under whatever session is signed in now.
 */
export class SessionChangedError extends Error {
  constructor() {
    super('The session changed before this action finished, so the rest of it was not sent.');
    this.name = 'SessionChangedError';
  }
}

/** Message to show for any caught value: the server's text for an ApiError, otherwise the fallback. */
export function errorMessage(err: unknown, fallback: string): string {
  return err instanceof Error && err.message ? err.message : fallback;
}

// Session expiry is handled in one place: every request that comes back 401
// (except the sign-in probes, where 401 is the normal answer) tells the listeners,
// and useSession returns the UI to the login screen.
const unauthorizedListeners = new Set<() => void>();

// Bumped whenever the signed-in session changes (sign-in, expiry, sign-out). A request remembers the
// value it started under, so a late 401 from an earlier session cannot end a newer one.
let sessionGeneration = 0;

/** The request header that names the tenant a request acts in (ADR-0018). */
export const TENANT_HEADER = 'X-TheWatcher-Tenant';

/**
 * The request header that names the session a request was made under: every request made while signed in sends
 * it (a captured action's steps, the session they were captured under), so the server refuses one whose cookie
 * now holds another session, even the same user's (see `ActingTenant`).
 */
export const SESSION_HEADER = 'X-TheWatcher-Session';

// The signed-in session's public id, as the server gave it: null while no one is signed in.
let sessionId: string | null = null;

/** Tells the client which session is signed in (null: none): the requests made from now on name it. */
export function setSessionId(id: string | null): void {
  sessionId = id;
}

// The tenant this tab works in, named in every request: null for the user's own. It lives in this
// tab's memory only, so two tabs can work in two tenants and neither changes where the other acts.
let actingTenantId: number | null = null;

/** Chooses the tenant this tab's requests act in: null for the user's own. Only a global user may name another. */
export function setActingTenant(tenantId: number | null): void {
  actingTenantId = tenantId;
}

/**
 * Where an action started: the tenant and the session. An action that sends several requests in a row
 * (acknowledge, then archive; a bulk change in batches) captures it once and passes it to each, so all of them
 * reach the tenant the user chose it in even if the tab switches tenant while it is under way, and none is sent
 * once the session has changed (`SessionChangedError`): a step must not go out under a session signed in since.
 * The session cookie is shared by every tab, so this tab may learn of a change made in another one late, or (with
 * no `BroadcastChannel`) never: each step therefore also names the session it was made under, and the server
 * refuses it when the cookie now holds another one, whoever signed in. A request given none acts in the tab's current tenant, which is right for
 * a single request.
 */
export interface ActingTenant {
  readonly tenantId: number | null;
  readonly sessionGeneration: number;
  readonly sessionId: string | null;
}

/** The tenant this tab acts in right now, and the session, to hold for a whole action (see `ActingTenant`). */
export function captureActingTenant(): ActingTenant {
  return { tenantId: actingTenantId, sessionGeneration, sessionId };
}

// The session cookie is shared by every tab of the dashboard, so a sign-in or sign-out in one changes the
// session the others send. Each tab tells the others through this channel (absent where the browser has none).
const SESSION_CHANNEL = 'thewatcher-session';
const sessionChangedElsewhereListeners = new Set<() => void>();
const sessionChannel: BroadcastChannel | null = typeof BroadcastChannel === 'undefined' ? null : new BroadcastChannel(SESSION_CHANNEL);
// Node's channel (the tests) would otherwise keep the process alive; browsers have no unref.
(sessionChannel as { unref?: () => void } | null)?.unref?.();
/**
 * The cookie this tab sends changed elsewhere: what this tab captured belongs to the old session, and the tenant
 * chosen under it goes too. The listeners take the workspace down at once and read the session again.
 */
function sessionChangedElsewhere(): void {
  sessionGeneration++;
  actingTenantId = null;
  sessionChangedElsewhereListeners.forEach((listener) => listener());
}
sessionChannel?.addEventListener('message', sessionChangedElsewhere);

/**
 * Tells the client the session changed; a 401 from a request that started before this is ignored, and the
 * tenant chosen under the old session is dropped, so the next user starts in their own. The other tabs are told
 * too (`onSessionChangedElsewhere`).
 */
export function markSessionChanged(): void {
  sessionGeneration++;
  actingTenantId = null;
  sessionChannel?.postMessage('changed');
}

/**
 * Registers a callback for "another tab changed the session" (signed in, signed out, or saw it expire), or "the
 * server refused a request with 412" (the cookie holds another session, and this tab may never have been told, as
 * in a browser without `BroadcastChannel`): the cookie this tab sends may now belong to someone else, or be a new
 * session of the same user. Actions captured before it are already refused
 * (`SessionChangedError`). Returns the unsubscribe function.
 */
export function onSessionChangedElsewhere(listener: () => void): () => void {
  sessionChangedElsewhereListeners.add(listener);
  return () => sessionChangedElsewhereListeners.delete(listener);
}

/** Registers a callback for "the session is no longer valid"; returns the unsubscribe function. */
export function onUnauthorized(listener: () => void): () => void {
  unauthorizedListeners.add(listener);
  return () => unauthorizedListeners.delete(listener);
}

/** How long a refused request waits for its error body before falling back to the status line alone. */
const ERROR_BODY_WAIT_MS = 2000;

async function readError(response: Response): Promise<ApiError> {
  let message = `${response.status} ${response.statusText}`;
  let passwordChangeRequired = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    // A body that never arrives must not keep the caller (an open modal, say) waiting on the refusal.
    const stalled = new Promise<null>((resolve) => {
      timer = setTimeout(() => resolve(null), ERROR_BODY_WAIT_MS);
    });
    const body: unknown = await Promise.race([response.json() as Promise<unknown>, stalled]);
    if (body && typeof body === 'object' && 'error' in body && typeof body.error === 'string' && body.error) {
      message = body.error;
    }
    if (body && typeof body === 'object' && 'password_change_required' in body) {
      passwordChangeRequired = body.password_change_required === true;
    }
  } catch {
    // No JSON body (proxy error page, empty response): the status line is all there is.
  } finally {
    clearTimeout(timer);
  }
  return new ApiError(response.status, message, passwordChangeRequired);
}

/**
 * Sends a request. `ownTenant` keeps it in the user's own tenant whatever this tab works in: for the session
 * and for what belongs to the whole server (tenants, Control Panel).
 */
async function request<T>(path: string, init: RequestInit, signedOutIsNormal = false, signal?: AbortSignal, ownTenant = false, acting?: ActingTenant): Promise<T> {
  if (acting && acting.sessionGeneration !== sessionGeneration) throw new SessionChangedError();
  const generation = sessionGeneration;
  const tenantId = ownTenant || signedOutIsNormal ? null : acting ? acting.tenantId : actingTenantId;
  const named: Record<string, string> = {};
  if (tenantId !== null) named[TENANT_HEADER] = String(tenantId);
  // Not for the session reads, sign-in and sign-out, whose answer is who is signed in now.
  const madeUnder = signedOutIsNormal ? null : acting ? acting.sessionId : sessionId;
  if (madeUnder !== null) named[SESSION_HEADER] = madeUnder;
  const sent = Object.keys(named).length === 0 ? init : { ...init, headers: { ...(init.headers as Record<string, string> | undefined), ...named } };
  const response = await fetch(`${API_BASE}${path}`, { ...sent, credentials: 'include', ...(signal ? { signal } : {}) });
  // The cookie holds another session now (another tab signed out or in): the server did nothing. Unless this tab already
  // knows, it learns it here, as from the channel, and reads the session again.
  if (response.status === 412 && madeUnder !== null) {
    if (generation === sessionGeneration) sessionChangedElsewhere();
    throw new SessionChangedError();
  }
  if (!response.ok) {
    // Only the session the request started under may be ended by its 401.
    if (response.status === 401 && !signedOutIsNormal && generation === sessionGeneration) unauthorizedListeners.forEach((listener) => listener());
    throw await readError(response);
  }
  return response.json() as Promise<T>;
}

function fetchJson<T>(path: string, signedOutIsNormal = false, signal?: AbortSignal): Promise<T> {
  return request<T>(path, {}, signedOutIsNormal, signal);
}

function mutateJson<T>(path: string, init: RequestInit, signedOutIsNormal = false, acting?: ActingTenant): Promise<T> {
  return request<T>(path, init, signedOutIsNormal, undefined, false, acting);
}

function jsonPost<T>(path: string, body: unknown, signedOutIsNormal = false, acting?: ActingTenant): Promise<T> {
  return mutateJson<T>(
    path,
    {
      body: JSON.stringify(body),
      headers: { 'Content-Type': 'application/json' },
      method: 'POST',
    },
    signedOutIsNormal,
    acting,
  );
}

export function fetchSession(signal?: AbortSignal): Promise<SessionInfo> {
  return fetchJson<SessionInfo>('/api/session', true, signal);
}

/**
 * Signs in. `newPassword`, when given, replaces the password as part of the sign-in: the server
 * requires it when `password` is the default one (an ApiError with `passwordChangeRequired`).
 */
export function login(login: string, password: string, newPassword?: string): Promise<SessionInfo> {
  const body = newPassword === undefined ? { login, password } : { login, password, new_password: newPassword };
  return jsonPost<SessionInfo>('/api/login', body, true);
}

export async function logout(): Promise<void> {
  await mutateJson<{ ok: boolean }>('/api/logout', { method: 'POST' }, true);
}

export async function fetchAgents(signal?: AbortSignal): Promise<AgentRecord[]> {
  return fetchJson<AgentRecord[]>('/api/agents', false, signal);
}

export async function fetchPendingEnrollments(signal?: AbortSignal): Promise<AgentRecord[]> {
  return fetchJson<AgentRecord[]>('/api/pending-enrollments', false, signal);
}

export async function fetchLatestMetrics(signal?: AbortSignal): Promise<MetricsSnapshot[]> {
  return fetchJson<MetricsSnapshot[]>('/api/metrics', false, signal);
}

export async function fetchGroups(signal?: AbortSignal): Promise<GroupRecord[]> {
  return fetchJson<GroupRecord[]>('/api/groups', false, signal);
}

export async function fetchUsers(signal?: AbortSignal): Promise<UserRecord[]> {
  return fetchJson<UserRecord[]>('/api/users', false, signal);
}

/** `group` is the starting group (its name); the server defaults to viewer. */
export async function createUser(login: string, password: string, group: UserLevel): Promise<void> {
  await jsonPost<{ user_id: number }>('/api/users', { login, password, group });
}

/** Adds a user to one of the tenant's groups. */
export async function addGroupMember(groupId: number, userId: number): Promise<void> {
  await jsonPost<{ ok: boolean }>(`/api/groups/${groupId}/members`, { user_id: userId });
}

/** Removes a user from a group; the user's last group is replaced by viewer. */
export async function removeGroupMember(groupId: number, userId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/groups/${groupId}/members/${userId}`, { method: 'DELETE' });
}

// The server returns at most this many alerts per request, so a longer list is
// read page by page. The list is newest first (created_at, then alert_id,
// both descending). Each page after the first continues after the last alert of
// the previous one (before_created_at/before_alert_id) instead of using an
// offset: an offset shifts when alerts arrive, are acknowledged or are archived
// between two requests, which repeats or skips alerts. A short page ends the walk.
const ALERT_PAGE_SIZE = 1000;

async function fetchAllAlertPages(path: string, params: string[] = [], signal?: AbortSignal): Promise<AlertRecord[]> {
  const alerts: AlertRecord[] = [];
  let cursor: string[] = [];
  for (;;) {
    const query = [...params, `limit=${ALERT_PAGE_SIZE}`, ...cursor].join('&');
    const page = await fetchJson<AlertRecord[]>(`${path}?${query}`, false, signal);
    alerts.push(...page);
    if (page.length < ALERT_PAGE_SIZE) return alerts;
    const last = page[page.length - 1];
    cursor = [`before_created_at=${last.created_at}`, `before_alert_id=${last.alert_id}`];
  }
}

export async function fetchAlerts(includeArchived = false, signal?: AbortSignal): Promise<AlertRecord[]> {
  return fetchAllAlertPages('/api/alerts', includeArchived ? ['include_archived=1'] : [], signal);
}

export async function fetchUnacknowledgedAlerts(signal?: AbortSignal): Promise<AlertRecord[]> {
  return fetchAllAlertPages('/api/alerts/unacknowledged', [], signal);
}

/** Sections of the dashboard that load independently of the core agent/metrics data. */
export type DashboardSection =
  | 'pending'
  | 'groups'
  | 'alerts'
  | 'allAlerts'
  | 'users'
  | 'maintenanceWindows'
  | 'silences'
  | 'views';

export interface DashboardData {
  agents: AgentRecord[];
  pending: AgentRecord[];
  metrics: MetricsSnapshot[];
  groups: GroupRecord[];
  alerts: AlertRecord[];
  allAlerts: AlertRecord[];
  users: UserRecord[];
  maintenanceWindows: MaintenanceWindowRecord[];
  silences: SilenceRecord[];
  views: ViewRecord[];
  /** Sections that failed to load, with the reason. A failed section is empty here; it is not "no data". */
  errors: Partial<Record<DashboardSection, string>>;
}

/**
 * Loads everything the dashboard shows. Agents and metrics are required, so a
 * failure there rejects. The other sections load independently: a 403 means the
 * role may not see that section (shown as empty), any other failure is recorded
 * in `errors` so the UI can say the section could not be loaded.
 */
export async function loadDashboardData(signal?: AbortSignal): Promise<DashboardData> {
  const errors: DashboardData['errors'] = {};
  const section = <T>(name: DashboardSection, load: Promise<T[]>): Promise<T[]> =>
    load.catch((err: unknown) => {
      if (signal?.aborted) throw err; // an abort cancels the whole load; it is not a failed section
      if (!(err instanceof ApiError && err.status === 403)) errors[name] = errorMessage(err, 'Failed to load');
      return [];
    });
  const [agents, metrics, pending, groups, alerts, allAlerts, users, maintenanceWindows, silences, views] =
    await Promise.all([
      fetchAgents(signal),
      fetchLatestMetrics(signal),
      section('pending', fetchPendingEnrollments(signal)),
      section('groups', fetchGroups(signal)),
      section('alerts', fetchUnacknowledgedAlerts(signal)),
      section('allAlerts', fetchAlerts(false, signal)),
      section('users', fetchUsers(signal)),
      section('maintenanceWindows', fetchMaintenanceWindows(signal)),
      section('silences', fetchSilences(signal)),
      section('views', fetchViews(signal)),
    ]);
  return { agents, pending, metrics, groups, alerts, allAlerts, users, maintenanceWindows, silences, views, errors };
}

export async function approveAgent(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/approve`, { method: 'POST' });
}

export async function rejectAgent(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/reject`, { method: 'POST' });
}

export async function deleteAgent(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}`, { method: 'DELETE' });
}

export async function setAgentCollectorConfig(agentId: string, update: AgentCollectorConfigUpdate): Promise<void> {
  await jsonPost<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/collector_config`, update);
}

export async function setMaintenance(agentId: string, reason: string, untilMs: number): Promise<void> {
  await jsonPost<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/maintenance`, {
    reason,
    until_ms: untilMs,
  });
}

export async function pauseAgent(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/pause`, { method: 'POST' });
}

export async function resumeAgent(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/resume`, { method: 'POST' });
}

export async function restartAgentCollectors(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/restart_collectors`, { method: 'POST' });
}

export async function requestAgentStatus(agentId: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/get_status`, { method: 'POST' });
}

// The alert actions below may be steps of one user action (acknowledge, then archive). Such an action calls
// `captureActingTenant()` when it starts and passes the result to every step; a lone call needs no argument.
// The bulk functions hold the tenant for all their batches themselves.

export async function acknowledgeAlert(alertId: number, note = '', acting: ActingTenant = captureActingTenant()): Promise<void> {
  await jsonPost<{ ok: boolean }>(`/api/alerts/${alertId}/ack`, { note }, false, acting);
}

// The server rejects a bulk request with more ids than this with 400 (its
// validation::limits::max_ids_per_request in server/api_validation.hpp).
const BULK_ALERT_BATCH_SIZE = 1000;

// Sends ids in sequential batches of at most BULK_ALERT_BATCH_SIZE. The first
// failing batch throws and stops the rest; batches already sent stay applied
// (the page refreshes after an action, so it shows what was done).
async function postInBatches(path: string, alertIds: number[], acting: ActingTenant, extra: Record<string, unknown> = {}): Promise<void> {
  for (let start = 0; start < alertIds.length; start += BULK_ALERT_BATCH_SIZE) {
    await jsonPost<{ ok: boolean }>(path, { alert_ids: alertIds.slice(start, start + BULK_ALERT_BATCH_SIZE), ...extra }, false, acting);
  }
}

export async function bulkAcknowledgeAlerts(alertIds: number[], note = '', acting: ActingTenant = captureActingTenant()): Promise<void> {
  await postInBatches('/api/alerts/bulk-ack', alertIds, acting, { note });
}

export async function archiveAlert(alertId: number, acting: ActingTenant = captureActingTenant()): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/alerts/${alertId}`, { method: 'DELETE' }, false, acting);
}

export async function bulkArchiveAlerts(alertIds: number[], acting: ActingTenant = captureActingTenant()): Promise<void> {
  await postInBatches('/api/alerts/bulk-archive', alertIds, acting);
}

export async function fetchMetricHistory(agentId: string, limit = 20, signal?: AbortSignal): Promise<MetricsSnapshot[]> {
  return fetchJson<MetricsSnapshot[]>(`/api/metrics/${encodeURIComponent(agentId)}?limit=${limit}`, false, signal);
}

/** The history of everything monitored on one host between two times (Unix milliseconds). */
export async function fetchMetricSeries(agentId: string, since: number, until: number, signal?: AbortSignal): Promise<MetricHistory> {
  return fetchJson<MetricHistory>(`/api/metrics/${encodeURIComponent(agentId)}/series?since=${since}&until=${until}`, false, signal);
}

export async function fetchMaintenanceWindows(signal?: AbortSignal): Promise<MaintenanceWindowRecord[]> {
  return fetchJson<MaintenanceWindowRecord[]>('/api/maintenance-windows', false, signal);
}

export async function createMaintenanceWindow(
  agentId: string,
  startMs: number,
  endMs: number,
  reason: string,
): Promise<void> {
  await jsonPost<{ window_id: number }>('/api/maintenance-windows', {
    agent_id: agentId,
    start_ms: startMs,
    end_ms: endMs,
    reason,
  });
}

export async function deleteMaintenanceWindow(windowId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/maintenance-windows/${windowId}`, { method: 'DELETE' });
}

export async function setAgentDescription(agentId: string, description: string): Promise<void> {
  await jsonPost<{ ok: boolean }>(`/api/agents/${encodeURIComponent(agentId)}/description`, { description });
}

/** The settings of the tenant this tab acts in. */
export async function fetchSettings(signal?: AbortSignal): Promise<TenantSettings> {
  return fetchJson<TenantSettings>('/api/settings', false, signal);
}

/** Changes the settings of the tenant this tab acts in. Only an admin may send a webhook URL. */
export async function updateSettings(settings: Partial<TenantSettings>): Promise<void> {
  await mutateJson<{ ok: boolean }>('/api/settings', {
    body: JSON.stringify(settings),
    headers: { 'Content-Type': 'application/json' },
    method: 'PUT',
  });
}

export async function sendReport(): Promise<{ sent: boolean; report: unknown }> {
  return mutateJson<{ sent: boolean; report: unknown }>('/api/reports/send', { method: 'POST' });
}

export async function disableUser(userId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/users/${userId}/disable`, { method: 'PUT' });
}

export async function enableUser(userId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/users/${userId}/enable`, { method: 'PUT' });
}

export async function deleteUser(userId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/users/${userId}`, { method: 'DELETE' });
}

/** `currentPassword` is required by the server when changing your own password and is omitted for an admin reset of another user. */
export async function changeUserPassword(userId: number, password: string, currentPassword?: string): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/users/${userId}/password`, {
    body: JSON.stringify(currentPassword === undefined ? { password } : { password, current_password: currentPassword }),
    headers: { 'Content-Type': 'application/json' },
    method: 'PUT',
  });
}

export async function fetchSilences(signal?: AbortSignal): Promise<SilenceRecord[]> {
  return fetchJson<SilenceRecord[]>('/api/silences', false, signal);
}

export async function createSilence(
  agentId: string,
  indicator: string,
  reason: string,
  untilMs: number,
): Promise<void> {
  await jsonPost<{ silence_id: number }>('/api/silences', {
    agent_id: agentId,
    indicator,
    reason,
    until_ms: untilMs,
  });
}

export async function deleteSilence(silenceId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/silences/${silenceId}`, { method: 'DELETE' });
}

export async function fetchAgentHistory(agentId: string, limit = 100): Promise<StatusHistoryRow[]> {
  return fetchJson<StatusHistoryRow[]>(
    `/api/agents/${encodeURIComponent(agentId)}/history?limit=${limit}`,
  );
}

export async function fetchLogMatches(agentId: string, limit = 200, signal?: AbortSignal): Promise<LogMatchRecord[]> {
  return fetchJson<LogMatchRecord[]>(
    `/api/agents/${encodeURIComponent(agentId)}/log-matches?limit=${limit}`,
    false,
    signal,
  );
}

export async function fetchViews(signal?: AbortSignal): Promise<ViewRecord[]> {
  return fetchJson<ViewRecord[]>('/api/views', false, signal);
}

export async function createView(name: string, agentIds: string[], isPublic: boolean): Promise<ViewRecord> {
  return jsonPost<ViewRecord>('/api/views', { name, agent_ids: agentIds, is_public: isPublic });
}

export async function updateView(viewId: number, name: string, agentIds: string[], isPublic: boolean): Promise<ViewRecord> {
  return mutateJson<ViewRecord>(`/api/views/${viewId}`, {
    method: 'PUT',
    body: JSON.stringify({ name, agent_ids: agentIds, is_public: isPublic }),
    headers: { 'Content-Type': 'application/json' },
  });
}

export async function deleteView(viewId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/views/${viewId}`, { method: 'DELETE' });
}

export async function fetchRunbooks(signal?: AbortSignal): Promise<RunbookRecord[]> {
  return fetchJson<RunbookRecord[]>('/api/runbooks', false, signal);
}

export async function fetchIndicatorKinds(): Promise<IndicatorKind[]> {
  return fetchJson<IndicatorKind[]>('/api/indicators');
}

/** `agentId` empty makes a tenant-wide runbook (admin only); otherwise it belongs to that agent. */
export async function createRunbook(indicator: string, status: string, url: string, notes: string, agentId = ''): Promise<RunbookRecord> {
  return jsonPost<RunbookRecord>('/api/runbooks', { agent_id: agentId, indicator, status, url, notes });
}

export async function deleteRunbook(runbookId: number): Promise<void> {
  await mutateJson<{ ok: boolean }>(`/api/runbooks/${runbookId}`, { method: 'DELETE' });
}

/** The acting tenant's enrollment token; admins only (ADR-0021). */
export async function fetchEnrollmentToken(signal?: AbortSignal): Promise<EnrollmentToken> {
  return fetchJson<EnrollmentToken>('/api/enrollment-token', false, signal);
}

/** Replaces the acting tenant's enrollment token and answers the new one; the old one enrolls no new agent. */
export async function regenerateEnrollmentToken(): Promise<EnrollmentToken> {
  return mutateJson<EnrollmentToken>('/api/enrollment-token', { method: 'POST' });
}

/** Every tenant for a global user, their own for anyone else. Always asked in the user's own tenant. */
export async function fetchTenants(signal?: AbortSignal): Promise<TenantRecord[]> {
  return request<TenantRecord[]>('/api/tenants', {}, false, signal, true);
}

/** Creates a tenant with its first admin; the answer holds that admin's generated password, shown once. */
export async function createTenant(name: string, adminLogin: string): Promise<NewTenant> {
  return request<NewTenant>(
    '/api/tenants',
    { body: JSON.stringify({ name, admin_login: adminLogin }), headers: { 'Content-Type': 'application/json' }, method: 'POST' },
    false,
    undefined,
    true,
  );
}

export async function renameTenant(tenantId: number, name: string): Promise<void> {
  await request<{ ok: boolean }>(
    `/api/tenants/${tenantId}`,
    { body: JSON.stringify({ name }), headers: { 'Content-Type': 'application/json' }, method: 'PUT' },
    false,
    undefined,
    true,
  );
}

/** Signs the tenant's users out and disconnects its agents until it is resumed. */
export async function suspendTenant(tenantId: number): Promise<void> {
  await request<{ ok: boolean }>(`/api/tenants/${tenantId}/suspend`, { method: 'POST' }, false, undefined, true);
}

export async function resumeTenant(tenantId: number): Promise<void> {
  await request<{ ok: boolean }>(`/api/tenants/${tenantId}/resume`, { method: 'POST' }, false, undefined, true);
}

/** Deletes a suspended tenant that has no agents left. */
export async function deleteTenant(tenantId: number): Promise<void> {
  await request<{ ok: boolean }>(`/api/tenants/${tenantId}`, { method: 'DELETE' }, false, undefined, true);
}

/** Every agent on the server with its tenant, for Control Panel. */
export async function fetchControlAgents(signal?: AbortSignal): Promise<ControlAgentRecord[]> {
  return request<ControlAgentRecord[]>('/api/control/agents', {}, false, signal, true);
}

/** Every user on the server with its tenant, for Control Panel. */
export async function fetchControlUsers(signal?: AbortSignal): Promise<ControlUserRecord[]> {
  return request<ControlUserRecord[]>('/api/control/users', {}, false, signal, true);
}

/** How long the server keeps its data, for Control Panel: one setting for every tenant. */
export async function fetchRetentionSettings(signal?: AbortSignal): Promise<RetentionSettings> {
  return request<RetentionSettings>('/api/control/settings', {}, false, signal, true);
}

/** Changes any of the retention periods; the others stay as they are. */
export async function updateRetentionSettings(settings: Partial<RetentionSettings>): Promise<void> {
  await request<{ ok: boolean }>(
    '/api/control/settings',
    { body: JSON.stringify(settings), headers: { 'Content-Type': 'application/json' }, method: 'PUT' },
    false,
    undefined,
    true,
  );
}
