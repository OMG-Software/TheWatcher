import { vi } from 'vitest';
import type { RetentionSettings, TenantSettings, UserLevel } from '../models';

/** What a fake endpoint answers: a status and a JSON body. */
export interface FakeReply {
  status: number;
  body: unknown;
}

const OK_BODY = { ok: true };
export const ok = (body: unknown = OK_BODY): FakeReply => ({ status: 200, body });
export const fail = (status: number, error: string): FakeReply => ({ status, body: { error } });

/** One request the fake server saw. `tenant` is the `X-TheWatcher-Tenant` header, or null without one. */
export interface FakeCall {
  method: string;
  path: string;
  body: unknown;
  tenant: string | null;
}

type Handler = FakeReply | ((call: FakeCall) => FakeReply | Promise<FakeReply>);

/**
 * A fake REST server for UI tests. Routes are keyed "METHOD /path"; anything
 * not listed answers 200 with an empty list. `calls` records every request.
 */
/**
 * Drops what a route is keyed without: the alert lists' paging parameters (limit, before_*), whatever the page, and
 * the window of a metric history, which follows the clock.
 */
function withoutPaging(url: string): string {
  const [path, query] = url.split('?');
  if (/^\/api\/metrics\/[^/]+\/series$/.test(path)) return path;
  if (!query || !path.startsWith('/api/alerts')) return url;
  const kept = query.split('&').filter((part) => !/^(limit|before_created_at|before_alert_id)=/.test(part));
  return kept.length > 0 ? `${path}?${kept.join('&')}` : path;
}

/** The session's own tenant in the fake server. */
const OWN_TENANT = 1;

const RETENTION_RANGES: Record<keyof RetentionSettings, number> = {
  metrics_retention_days: 365,
  status_history_retention_days: 3650,
  alerts_retention_days: 3650,
  log_matches_retention_days: 3650,
};

/** A tenant's settings as the server stores them; `overrides` changes any of them. */
export function tenantSettings(overrides: Partial<TenantSettings> = {}): TenantSettings {
  return {
    webhook_url: '',
    offline_after_seconds: 45,
    escalation_timeout_seconds: 600,
    reports_enabled: false,
    reports_schedule: 'daily',
    reports_hour: 8,
    reports_day_of_week: 1,
    reports_webhook_url: '',
    ...overrides,
  };
}

/** The server's mask for a webhook URL (`mask_webhook_url`): scheme and host stay, credentials, path and query go. */
export function maskWebhookUrl(url: string): string {
  if (url === '') return '';
  const match = /^([^:/?#]+:\/\/)([^/?#]*)/.exec(url);
  if (!match) return '\u2026';
  const authority = match[2].slice(match[2].lastIndexOf('@') + 1);
  return `${match[1]}${authority}/\u2026`;
}

export class FakeApi {
  readonly calls: FakeCall[] = [];
  private readonly routes = new Map<string, Handler>();
  /**
   * Each tenant's settings, by tenant id, as `GET` and `PUT /api/settings` read and change them in the tenant a
   * request acts in. A tenant with none set gets `tenantSettings()` on first use.
   */
  readonly settings = new Map<number, TenantSettings>();
  /** The server-wide retention periods, as `/api/control/settings` reads and changes them. */
  retention: RetentionSettings = { metrics_retention_days: 7, status_history_retention_days: 90, alerts_retention_days: 90, log_matches_retention_days: 30 };

  /** The signed-in user's level and whether their own tenant (1) is the global one; the settings routes follow them. */
  private readonly level: UserLevel;
  private readonly global: boolean;

  constructor(level: UserLevel = 'admin', global = true) {
    this.level = level;
    this.global = global;
    this.on('GET /api/session', ok({ session_id: 'f0'.repeat(16), user_id: 2, login: 'tester', level, tenant_id: OWN_TENANT, global }));
    this.on('GET /api/agents', ok([agentRecord('agent-1', 'web-01')]));
    this.on('GET /api/metrics', ok([]));
    this.settingsRoutes();
  }

  /** The tenant a call acts in: the one its header names, or the user's own. Null when the user may not act there. */
  private actingTenant(call: FakeCall): number | null {
    if (call.tenant === null) return OWN_TENANT;
    const named = Number(call.tenant);
    return named === OWN_TENANT || this.global ? named : null;
  }

  private tenantSettingsOf(tenantId: number): TenantSettings {
    const current = this.settings.get(tenantId) ?? tenantSettings();
    this.settings.set(tenantId, current);
    return current;
  }

  /**
   * The server's settings rules: the acting tenant's settings for its operators and admins (and a global user's of
   * that level working in it), webhook URLs masked and unchangeable unless the caller is an admin, and no retention
   * key there; the retention periods in `/api/control/settings`, for global admins only, asked in no tenant.
   */
  private settingsRoutes(): void {
    const isAdmin = this.level === 'admin';
    const mayOperate = this.level === 'operator' || isAdmin;
    this.on('GET /api/settings', (call) => {
      const tenantId = this.actingTenant(call);
      if (tenantId === null || !mayOperate) return fail(403, 'forbidden');
      const stored = this.tenantSettingsOf(tenantId);
      if (isAdmin) return ok({ ...stored, webhooks_masked: false });
      return ok({ ...stored, webhook_url: maskWebhookUrl(stored.webhook_url), reports_webhook_url: maskWebhookUrl(stored.reports_webhook_url), webhooks_masked: true });
    });
    this.on('PUT /api/settings', (call) => {
      const tenantId = this.actingTenant(call);
      if (tenantId === null || !mayOperate) return fail(403, 'forbidden');
      const body = (call.body ?? {}) as Record<string, unknown>;
      const retentionKey = Object.keys(body).find((key) => key in RETENTION_RANGES);
      if (retentionKey) return fail(400, `${retentionKey} is a Control Panel setting`);
      if (!isAdmin && ('webhook_url' in body || 'reports_webhook_url' in body)) return fail(403, 'only an admin may change webhook URLs');
      this.settings.set(tenantId, { ...this.tenantSettingsOf(tenantId), ...(body as Partial<TenantSettings>) });
      return ok();
    });
    this.on('POST /api/reports/send', (call) => {
      if (this.actingTenant(call) === null || !mayOperate) return fail(403, 'forbidden');
      return ok({ sent: true, report: {} });
    });
    this.on('GET /api/control/settings', (call) => {
      if (!this.global || !isAdmin) return fail(403, 'forbidden');
      if (call.tenant !== null) return fail(400, 'Control Panel requests name no tenant');
      return ok(this.retention);
    });
    this.on('PUT /api/control/settings', (call) => {
      if (!this.global || !isAdmin) return fail(403, 'forbidden');
      if (call.tenant !== null) return fail(400, 'Control Panel requests name no tenant');
      const body = (call.body ?? {}) as Record<string, unknown>;
      for (const [key, value] of Object.entries(body)) {
        if (!(key in RETENTION_RANGES)) return fail(400, `unknown setting ${key}`);
        const max = RETENTION_RANGES[key as keyof RetentionSettings];
        if (!Number.isInteger(value) || (value as number) < 1 || (value as number) > max) return fail(400, `${key} must be between 1 and ${max}`);
      }
      this.retention = { ...this.retention, ...(body as Partial<RetentionSettings>) };
      return ok();
    });
  }

  on(route: string, handler: Handler): this {
    this.routes.set(route, handler);
    return this;
  }

  install() {
    const fetchMock = vi.fn(async (url: string, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      const path = withoutPaging(String(url));
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const call: FakeCall = { method, path, body: init?.body ? JSON.parse(String(init.body)) : undefined, tenant: headers['X-TheWatcher-Tenant'] ?? null };
      this.calls.push(call);
      const handler = this.routes.get(`${method} ${path}`);
      const reply = typeof handler === 'function' ? await handler(call) : (handler ?? ok([]));
      return new Response(JSON.stringify(reply.body), { status: reply.status });
    });
    vi.stubGlobal('fetch', fetchMock);
    return fetchMock;
  }

  count(route: string): number {
    return this.calls.filter((call) => `${call.method} ${call.path}` === route).length;
  }
}

export function agentRecord(id: string, hostname: string) {
  return {
    agent_id: id,
    hostname,
    platform: 'linux',
    curve_public_key_z85: '',
    approved: true,
    rejected: false,
    connected: true,
    maintenance: false,
    maintenance_reason: '',
    maintenance_until: 0,
    collection_interval: 10,
    heartbeat_interval: 10,
    process_limit: 5,
    first_seen: 1,
    last_seen: Date.now(),
    description: '',
    runbook_markdown: '',
  };
}

/** A promise the test settles by hand, to hold a request open and control response order. */
export function deferred<T>() {
  let resolve!: (value: T) => void;
  let reject!: (reason: unknown) => void;
  const promise = new Promise<T>((res, rej) => {
    resolve = res;
    reject = rej;
  });
  return { promise, resolve, reject };
}
