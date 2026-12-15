import { vi } from 'vitest';
import type { UserLevel } from '../models';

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
/** Drops the alert lists' paging parameters (limit, before_*): a route is keyed without them, whatever the page. */
function withoutPaging(url: string): string {
  const [path, query] = url.split('?');
  if (!query || !path.startsWith('/api/alerts')) return url;
  const kept = query.split('&').filter((part) => !/^(limit|before_created_at|before_alert_id)=/.test(part));
  return kept.length > 0 ? `${path}?${kept.join('&')}` : path;
}

export class FakeApi {
  readonly calls: FakeCall[] = [];
  private readonly routes = new Map<string, Handler>();

  constructor(level: UserLevel = 'admin', global = true) {
    this.on('GET /api/session', ok({ session_id: 'f0'.repeat(16), user_id: 2, login: 'tester', level, tenant_id: 1, global }));
    this.on('GET /api/agents', ok([agentRecord('agent-1', 'web-01')]));
    this.on('GET /api/metrics', ok([]));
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
