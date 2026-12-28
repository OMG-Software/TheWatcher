import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';
import type { MetricHistory } from '../models';
import { FakeApi, agentRecord, deferred, fail, ok, type FakeReply } from '../testing/fakeApi';
import { metricHistory, metricSeries } from '../testing/metricHistory';
import { HOUR_MS } from '../timeRange';

const SERIES = '/api/metrics/agent-1/series';
const history = (overrides: Partial<MetricHistory> = {}) => metricHistory([metricSeries('cpu', 'percent', [10, 60, 20]), metricSeries('logins', 'count', [0, 2, 1])], overrides);

function start(api: FakeApi) {
  const fetchMock = api.install();
  render(<App />);
  /** The window of each history request, in order. */
  const windows = () =>
    fetchMock.mock.calls
      .map(([url]) => new URL(String(url), 'http://localhost'))
      .filter((url) => url.pathname === SERIES)
      .map((url) => ({ since: Number(url.searchParams.get('since')), until: Number(url.searchParams.get('until')) }));
  return { windows };
}

const card = (name: string) => screen.findByRole('region', { name });

beforeEach(() => {
  window.location.hash = '';
});

afterEach(() => {
  vi.unstubAllGlobals();
  window.location.hash = '';
});

describe('GIVEN the monitoring page', () => {
  it('WHEN a host row is clicked THEN its page opens with a graph per measure over the last 24 hours, and Back returns to the list', async () => {
    const { windows } = start(new FakeApi('admin').on(`GET ${SERIES}`, ok(history())));

    fireEvent.click((await screen.findByRole('link', { name: 'web-01' })).closest('tr') as HTMLElement);

    expect(await screen.findByRole('heading', { level: 1, name: 'web-01' })).toBeInTheDocument();
    expect(window.location.hash).toBe('#host-agent-1');
    const cpu = await card('CPU usage');
    expect(within(cpu).getByRole('row', { name: /CPU/ })).toHaveTextContent('CPU30%60%10%60%20%');
    expect(await card('Logged-in users')).toBeInTheDocument();
    expect(await card('Reporting')).toBeInTheDocument();
    expect(windows()[0].until - windows()[0].since).toBe(24 * HOUR_MS);

    fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));

    expect(await screen.findByRole('link', { name: 'web-01' })).toBeInTheDocument();
    expect(window.location.hash).toBe('');
  });

  it('WHEN the arrow of a row is clicked THEN the row expands and no page opens', async () => {
    start(new FakeApi('admin'));

    fireEvent.click(await screen.findByRole('button', { name: 'Expand web-01' }));

    expect(await screen.findByRole('button', { name: 'Collapse web-01' })).toBeInTheDocument();
    expect(window.location.hash).toBe('');
  });
});

describe('GIVEN a host page opened by its address', () => {
  const open = (api: FakeApi) => {
    window.location.hash = '#host-agent-1';
    return start(api);
  };

  it('WHEN another time frame is picked THEN the graphs are read again for it, and the old ones are marked until then', async () => {
    let reply: FakeReply | Promise<FakeReply> = ok(history());
    const { windows } = open(new FakeApi('admin').on(`GET ${SERIES}`, () => reply));
    await card('CPU usage');
    const later = deferred<FakeReply>();
    reply = later.promise;

    fireEvent.click(screen.getByRole('button', { name: 'Last 7 days' }));

    await waitFor(() => expect(windows().at(-1)).toSatisfy((asked: { since: number; until: number }) => asked.until - asked.since === 7 * 24 * HOUR_MS));
    expect((await card('CPU usage')).closest('.host-graphs')).toHaveAttribute('aria-busy', 'true');
    later.resolve(ok(history()));
    await waitFor(() => expect(screen.getByRole('region', { name: 'CPU usage' }).closest('.host-graphs')).toHaveAttribute('aria-busy', 'false'));
    expect(screen.getByRole('button', { name: 'Last 7 days' })).toHaveAttribute('aria-pressed', 'true');
  });

  it('WHEN two time frames with the same refresh rate are picked in turn THEN each is read', async () => {
    const { windows } = open(new FakeApi('admin').on(`GET ${SERIES}`, ok(history())));
    await card('CPU usage');

    for (const [name, days] of [['Last 30 days', 30], ['Last 90 days', 90]] as const) {
      fireEvent.click(screen.getByRole('button', { name }));
      await waitFor(() => expect((windows().at(-1)?.until ?? 0) - (windows().at(-1)?.since ?? 0)).toBe(days * 24 * HOUR_MS));
    }
  });

  it('WHEN a custom time frame is typed THEN a wrong one is refused with the reason and a right one is read', async () => {
    const { windows } = open(new FakeApi('admin').on(`GET ${SERIES}`, ok(history())));
    await card('CPU usage');
    fireEvent.click(screen.getByRole('button', { name: 'Custom' }));

    fireEvent.change(screen.getByLabelText('From'), { target: { value: '2026-03-05T10:00' } });
    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-03-05T09:00' } });
    fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    expect(screen.getByRole('alert')).toHaveTextContent('The start must be before the end.');

    fireEvent.change(screen.getByLabelText('To'), { target: { value: '2026-03-05T12:00' } });
    fireEvent.click(screen.getByRole('button', { name: 'Show' }));
    await waitFor(() => expect(windows().at(-1)).toEqual({ since: new Date('2026-03-05T10:00').getTime(), until: new Date('2026-03-05T12:00').getTime() }));
    expect(screen.queryByRole('alert')).toBeNull();
  });

  it('WHEN a graph is read with the keyboard, or as a table THEN each reading is shown with its time', async () => {
    open(new FakeApi('admin').on(`GET ${SERIES}`, ok(history())));
    const cpu = await card('CPU usage');
    const plot = within(cpu).getByRole('slider', { name: 'CPU usage graph' });
    expect(plot.getAttribute('aria-valuetext')).toMatch(/^20%, /);

    fireEvent.keyDown(plot, { key: 'Home' });
    fireEvent.keyDown(plot, { key: 'ArrowRight' });
    expect(cpu.querySelector('.chart-tooltip')).toHaveTextContent('60%');
    expect(plot.getAttribute('aria-valuetext')).toMatch(/^60%, /);
    fireEvent.keyDown(plot, { key: 'Escape' });
    expect(cpu.querySelector('.chart-tooltip')).toBeNull();

    fireEvent.click(within(cpu).getByRole('button', { name: 'Table' }));
    expect(cpu.querySelectorAll('.chart-readings tbody tr')).toHaveLength(3);
  });

  it('WHEN readings are left out or start late THEN the page says so', async () => {
    const until = 1_000_000 + 30 * 24 * HOUR_MS;
    open(new FakeApi('admin').on(`GET ${SERIES}`, ok(history({ until, sample_ms: 120_000, first_sample: until - 24 * HOUR_MS }))));

    expect(await screen.findByText(/at most one reading every 2m is used/)).toBeInTheDocument();
    expect(screen.getByText(/The first reading is from/)).toBeInTheDocument();
  });

  it.each([
    [30_000, false],
    [45_000, true],
  ])('WHEN one reading per %d ms is used of one every 30 seconds THEN the page says so only if some are left out', async (sample_ms, said) => {
    open(new FakeApi('admin').on(`GET ${SERIES}`, ok(history({ sample_ms }))));

    await card('CPU usage');
    const notices = screen.queryAllByText(/at most one reading every/);
    expect(notices).toHaveLength(said ? 1 : 0);
    if (said) expect(notices[0]).toHaveTextContent('at most one reading every 45 seconds is used');
  });

  it('WHEN a point stands alone THEN its lowest and highest reading are drawn too', async () => {
    const lone = { ...metricSeries('cpu', 'percent', [50, null, 20]), min: [10, null, 20], max: [90, null, 20] };
    open(new FakeApi('admin').on(`GET ${SERIES}`, ok(metricHistory([lone]))));

    const marks = (await card('CPU usage')).querySelectorAll('.chart-range');
    expect(marks).toHaveLength(1);
    expect(Number(marks[0].getAttribute('y1'))).toBeGreaterThan(Number(marks[0].getAttribute('y2')));
  });

  it('WHEN there are no readings, or they cannot be read THEN the page says which', async () => {
    let reply = fail(500, 'metrics db locked');
    open(new FakeApi('admin').on(`GET ${SERIES}`, () => reply));
    expect(await screen.findByText(/Could not load graphs: metrics db locked/)).toBeInTheDocument();

    reply = ok(metricHistory([]));
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));

    expect(await screen.findByText('No readings in this time frame.')).toBeInTheDocument();
  });

  it('WHEN the host is unknown THEN the page says so and offers the way back', async () => {
    window.location.hash = '#host-gone';
    start(new FakeApi('admin'));

    expect(await screen.findByText(/Host gone was not found/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));
    expect(await screen.findByRole('link', { name: 'web-01' })).toBeInTheDocument();
  });

  it('WHEN a viewer opens it THEN there is no Configure button', async () => {
    open(new FakeApi('viewer').on(`GET ${SERIES}`, ok(history())));

    await card('CPU usage');
    expect(screen.queryByRole('button', { name: 'Configure' })).toBeNull();
  });

  it('WHEN the login monitor is changed in Configure THEN the new limits are saved', async () => {
    const api = new FakeApi('admin').on('GET /api/agents', ok([{ ...agentRecord('agent-1', 'web-01'), config_revision: 'r1' }])).on(`GET ${SERIES}`, ok(history()));
    // React reports two siblings with one key here, which the page and the dialog must not be.
    const reported = vi.spyOn(console, 'error');
    open(api);
    await card('CPU usage');
    fireEvent.click(screen.getByRole('button', { name: 'Configure' }));

    fireEvent.change(await screen.findByLabelText('Warn at (users)'), { target: { value: '1' } });
    fireEvent.change(screen.getByLabelText('Critical at (users)'), { target: { value: '3' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => expect(api.count('POST /api/agents/agent-1/collector_config')).toBe(1));
    const sent = api.calls.find((call) => call.path === '/api/agents/agent-1/collector_config')?.body as { collector_config: { logins: unknown } };
    expect(sent.collector_config.logins).toEqual({ enabled: true, warning_users: 1, degraded_users: 0, critical_users: 3, readings: 1 });
    expect(reported).not.toHaveBeenCalled();
    reported.mockRestore();
  });
});
