import { afterEach, describe, expect, it, vi } from 'vitest';
import { DAY_MS, HOUR_MS, parseCustomRange, rangeKey, rangePollMs, rangeWindow, timeTicks, toLocalInput } from './timeRange';

describe('GIVEN a time frame that runs up to now', () => {
  it('WHEN its window is taken THEN it ends now and is as long as asked', () => {
    expect(rangeWindow({ kind: 'last', hours: 6 }, 100 * HOUR_MS)).toEqual({ since: 94 * HOUR_MS, until: 100 * HOUR_MS });
  });

  it('WHEN it is polled THEN a longer one is read less often, within limits', () => {
    expect(rangePollMs({ kind: 'last', hours: 1 })).toBe(15_000);
    expect(rangePollMs({ kind: 'last', hours: 24 })).toBe(288_000);
    expect(rangePollMs({ kind: 'last', hours: 2160 })).toBe(300_000);
  });
});

describe('GIVEN a time frame between two times', () => {
  it('WHEN it is typed THEN both local times are read, and the same values are written back', () => {
    const parsed = parseCustomRange('2026-03-01T08:30', '2026-03-02T09:00');

    if (!('range' in parsed)) throw new Error(parsed.error);
    const { since, until } = rangeWindow(parsed.range, 0);
    expect([toLocalInput(since), toLocalInput(until)]).toEqual(['2026-03-01T08:30', '2026-03-02T09:00']);
    expect(rangePollMs(parsed.range)).toBeUndefined();
    expect(rangeKey(parsed.range)).not.toBe(rangeKey({ kind: 'last', hours: 24 }));
  });

  it.each([
    ['', '2026-03-02T09:00', /both/],
    ['2026-03-02T09:00', '2026-03-02T09:00', /before the end/],
    ['2026-03-03T09:00', '2026-03-02T09:00', /before the end/],
    ['2024-03-02T09:00', '2026-03-02T09:00', /at most 366 days/],
    ['1960-03-02T09:00', '1960-03-03T09:00', /too long ago/],
  ])('WHEN %s to %s is typed THEN it is refused with the reason', (from, to, reason) => {
    expect(parseCustomRange(from, to)).toEqual({ error: expect.stringMatching(reason) });
  });
});

describe('GIVEN a place where daylight saving starts on 29 March 2026 and ends on 25 October', () => {
  afterEach(() => vi.unstubAllEnvs());

  it('WHEN a custom range inside the repeated hour is shown unchanged THEN it stays that range', () => {
    vi.stubEnv('TZ', 'Europe/London');
    // 01:30 comes twice that night: at 00:30 and at 01:30 UTC.
    const opened = { since: Date.UTC(2026, 9, 25, 0, 30), until: Date.UTC(2026, 9, 25, 1, 30) };
    const [from, to] = [toLocalInput(opened.since), toLocalInput(opened.until)];
    expect(from).toBe(to);

    expect(parseCustomRange(from, to, opened)).toEqual({ range: { kind: 'between', ...opened } });
    expect(parseCustomRange('2026-10-24T12:00', to, opened)).toEqual({ range: { kind: 'between', since: Date.UTC(2026, 9, 24, 11), until: opened.until } });
  });

  it.each([Date.UTC(2026, 2, 26, 12), Date.UTC(2026, 9, 22, 12)])('WHEN a week from %d is drawn THEN every tick is at midnight', (since) => {
    vi.stubEnv('TZ', 'Europe/London');

    const { ticks } = timeTicks(since, since + 7 * DAY_MS, 8);

    expect(ticks).toHaveLength(7);
    expect(ticks.map((tick) => new Date(tick).getHours())).toEqual(ticks.map(() => 0));
  });
});

describe('GIVEN the time axis of a graph', () => {
  it.each([2, 3, 4])('WHEN there is room for %d ticks on a year THEN there are no more than one over', (most) => {
    const since = new Date('2026-03-01T08:37').getTime();

    const { ticks } = timeTicks(since, since + 366 * DAY_MS, most);

    expect(ticks.length).toBeGreaterThan(0);
    expect(ticks.length).toBeLessThanOrEqual(most + 1);
  });

  it.each([HOUR_MS, DAY_MS, 7 * DAY_MS, 90 * DAY_MS, 366 * DAY_MS])('WHEN the window is %d ms THEN its ticks are inside it, evenly spaced and not too many', (length) => {
    const since = new Date('2026-03-01T08:37').getTime();

    const { step, ticks } = timeTicks(since, since + length, 6);

    expect(ticks.length).toBeGreaterThan(1);
    expect(ticks.length).toBeLessThanOrEqual(7);
    expect(ticks[0]).toBeGreaterThanOrEqual(since);
    expect(ticks[ticks.length - 1]).toBeLessThanOrEqual(since + length);
    // Days apart, but for the hour daylight saving may add or take.
    expect(Math.abs(ticks[1] - ticks[0] - step)).toBeLessThanOrEqual(step >= DAY_MS ? HOUR_MS : 0);
  });
});
