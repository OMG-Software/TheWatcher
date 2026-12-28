import { describe, expect, it } from 'vitest';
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

describe('GIVEN the time axis of a graph', () => {
  it.each([HOUR_MS, DAY_MS, 7 * DAY_MS, 90 * DAY_MS, 366 * DAY_MS])('WHEN the window is %d ms THEN its ticks are inside it, evenly spaced and not too many', (length) => {
    const since = new Date('2026-03-01T08:37').getTime();

    const { step, ticks } = timeTicks(since, since + length, 6);

    expect(ticks.length).toBeGreaterThan(1);
    expect(ticks.length).toBeLessThanOrEqual(7);
    expect(ticks[0]).toBeGreaterThanOrEqual(since);
    expect(ticks[ticks.length - 1]).toBeLessThanOrEqual(since + length);
    expect(ticks[1] - ticks[0]).toBe(step);
  });
});
