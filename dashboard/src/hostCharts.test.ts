import { describe, expect, it } from 'vitest';
import { buildHostCharts, chartScale, formatValue, lineRuns, reportingSpans } from './hostCharts';
import type { AgentRecord } from './models';
import { DEFAULT_COLLECTOR_CONFIG, DEFAULT_PERCENT_THRESHOLDS, toDashboardAgents } from './status';
import { agentRecord } from './testing/fakeApi';
import { metricHistory, metricSeries } from './testing/metricHistory';

const host = (overrides: Partial<AgentRecord> = {}) => toDashboardAgents([{ ...agentRecord('agent-1', 'web-01'), ...overrides } as AgentRecord], [])[0];

describe('GIVEN the history of a host', () => {
  it('WHEN its graphs are built THEN each has the configured limits, and what has no reading has no graph', () => {
    const agent = host({
      collector_config: {
        ...DEFAULT_COLLECTOR_CONFIG,
        cpu: { ...DEFAULT_PERCENT_THRESHOLDS, warning_percent: 40, degraded_percent: 60, critical_percent: 0 },
        processes: [{ name: 'nginx', expected_count: 4, enabled: true }],
      },
    });
    const history = metricHistory([
      metricSeries('cpu', 'percent', [10, 12]),
      metricSeries('disk', 'percent', [50, 51], '/data'),
      metricSeries('disk_read', 'bytes_per_second', [0, 9], '/data'),
      metricSeries('process', 'count', [4, 3], 'nginx'),
      metricSeries('logins', 'count', [0, 1]),
    ]);

    const charts = buildHostCharts(agent, history);

    expect(charts.map((chart) => chart.id)).toEqual(['cpu', 'disk:/data', 'disk-activity:/data', 'process:nginx', 'logins']);
    expect(charts[0].limits).toEqual([{ label: 'Warning', value: 40 }, { label: 'Degraded', value: 60 }]);
    expect(charts[2].lines.map((line) => line.label)).toEqual(['Read']);
    expect(charts[3].limits).toEqual([{ label: 'Expected', value: 4 }]);
    expect(charts[4].limits).toEqual([{ label: 'Critical', value: 1 }]);
  });
});

describe('GIVEN a host whose Logins light was red', () => {
  const color = (enabled: boolean, overrides: Partial<AgentRecord> = {}) => {
    const collector_config = { ...DEFAULT_COLLECTOR_CONFIG, logins: { enabled, warning_users: 0, degraded_users: 0, critical_users: 1, readings: 1 } };
    const agent = { ...host({ collector_config, indicator_status: { logins: 'red' }, ...overrides }), connected: true };
    return buildHostCharts(agent, metricHistory([metricSeries('logins', 'count', [1])]))[0].color;
  };

  it('WHEN its monitor is turned off THEN the graph is grey, and blue in maintenance', () => {
    expect(color(true)).toBe('red');
    expect(color(false)).toBe('grey');
    expect(color(false, { maintenance: true })).toBe('blue');
  });
});

describe('GIVEN the scale of a graph', () => {
  const chart = (unit: 'percent' | 'mbps' | 'count', values: number[], limits: number[]) => {
    const series = metricSeries(unit === 'percent' ? 'cpu' : unit === 'mbps' ? 'network' : 'logins', unit, values);
    return { id: 'x', title: 'X', color: null, unit, lines: [{ label: 'X', series }], limits: limits.map((value) => ({ label: String(value), value })) };
  };

  it('WHEN it is a percentage THEN it runs from 0 to 100 whatever the readings', () => {
    expect(chartScale(chart('percent', [3, 4], [80]))).toEqual({ ticks: [0, 25, 50, 75, 100], top: 100, limitsShown: [{ label: '80', value: 80 }] });
  });

  it('WHEN a limit is far above the readings THEN it is left off, so they are not flattened', () => {
    const { top, limitsShown } = chartScale(chart('mbps', [3, 8], [14, 1000]));

    expect(top).toBeLessThanOrEqual(20);
    expect(limitsShown.map((limit) => limit.value)).toEqual([14]);
  });

  it.each([
    [1.001, [0.5, 1, 2.002]],
    [0.3, []],
    [0.7, [0.7]],
    [1234.5, []],
  ])('WHEN the highest reading is %d THEN the scale reaches it and every limit it takes in', (highest, limits) => {
    const { top, limitsShown } = chartScale(chart('mbps', [0, highest], limits));

    expect(top).toBeGreaterThanOrEqual(Math.max(highest, ...limits));
    expect(limitsShown).toHaveLength(limits.length);
  });

  it('WHEN every reading is zero THEN the scale still has a height, and a count has whole steps', () => {
    expect(chartScale(chart('count', [0, 0], [1])).ticks).toEqual([0, 1]);
    expect(chartScale(chart('mbps', [0, 0], [])).top).toBeGreaterThan(0);
  });
});

describe('GIVEN readings with some missing', () => {
  it('WHEN lines are drawn THEN they break at a missing value and at a long time between points', () => {
    expect(lineRuns([0, 10, 20, 30, 90, 100], [1, 1, null, 1, 1, 1], 25)).toEqual([[0, 1], [3, 3], [4, 5]]);
  });

  it('WHEN the host stopped for a while and again at the end THEN both times are missing', () => {
    const times = [60_000, 120_000, 1_200_000];
    const history = metricHistory([metricSeries('cpu', 'percent', [1, 2, 3])], { since: 0, until: 3_600_000, times });

    expect(reportingSpans(history).missing).toEqual([{ since: 120_000, until: 1_200_000 }, { since: 1_200_000, until: 3_600_000 }]);
  });

  it('WHEN readings never stopped THEN nothing is missing and the host reports to the end', () => {
    const history = metricHistory([metricSeries('cpu', 'percent', [1, 2, 3])]);

    expect(reportingSpans(history)).toEqual({ reporting: [{ since: history.times[0], until: history.until }], missing: [] });
  });
});

describe('GIVEN a reading to show', () => {
  it.each([
    [11.74, 'percent', '11.7%'],
    [0.32, 'mbps', '320 kb/s'],
    [98.4, 'mbps', '98 Mb/s'],
    [1.386, 'load', '1.39'],
    [0.157, 'count', '0.16'],
    [2, 'count', '2'],
  ] as const)('WHEN it is %d %s THEN it reads %s', (value, unit, text) => {
    expect(formatValue(value, unit)).toBe(text);
  });
});
