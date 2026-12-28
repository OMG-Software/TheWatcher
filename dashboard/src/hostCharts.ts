import type { DashboardAgent, HealthColor, MetricHistory, MetricSeries, SeriesMeasure, SeriesUnit } from './models';
import { DEFAULT_LOGIN_MONITOR, DEFAULT_NETWORK_THRESHOLDS, DEFAULT_PERCENT_THRESHOLDS, formatBytes, indicatorColor } from './status';

export interface ChartLine {
  label: string;
  /** Drawn as a plain line, without its lowest and highest readings: they would hide those of the first line. */
  plain?: boolean;
  series: MetricSeries;
}

/** A configured level, drawn across the graph so normal readings can be compared with it. */
export interface ChartLimit {
  label: string;
  value: number;
}

export interface HostChart {
  id: string;
  title: string;
  /** What the numbers are, where the title does not say. */
  note?: string;
  /** The indicator's status now; null for what no indicator watches. */
  color: HealthColor | null;
  unit: SeriesUnit;
  lines: ChartLine[];
  limits: ChartLimit[];
}

const trimmed = (value: number, digits: number) => String(Number(value.toFixed(digits)));

export function formatValue(value: number, unit: SeriesUnit): string {
  switch (unit) {
    case 'percent':
      return `${trimmed(value, 1)}%`;
    case 'bytes_per_second':
      return `${formatBytes(value)}/s`;
    case 'mbps':
      // A quiet link moves far less than a megabit.
      return value > 0 && value < 1 ? `${trimmed(value * 1000, 0)} kb/s` : `${trimmed(value, value < 10 ? 1 : 0)} Mb/s`;
    case 'load':
      return trimmed(value, 2);
    case 'count':
      return trimmed(value, value < 1 ? 2 : 1);
  }
}

/** Limits of 0 or less are switched off. */
const limits = (...pairs: [string, number][]): ChartLimit[] => pairs.filter(([, value]) => value > 0).map(([label, value]) => ({ label, value }));

/** The graphs of a host, in the order of the lights in its row. A measure the host has no reading of has no graph. */
export function buildHostCharts(agent: DashboardAgent, history: MetricHistory): HostChart[] {
  const config = agent.collectorConfig;
  const find = (measure: SeriesMeasure, item = '') => history.series.find((series) => series.measure === measure && series.item === item);
  const items = (measure: SeriesMeasure) => history.series.filter((series) => series.measure === measure).map((series) => series.item);
  const charts: HostChart[] = [];
  const add = (chart: Omit<HostChart, 'lines' | 'unit'>, lines: [string, MetricSeries | undefined, 'plain'?][]) => {
    const present = lines.flatMap(([label, series, plain]) => (series ? [{ label, series, plain: plain !== undefined }] : []));
    if (present.length > 0) charts.push({ ...chart, unit: present[0].series.unit, lines: present });
  };
  const percentLimits = (thresholds = DEFAULT_PERCENT_THRESHOLDS) =>
    limits(['Warning', thresholds.warning_percent], ['Degraded', thresholds.degraded_percent], ['Critical', thresholds.critical_percent]);

  add({ id: 'cpu', title: 'CPU usage', color: indicatorColor(agent, 'cpu'), limits: percentLimits(config.cpu) }, [['CPU', find('cpu')]]);
  add({ id: 'load', title: 'Load average', note: 'Processes running or waiting to run', color: null, limits: [] }, [
    ['1 minute', find('load_1m')],
    ['5 minutes', find('load_5m'), 'plain'],
    ['15 minutes', find('load_15m'), 'plain'],
  ]);
  add({ id: 'memory', title: 'Memory usage', color: indicatorColor(agent, 'memory'), limits: percentLimits(config.memory) }, [['Memory', find('memory')]]);
  add({ id: 'swap', title: 'Swap usage', color: null, limits: [] }, [['Swap', find('swap')]]);

  for (const mount of items('disk')) {
    const thresholds = config.disks.find((disk) => disk.mount_point === mount)?.thresholds;
    add({ id: `disk:${mount}`, title: `Disk ${mount}`, note: 'Space used', color: indicatorColor(agent, `disk:${mount}`), limits: percentLimits(thresholds) }, [['Used', find('disk', mount)]]);
    add({ id: `disk-activity:${mount}`, title: `Disk ${mount} activity`, color: null, limits: [] }, [
      ['Read', find('disk_read', mount)],
      ['Written', find('disk_write', mount)],
    ]);
  }

  for (const name of items('network')) {
    const thresholds = config.networks.find((network) => network.interface_name === name)?.thresholds ?? DEFAULT_NETWORK_THRESHOLDS;
    add(
      {
        id: `network:${name}`,
        title: `Network ${name}`,
        note: 'The limits apply to the total',
        color: indicatorColor(agent, `network:${name}`),
        limits: limits(['Warning', thresholds.warning_mbps], ['Degraded', thresholds.degraded_mbps], ['Critical', thresholds.critical_mbps]),
      },
      [
        ['Total', find('network', name)],
        ['Received', find('network_in', name), 'plain'],
        ['Sent', find('network_out', name), 'plain'],
      ],
    );
    add({ id: `network-errors:${name}`, title: `Network ${name} errors`, note: 'Packets per reading', color: null, limits: [] }, [
      ['Errors', find('network_errors', name)],
      ['Dropped', find('network_drops', name)],
    ]);
  }

  for (const name of items('process')) {
    const expected = config.processes.find((process) => process.name === name)?.expected_count ?? 0;
    add({ id: `process:${name}`, title: `Process ${name}`, note: 'Copies running', color: indicatorColor(agent, `process:${name}`), limits: limits(['Expected', expected]) }, [
      ['Running', find('process', name)],
    ]);
  }

  const logins = config.logins ?? DEFAULT_LOGIN_MONITOR;
  add(
    {
      id: 'logins',
      title: 'Logged-in users',
      // What the light last said no longer holds once its monitor is off.
      color: indicatorColor(logins.enabled ? agent : { ...agent, indicatorStatus: {} }, 'logins'),
      limits: limits(['Warning', logins.warning_users], ['Degraded', logins.degraded_users], ['Critical', logins.critical_users]),
    },
    [['Users', find('logins')]],
  );
  return charts;
}

/** Round steps from 0 up to at least `highest`. */
function niceTicks(highest: number, unit: SeriesUnit): number[] {
  // Bytes read best in powers of 1024.
  const base = unit === 'bytes_per_second' ? 1024 ** Math.max(0, Math.floor(Math.log(Math.max(highest, 1)) / Math.log(1024))) : 1;
  const rough = highest / base / 4;
  const power = 10 ** Math.floor(Math.log10(rough));
  let step = ([1, 2, 5, 10].find((factor) => factor * power >= rough * 0.999) ?? 10) * power;
  if (unit === 'count') step = Math.max(1, step);
  let count = Math.max(1, Math.ceil(highest / base / step));
  // The division can round down past a whole number of steps.
  if (count * step * base < highest) count += 1;
  return Array.from({ length: count + 1 }, (_, index) => index * step * base);
}

/**
 * The scale of a graph. A percentage always runs to 100, so graphs can be compared. Anything else follows its
 * readings, and takes in a limit only when that does not flatten them: `limitsShown` are those on the scale.
 */
export function chartScale(chart: HostChart): { ticks: number[]; top: number; limitsShown: ChartLimit[] } {
  const highest = Math.max(0, ...chart.lines.map((line) => line.series.summary.max));
  if (chart.unit === 'percent' && highest <= 100) return { ticks: [0, 25, 50, 75, 100], top: 100, limitsShown: chart.limits.filter((limit) => limit.value <= 100) };
  const reach = chart.unit === 'count' ? Math.max(highest * 2, 5) : highest * 2;
  const near = chart.limits.filter((limit) => limit.value <= reach).map((limit) => limit.value);
  const ticks = niceTicks(Math.max(highest, ...near) || 1, chart.unit);
  const top = ticks[ticks.length - 1];
  return { ticks, top, limitsShown: chart.limits.filter((limit) => limit.value <= top) };
}

/** Points further apart than this have missing readings between them. */
export function gapMs(history: MetricHistory): number {
  return Math.max(3 * history.collection_interval * 1000, 2.5 * history.bucket_ms, 2.5 * history.sample_ms);
}

/** The runs of points to join with a line, as first and last index: broken where a reading is missing. */
export function lineRuns(times: readonly number[], values: readonly (number | null)[], gap: number): [number, number][] {
  const runs: [number, number][] = [];
  values.forEach((value, index) => {
    if (value === null) return;
    const last = runs[runs.length - 1];
    if (last && last[1] === index - 1 && times[index] - times[index - 1] <= gap) last[1] = index;
    else runs.push([index, index]);
  });
  return runs;
}

export interface Span {
  since: number;
  until: number;
}

/** When the host reported, and when it stopped: `missing` starts at the first reading, before which nothing is known. */
export function reportingSpans(history: MetricHistory): { reporting: Span[]; missing: Span[] } {
  const gap = gapMs(history);
  const { times } = history;
  if (times.length === 0) return { reporting: [], missing: [] };
  const reporting = lineRuns(times, times, gap).map(([first, last]) => ({ since: times[first], until: times[last] }));
  const missing = reporting.slice(1).map((span, index) => ({ since: reporting[index].until, until: span.since }));
  const last = reporting[reporting.length - 1];
  if (history.until - last.until > gap) missing.push({ since: last.until, until: history.until });
  else last.until = history.until;
  return { reporting, missing };
}
